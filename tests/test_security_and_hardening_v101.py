"""Security hardening & regression tests for v1.0.1 production readiness."""

from __future__ import annotations

import os
import tempfile
import unittest
from pathlib import Path
from unittest.mock import MagicMock, patch

from fastapi.testclient import TestClient

from guardrail.ai.provider import OpenAICompatibleProvider, ProviderConfig, ProviderError
from guardrail.api.app import _SlidingWindowLimiter, create_app
from guardrail.db.database import Database
from guardrail.github.client import GitHubClient, PRMetadata
from guardrail.rules.engine import analyze_diff


class TestSecurityAndHardeningV101(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.db_path = str(Path(self._tmp.name) / "v101.db")
        self.app = create_app(
            db_path=self.db_path,
            api_keys={
                "key-a": ("admin", "tenant-a"),
                "key-b": ("admin", "tenant-b"),
            },
            dev_mode=False,
        )
        self.client = TestClient(self.app)

    def tearDown(self) -> None:
        self._tmp.cleanup()

    def test_multi_tenant_same_repo_and_same_finding_id_isolated(self) -> None:
        db = Database(self.db_path)
        self.assertGreaterEqual(db.get_schema_version(), 6)

        diff = (
            "diff --git a/app/api.py b/app/api.py\n"
            "--- a/app/api.py\n"
            "+++ b/app/api.py\n"
            "@@ -1,1 +1,2 @@\n"
            "+cursor.execute(f'SELECT * FROM t WHERE id={uid}')\n"
        )
        # Both tenant-a and tenant-b connect and scan identical repo names
        self.assertEqual(
            self.client.post(
                "/api/v1/repositories",
                json={"name": "acme/shared-api"},
                headers={"X-API-Key": "key-a"},
            ).status_code,
            200,
        )
        self.assertEqual(
            self.client.post(
                "/api/v1/repositories",
                json={"name": "acme/shared-api"},
                headers={"X-API-Key": "key-b"},
            ).status_code,
            200,
        )

        fixed_finding = {
            "id": "shared-fid-001",
            "rule": "sql-injection-risk",
            "severity": "high",
            "message": "SQL injection",
            "file": "app/api.py",
            "line": 2,
            "evidence": "cursor.execute",
        }
        db.save_analysis(
            title="A scan",
            risk="high",
            files_changed=1,
            lines_added=1,
            lines_removed=0,
            policy_status="BLOCK",
            summary="",
            findings=[fixed_finding],
            diff_text=diff,
            repo_name="acme/shared-api",
            tenant_id="tenant-a",
        )
        db.save_analysis(
            title="B scan",
            risk="high",
            files_changed=1,
            lines_added=1,
            lines_removed=0,
            policy_status="BLOCK",
            summary="",
            findings=[fixed_finding],
            diff_text=diff,
            repo_name="acme/shared-api",
            tenant_id="tenant-b",
        )

        # Triage in tenant-a must not mutate tenant-b
        self.assertEqual(
            self.client.patch(
                "/api/v1/findings/shared-fid-001",
                json={"triage_status": "resolved"},
                headers={"X-API-Key": "key-a"},
            ).status_code,
            200,
        )
        b_findings = self.client.get(
            "/api/v1/findings", headers={"X-API-Key": "key-b"}
        ).json()["items"]
        self.assertEqual(len(b_findings), 1)
        self.assertEqual(b_findings[0]["triage_status"], "open")

    def test_github_review_endpoint_respects_tenant_isolation(self) -> None:
        diff_text = (
            "diff --git a/app/db.py b/app/db.py\n"
            "--- a/app/db.py\n"
            "+++ b/app/db.py\n"
            "@@ -1,1 +1,2 @@\n"
            "+cursor.execute(f'SELECT * FROM users WHERE id={uid}')\n"
        )
        fake_gh = MagicMock()
        fake_gh.fetch_pr_metadata.return_value = PRMetadata(
            number=9,
            title="PR #9",
            head_sha="deadbeef1234",
            base_ref="main",
            author="alice",
            html_url="https://github.com/acme/repo/pull/9",
        )
        fake_gh.fetch_pr_diff.return_value = diff_text

        with patch("guardrail.api.app.GitHubClient", return_value=fake_gh):
            resp = self.client.post(
                "/api/v1/github/review",
                json={"repo": "acme/repo", "pr_number": 9},
                headers={"X-API-Key": "key-a"},
            )
        self.assertEqual(resp.status_code, 200)
        # Tenant A sees 1 scan, Tenant B sees 0
        self.assertEqual(
            len(self.client.get("/api/v1/analyses", headers={"X-API-Key": "key-a"}).json()["items"]),
            1,
        )
        self.assertEqual(
            len(self.client.get("/api/v1/analyses", headers={"X-API-Key": "key-b"}).json()["items"]),
            0,
        )

    def test_invalid_tenant_header_eval_mode_and_webhook_hardening(self) -> None:
        bad_tid = self.client.get(
            "/api/v1/analyses", headers={"X-API-Key": "key-a", "X-Tenant-ID": "bad:tenant/id"}
        )
        self.assertEqual(bad_tid.status_code, 400)

        bad_mode = self.client.post(
            "/api/v1/evaluate?mode=unknown", headers={"X-API-Key": "key-a"}
        )
        self.assertEqual(bad_mode.status_code, 400)

        # In non-dev mode, missing GITHUB_WEBHOOK_SECRET fails closed with 503
        with patch.dict(os.environ, {}, clear=False):
            os.environ.pop("GITHUB_WEBHOOK_SECRET", None)
            no_sec = self.client.post("/api/v1/github/webhook", content=b"{}")
            self.assertEqual(no_sec.status_code, 503)

        with patch.dict(os.environ, {"GITHUB_WEBHOOK_SECRET": ""}):
            no_sec2 = self.client.post("/api/v1/github/webhook", content=b"{}")
            self.assertEqual(no_sec2.status_code, 503)

        # Malformed JSON returns 400 in dev mode
        dev_client = TestClient(create_app(db_path=self.db_path, dev_mode=True))
        bad_json = dev_client.post("/api/v1/github/webhook", content=b"{not-json")
        self.assertEqual(bad_json.status_code, 400)

    def test_external_url_scheme_validation_and_rate_limiter_eviction(self) -> None:
        with self.assertRaises(ValueError):
            GitHubClient(api_base="file:///etc/passwd")

        prov = OpenAICompatibleProvider(
            ProviderConfig(api_key="dummy-key", base_url="file:///etc/passwd")
        )
        with self.assertRaises(ProviderError):
            prov.complete("sys", "user")

        limiter = _SlidingWindowLimiter(max_requests=2, window_seconds=60, max_buckets=3)
        for i in range(6):
            self.assertTrue(limiter.allow(f"ip-{i}"))
        self.assertLessEqual(len(limiter._hits), 3)

    def test_binary_renamed_deleted_and_xss_diffs(self) -> None:
        diff = (
            "diff --git a/logo.png b/logo.png\n"
            "Binary files /dev/null and b/logo.png differ\n"
            "diff --git a/old.py b/new.py\n"
            "similarity index 90%\n"
            "rename from old.py\n"
            "rename to new.py\n"
            "diff --git a/dead.py b/dead.py\n"
            "deleted file mode 100644\n"
            "--- a/dead.py\n"
            "+++ /dev/null\n"
            "@@ -1 +0,0 @@\n"
            "-print('removed')\n"
            "diff --git a/web/view.ts b/web/view.ts\n"
            "--- a/web/view.ts\n"
            "+++ b/web/view.ts\n"
            "@@ -1 +1,2 @@\n"
            "+el.innerHTML = userComment;\n"
        )
        res = analyze_diff(diff)
        self.assertEqual(res.risk, "high")
        self.assertEqual(len(res.findings), 1)
        self.assertEqual(res.findings[0].rule, "xss-risk")
        self.assertEqual(res.findings[0].cwe, "CWE-79")


if __name__ == "__main__":
    unittest.main()
