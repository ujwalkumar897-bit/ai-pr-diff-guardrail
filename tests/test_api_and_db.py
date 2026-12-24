"""Full-stack integration tests for FastAPI backend, auth/RBAC, rate limit, and SQLite DB."""

import tempfile
import unittest
from pathlib import Path

from fastapi.testclient import TestClient

from guardrail.api.app import create_app


class TestAPIAndDB(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.db_path = str(Path(self._tmp.name) / "test.db")
        self.client = TestClient(create_app(db_path=self.db_path))

    def tearDown(self) -> None:
        self._tmp.cleanup()

    def test_frontend_serves_html(self) -> None:
        resp = self.client.get("/")
        self.assertEqual(resp.status_code, 200)
        self.assertIn("Guardrail", resp.text)

    def test_health_and_ready_endpoints(self) -> None:
        self.assertEqual(self.client.get("/api/v1/health").status_code, 200)
        ready = self.client.get("/api/v1/ready")
        self.assertEqual(ready.status_code, 200)
        self.assertGreaterEqual(ready.json()["schema_version"], 3)

    def test_analyze_persists_to_sqlite(self) -> None:
        diff = (
            "diff --git a/app/auth.py b/app/auth.py\n"
            "--- a/app/auth.py\n"
            "+++ b/app/auth.py\n"
            "@@ -1,1 +1,2 @@\n"
            "+API_KEY = 'sk_live_secret_12345'\n"
        )
        resp = self.client.post(
            "/api/v1/analyze",
            json={"title": "Test PR", "diff": diff, "use_ai_mock": True},
        )
        self.assertEqual(resp.status_code, 200)
        data = resp.json()
        self.assertEqual(data["risk"], "high")
        self.assertEqual(data["policy"]["status"], "BLOCK")

        history = self.client.get("/api/v1/analyses").json()["items"]
        self.assertEqual(len(history), 1)
        self.assertEqual(history[0]["title"], "Test PR")

    def test_evaluate_and_policies_endpoints(self) -> None:
        resp = self.client.post("/api/v1/evaluate")
        self.assertEqual(resp.status_code, 200)
        self.assertEqual(resp.json()["metrics"]["f1"], 1.0)

        put_pol = self.client.put(
            "/api/v1/policies",
            json={"policy_version": "1.2.0", "max_high": 1, "fail_on_risk": "critical"},
        )
        self.assertEqual(put_pol.status_code, 200)
        get_pol = self.client.get("/api/v1/policies").json()
        self.assertEqual(get_pol["version"], "1.2.0")

    def test_api_key_auth_and_rbac(self) -> None:
        secured = TestClient(
            create_app(
                db_path=self.db_path,
                api_keys={"viewer-key": "viewer", "admin-key": "admin"},
            )
        )
        self.assertEqual(secured.get("/api/v1/analyses").status_code, 401)
        self.assertEqual(
            secured.get("/api/v1/analyses", headers={"X-API-Key": "viewer-key"}).status_code,
            200,
        )
        self.assertEqual(
            secured.put(
                "/api/v1/policies",
                json={"policy_version": "2.0.0"},
                headers={"X-API-Key": "viewer-key"},
            ).status_code,
            403,
        )
        self.assertEqual(
            secured.put(
                "/api/v1/policies",
                json={"policy_version": "2.0.0"},
                headers={"X-API-Key": "admin-key"},
            ).status_code,
            200,
        )

    def test_rate_limiting(self) -> None:
        limited = TestClient(create_app(db_path=self.db_path, rate_limit_rpm=2))
        self.assertEqual(limited.get("/api/v1/health").status_code, 200)
        self.assertEqual(limited.get("/api/v1/health").status_code, 200)
        self.assertEqual(limited.get("/api/v1/health").status_code, 429)

    def test_non_dev_mode_disables_open_auth(self) -> None:
        prod_app = TestClient(create_app(db_path=self.db_path, dev_mode=False, api_keys={}))
        self.assertEqual(prod_app.get("/api/v1/analyses").status_code, 401)

    def test_dataset_path_traversal_and_oversized_diff_rejected(self) -> None:
        trav = self.client.post("/api/v1/evaluate?dataset_path=../../etc/passwd")
        self.assertEqual(trav.status_code, 400)

        oversized = self.client.post(
            "/api/v1/analyze",
            json={"title": "Huge", "diff": "+" * 600_000},
        )
        self.assertEqual(oversized.status_code, 422)

    def test_v04_dashboard_repos_findings_triage_audit_and_policy_preview(self) -> None:
        # Connect repo
        r_resp = self.client.post(
            "/api/v1/repositories",
            json={"name": "acme/web-api", "default_branch": "main"},
        )
        self.assertEqual(r_resp.status_code, 200)

        # Analyze PR diff
        diff = (
            "diff --git a/app/db.py b/app/db.py\n"
            "--- a/app/db.py\n"
            "+++ b/app/db.py\n"
            "@@ -1,1 +1,2 @@\n"
            "+cursor.execute(f'SELECT * FROM users WHERE id={uid}')\n"
        )
        a_resp = self.client.post(
            "/api/v1/analyze",
            json={"title": "PR #12", "repo_name": "acme/web-api", "diff": diff},
        )
        self.assertEqual(a_resp.status_code, 200)
        finding_id = a_resp.json()["findings"][0]["id"]

        # Findings explorer + triage update
        f_list = self.client.get("/api/v1/findings?severity=high").json()["items"]
        self.assertEqual(len(f_list), 1)
        t_resp = self.client.patch(
            f"/api/v1/findings/{finding_id}",
            json={"triage_status": "acknowledged"},
        )
        self.assertEqual(t_resp.status_code, 200)

        # Dashboard stats
        stats = self.client.get("/api/v1/dashboard/stats").json()
        self.assertEqual(stats["total_repositories"], 1)
        self.assertEqual(stats["pull_requests_reviewed"], 1)
        self.assertEqual(stats["blocked_pull_requests"], 1)

        # Policy preview & Audit logs
        prev = self.client.post(
            "/api/v1/policies/preview",
            json={"policy_version": "1.1.0", "fail_on_risk": "high"},
        )
        self.assertEqual(prev.status_code, 200)
        self.assertEqual(prev.json()["previews"]["high_hardcoded_secret"]["status"], "BLOCK")

        logs = self.client.get("/api/v1/audit-logs").json()["items"]
        self.assertTrue(len(logs) >= 3)

        # Datasets list
        ds = self.client.get("/api/v1/evaluations/datasets").json()["items"]
        self.assertTrue(len(ds) >= 2)

    def test_db_api_key_lifecycle_and_revocation(self) -> None:
        secured = TestClient(
            create_app(db_path=self.db_path, api_keys={"dummy-boot-admin": "admin"}, dev_mode=False)
        )
        created = secured.post(
            "/api/v1/auth/keys",
            json={"name": "ci-bot", "role": "reviewer"},
            headers={"X-API-Key": "dummy-boot-admin"},
        )
        self.assertEqual(created.status_code, 200)
        key_data = created.json()
        raw_key = key_data["api_key"]

        # New key works for viewer/reviewer routes
        self.assertEqual(
            secured.get("/api/v1/auth/me", headers={"X-API-Key": raw_key}).json()["role"],
            "reviewer",
        )
        # Revoke key -> fails with 401
        rev = secured.delete(
            f"/api/v1/auth/keys/{key_data['id']}",
            headers={"X-API-Key": "dummy-boot-admin"},
        )
        self.assertEqual(rev.status_code, 200)
        self.assertEqual(
            secured.get("/api/v1/auth/me", headers={"X-API-Key": raw_key}).status_code,
            401,
        )

    def test_frontend_contains_all_enterprise_sections(self) -> None:
        app_tsx = Path("frontend/src/App.tsx").read_text(encoding="utf-8")
        for nav_id in (
            "overview",
            "repositories",
            "prs",
            "aireviews",
            "findings",
            "evals",
            "benchmarks",
            "policies",
            "audit",
            "integrations",
            "docs",
            "settings",
        ):
            self.assertIn(f"id: '{nav_id}'", app_tsx)

    def test_frontend_javascript_syntax_valid(self) -> None:
        import shutil
        import subprocess

        node = shutil.which("node")
        if not node:
            self.skipTest("node not installed")
        html = Path("guardrail/web/index.html").read_text(encoding="utf-8")
        js = html.split("<script>")[1].split("</script>")[0]
        with tempfile.NamedTemporaryFile("w", suffix=".js", encoding="utf-8", delete=False) as tf:
            tf.write(js)
            path = tf.name
        try:
            proc = subprocess.run([node, "--check", path], capture_output=True, text=True, check=False)
            self.assertEqual(proc.returncode, 0, proc.stderr)
        finally:
            Path(path).unlink(missing_ok=True)

    def test_tenant_isolation_and_date_range_stats(self) -> None:
        secured = TestClient(
            create_app(
                db_path=self.db_path,
                api_keys={"key-a": ("reviewer", "tenant-a"), "key-b": ("viewer", "tenant-b")},
                dev_mode=False,
            )
        )
        diff = (
            "diff --git a/app/db.py b/app/db.py\n"
            "--- a/app/db.py\n"
            "+++ b/app/db.py\n"
            "@@ -1,1 +1,2 @@\n"
            "+cursor.execute(f'SELECT * FROM t WHERE id={x}')\n"
        )
        post = secured.post(
            "/api/v1/analyze",
            json={"title": "Tenant A PR", "diff": diff},
            headers={"X-API-Key": "key-a"},
        )
        self.assertEqual(post.status_code, 200)
        aid = post.json()["id"]

        # Tenant B cannot see Tenant A's analysis, findings, or spoof X-Tenant-ID
        self.assertEqual(
            secured.get("/api/v1/analyses", headers={"X-API-Key": "key-b"}).json()["items"],
            [],
        )
        self.assertEqual(
            secured.get(f"/api/v1/analyses/{aid}", headers={"X-API-Key": "key-b"}).status_code,
            404,
        )
        self.assertEqual(
            secured.get(
                "/api/v1/analyses",
                headers={"X-API-Key": "key-b", "X-Tenant-ID": "tenant-a"},
            ).status_code,
            403,
        )
        stats_a = secured.get("/api/v1/dashboard/stats?days=7", headers={"X-API-Key": "key-a"}).json()
        self.assertEqual(stats_a["pull_requests_reviewed"], 1)


if __name__ == "__main__":
    unittest.main()
