"""Integration tests for all 6 sample projects, 8 sample PRs, Demo Mode API, and webhooks."""

from __future__ import annotations

import hashlib
import hmac
import json
import os
import py_compile
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from fastapi.testclient import TestClient

from guardrail.api.app import create_app
from guardrail.evaluation.dataset import load_dataset
from guardrail.evaluation.runner import run_evaluation
from guardrail.review.service import ReviewOptions, ReviewService


class TestSamplesAndDemo(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.db_path = str(Path(self._tmp.name) / "demo_test.db")
        self.client = TestClient(create_app(db_path=self.db_path))

    def tearDown(self) -> None:
        self._tmp.cleanup()

    def test_sample_python_repositories_compile(self) -> None:
        for py_file in Path("samples/repositories").rglob("*.py"):
            py_compile.compile(str(py_file), doraise=True)

    def test_all_sample_prs_match_verified_expected_results(self) -> None:
        expected_findings = json.loads(
            Path("samples/expected_results/expected_findings.json").read_text(encoding="utf-8")
        )
        expected_policies = json.loads(
            Path("samples/expected_results/expected_policy_decisions.json").read_text(
                encoding="utf-8"
            )
        )
        svc = ReviewService()
        for pr_id, exp_list in expected_findings.items():
            diff = Path(f"samples/pull_requests/{pr_id}/diff.patch").read_text(encoding="utf-8")
            out = svc.review(diff, ReviewOptions(title=pr_id))
            actual_rules = [(f.rule, f.severity, f.file, f.line) for f in out.result.findings]
            exp_rules = [(e["rule"], e["severity"], e["file"], e["line"]) for e in exp_list]
            self.assertEqual(actual_rules, exp_rules, f"Mismatch for {pr_id}")
            self.assertEqual(out.decision.status, expected_policies[pr_id]["status"])

    def test_all_sample_datasets_evaluate_cleanly(self) -> None:
        for ds_file in sorted(Path("samples/datasets").glob("*.json")):
            ds = load_dataset(str(ds_file))
            report = run_evaluation(ds)
            self.assertEqual(report.metrics.f1, 1.0, f"Dataset {ds_file.name} F1 != 1.0")
            self.assertTrue(all(c.passed for c in report.cases))

    def test_demo_workspace_and_isolated_analyze(self) -> None:
        ws = self.client.get("/api/v1/demo/workspace")
        self.assertEqual(ws.status_code, 200)
        data = ws.json()
        self.assertTrue(data["is_demo"])
        self.assertEqual(len(data["repositories"]), 6)
        self.assertEqual(len(data["pull_requests"]), 8)

        # Analyze pr_001_sql_injection via Demo Mode
        resp = self.client.post(
            "/api/v1/demo/analyze",
            json={"pr_id": "pr_001_sql_injection"},
        )
        self.assertEqual(resp.status_code, 200)
        res = resp.json()
        self.assertTrue(res["is_demo"])
        self.assertEqual(res["policy"]["status"], "BLOCK")

        # Verify demo analysis did NOT pollute customer SQLite analyses table
        real_analyses = self.client.get("/api/v1/analyses").json()["items"]
        self.assertEqual(len(real_analyses), 0)

        # Verify live-computed demo stats endpoint
        dstats = self.client.get("/api/v1/demo/stats").json()
        self.assertTrue(dstats["is_demo"])
        self.assertEqual(dstats["total_repositories"], 6)
        self.assertEqual(dstats["pull_requests_reviewed"], 8)
        self.assertEqual(dstats["blocked_pull_requests"], 6)

    def test_github_webhook_hmac_verification(self) -> None:
        secret = "dummy_webhook_secret_fixture"
        payload = json.dumps(
            {"action": "opened", "number": 7, "repository": {"full_name": "acme/api"}}
        ).encode("utf-8")
        sig = "sha256=" + hmac.new(secret.encode("utf-8"), payload, hashlib.sha256).hexdigest()

        with patch.dict(os.environ, {"GITHUB_WEBHOOK_SECRET": secret}):
            bad = self.client.post(
                "/api/v1/github/webhook",
                content=payload,
                headers={"X-GitHub-Event": "pull_request", "X-Hub-Signature-256": "sha256=bad"},
            )
            self.assertEqual(bad.status_code, 401)

            good = self.client.post(
                "/api/v1/github/webhook",
                content=payload,
                headers={"X-GitHub-Event": "pull_request", "X-Hub-Signature-256": sig},
            )
            self.assertEqual(good.status_code, 200)
            self.assertEqual(good.json()["status"], "accepted")


if __name__ == "__main__":
    unittest.main()
