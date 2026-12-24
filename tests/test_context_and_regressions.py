"""Regression tests for context-aware security rules, dataset provenance, and policy blocking."""

from __future__ import annotations

import unittest

from guardrail.evaluation.dataset import load_dataset
from guardrail.evaluation.runner import run_evaluation
from guardrail.policies.policy import evaluate_policy
from guardrail.rules.config import PolicyConfig
from guardrail.rules.engine import analyze_diff


class TestContextAndRegressions(unittest.TestCase):
    def test_real_dangerous_exec_detected_and_blocks(self) -> None:
        diff = (
            "diff --git a/app/worker.py b/app/worker.py\n"
            "--- a/app/worker.py\n"
            "+++ b/app/worker.py\n"
            "@@ -1,1 +1,2 @@\n"
            "+eval(payload)\n"
        )
        res = analyze_diff(diff)
        self.assertEqual(res.findings[0].rule, "dangerous-exec")
        self.assertEqual(res.findings[0].detection_context, "production_code")
        self.assertEqual(res.findings[0].severity, "high")
        self.assertEqual(evaluate_policy(res, PolicyConfig()).status, "BLOCK")

    def test_real_sql_injection_detected_and_blocks(self) -> None:
        diff = (
            "diff --git a/app/repo.py b/app/repo.py\n"
            "--- a/app/repo.py\n"
            "+++ b/app/repo.py\n"
            "@@ -1,1 +1,2 @@\n"
            "+cursor.execute(f'SELECT * FROM users WHERE id={uid}')\n"
        )
        res = analyze_diff(diff)
        self.assertEqual(res.findings[0].rule, "sql-injection-risk")
        self.assertEqual(res.findings[0].detection_context, "production_code")
        self.assertEqual(evaluate_policy(res, PolicyConfig()).status, "BLOCK")

    def test_real_hardcoded_secret_and_weak_auth_block(self) -> None:
        diff = (
            "diff --git a/app/auth.py b/app/auth.py\n"
            "--- a/app/auth.py\n"
            "+++ b/app/auth.py\n"
            "@@ -1,1 +1,3 @@\n"
            "+API_KEY = 'live_prod_secret_token_xyz'\n"
            "+auth_required = False\n"
        )
        res = analyze_diff(diff)
        rules = {f.rule for f in res.findings}
        self.assertIn("possible-secret", rules)
        self.assertIn("weak-auth-check", rules)
        self.assertTrue(all(f.detection_context == "production_code" for f in res.findings))
        self.assertEqual(evaluate_policy(res, PolicyConfig()).status, "BLOCK")

    def test_production_code_never_exempted_even_if_resembling_fixture(self) -> None:
        diff = (
            "diff --git a/app/payments.py b/app/payments.py\n"
            "--- a/app/payments.py\n"
            "+++ b/app/payments.py\n"
            "@@ -1,1 +1,2 @@\n"
            "+API_KEY = 'dummy_secret_value_123'\n"
        )
        res = analyze_diff(diff)
        self.assertEqual(res.findings[0].detection_context, "production_code")
        self.assertEqual(res.findings[0].severity, "high")
        self.assertEqual(evaluate_policy(res, PolicyConfig()).status, "BLOCK")

    def test_non_eval_json_file_not_exempted(self) -> None:
        diff = (
            "diff --git a/config/prod.json b/config/prod.json\n"
            "--- a/config/prod.json\n"
            "+++ b/config/prod.json\n"
            "@@ -1,1 +1,2 @@\n"
            "+  \"api_key\": \"real_prod_credential_abc\"\n"
        )
        res = analyze_diff(diff)
        self.assertEqual(res.findings[0].detection_context, "production_code")
        self.assertEqual(res.findings[0].severity, "high")

    def test_eval_dataset_classified_as_eval_dataset_and_still_evaluates(self) -> None:
        diff = (
            "diff --git a/evals/datasets/v2_regression.json b/evals/datasets/v2_regression.json\n"
            "--- a/evals/datasets/v2_regression.json\n"
            "+++ b/evals/datasets/v2_regression.json\n"
            "@@ -1,1 +1,4 @@\n"
            "+      \"description\": \"DEBUG = True introduced in settings\",\n"
            "+      \"diff\": \"diff --git a/app/m.py b/app/m.py\\n+    auth_required = False\\n\",\n"
            "+      \"expected_findings\": []\n"
        )
        res = analyze_diff(diff)
        self.assertTrue(all(f.detection_context == "eval_dataset" for f in res.findings))
        self.assertEqual(evaluate_policy(res, PolicyConfig()).status, "WARN")

        # Ground-truth evaluation still detects every vulnerability in v2_regression.json
        ds = load_dataset("evals/datasets/v2_regression.json")
        report = run_evaluation(ds)
        self.assertEqual(report.metrics.f1, 1.0)
        self.assertTrue(all(c.passed for c in report.cases))

    def test_real_credential_prefix_in_test_file_still_blocks(self) -> None:
        aws_sample = "AKIA" + "1234567890ABCDEF"
        diff = (
            "diff --git a/tests/test_leak.py b/tests/test_leak.py\n"
            "--- a/tests/test_leak.py\n"
            "+++ b/tests/test_leak.py\n"
            "@@ -1,1 +1,2 @@\n"
            f"+AWS_KEY = '{aws_sample}'\n"
        )
        res = analyze_diff(diff)
        self.assertEqual(res.findings[0].detection_context, "production_code")
        self.assertEqual(res.findings[0].severity, "high")
        self.assertEqual(evaluate_policy(res, PolicyConfig()).status, "BLOCK")


if __name__ == "__main__":
    unittest.main()
