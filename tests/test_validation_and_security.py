"""Unit and security tests for FindingValidator, prompt injection, and malformed AI output."""

import unittest

from guardrail.ai.provider import MockLLMProvider
from guardrail.ai.reviewer import AIReviewer
from guardrail.diff.parser import parse_unified_diff
from guardrail.models import Finding
from guardrail.policies.policy import evaluate_policy
from guardrail.rules.config import PolicyConfig, SuppressionRule, GuardrailConfig
from guardrail.rules.engine import analyze_diff
from guardrail.validation.validator import FindingValidator


class TestValidationAndSecurity(unittest.TestCase):
    def setUp(self) -> None:
        self.diff = (
            "diff --git a/app/api.py b/app/api.py\n"
            "--- a/app/api.py\n"
            "+++ b/app/api.py\n"
            "@@ -1,2 +1,4 @@\n"
            " def login(user):\n"
            "+    eval(user)\n"
        )
        self.file_diffs = parse_unified_diff(self.diff)

    def test_validator_rejects_hallucinated_file_and_line(self) -> None:
        ai_findings = [
            Finding(
                rule="sql-injection",
                severity="high",
                message="Bad query",
                file="nonexistent.py",
                line=10,
                source="ai",
            ),
            Finding(
                rule="bad-line",
                severity="medium",
                message="Wrong line",
                file="app/api.py",
                line=99,
                source="ai",
            ),
            Finding(
                rule="missing-rate-limit",
                severity="warning",
                message="No rate limit",
                file="app/api.py",
                line=2,
                evidence="eval(user)",
                source="ai",
            ),
        ]
        report = FindingValidator().validate(ai_findings, self.file_diffs, [])
        self.assertEqual(len(report.validated), 1)
        self.assertEqual(report.validated[0].severity, "medium")
        self.assertEqual(report.validated[0].validation_status, "validated")
        self.assertEqual(len(report.rejected), 2)
        self.assertEqual(report.validation_failures, 2)

    def test_validator_deduplicates_against_deterministic(self) -> None:
        existing = [
            Finding(rule="dangerous-exec", severity="high", message="eval", file="app/api.py", line=2)
        ]
        ai_dup = [
            Finding(
                rule="dangerous-exec",
                severity="high",
                message="eval",
                file="app/api.py",
                line=2,
                evidence="eval(user)",
                source="ai",
            )
        ]
        report = FindingValidator().validate(ai_dup, self.file_diffs, existing)
        self.assertEqual(len(report.validated), 0)
        self.assertEqual(report.duplicates_removed, 1)

    def test_malformed_llm_response_fails_closed(self) -> None:
        provider = MockLLMProvider(raw_content="NOT VALID JSON {{{")
        outcome = AIReviewer(provider).review_with_telemetry(self.diff)
        self.assertIsNotNone(outcome.error)

        res = analyze_diff(self.diff)
        res.ai_status = "failed"
        res.ai_error = outcome.error
        decision = evaluate_policy(res, PolicyConfig(fail_on_ai_error=True))
        self.assertEqual(decision.status, "ERROR")
        self.assertEqual(decision.exit_code, 2)

    def test_suppression_with_justification(self) -> None:
        cfg = GuardrailConfig(
            suppressions=[
                SuppressionRule(
                    rule_id="dangerous-exec",
                    file_pattern="app/*.py",
                    justification="Reviewed legacy sandboxed call",
                )
            ]
        )
        res = analyze_diff(self.diff, config=cfg)
        self.assertEqual(len(res.findings), 0)
        self.assertEqual(len(res.suppressed_findings), 1)
        self.assertEqual(res.suppressed_findings[0].validation_status, "suppressed")


if __name__ == "__main__":
    unittest.main()
