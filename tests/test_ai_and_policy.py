"""Tests for AI-assisted review and enterprise CI policy enforcement."""

import unittest

from guardrail.ai.provider import MockLLMProvider
from guardrail.ai.reviewer import AIReviewer
from guardrail.models import AnalysisResult, Finding
from guardrail.policies.policy import evaluate_policy
from guardrail.rules.config import PolicyConfig, PolicyExemption


class TestAIAndPolicy(unittest.TestCase):
    def test_ai_reviewer_with_mock_provider(self) -> None:
        provider = MockLLMProvider(
            response_json={
                "summary": "Added new endpoint without rate limiting.",
                "findings": [
                    {
                        "rule": "missing-rate-limit",
                        "severity": "medium",
                        "confidence": 0.9,
                        "message": "Consider adding rate limiting",
                        "file": "app/api.py",
                        "line": 10,
                        "evidence": "def login():",
                        "remediation": "Apply @rate_limit decorator",
                    }
                ],
            }
        )
        reviewer = AIReviewer(provider)
        summary, findings = reviewer.review("+def login(): pass")
        self.assertIn("rate limiting", summary)
        self.assertEqual(len(findings), 1)
        self.assertEqual(findings[0].source, "ai")
        self.assertEqual(findings[0].rule, "missing-rate-limit")

    def test_policy_block_on_high_risk(self) -> None:
        result = AnalysisResult(
            risk="high",
            files_changed=1,
            lines_added=1,
            lines_removed=0,
            findings=[Finding(rule="possible-secret", severity="high", message="Secret")],
        )
        decision = evaluate_policy(result, PolicyConfig(max_high=0, fail_on_risk="high"))
        self.assertEqual(decision.status, "BLOCK")
        self.assertEqual(decision.exit_code, 1)

    def test_policy_exemption_applied(self) -> None:
        result = AnalysisResult(
            risk="high",
            files_changed=1,
            lines_added=1,
            lines_removed=0,
            findings=[Finding(rule="possible-secret", severity="high", message="Secret")],
        )
        pol = PolicyConfig(
            exemptions=[PolicyExemption(rule_id="possible-secret", justification="Test fixture", expires_at="2099-12-31")]
        )
        decision = evaluate_policy(result, pol)
        self.assertEqual(decision.status, "PASS")
        self.assertEqual(len(decision.exemptions_applied), 1)

    def test_policy_pass_on_clean_diff(self) -> None:
        result = AnalysisResult(risk="low", files_changed=1, lines_added=2, lines_removed=0)
        decision = evaluate_policy(result, PolicyConfig())
        self.assertEqual(decision.status, "PASS")
        self.assertEqual(decision.exit_code, 0)

    def test_critical_finding_cannot_be_exempted_and_branch_override_applies(self) -> None:
        crit = AnalysisResult(
            risk="critical",
            files_changed=1,
            lines_added=1,
            lines_removed=0,
            findings=[
                Finding(
                    rule="command-injection-risk",
                    severity="critical",
                    message="Cmd injection",
                    evidence="subprocess.run(f'ls {x}')",
                )
            ],
        )
        pol = PolicyConfig(
            exemptions=[
                PolicyExemption(
                    rule_id="command-injection-risk",
                    justification="Attempted critical bypass",
                    expires_at="2099-12-31",
                )
            ]
        )
        dec = evaluate_policy(crit, pol)
        self.assertEqual(dec.status, "BLOCK")
        self.assertEqual(len(dec.exemptions_applied), 0)

        med = AnalysisResult(
            risk="medium",
            files_changed=1,
            lines_added=1,
            lines_removed=0,
            findings=[Finding(rule="insecure-crypto", severity="medium", message="MD5", evidence="md5()")],
        )
        strict = PolicyConfig(branch_overrides={"release": {"fail_on_risk": "medium"}})
        self.assertEqual(evaluate_policy(med, strict, branch="feature").status, "WARN")
        self.assertEqual(evaluate_policy(med, strict, branch="release").status, "BLOCK")


if __name__ == "__main__":
    unittest.main()
