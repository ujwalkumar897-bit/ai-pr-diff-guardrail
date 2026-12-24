"""CI quality gate policy evaluation."""

from dataclasses import dataclass, field
from typing import List

from guardrail.models import AnalysisResult, Severity
from guardrail.rules.config import PolicyConfig

_RISK_ORDER = {"low": 0, "medium": 1, "high": 2, "critical": 3}


@dataclass
class PolicyDecision:
    status: str  # "PASS" | "WARN" | "FAIL"
    exit_code: int
    reasons: List[str] = field(default_factory=list)


def evaluate_policy(result: AnalysisResult, policy: PolicyConfig) -> PolicyDecision:
    """Evaluate analysis results against configured CI policy thresholds."""
    counts = {s.value: 0 for s in Severity}
    for f in result.findings:
        counts[f.severity] = counts.get(f.severity, 0) + 1

    reasons: List[str] = []
    if counts["critical"] > policy.max_critical:
        reasons.append(f"critical findings ({counts['critical']}) > max_critical ({policy.max_critical})")
    if counts["high"] > policy.max_high:
        reasons.append(f"high findings ({counts['high']}) > max_high ({policy.max_high})")
    if counts["medium"] > policy.max_medium:
        reasons.append(f"medium findings ({counts['medium']}) > max_medium ({policy.max_medium})")
    if counts["low"] > policy.max_low:
        reasons.append(f"low findings ({counts['low']}) > max_low ({policy.max_low})")

    if policy.fail_on_risk != "never":
        if _RISK_ORDER.get(result.risk, 0) >= _RISK_ORDER.get(policy.fail_on_risk, 99):
            reasons.append(f"overall risk '{result.risk}' meets/exceeds fail_on_risk '{policy.fail_on_risk}'")

    if reasons:
        return PolicyDecision(status="FAIL", exit_code=1, reasons=reasons)
    if result.findings:
        return PolicyDecision(status="WARN", exit_code=0, reasons=["Non-blocking findings detected."])
    return PolicyDecision(status="PASS", exit_code=0, reasons=["All quality checks passed."])
