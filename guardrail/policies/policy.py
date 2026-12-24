"""Enterprise CI quality gate policy evaluation."""

from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Any, Dict, List

from guardrail.models import AnalysisResult, Severity
from guardrail.rules.config import PolicyConfig, PolicyExemption

_RISK_ORDER = {"low": 0, "medium": 1, "high": 2, "critical": 3}


@dataclass
class PolicyDecision:
    status: str  # "PASS" | "WARN" | "BLOCK" | "ERROR"
    exit_code: int
    policy_version: str = "1.0.0"
    reasons: List[str] = field(default_factory=list)
    exemptions_applied: List[str] = field(default_factory=list)

    def to_dict(self) -> Dict[str, Any]:
        return {
            "status": self.status,
            "exit_code": self.exit_code,
            "policy_version": self.policy_version,
            "reasons": self.reasons,
            "exemptions_applied": self.exemptions_applied,
        }


def _active_exemptions(exemptions: List[PolicyExemption]) -> Dict[str, PolicyExemption]:
    today = datetime.now(timezone.utc).date()
    active: Dict[str, PolicyExemption] = {}
    for ex in exemptions:
        if ex.expires_at:
            try:
                if datetime.fromisoformat(ex.expires_at).date() < today:
                    continue
            except ValueError:
                continue
        active[ex.rule_id] = ex
    return active


def evaluate_policy(result: AnalysisResult, policy: PolicyConfig) -> PolicyDecision:
    """Evaluate analysis results against configured enterprise policy thresholds."""
    if result.ai_status == "failed" and policy.fail_on_ai_error:
        return PolicyDecision(
            status="ERROR",
            exit_code=2,
            policy_version=policy.policy_version,
            reasons=[f"AI review failed under fail-closed policy: {result.ai_error or 'unknown error'}"],
        )

    exempt_map = _active_exemptions(policy.exemptions)
    applied_exemptions: List[str] = []
    effective_findings = []
    for f in result.findings:
        if f.rule in exempt_map:
            applied_exemptions.append(f"{f.rule}: {exempt_map[f.rule].justification}")
            continue
        effective_findings.append(f)

    counts = {s.value: 0 for s in Severity}
    for f in effective_findings:
        counts[f.severity] = counts.get(f.severity, 0) + 1

    reasons: List[str] = []
    for f in effective_findings:
        if f.rule in policy.blocked_rules:
            reasons.append(f"Blocked rule triggered: '{f.rule}'")

    if counts["critical"] > policy.max_critical:
        reasons.append(f"critical findings ({counts['critical']}) > max_critical ({policy.max_critical})")
    if counts["high"] > policy.max_high:
        reasons.append(f"high findings ({counts['high']}) > max_high ({policy.max_high})")
    if counts["medium"] > policy.max_medium:
        reasons.append(f"medium findings ({counts['medium']}) > max_medium ({policy.max_medium})")
    if counts["low"] > policy.max_low:
        reasons.append(f"low findings ({counts['low']}) > max_low ({policy.max_low})")

    if policy.fail_on_risk != "never" and effective_findings:
        max_sev = max(effective_findings, key=lambda f: _RISK_ORDER.get(f.severity, 0)).severity
        if _RISK_ORDER.get(max_sev, 0) >= _RISK_ORDER.get(policy.fail_on_risk, 99):
            reasons.append(f"finding severity '{max_sev}' meets/exceeds fail_on_risk '{policy.fail_on_risk}'")

    if reasons:
        return PolicyDecision(
            status="BLOCK",
            exit_code=1,
            policy_version=policy.policy_version,
            reasons=reasons,
            exemptions_applied=applied_exemptions,
        )
    if effective_findings:
        return PolicyDecision(
            status="WARN",
            exit_code=0,
            policy_version=policy.policy_version,
            reasons=["Non-blocking findings detected."],
            exemptions_applied=applied_exemptions,
        )
    return PolicyDecision(
        status="PASS",
        exit_code=0,
        policy_version=policy.policy_version,
        reasons=["All quality checks passed."],
        exemptions_applied=applied_exemptions,
    )
