"""Enterprise CI quality gate policy evaluation."""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Any

from guardrail.models import AnalysisResult, Severity
from guardrail.rules.config import PolicyConfig, PolicyExemption

_RISK_ORDER = {"low": 0, "medium": 1, "high": 2, "critical": 3}


@dataclass
class PolicyDecision:
    status: str  # "PASS" | "WARN" | "BLOCK" | "ERROR"
    exit_code: int
    policy_version: str = "1.1.0"
    reasons: list[str] = field(default_factory=list)
    exemptions_applied: list[str] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return {
            "status": self.status,
            "exit_code": self.exit_code,
            "policy_version": self.policy_version,
            "reasons": self.reasons,
            "exemptions_applied": self.exemptions_applied,
        }


def _active_exemptions(exemptions: list[PolicyExemption]) -> dict[str, PolicyExemption]:
    today = datetime.now(timezone.utc).date()
    active: dict[str, PolicyExemption] = {}
    for ex in exemptions:
        if ex.expires_at:
            try:
                if datetime.fromisoformat(ex.expires_at).date() < today:
                    continue
            except ValueError:
                continue
        active[ex.rule_id] = ex
    return active


def _resolve_effective_policy(
    policy: PolicyConfig, repo_name: str | None = None, branch: str | None = None
) -> PolicyConfig:
    """Apply optional repository-specific and branch-specific overrides."""
    if not repo_name and not branch:
        return policy
    merged: dict[str, Any] = {}
    if repo_name and repo_name in policy.repo_overrides:
        merged.update(policy.repo_overrides[repo_name])
    if branch and branch in policy.branch_overrides:
        merged.update(policy.branch_overrides[branch])
    if not merged:
        return policy
    return PolicyConfig(
        policy_version=policy.policy_version,
        max_critical=merged.get("max_critical", policy.max_critical),
        max_high=merged.get("max_high", policy.max_high),
        max_medium=merged.get("max_medium", policy.max_medium),
        max_low=merged.get("max_low", policy.max_low),
        fail_on_risk=merged.get("fail_on_risk", policy.fail_on_risk),
        warn_on_risk=merged.get("warn_on_risk", policy.warn_on_risk),
        min_confidence=merged.get("min_confidence", policy.min_confidence),
        require_evidence=merged.get("require_evidence", policy.require_evidence),
        fail_on_ai_error=merged.get("fail_on_ai_error", policy.fail_on_ai_error),
        require_tests_for_security=policy.require_tests_for_security,
        blocked_rules=merged.get("blocked_rules", policy.blocked_rules),
        blocked_cwes=merged.get("blocked_cwes", policy.blocked_cwes),
        blocked_owasp=merged.get("blocked_owasp", policy.blocked_owasp),
        exemptions=policy.exemptions,
        repo_overrides=policy.repo_overrides,
        branch_overrides=policy.branch_overrides,
    )


def evaluate_policy(
    result: AnalysisResult,
    policy: PolicyConfig,
    repo_name: str | None = None,
    branch: str | None = None,
) -> PolicyDecision:
    """Evaluate analysis results against configured enterprise policy thresholds."""
    eff_policy = _resolve_effective_policy(policy, repo_name=repo_name, branch=branch)

    if result.ai_status == "failed" and eff_policy.fail_on_ai_error:
        return PolicyDecision(
            status="ERROR",
            exit_code=2,
            policy_version=eff_policy.policy_version,
            reasons=[
                f"AI review failed under fail-closed policy: {result.ai_error or 'unknown error'}"
            ],
        )

    exempt_map = _active_exemptions(eff_policy.exemptions)
    applied_exemptions: list[str] = []
    effective_findings = []
    for f in result.findings:
        # Critical production findings can never be silently suppressed by exemptions
        if f.rule in exempt_map and f.severity != Severity.CRITICAL.value:
            applied_exemptions.append(f"{f.rule}: {exempt_map[f.rule].justification}")
            continue
        if f.confidence < eff_policy.min_confidence:
            continue
        effective_findings.append(f)

    counts = {s.value: 0 for s in Severity}
    for f in effective_findings:
        # Advisory test-fixture / eval-dataset low findings should not exhaust production max_low quota
        if f.severity == Severity.LOW.value and f.detection_context in ("test_fixture", "eval_dataset"):
            continue
        counts[f.severity] = counts.get(f.severity, 0) + 1

    reasons: list[str] = []
    for f in effective_findings:
        if f.rule in eff_policy.blocked_rules:
            reasons.append(f"Blocked rule triggered: '{f.rule}'")
        if f.cwe and f.cwe in eff_policy.blocked_cwes:
            reasons.append(f"Blocked CWE triggered: '{f.cwe}'")
        if f.owasp and any(f.owasp.startswith(o) for o in eff_policy.blocked_owasp):
            reasons.append(f"Blocked OWASP category triggered: '{f.owasp}'")
        if eff_policy.require_evidence and not (f.evidence or "").strip():
            reasons.append(f"Finding '{f.rule}' missing required evidence")

    if counts["critical"] > eff_policy.max_critical:
        reasons.append(
            f"critical findings ({counts['critical']}) > max_critical ({eff_policy.max_critical})"
        )
    if counts["high"] > eff_policy.max_high:
        reasons.append(f"high findings ({counts['high']}) > max_high ({eff_policy.max_high})")
    if counts["medium"] > eff_policy.max_medium:
        reasons.append(
            f"medium findings ({counts['medium']}) > max_medium ({eff_policy.max_medium})"
        )
    if counts["low"] > eff_policy.max_low:
        reasons.append(f"low findings ({counts['low']}) > max_low ({eff_policy.max_low})")

    if eff_policy.fail_on_risk != "never" and effective_findings:
        max_sev = max(effective_findings, key=lambda f: _RISK_ORDER.get(f.severity, 0)).severity
        if _RISK_ORDER.get(max_sev, 0) >= _RISK_ORDER.get(eff_policy.fail_on_risk, 99):
            reasons.append(
                f"finding severity '{max_sev}' meets/exceeds fail_on_risk '{eff_policy.fail_on_risk}'"
            )

    if reasons:
        return PolicyDecision(
            status="BLOCK",
            exit_code=1,
            policy_version=eff_policy.policy_version,
            reasons=reasons,
            exemptions_applied=applied_exemptions,
        )
    if effective_findings:
        ctx_counts: dict[str, int] = {}
        for f in effective_findings:
            ctx_counts[f.detection_context] = ctx_counts.get(f.detection_context, 0) + 1
        ctx_summary = ", ".join(f"{k}={v}" for k, v in sorted(ctx_counts.items()))
        return PolicyDecision(
            status="WARN",
            exit_code=0,
            policy_version=eff_policy.policy_version,
            reasons=[f"Non-blocking advisory findings detected ({ctx_summary})."],
            exemptions_applied=applied_exemptions,
        )
    return PolicyDecision(
        status="PASS",
        exit_code=0,
        policy_version=eff_policy.policy_version,
        reasons=["All quality checks passed."],
        exemptions_applied=applied_exemptions,
    )
