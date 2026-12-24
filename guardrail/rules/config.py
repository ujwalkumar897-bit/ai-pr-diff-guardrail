"""Configuration loader for deterministic guardrail rules, suppressions, and policies."""

from __future__ import annotations

import json
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any


@dataclass
class CustomRule:
    """User-defined regex rule."""

    id: str
    pattern: str
    severity: str
    message: str
    suggestion: str = ""
    cwe: str | None = None
    owasp: str | None = None
    confidence: float = 0.8
    languages: list[str] = field(default_factory=list)


@dataclass
class SuppressionRule:
    """Rule suppression with mandatory justification and optional expiration."""

    rule_id: str
    justification: str
    file_pattern: str = "*"
    expires_at: str | None = None  # ISO-8601 date YYYY-MM-DD


@dataclass
class PolicyExemption:
    """Time-bound policy exemption."""

    rule_id: str
    justification: str
    expires_at: str | None = None


@dataclass
class PolicyConfig:
    """Enterprise CI quality gate thresholds."""

    policy_version: str = "1.1.0"
    max_critical: int = 0
    max_high: int = 0
    max_medium: int = 5
    max_low: int = 20
    fail_on_risk: str = "high"  # "low" | "medium" | "high" | "critical" | "never"
    warn_on_risk: str = "medium"
    min_confidence: float = 0.3
    require_evidence: bool = True
    fail_on_ai_error: bool = True
    require_tests_for_security: bool = True
    blocked_rules: list[str] = field(default_factory=list)
    blocked_cwes: list[str] = field(default_factory=list)
    blocked_owasp: list[str] = field(default_factory=list)
    exemptions: list[PolicyExemption] = field(default_factory=list)
    repo_overrides: dict[str, dict[str, Any]] = field(default_factory=dict)
    branch_overrides: dict[str, dict[str, Any]] = field(default_factory=dict)


@dataclass
class GuardrailConfig:
    """Top-level configuration for guardrail."""

    disabled_rules: list[str] = field(default_factory=list)
    severity_overrides: dict[str, str] = field(default_factory=dict)
    ignore_paths: list[str] = field(default_factory=list)
    custom_rules: list[CustomRule] = field(default_factory=list)
    suppressions: list[SuppressionRule] = field(default_factory=list)
    policy: PolicyConfig = field(default_factory=PolicyConfig)

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> GuardrailConfig:
        custom_rules = [CustomRule(**r) for r in data.get("custom_rules", [])]
        suppressions = [SuppressionRule(**s) for s in data.get("suppressions", [])]
        policy_data = data.get("policy", {})
        exemptions = [PolicyExemption(**e) for e in policy_data.get("exemptions", [])]
        policy = PolicyConfig(
            policy_version=policy_data.get("policy_version", "1.1.0"),
            max_critical=policy_data.get("max_critical", 0),
            max_high=policy_data.get("max_high", 0),
            max_medium=policy_data.get("max_medium", 5),
            max_low=policy_data.get("max_low", 20),
            fail_on_risk=policy_data.get("fail_on_risk", "high"),
            warn_on_risk=policy_data.get("warn_on_risk", "medium"),
            min_confidence=policy_data.get("min_confidence", 0.3),
            require_evidence=policy_data.get("require_evidence", True),
            fail_on_ai_error=policy_data.get("fail_on_ai_error", True),
            require_tests_for_security=policy_data.get("require_tests_for_security", True),
            blocked_rules=policy_data.get("blocked_rules", []),
            blocked_cwes=policy_data.get("blocked_cwes", []),
            blocked_owasp=policy_data.get("blocked_owasp", []),
            exemptions=exemptions,
            repo_overrides=policy_data.get("repo_overrides", {}),
            branch_overrides=policy_data.get("branch_overrides", {}),
        )
        return cls(
            disabled_rules=data.get("disabled_rules", []),
            severity_overrides=data.get("severity_overrides", {}),
            ignore_paths=data.get("ignore_paths", []),
            custom_rules=custom_rules,
            suppressions=suppressions,
            policy=policy,
        )


def load_config(config_path: str | None = None) -> GuardrailConfig:
    """Load configuration from a JSON file, or return defaults."""
    if config_path is None:
        default_path = Path(".guardrail.json")
        if not default_path.exists():
            return GuardrailConfig()
        config_path = str(default_path)

    path = Path(config_path)
    if not path.exists():
        raise FileNotFoundError(f"Config file not found: {config_path}")

    data = json.loads(path.read_text(encoding="utf-8"))
    return GuardrailConfig.from_dict(data)
