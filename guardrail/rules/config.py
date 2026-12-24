"""Configuration loader for deterministic guardrail rules and policies."""

import json
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Dict, List, Optional


@dataclass
class CustomRule:
    """User-defined regex rule."""

    id: str
    pattern: str
    severity: str
    message: str
    suggestion: str = ""


@dataclass
class PolicyConfig:
    """CI quality gate thresholds."""

    max_critical: int = 0
    max_high: int = 0
    max_medium: int = 5
    max_low: int = 20
    fail_on_risk: str = "high"  # "low" | "medium" | "high" | "critical" | "never"


@dataclass
class GuardrailConfig:
    """Top-level configuration for guardrail."""

    disabled_rules: List[str] = field(default_factory=list)
    severity_overrides: Dict[str, str] = field(default_factory=dict)
    ignore_paths: List[str] = field(default_factory=list)
    custom_rules: List[CustomRule] = field(default_factory=list)
    policy: PolicyConfig = field(default_factory=PolicyConfig)

    @classmethod
    def from_dict(cls, data: Dict[str, Any]) -> "GuardrailConfig":
        custom_rules = [
            CustomRule(**r) for r in data.get("custom_rules", [])
        ]
        policy_data = data.get("policy", {})
        policy = PolicyConfig(
            max_critical=policy_data.get("max_critical", 0),
            max_high=policy_data.get("max_high", 0),
            max_medium=policy_data.get("max_medium", 5),
            max_low=policy_data.get("max_low", 20),
            fail_on_risk=policy_data.get("fail_on_risk", "high"),
        )
        return cls(
            disabled_rules=data.get("disabled_rules", []),
            severity_overrides=data.get("severity_overrides", {}),
            ignore_paths=data.get("ignore_paths", []),
            custom_rules=custom_rules,
            policy=policy,
        )


def load_config(config_path: Optional[str] = None) -> GuardrailConfig:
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
