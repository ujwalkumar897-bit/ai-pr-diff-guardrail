"""Core domain models for diff analysis, findings, validation, and telemetry."""

from __future__ import annotations

import uuid
from dataclasses import dataclass, field
from enum import Enum
from typing import Any


class Severity(str, Enum):
    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"
    CRITICAL = "critical"


class RiskLevel(str, Enum):
    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"
    CRITICAL = "critical"


class ValidationStatus(str, Enum):
    VALIDATED = "validated"
    POTENTIAL = "potential"
    REJECTED = "rejected"
    SUPPRESSED = "suppressed"


class TriageStatus(str, Enum):
    OPEN = "open"
    ACKNOWLEDGED = "acknowledged"
    RESOLVED = "resolved"
    FALSE_POSITIVE = "false_positive"


class DetectionSource(str, Enum):
    DETERMINISTIC = "deterministic"
    AI = "ai"


class DetectionContext(str, Enum):
    PRODUCTION_CODE = "production_code"
    TEST_FIXTURE = "test_fixture"
    EVAL_DATASET = "eval_dataset"
    DOCUMENTATION = "documentation"


@dataclass
class DiffLine:
    """Represents a single added or removed line in a unified diff."""

    line_number: int
    content: str
    kind: str  # "added" | "removed"


@dataclass
class FileDiff:
    """Represents changes to a single file in a unified diff."""

    old_path: str
    new_path: str
    status: str = "modified"  # "added" | "modified" | "deleted" | "renamed" | "binary"
    is_binary: bool = False
    added_lines: list[DiffLine] = field(default_factory=list)
    removed_lines: list[DiffLine] = field(default_factory=list)

    @property
    def path(self) -> str:
        return self.new_path if self.new_path != "/dev/null" else self.old_path


@dataclass
class Finding:
    """Represents a single security, reliability, or quality finding."""

    rule: str
    severity: str
    message: str
    file: str = ""
    line: int | None = None
    source: str = DetectionSource.DETERMINISTIC.value
    evidence: str = ""
    suggestion: str = ""
    id: str = field(default_factory=lambda: uuid.uuid4().hex[:12])
    confidence: float = 0.85
    cwe: str | None = None
    owasp: str | None = None
    category: str = "security"
    impact: str = ""
    explanation: str = ""
    remediation: str = ""
    validation_status: str = ValidationStatus.POTENTIAL.value
    detection_context: str = DetectionContext.PRODUCTION_CODE.value
    triage_status: str = TriageStatus.OPEN.value
    rejection_reason: str | None = None

    def __post_init__(self) -> None:
        if not self.remediation and self.suggestion:
            self.remediation = self.suggestion
        if not self.suggestion and self.remediation:
            self.suggestion = self.remediation
        if not self.explanation:
            self.explanation = self.message

    def to_dict(self) -> dict[str, Any]:
        data: dict[str, Any] = {
            "id": self.id,
            "rule": self.rule,
            "severity": self.severity,
            "confidence": round(self.confidence, 3),
            "cwe": self.cwe,
            "owasp": self.owasp,
            "category": self.category,
            "impact": self.impact,
            "file": self.file,
            "line": self.line,
            "message": self.message,
            "explanation": self.explanation,
            "remediation": self.remediation,
            "suggestion": self.suggestion,
            "evidence": self.evidence,
            "source": self.source,
            "detection_context": self.detection_context,
            "validation_status": self.validation_status,
            "triage_status": self.triage_status,
        }
        if self.rejection_reason:
            data["rejection_reason"] = self.rejection_reason
        return data


@dataclass
class AnalysisResult:
    """Aggregated result of analyzing a unified diff."""

    risk: str
    files_changed: int
    lines_added: int
    lines_removed: int
    findings: list[Finding] = field(default_factory=list)
    rejected_findings: list[Finding] = field(default_factory=list)
    suppressed_findings: list[Finding] = field(default_factory=list)
    summary: str = ""
    correlation_id: str = field(default_factory=lambda: uuid.uuid4().hex[:16])
    ai_status: str = "not_requested"  # not_requested | ok | failed
    ai_error: str | None = None
    telemetry: dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        return {
            "correlation_id": self.correlation_id,
            "risk": self.risk,
            "files_changed": self.files_changed,
            "lines_added": self.lines_added,
            "lines_removed": self.lines_removed,
            "summary": self.summary,
            "ai_status": self.ai_status,
            "ai_error": self.ai_error,
            "findings": [f.to_dict() for f in self.findings],
            "rejected_findings": [f.to_dict() for f in self.rejected_findings],
            "suppressed_findings": [f.to_dict() for f in self.suppressed_findings],
            "telemetry": self.telemetry,
        }
