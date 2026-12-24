"""Core data models for diff analysis, findings, and evaluation."""

from dataclasses import dataclass, field
from enum import Enum
from typing import Any, Dict, List, Optional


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
    status: str = "modified"  # "added" | "modified" | "deleted" | "renamed"
    added_lines: List[DiffLine] = field(default_factory=list)
    removed_lines: List[DiffLine] = field(default_factory=list)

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
    line: Optional[int] = None
    source: str = "deterministic"  # "deterministic" | "ai"
    evidence: str = ""
    suggestion: str = ""

    def to_dict(self) -> Dict[str, Any]:
        data: Dict[str, Any] = {
            "rule": self.rule,
            "severity": self.severity,
            "message": self.message,
            "file": self.file,
            "line": self.line,
            "source": self.source,
        }
        if self.evidence:
            data["evidence"] = self.evidence
        if self.suggestion:
            data["suggestion"] = self.suggestion
        return data


@dataclass
class AnalysisResult:
    """Aggregated result of analyzing a unified diff."""

    risk: str
    files_changed: int
    lines_added: int
    lines_removed: int
    findings: List[Finding] = field(default_factory=list)
    summary: str = ""

    def to_dict(self) -> Dict[str, Any]:
        return {
            "risk": self.risk,
            "files_changed": self.files_changed,
            "lines_added": self.lines_added,
            "lines_removed": self.lines_removed,
            "summary": self.summary,
            "findings": [f.to_dict() for f in self.findings],
        }
