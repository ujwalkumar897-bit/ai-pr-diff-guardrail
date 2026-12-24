"""Validates AI and deterministic findings against parsed diff evidence."""

from __future__ import annotations

import re
from dataclasses import dataclass, field

from guardrail.models import FileDiff, Finding, Severity, ValidationStatus

_VALID_SEVERITIES = {s.value for s in Severity}
_SEVERITY_ALIASES = {
    "warn": Severity.MEDIUM.value,
    "warning": Severity.MEDIUM.value,
    "moderate": Severity.MEDIUM.value,
    "error": Severity.HIGH.value,
    "severe": Severity.CRITICAL.value,
    "info": Severity.LOW.value,
}
_CWE_RE = re.compile(r"^CWE-\d+$", re.IGNORECASE)
_RULE_RE = re.compile(r"^[a-z0-9][a-z0-9._-]{1,99}$")


def normalize_diff_path(path: str) -> str:
    """Normalize a diff file path (forward slashes, no a/ or b/ or ./ prefix)."""
    norm = path.strip().replace("\\", "/")
    while norm.startswith("./"):
        norm = norm[2:]
    if norm.startswith(("a/", "b/")):
        norm = norm[2:]
    return norm


def _is_unsafe_path(path: str) -> bool:
    parts = path.split("/")
    return ".." in parts or path.startswith("/")


@dataclass
class ValidationReport:
    """Summary of finding validation outcomes."""

    validated: list[Finding] = field(default_factory=list)
    rejected: list[Finding] = field(default_factory=list)
    duplicates_removed: int = 0
    validation_failures: int = 0


class FindingValidator:
    """Verifies that findings refer to real diff files, changed lines, and evidence."""

    def __init__(
        self,
        min_confidence: float = 0.3,
        require_evidence_for_ai: bool = True,
    ) -> None:
        self.min_confidence = min_confidence
        self.require_evidence_for_ai = require_evidence_for_ai

    def validate(
        self,
        ai_findings: list[Finding],
        file_diffs: list[FileDiff],
        existing_findings: list[Finding],
    ) -> ValidationReport:
        file_map: dict[str, FileDiff] = {
            normalize_diff_path(fd.path): fd for fd in file_diffs
        }
        existing_keys: set[tuple[str, str, int | None]] = {
            (f.rule, normalize_diff_path(f.file), f.line) for f in existing_findings
        }
        seen_ai: set[tuple[str, str, int | None]] = set()
        report = ValidationReport()

        for finding in ai_findings:
            # 1. Normalize and validate severity
            sev = (finding.severity or "").strip().lower()
            sev = _SEVERITY_ALIASES.get(sev, sev)
            if sev not in _VALID_SEVERITIES:
                self._reject(finding, f"Invalid severity value: '{finding.severity}'", report)
                continue
            finding.severity = sev

            # 2. Validate rule ID and message
            rule_id = (finding.rule or "").strip().lower()
            if not rule_id or not finding.message.strip():
                self._reject(finding, "Malformed finding: missing rule or message", report)
                continue
            if not _RULE_RE.match(rule_id):
                self._reject(finding, f"Invalid rule identifier format: '{finding.rule}'", report)
                continue
            finding.rule = rule_id

            # 3. Validate CWE metadata if provided
            if finding.cwe:
                cwe_clean = finding.cwe.strip().upper()
                if not _CWE_RE.match(cwe_clean):
                    self._reject(finding, f"Invalid CWE reference format: '{finding.cwe}'", report)
                    continue
                finding.cwe = cwe_clean

            # 4. Enforce confidence threshold
            if finding.confidence < self.min_confidence:
                self._reject(
                    finding,
                    f"Confidence {finding.confidence:.2f} below threshold {self.min_confidence:.2f}",
                    report,
                )
                continue

            # 5. Normalize & verify referenced file exists in submitted diff
            norm_file = normalize_diff_path(finding.file or "")
            if not norm_file or _is_unsafe_path(norm_file) or norm_file not in file_map:
                self._reject(
                    finding,
                    f"Referenced file '{finding.file}' not present in submitted diff",
                    report,
                )
                continue
            finding.file = norm_file

            fd = file_map[norm_file]
            added_line_map = {ln.line_number: ln.content for ln in fd.added_lines}

            # 6. Verify line number corresponds to a changed (added) line if provided
            if finding.line is not None and finding.line not in added_line_map:
                self._reject(
                    finding,
                    f"Line {finding.line} in '{norm_file}' is not an added line in the diff",
                    report,
                )
                continue

            # 7. Verify evidence requirement and presence in diff
            snippet = (finding.evidence or "").strip()
            if self.require_evidence_for_ai and not snippet:
                self._reject(
                    finding,
                    f"Missing required evidence for AI finding '{finding.rule}'",
                    report,
                )
                continue

            if snippet:
                all_added_text = "\n".join(ln.content for ln in fd.added_lines)
                if snippet not in all_added_text:
                    self._reject(
                        finding,
                        f"Quoted evidence not found in changed lines of '{norm_file}'",
                        report,
                    )
                    continue

            # 8. Deduplicate against deterministic findings and earlier AI findings
            key = (finding.rule, norm_file, finding.line)
            if key in existing_keys or key in seen_ai:
                finding.validation_status = ValidationStatus.REJECTED.value
                finding.rejection_reason = "Duplicate finding already reported"
                report.rejected.append(finding)
                report.duplicates_removed += 1
                continue

            seen_ai.add(key)
            finding.validation_status = ValidationStatus.VALIDATED.value
            report.validated.append(finding)

        return report

    @staticmethod
    def _reject(finding: Finding, reason: str, report: ValidationReport) -> None:
        finding.validation_status = ValidationStatus.REJECTED.value
        finding.rejection_reason = reason
        report.rejected.append(finding)
        report.validation_failures += 1
