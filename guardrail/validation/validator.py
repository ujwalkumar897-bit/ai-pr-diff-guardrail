"""Validates AI and deterministic findings against parsed diff evidence."""

from dataclasses import dataclass, field
from typing import Dict, List, Set, Tuple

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


@dataclass
class ValidationReport:
    """Summary of finding validation outcomes."""

    validated: List[Finding] = field(default_factory=list)
    rejected: List[Finding] = field(default_factory=list)
    duplicates_removed: int = 0
    validation_failures: int = 0


class FindingValidator:
    """Verifies that AI-generated findings refer to real diff files, lines, and evidence."""

    def validate(
        self,
        ai_findings: List[Finding],
        file_diffs: List[FileDiff],
        existing_findings: List[Finding],
    ) -> ValidationReport:
        file_map: Dict[str, FileDiff] = {fd.path: fd for fd in file_diffs}
        existing_keys: Set[Tuple[str, str, int | None]] = {
            (f.rule, f.file, f.line) for f in existing_findings
        }
        seen_ai: Set[Tuple[str, str, int | None]] = set()

        report = ValidationReport()

        for finding in ai_findings:
            # 1. Normalize severity
            sev = (finding.severity or "").strip().lower()
            sev = _SEVERITY_ALIASES.get(sev, sev)
            if sev not in _VALID_SEVERITIES:
                finding.validation_status = ValidationStatus.REJECTED.value
                finding.rejection_reason = f"Invalid severity value: '{finding.severity}'"
                report.rejected.append(finding)
                report.validation_failures += 1
                continue
            finding.severity = sev

            # 2. Check required fields
            if not finding.rule or not finding.message:
                finding.validation_status = ValidationStatus.REJECTED.value
                finding.rejection_reason = "Malformed finding: missing rule or message"
                report.rejected.append(finding)
                report.validation_failures += 1
                continue

            # 3. Verify referenced file exists in submitted diff
            if not finding.file or finding.file not in file_map:
                finding.validation_status = ValidationStatus.REJECTED.value
                finding.rejection_reason = f"Referenced file '{finding.file}' not present in submitted diff"
                report.rejected.append(finding)
                report.validation_failures += 1
                continue

            fd = file_map[finding.file]
            added_line_map = {ln.line_number: ln.content for ln in fd.added_lines}

            # 4. Verify line number corresponds to a changed line if provided
            if finding.line is not None and finding.line not in added_line_map:
                finding.validation_status = ValidationStatus.REJECTED.value
                finding.rejection_reason = (
                    f"Line {finding.line} in '{finding.file}' is not an added line in the diff"
                )
                report.rejected.append(finding)
                report.validation_failures += 1
                continue

            # 5. Verify quoted evidence exists in the diff when provided
            if finding.evidence:
                snippet = finding.evidence.strip()
                all_added_text = "\n".join(ln.content for ln in fd.added_lines)
                if snippet and snippet not in all_added_text:
                    finding.validation_status = ValidationStatus.REJECTED.value
                    finding.rejection_reason = (
                        f"Quoted evidence not found in changed lines of '{finding.file}'"
                    )
                    report.rejected.append(finding)
                    report.validation_failures += 1
                    continue

            # 6. Deduplicate against deterministic findings and earlier AI findings
            key = (finding.rule, finding.file, finding.line)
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
