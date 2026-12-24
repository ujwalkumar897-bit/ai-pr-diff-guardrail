"""Deterministic rule-based diff analysis engine."""

import fnmatch
import re
from dataclasses import dataclass
from typing import List, Optional, Pattern

from guardrail.diff.parser import parse_unified_diff
from guardrail.models import AnalysisResult, FileDiff, Finding, RiskLevel, Severity
from guardrail.rules.config import GuardrailConfig


@dataclass
class _CompiledRule:
    rule_id: str
    pattern: Pattern[str]
    severity: str
    message: str
    suggestion: str


_BUILTIN_RULES: List[_CompiledRule] = [
    _CompiledRule(
        rule_id="possible-secret",
        pattern=re.compile(
            r"(?i)(api[_-]?key|secret|password|passwd|token|private[_-]?key|aws_secret_access_key)"
            r"\s*[:=]\s*['\"][^'\"]{6,}['\"]"
        ),
        severity=Severity.HIGH.value,
        message="Possible hardcoded credential or secret in diff",
        suggestion="Move secrets to environment variables or a secret manager.",
    ),
    _CompiledRule(
        rule_id="tls-verification-disabled",
        pattern=re.compile(
            r"(?i)(verify\s*=\s*False|ssl\._create_unverified_context|"
            r"NODE_TLS_REJECT_UNAUTHORIZED\s*=\s*['\"]?0|InsecureSkipVerify\s*:\s*true)"
        ),
        severity=Severity.HIGH.value,
        message="TLS/SSL certificate verification appears to be disabled",
        suggestion="Enable TLS certificate verification in production code.",
    ),
    _CompiledRule(
        rule_id="sql-injection-risk",
        pattern=re.compile(
            r"(?i)(execute|cursor\.execute|query)\s*\(\s*(f['\"]|['\"].*%s.*['\"]\s*%|['\"].*\+)"
        ),
        severity=Severity.HIGH.value,
        message="Potential SQL injection via dynamic string formatting",
        suggestion="Use parameterized queries instead of string interpolation.",
    ),
    _CompiledRule(
        rule_id="dangerous-exec",
        pattern=re.compile(
            r"(?i)(\beval\s*\(|\bexec\s*\(|subprocess\.[a-zA-Z_]+\([^)]*shell\s*=\s*True|os\.system\s*\()"
        ),
        severity=Severity.HIGH.value,
        message="Potentially dangerous dynamic code or shell execution",
        suggestion="Avoid eval/exec/shell=True; use safe alternatives or argument lists.",
    ),
    _CompiledRule(
        rule_id="unfinished-change",
        pattern=re.compile(r"\b(TODO|FIXME|XXX|HACK)\b"),
        severity=Severity.LOW.value,
        message="Unfinished change marker (TODO/FIXME) introduced",
        suggestion="Resolve the TODO/FIXME or link it to a tracked issue.",
    ),
]

_AUTH_PATH_RE = re.compile(r"(?i)(auth|permission|rbac|acl|security|login|session)")
_TEST_PATH_RE = re.compile(r"(?i)(test_|_test\.|\.test\.|\.spec\.|tests/)")


class RuleEngine:
    """Evaluates unified diffs against deterministic security and quality rules."""

    def __init__(self, config: Optional[GuardrailConfig] = None) -> None:
        self.config = config or GuardrailConfig()
        self._rules = list(_BUILTIN_RULES)
        for custom in self.config.custom_rules:
            self._rules.append(
                _CompiledRule(
                    rule_id=custom.id,
                    pattern=re.compile(custom.pattern),
                    severity=custom.severity,
                    message=custom.message,
                    suggestion=custom.suggestion,
                )
            )

    def _is_ignored(self, file_path: str) -> bool:
        return any(fnmatch.fnmatch(file_path, pat) for pat in self.config.ignore_paths)

    def _effective_severity(self, rule_id: str, default_severity: str) -> str:
        return self.config.severity_overrides.get(rule_id, default_severity)

    def analyze_files(self, file_diffs: List[FileDiff]) -> AnalysisResult:
        findings: List[Finding] = []
        total_added = 0
        total_removed = 0
        active_files = 0

        has_test_changes = any(_TEST_PATH_RE.search(fd.path) for fd in file_diffs)

        for fd in file_diffs:
            if self._is_ignored(fd.path):
                continue
            active_files += 1
            total_added += len(fd.added_lines)
            total_removed += len(fd.removed_lines)

            for line in fd.added_lines:
                for rule in self._rules:
                    if rule.rule_id in self.config.disabled_rules:
                        continue
                    if rule.pattern.search(line.content):
                        findings.append(
                            Finding(
                                rule=rule.rule_id,
                                severity=self._effective_severity(rule.rule_id, rule.severity),
                                message=rule.message,
                                file=fd.path,
                                line=line.line_number,
                                source="deterministic",
                                evidence=line.content.strip()[:160],
                                suggestion=rule.suggestion,
                            )
                        )

            if (
                "security-change-without-test-hint" not in self.config.disabled_rules
                and _AUTH_PATH_RE.search(fd.path)
                and not _TEST_PATH_RE.search(fd.path)
                and fd.added_lines
                and not has_test_changes
            ):
                findings.append(
                    Finding(
                        rule="security-change-without-test-hint",
                        severity=self._effective_severity(
                            "security-change-without-test-hint", Severity.MEDIUM.value
                        ),
                        message="Security/authorization-related file modified without test changes in diff",
                        file=fd.path,
                        line=fd.added_lines[0].line_number,
                        source="deterministic",
                        evidence=fd.path,
                        suggestion="Add or update unit/integration tests covering this security change.",
                    )
                )

        risk = _compute_risk(findings)
        return AnalysisResult(
            risk=risk,
            files_changed=active_files,
            lines_added=total_added,
            lines_removed=total_removed,
            findings=findings,
        )


def _compute_risk(findings: List[Finding]) -> str:
    severities = {f.severity for f in findings}
    if Severity.CRITICAL.value in severities:
        return RiskLevel.CRITICAL.value
    if Severity.HIGH.value in severities:
        return RiskLevel.HIGH.value
    if Severity.MEDIUM.value in severities:
        return RiskLevel.MEDIUM.value
    return RiskLevel.LOW.value


def analyze_diff(diff_text: str, config: Optional[GuardrailConfig] = None) -> AnalysisResult:
    """Parse and analyze a unified diff string."""
    file_diffs = parse_unified_diff(diff_text)
    engine = RuleEngine(config=config)
    return engine.analyze_files(file_diffs)
