"""Deterministic rule-based diff analysis engine with CWE/OWASP mapping and context awareness."""

from __future__ import annotations

import fnmatch
import json
import re
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path

from guardrail.diff.parser import parse_unified_diff
from guardrail.models import (
    AnalysisResult,
    DetectionContext,
    DetectionSource,
    FileDiff,
    Finding,
    RiskLevel,
    Severity,
    ValidationStatus,
)
from guardrail.rules.config import GuardrailConfig, SuppressionRule

_EXT_TO_LANG: dict[str, str] = {
    ".py": "python",
    ".js": "javascript",
    ".jsx": "javascript",
    ".ts": "typescript",
    ".tsx": "typescript",
    ".go": "go",
    ".java": "java",
    ".rb": "ruby",
    ".php": "php",
    ".yml": "yaml",
    ".yaml": "yaml",
    ".json": "json",
    ".toml": "toml",
}


@dataclass
class RuleDefinition:
    """Compiled deterministic rule with security metadata."""

    rule_id: str
    pattern: re.Pattern[str]
    severity: str
    message: str
    suggestion: str
    cwe: str | None = None
    owasp: str | None = None
    confidence: float = 0.85
    languages: list[str] = field(default_factory=list)
    validation_status: str = ValidationStatus.POTENTIAL.value


BUILTIN_RULES: list[RuleDefinition] = [
    RuleDefinition(
        rule_id="possible-secret",
        pattern=re.compile(
            r"(?i)(?:api[_-]?key|secret[_-]?key|secret|password|passwd|access[_-]?token|auth[_-]?token|private[_-]?key|aws[_-]?(?:secret_)?(?:access_)?key)"
            r"['\"]?\s*[:=]\s*['\"][^'\"]{6,}['\"]"
            r"|AKIA[0-9A-Z]{16}|ghp_[A-Za-z0-9]{20,}|-----BEGIN (?:RSA|EC|OPENSSH) PRIVATE KEY-----"
        ),
        severity=Severity.HIGH.value,
        message="Possible hardcoded credential or secret in diff",
        suggestion="Move secrets to environment variables or a dedicated secret manager.",
        cwe="CWE-798",
        owasp="A07:2021-Identification and Authentication Failures",
        confidence=0.82,
        validation_status=ValidationStatus.POTENTIAL.value,
    ),
    RuleDefinition(
        rule_id="tls-verification-disabled",
        pattern=re.compile(
            r"(?i)(verify\s*=\s*False|ssl\._create_unverified_context|"
            r"NODE_TLS_REJECT_UNAUTHORIZED\s*=\s*['\"]?0|InsecureSkipVerify\s*:\s*true)"
        ),
        severity=Severity.HIGH.value,
        message="TLS/SSL certificate verification appears to be disabled",
        suggestion="Enable TLS certificate verification in production code.",
        cwe="CWE-295",
        owasp="A02:2021-Cryptographic Failures",
        confidence=0.95,
        validation_status=ValidationStatus.VALIDATED.value,
    ),
    RuleDefinition(
        rule_id="sql-injection-risk",
        pattern=re.compile(
            r"(?i)(execute|cursor\.execute|query|raw)\s*\(\s*(f['\"]|['\"].*%s.*['\"]\s*%|['\"].*\+)"
        ),
        severity=Severity.HIGH.value,
        message="Potential SQL injection via dynamic string formatting",
        suggestion="Use parameterized queries or prepared statements instead of string interpolation.",
        cwe="CWE-89",
        owasp="A03:2021-Injection",
        confidence=0.88,
        validation_status=ValidationStatus.POTENTIAL.value,
    ),
    RuleDefinition(
        rule_id="command-injection-risk",
        pattern=re.compile(
            r"(?i)(subprocess\.(run|Popen|call|check_output)\s*\([^)]*f['\"]|os\.system\s*\(\s*f['\"]|os\.popen\s*\()"
        ),
        severity=Severity.CRITICAL.value,
        message="Potential OS command injection using formatted or untrusted command strings",
        suggestion="Pass command arguments as a list with shell=False and validate inputs.",
        cwe="CWE-78",
        owasp="A03:2021-Injection",
        confidence=0.90,
        validation_status=ValidationStatus.POTENTIAL.value,
    ),
    RuleDefinition(
        rule_id="dangerous-exec",
        pattern=re.compile(
            r"(?i)((?<!\.)\beval\s*\(|(?<!\.)\bexec\s*\(|subprocess\.[a-zA-Z_]+\([^)]*shell\s*=\s*True|os\.system\s*\()"
        ),
        severity=Severity.HIGH.value,
        message="Potentially dangerous dynamic code or shell execution",
        suggestion="Avoid eval/exec/shell=True; use safe parsers or argument arrays.",
        cwe="CWE-94",
        owasp="A03:2021-Injection",
        confidence=0.88,
        validation_status=ValidationStatus.POTENTIAL.value,
    ),
    RuleDefinition(
        rule_id="path-traversal-risk",
        pattern=re.compile(
            r"(?i)(open|os\.path\.join|Path|send_file)\s*\([^)]*(\.\./|request\.(args|form|json|params)|user_input)"
        ),
        severity=Severity.HIGH.value,
        message="Potential path traversal via unvalidated file path or '..' sequence",
        suggestion="Resolve paths with Path.resolve() and verify they remain inside the intended base directory.",
        cwe="CWE-22",
        owasp="A01:2021-Broken Access Control",
        confidence=0.78,
        validation_status=ValidationStatus.POTENTIAL.value,
    ),
    RuleDefinition(
        rule_id="unsafe-deserialization",
        pattern=re.compile(
            r"(?i)(pickle\.loads?\s*\(|yaml\.load\s*\((?![^)]*Loader\s*=\s*yaml\.SafeLoader)|marshal\.loads?\s*\()"
        ),
        severity=Severity.HIGH.value,
        message="Unsafe deserialization of potentially untrusted data",
        suggestion="Use json.loads() or yaml.safe_load() instead of pickle/unsafe yaml.load.",
        cwe="CWE-502",
        owasp="A08:2021-Software and Data Integrity Failures",
        confidence=0.92,
        languages=["python"],
        validation_status=ValidationStatus.VALIDATED.value,
    ),
    RuleDefinition(
        rule_id="insecure-crypto",
        pattern=re.compile(
            r"(?i)(hashlib\.(md5|sha1)\s*\(|DES\.new\s*\(|ARC4\.new\s*\(|random\.(random|randint)\s*\(.*token|jwt\.decode\([^)]*verify_signature['\"]?\s*:\s*False)"
        ),
        severity=Severity.MEDIUM.value,
        message="Insecure cryptographic algorithm, weak PRNG, or disabled JWT signature verification",
        suggestion="Use SHA-256+, AES-GCM, secrets module for tokens, and verify JWT signatures.",
        cwe="CWE-327",
        owasp="A02:2021-Cryptographic Failures",
        confidence=0.85,
        validation_status=ValidationStatus.POTENTIAL.value,
    ),
    RuleDefinition(
        rule_id="weak-auth-check",
        pattern=re.compile(
            r"(?i)(if\s+True\s*:\s*#\s*(bypass|auth|admin)|allow_all\s*=\s*True|auth_required\s*=\s*False|skip_auth\s*=\s*True)"
        ),
        severity=Severity.HIGH.value,
        message="Authentication or authorization check appears bypassed or disabled",
        suggestion="Remove auth bypass flags and enforce explicit authorization checks.",
        cwe="CWE-287",
        owasp="A07:2021-Identification and Authentication Failures",
        confidence=0.86,
        validation_status=ValidationStatus.POTENTIAL.value,
    ),
    RuleDefinition(
        rule_id="sensitive-info-exposure",
        pattern=re.compile(
            r"(?i)(DEBUG\s*=\s*True|print\s*\([^)]*(password|secret|token|api_key)|logger\.(info|debug)\([^)]*(password|secret|token))"
        ),
        severity=Severity.MEDIUM.value,
        message="Potential exposure of sensitive information via debug mode or logging",
        suggestion="Disable DEBUG in production and redact secrets before logging.",
        cwe="CWE-200",
        owasp="A01:2021-Broken Access Control",
        confidence=0.80,
        validation_status=ValidationStatus.POTENTIAL.value,
    ),
    RuleDefinition(
        rule_id="insecure-dependency-or-config",
        pattern=re.compile(
            r"(?i)(privileged\s*:\s*true|--allow-root|0\.0\.0\.0/0|chmod\s+777)"
        ),
        severity=Severity.MEDIUM.value,
        message="Overly permissive infrastructure, container, or network configuration",
        suggestion="Apply least-privilege permissions and restrict network CIDR ranges.",
        cwe="CWE-732",
        owasp="A05:2021-Security Misconfiguration",
        confidence=0.84,
        validation_status=ValidationStatus.POTENTIAL.value,
    ),
    RuleDefinition(
        rule_id="xss-risk",
        pattern=re.compile(
            r"(?i)(\.innerHTML\s*=|document\.write\s*\(|dangerouslySetInner[H]TML|render_template_string\s*\(\s*f['\"])"
        ),
        severity=Severity.HIGH.value,
        message="Potential Cross-Site Scripting (XSS) via unescaped HTML sink",
        suggestion="Use textContent, framework auto-escaping, or sanitize HTML with DOMPurify.",
        cwe="CWE-79",
        owasp="A03:2021-Injection",
        confidence=0.86,
        validation_status=ValidationStatus.POTENTIAL.value,
    ),
    RuleDefinition(
        rule_id="unfinished-change",
        pattern=re.compile(r"\b(TODO|FIXME|XXX|HACK)\b"),
        severity=Severity.LOW.value,
        message="Unfinished change marker (TODO/FIXME) introduced",
        suggestion="Resolve the TODO/FIXME or link it to a tracked issue before merge.",
        cwe=None,
        owasp=None,
        confidence=0.95,
        validation_status=ValidationStatus.VALIDATED.value,
    ),
]

_AUTH_PATH_RE = re.compile(r"(?i)(auth|permission|rbac|acl|security|login|session)")
_TEST_PATH_RE = re.compile(r"(?i)(test_|_test\.|\.test\.|\.spec\.|tests/)")
_EVAL_DATASET_PATH_RE = re.compile(r"^(evals|samples)/datasets/[A-Za-z0-9_.-]+\.json$")
_SAMPLE_REPO_PATH_RE = re.compile(r"^samples/(repositories|pull_requests|diffs|expected_results)/")
_DOC_PATH_RE = re.compile(r"(?i)(\.md$|^docs/)")
_SYNTHETIC_SECRET_RE = re.compile(
    r"(?i)(^\s*['\"]\+|dummy|example|placeholder|synthetic|fixture|sk_live_secret|sk_test_|12345|987654|999)"
)
_REAL_CREDENTIAL_PREFIX_RE = re.compile(
    r"(AKIA[0-9A-Z]{16}|ghp_[A-Za-z0-9]{20,}|xox[baprs]-[A-Za-z0-9-]{10,}|-----BEGIN (RSA|EC|OPENSSH) PRIVATE KEY-----)"
)
_CODE_COMMENT_ONLY_RE = re.compile(r"^\s*(#|//|/\*|\*)")
_EXECUTION_RULES = {
    "dangerous-exec",
    "sql-injection-risk",
    "command-injection-risk",
    "path-traversal-risk",
    "unsafe-deserialization",
    "tls-verification-disabled",
    "insecure-crypto",
    "weak-auth-check",
    "sensitive-info-exposure",
    "insecure-dependency-or-config",
}


def _detect_language(file_path: str) -> str:
    return _EXT_TO_LANG.get(Path(file_path).suffix.lower(), "unknown")


def _is_suppression_active(sup: SuppressionRule, rule_id: str, file_path: str) -> bool:
    if sup.rule_id != rule_id:
        return False
    if not fnmatch.fnmatch(file_path, sup.file_pattern):
        return False
    if sup.expires_at:
        try:
            exp = datetime.fromisoformat(sup.expires_at).date()
            if exp < datetime.now(timezone.utc).date():
                return False
        except ValueError:
            return False
    return True


def _validate_eval_dataset_provenance(file_path: str, file_diff: FileDiff) -> bool:
    """Verify file is a valid EvalDataset JSON containing ground-truth benchmark cases."""
    if not _EVAL_DATASET_PATH_RE.match(file_path.replace("\\", "/")):
        return False
    disk_path = Path(file_path)
    if disk_path.exists():
        try:
            data = json.loads(disk_path.read_text(encoding="utf-8"))
            cases = data.get("cases")
            return (
                isinstance(data, dict)
                and isinstance(data.get("version"), str)
                and isinstance(cases, list)
                and all(
                    isinstance(c, dict) and "id" in c and "diff" in c and "expected_findings" in c
                    for c in cases
                )
            )
        except (OSError, ValueError):
            return False
    joined = "\n".join(ln.content for ln in file_diff.added_lines)
    return '"cases"' in joined and '"expected_findings"' in joined


def _classify_detection_context(
    file_path: str,
    line_content: str,
    rule_id: str,
    is_valid_eval_dataset: bool,
) -> str:
    """Distinguish production code from synthetic test fixtures, eval datasets, and docs."""
    stripped = line_content.strip()
    # Real credential signatures are always treated as production secrets regardless of file
    if _REAL_CREDENTIAL_PREFIX_RE.search(stripped):
        return DetectionContext.PRODUCTION_CODE.value

    if is_valid_eval_dataset:
        if rule_id == "possible-secret" and not _SYNTHETIC_SECRET_RE.search(stripped):
            return DetectionContext.PRODUCTION_CODE.value
        return DetectionContext.EVAL_DATASET.value

    if _DOC_PATH_RE.search(file_path):
        if rule_id == "possible-secret" and not _SYNTHETIC_SECRET_RE.search(stripped):
            return DetectionContext.PRODUCTION_CODE.value
        return DetectionContext.DOCUMENTATION.value

    if _TEST_PATH_RE.search(file_path) or _SAMPLE_REPO_PATH_RE.match(file_path.replace("\\", "/")):
        if stripped.startswith(('"+', "'+", 'f"+', "f'+")) or '"diff"' in stripped or _SAMPLE_REPO_PATH_RE.match(file_path.replace("\\", "/")):
            if rule_id == "possible-secret" and not _SYNTHETIC_SECRET_RE.search(stripped):
                return DetectionContext.PRODUCTION_CODE.value
            return DetectionContext.TEST_FIXTURE.value
            return DetectionContext.TEST_FIXTURE.value
        if rule_id == "possible-secret":
            return (
                DetectionContext.TEST_FIXTURE.value
                if _SYNTHETIC_SECRET_RE.search(stripped)
                else DetectionContext.PRODUCTION_CODE.value
            )
        if rule_id in _EXECUTION_RULES:
            return DetectionContext.TEST_FIXTURE.value

    return DetectionContext.PRODUCTION_CODE.value


class RuleEngine:
    """Evaluates unified diffs against deterministic security and quality rules."""

    def __init__(self, config: GuardrailConfig | None = None) -> None:
        self.config = config or GuardrailConfig()
        self._rules = list(BUILTIN_RULES)
        for custom in self.config.custom_rules:
            self._rules.append(
                RuleDefinition(
                    rule_id=custom.id,
                    pattern=re.compile(custom.pattern),
                    severity=custom.severity,
                    message=custom.message,
                    suggestion=custom.suggestion,
                    cwe=custom.cwe,
                    owasp=custom.owasp,
                    confidence=custom.confidence,
                    languages=custom.languages,
                    validation_status=ValidationStatus.POTENTIAL.value,
                )
            )

    def list_rules(self) -> list[dict[str, object]]:
        """Return metadata for all configured rules."""
        return [
            {
                "id": r.rule_id,
                "severity": self._effective_severity(r.rule_id, r.severity),
                "cwe": r.cwe,
                "owasp": r.owasp,
                "languages": r.languages or ["all"],
                "enabled": r.rule_id not in self.config.disabled_rules,
                "message": r.message,
            }
            for r in self._rules
        ]

    def _is_ignored(self, file_path: str) -> bool:
        return any(fnmatch.fnmatch(file_path, pat) for pat in self.config.ignore_paths)

    def _effective_severity(self, rule_id: str, default_severity: str) -> str:
        return self.config.severity_overrides.get(rule_id, default_severity)

    def _matching_suppression(self, rule_id: str, file_path: str) -> SuppressionRule | None:
        for sup in self.config.suppressions:
            if _is_suppression_active(sup, rule_id, file_path):
                return sup
        return None

    def analyze_files(self, file_diffs: list[FileDiff]) -> AnalysisResult:
        findings: list[Finding] = []
        suppressed: list[Finding] = []
        seen_keys: set[tuple[str, str, int | None]] = set()
        total_added = 0
        total_removed = 0
        active_files = 0

        has_test_changes = any(_TEST_PATH_RE.search(fd.path) for fd in file_diffs)

        for fd in file_diffs:
            if fd.is_binary or self._is_ignored(fd.path):
                continue
            active_files += 1
            total_added += len(fd.added_lines)
            total_removed += len(fd.removed_lines)
            lang = _detect_language(fd.path)
            is_valid_eval = _validate_eval_dataset_provenance(fd.path, fd)

            for line in fd.added_lines:
                is_comment = bool(_CODE_COMMENT_ONLY_RE.match(line.content))
                for rule in self._rules:
                    if rule.rule_id in self.config.disabled_rules:
                        continue
                    if rule.languages and lang not in rule.languages:
                        continue
                    if is_comment and rule.rule_id in _EXECUTION_RULES:
                        continue
                    if not rule.pattern.search(line.content):
                        continue

                    dedup_key = (rule.rule_id, fd.path, line.line_number)
                    if dedup_key in seen_keys:
                        continue
                    seen_keys.add(dedup_key)

                    ctx = _classify_detection_context(
                        fd.path, line.content, rule.rule_id, is_valid_eval
                    )
                    is_non_prod = ctx != DetectionContext.PRODUCTION_CODE.value
                    eff_sev = (
                        Severity.LOW.value
                        if is_non_prod
                        else self._effective_severity(rule.rule_id, rule.severity)
                    )
                    if ctx == DetectionContext.EVAL_DATASET.value:
                        explanation = (
                            f"{rule.message} found inside validated evaluation dataset "
                            f"`{fd.path}` at line {line.line_number} (advisory dataset fixture)."
                        )
                    elif ctx == DetectionContext.TEST_FIXTURE.value:
                        explanation = (
                            f"{rule.message} detected inside test fixture `{fd.path}` at line "
                            f"{line.line_number} (advisory test context)."
                        )
                    elif ctx == DetectionContext.DOCUMENTATION.value:
                        explanation = (
                            f"{rule.message} found inside documentation `{fd.path}` at line "
                            f"{line.line_number} (advisory doc example)."
                        )
                    else:
                        explanation = f"{rule.message} detected in `{fd.path}` at line {line.line_number}."

                    finding = Finding(
                        rule=rule.rule_id,
                        severity=eff_sev,
                        confidence=0.45 if is_non_prod else rule.confidence,
                        cwe=rule.cwe,
                        owasp=rule.owasp,
                        category="quality" if rule.rule_id == "unfinished-change" else "security",
                        impact=(
                            "Advisory non-production fixture match."
                            if is_non_prod
                            else f"May expose {rule.cwe or rule.rule_id} risk if reachable in production."
                        ),
                        message=rule.message,
                        explanation=explanation,
                        remediation=rule.suggestion,
                        file=fd.path,
                        line=line.line_number,
                        source=DetectionSource.DETERMINISTIC.value,
                        detection_context=ctx,
                        evidence=line.content.strip()[:200],
                        validation_status=(
                            ValidationStatus.POTENTIAL.value
                            if is_non_prod
                            else rule.validation_status
                        ),
                    )

                    sup = self._matching_suppression(rule.rule_id, fd.path)
                    if sup:
                        finding.validation_status = ValidationStatus.SUPPRESSED.value
                        finding.rejection_reason = f"Suppressed: {sup.justification}"
                        suppressed.append(finding)
                    else:
                        findings.append(finding)

            if (
                "security-change-without-test-hint" not in self.config.disabled_rules
                and _AUTH_PATH_RE.search(fd.path)
                and not _TEST_PATH_RE.search(fd.path)
                and not _EVAL_DATASET_PATH_RE.match(fd.path.replace("\\", "/"))
                and fd.added_lines
                and not has_test_changes
            ):
                finding = Finding(
                    rule="security-change-without-test-hint",
                    severity=self._effective_severity(
                        "security-change-without-test-hint", Severity.MEDIUM.value
                    ),
                    confidence=0.80,
                    cwe="CWE-693",
                    owasp="A04:2021-Insecure Design",
                    message="Security/authorization-related file modified without test changes in diff",
                    explanation=f"Security-sensitive file `{fd.path}` was modified with no corresponding test file updates.",
                    remediation="Add or update unit/integration tests covering this security change.",
                    file=fd.path,
                    line=fd.added_lines[0].line_number,
                    source=DetectionSource.DETERMINISTIC.value,
                    detection_context=DetectionContext.PRODUCTION_CODE.value,
                    evidence=fd.path,
                    validation_status=ValidationStatus.POTENTIAL.value,
                )
                sup = self._matching_suppression("security-change-without-test-hint", fd.path)
                if sup:
                    finding.validation_status = ValidationStatus.SUPPRESSED.value
                    finding.rejection_reason = f"Suppressed: {sup.justification}"
                    suppressed.append(finding)
                else:
                    findings.append(finding)

        risk = compute_risk(findings)
        return AnalysisResult(
            risk=risk,
            files_changed=active_files,
            lines_added=total_added,
            lines_removed=total_removed,
            findings=findings,
            suppressed_findings=suppressed,
        )


def compute_risk(findings: list[Finding]) -> str:
    severities = {f.severity for f in findings}
    if Severity.CRITICAL.value in severities:
        return RiskLevel.CRITICAL.value
    if Severity.HIGH.value in severities:
        return RiskLevel.HIGH.value
    if Severity.MEDIUM.value in severities:
        return RiskLevel.MEDIUM.value
    return RiskLevel.LOW.value


def analyze_diff(diff_text: str, config: GuardrailConfig | None = None) -> AnalysisResult:
    """Parse and analyze a unified diff string."""
    file_diffs = parse_unified_diff(diff_text)
    engine = RuleEngine(config=config)
    return engine.analyze_files(file_diffs)
