"""Evaluation metrics calculation (Precision, Recall, F1, FPR, FNR, Localization, Per-Rule/Category)."""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any

from guardrail.evaluation.dataset import ExpectedFinding
from guardrail.models import Finding
from guardrail.validation.validator import normalize_diff_path


@dataclass
class EvalMetrics:
    total_cases: int
    true_positives: int
    false_positives: int
    false_negatives: int
    precision: float
    recall: float
    f1: float
    false_positive_rate: float
    false_negative_rate: float
    severity_accuracy: float
    evidence_accuracy: float
    localization_accuracy: float
    hallucination_rate: float = 0.0
    avg_latency_ms: float = 0.0
    total_tokens: int = 0
    estimated_cost_usd: float = 0.0
    per_category: dict[str, dict[str, Any]] = field(default_factory=dict)
    per_rule: dict[str, dict[str, int]] = field(default_factory=dict)
    per_severity: dict[str, dict[str, int]] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        return {
            "total_cases": self.total_cases,
            "true_positives": self.true_positives,
            "false_positives": self.false_positives,
            "false_negatives": self.false_negatives,
            "precision": round(self.precision, 4),
            "recall": round(self.recall, 4),
            "f1": round(self.f1, 4),
            "false_positive_rate": round(self.false_positive_rate, 4),
            "false_negative_rate": round(self.false_negative_rate, 4),
            "severity_accuracy": round(self.severity_accuracy, 4),
            "evidence_accuracy": round(self.evidence_accuracy, 4),
            "localization_accuracy": round(self.localization_accuracy, 4),
            "hallucination_rate": round(self.hallucination_rate, 4),
            "avg_latency_ms": round(self.avg_latency_ms, 2),
            "total_tokens": self.total_tokens,
            "estimated_cost_usd": round(self.estimated_cost_usd, 6),
            "per_category": self.per_category,
            "per_rule": self.per_rule,
            "per_severity": self.per_severity,
        }


def match_finding(exp: ExpectedFinding, act: Finding) -> bool:
    """Return True if an actual finding matches an expected finding's rule and normalized file."""
    if act.rule != exp.rule:
        return False
    return not (exp.file and normalize_diff_path(act.file) != normalize_diff_path(exp.file))


def is_exact_case_pass(expected: list[ExpectedFinding], actual: list[Finding]) -> bool:
    """Assess case pass across rule, severity, file, line localization, evidence, and no duplicates."""
    if len(expected) != len(actual):
        return False

    matched_indices: set[int] = set()
    for exp in expected:
        found = False
        for idx, act in enumerate(actual):
            if idx in matched_indices:
                continue
            if not match_finding(exp, act):
                continue
            if act.severity != exp.severity:
                continue
            if exp.line is not None and act.line != exp.line:
                continue
            if not (act.evidence or "").strip():
                continue
            matched_indices.add(idx)
            found = True
            break
        if not found:
            return False
    return True


def compute_metrics(
    case_results: list[tuple[str, list[ExpectedFinding], list[Finding], bool]],
    rejected_ai_count: int = 0,
    total_ai_count: int = 0,
    avg_latency_ms: float = 0.0,
    total_tokens: int = 0,
    estimated_cost_usd: float = 0.0,
) -> EvalMetrics:
    """Compute aggregate and segmented evaluation metrics across all dataset cases."""
    tp = 0
    fp = 0
    fn = 0
    safe_cases = 0
    safe_cases_flagged = 0
    severity_matches = 0
    evidence_matches = 0
    localization_matches = 0
    per_cat: dict[str, dict[str, int]] = {}
    per_rule: dict[str, dict[str, int]] = {}
    per_sev: dict[str, dict[str, int]] = {}

    def _rule_bucket(rule: str) -> dict[str, int]:
        return per_rule.setdefault(rule, {"tp": 0, "fp": 0, "fn": 0})

    def _sev_bucket(sev: str) -> dict[str, int]:
        return per_sev.setdefault(sev, {"tp": 0, "fp": 0, "fn": 0})

    for category, expected, actual, is_safe in case_results:
        cat_bucket = per_cat.setdefault(category, {"cases": 0, "tp": 0, "fp": 0, "fn": 0})
        cat_bucket["cases"] += 1

        if is_safe:
            safe_cases += 1
            if actual:
                safe_cases_flagged += 1

        matched_actual_indices: set[int] = set()
        for exp in expected:
            match_idx = None
            for idx, act in enumerate(actual):
                if idx in matched_actual_indices:
                    continue
                if match_finding(exp, act):
                    match_idx = idx
                    break
            if match_idx is not None:
                matched_actual_indices.add(match_idx)
                tp += 1
                cat_bucket["tp"] += 1
                _rule_bucket(exp.rule)["tp"] += 1
                _sev_bucket(exp.severity)["tp"] += 1
                act = actual[match_idx]
                if act.severity == exp.severity:
                    severity_matches += 1
                if (act.evidence or "").strip():
                    evidence_matches += 1
                if (not exp.file or normalize_diff_path(act.file) == normalize_diff_path(exp.file)) and (
                    exp.line is None or act.line == exp.line
                ):
                    localization_matches += 1
            else:
                fn += 1
                cat_bucket["fn"] += 1
                _rule_bucket(exp.rule)["fn"] += 1
                _sev_bucket(exp.severity)["fn"] += 1

        for idx, act in enumerate(actual):
            if idx not in matched_actual_indices:
                fp += 1
                cat_bucket["fp"] += 1
                _rule_bucket(act.rule)["fp"] += 1
                _sev_bucket(act.severity)["fp"] += 1

    precision = tp / (tp + fp) if (tp + fp) > 0 else 1.0
    recall = tp / (tp + fn) if (tp + fn) > 0 else 1.0
    f1 = (2 * precision * recall / (precision + recall)) if (precision + recall) > 0 else 0.0
    fpr = safe_cases_flagged / safe_cases if safe_cases > 0 else 0.0
    fnr = fn / (tp + fn) if (tp + fn) > 0 else 0.0
    sev_acc = severity_matches / tp if tp > 0 else 1.0
    ev_acc = evidence_matches / tp if tp > 0 else 1.0
    loc_acc = localization_matches / tp if tp > 0 else 1.0
    hall_rate = rejected_ai_count / total_ai_count if total_ai_count > 0 else 0.0

    return EvalMetrics(
        total_cases=len(case_results),
        true_positives=tp,
        false_positives=fp,
        false_negatives=fn,
        precision=precision,
        recall=recall,
        f1=f1,
        false_positive_rate=fpr,
        false_negative_rate=fnr,
        severity_accuracy=sev_acc,
        evidence_accuracy=ev_acc,
        localization_accuracy=loc_acc,
        hallucination_rate=hall_rate,
        avg_latency_ms=avg_latency_ms,
        total_tokens=total_tokens,
        estimated_cost_usd=estimated_cost_usd,
        per_category=per_cat,
        per_rule=per_rule,
        per_severity=per_sev,
    )
