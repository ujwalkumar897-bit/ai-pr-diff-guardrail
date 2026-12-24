"""Evaluation metrics calculation (Precision, Recall, FPR, Severity & Evidence Accuracy)."""

from dataclasses import dataclass
from typing import List, Tuple

from guardrail.evaluation.dataset import ExpectedFinding
from guardrail.models import Finding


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
    severity_accuracy: float
    evidence_accuracy: float

    def to_dict(self) -> dict:
        return {
            "total_cases": self.total_cases,
            "true_positives": self.true_positives,
            "false_positives": self.false_positives,
            "false_negatives": self.false_negatives,
            "precision": round(self.precision, 4),
            "recall": round(self.recall, 4),
            "f1": round(self.f1, 4),
            "false_positive_rate": round(self.false_positive_rate, 4),
            "severity_accuracy": round(self.severity_accuracy, 4),
            "evidence_accuracy": round(self.evidence_accuracy, 4),
        }


def compute_metrics(
    case_results: List[Tuple[List[ExpectedFinding], List[Finding], bool]]
) -> EvalMetrics:
    """Compute aggregate evaluation metrics across all dataset cases.

    Each tuple is (expected_findings, actual_findings, is_safe_case).
    """
    tp = 0
    fp = 0
    fn = 0
    safe_cases = 0
    safe_cases_flagged = 0
    severity_matches = 0
    evidence_matches = 0

    for expected, actual, is_safe in case_results:
        if is_safe:
            safe_cases += 1
            if actual:
                safe_cases_flagged += 1

        matched_actual_indices = set()
        for exp in expected:
            match_idx = None
            for idx, act in enumerate(actual):
                if idx in matched_actual_indices:
                    continue
                if act.rule == exp.rule and (not exp.file or act.file == exp.file):
                    match_idx = idx
                    break
            if match_idx is not None:
                matched_actual_indices.add(match_idx)
                tp += 1
                act = actual[match_idx]
                if act.severity == exp.severity:
                    severity_matches += 1
                if exp.line is None or act.line == exp.line:
                    evidence_matches += 1
            else:
                fn += 1

        fp += len(actual) - len(matched_actual_indices)

    precision = tp / (tp + fp) if (tp + fp) > 0 else 1.0
    recall = tp / (tp + fn) if (tp + fn) > 0 else 1.0
    f1 = (2 * precision * recall / (precision + recall)) if (precision + recall) > 0 else 0.0
    fpr = safe_cases_flagged / safe_cases if safe_cases > 0 else 0.0
    sev_acc = severity_matches / tp if tp > 0 else 1.0
    ev_acc = evidence_matches / tp if tp > 0 else 1.0

    return EvalMetrics(
        total_cases=len(case_results),
        true_positives=tp,
        false_positives=fp,
        false_negatives=fn,
        precision=precision,
        recall=recall,
        f1=f1,
        false_positive_rate=fpr,
        severity_accuracy=sev_acc,
        evidence_accuracy=ev_acc,
    )
