"""Evaluation runner executing guardrail against versioned datasets."""

from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional, Tuple

from guardrail import __version__
from guardrail.evaluation.dataset import EvalDataset, ExpectedFinding
from guardrail.evaluation.metrics import EvalMetrics, compute_metrics
from guardrail.models import Finding
from guardrail.rules.config import GuardrailConfig
from guardrail.rules.engine import analyze_diff


@dataclass
class CaseOutcome:
    case_id: str
    category: str
    passed: bool
    expected_count: int
    actual_count: int


@dataclass
class EvalReport:
    dataset_version: str
    guardrail_version: str
    model_name: str
    prompt_version: str
    timestamp: str
    metrics: EvalMetrics
    cases: List[CaseOutcome] = field(default_factory=list)

    def to_dict(self) -> Dict[str, Any]:
        return {
            "dataset_version": self.dataset_version,
            "guardrail_version": self.guardrail_version,
            "model_name": self.model_name,
            "prompt_version": self.prompt_version,
            "timestamp": self.timestamp,
            "metrics": self.metrics.to_dict(),
            "cases": [
                {
                    "case_id": c.case_id,
                    "category": c.category,
                    "passed": c.passed,
                    "expected_count": c.expected_count,
                    "actual_count": c.actual_count,
                }
                for c in self.cases
            ],
        }


def run_evaluation(
    dataset: EvalDataset,
    config: Optional[GuardrailConfig] = None,
    model_name: str = "deterministic-rules",
    prompt_version: str = "none",
) -> EvalReport:
    """Run the guardrail engine against an evaluation dataset."""
    case_results: List[Tuple[str, List[ExpectedFinding], List[Finding], bool]] = []
    outcomes: List[CaseOutcome] = []

    for case in dataset.cases:
        result = analyze_diff(case.diff, config=config)
        is_safe = case.category == "safe" or len(case.expected_findings) == 0
        case_results.append((case.category, case.expected_findings, result.findings, is_safe))

        expected_rules = sorted(e.rule for e in case.expected_findings)
        actual_rules = sorted(f.rule for f in result.findings)
        outcomes.append(
            CaseOutcome(
                case_id=case.id,
                category=case.category,
                passed=expected_rules == actual_rules,
                expected_count=len(case.expected_findings),
                actual_count=len(result.findings),
            )
        )

    metrics = compute_metrics(case_results)
    return EvalReport(
        dataset_version=dataset.version,
        guardrail_version=__version__,
        model_name=model_name,
        prompt_version=prompt_version,
        timestamp=datetime.now(timezone.utc).isoformat(),
        metrics=metrics,
        cases=outcomes,
    )
