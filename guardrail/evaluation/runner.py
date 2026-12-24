"""Evaluation runner executing guardrail against versioned datasets."""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Any

from guardrail import __version__
from guardrail.ai.provider import LLMProvider
from guardrail.evaluation.dataset import EvalDataset, ExpectedFinding
from guardrail.evaluation.metrics import EvalMetrics, compute_metrics, is_exact_case_pass
from guardrail.models import Finding
from guardrail.review.service import ReviewOptions, ReviewService
from guardrail.rules.config import GuardrailConfig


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
    mode: str
    model_name: str
    prompt_version: str
    timestamp: str
    metrics: EvalMetrics
    cases: list[CaseOutcome] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return {
            "dataset_version": self.dataset_version,
            "guardrail_version": self.guardrail_version,
            "mode": self.mode,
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
    config: GuardrailConfig | None = None,
    mode: str = "deterministic",
    provider: LLMProvider | None = None,
    prompt_version: str = "v1.1.0",
) -> EvalReport:
    """Run deterministic or AI-assisted evaluation against a versioned dataset."""
    use_ai = mode == "ai" or provider is not None
    effective_mode = "ai" if use_ai else "deterministic"
    model_name = provider.model_name if provider is not None else "deterministic-rules"
    service = ReviewService(config=config, provider=provider)

    case_results: list[tuple[str, list[ExpectedFinding], list[Finding], bool]] = []
    outcomes: list[CaseOutcome] = []
    total_latency = 0.0
    total_tokens = 0
    total_cost = 0.0
    rejected_ai = 0
    total_ai = 0

    for case in dataset.cases:
        outcome = service.review(
            case.diff,
            ReviewOptions(title=case.id, use_ai=use_ai, persist=False),
        )
        findings = outcome.result.findings
        rejected_ai += len(outcome.result.rejected_findings)
        total_ai += len(outcome.result.rejected_findings) + sum(
            1 for f in findings if f.source == "ai"
        )
        total_latency += float(outcome.result.telemetry.get("duration_ms", 0.0))
        total_tokens += int(outcome.result.telemetry.get("tokens_used", 0))
        total_cost += float(outcome.result.telemetry.get("estimated_cost_usd", 0.0))

        is_safe = case.category == "safe" or len(case.expected_findings) == 0
        case_results.append((case.category, case.expected_findings, findings, is_safe))

        outcomes.append(
            CaseOutcome(
                case_id=case.id,
                category=case.category,
                passed=is_exact_case_pass(case.expected_findings, findings),
                expected_count=len(case.expected_findings),
                actual_count=len(findings),
            )
        )

    avg_lat = total_latency / len(dataset.cases) if dataset.cases else 0.0
    metrics = compute_metrics(
        case_results,
        rejected_ai_count=rejected_ai,
        total_ai_count=total_ai,
        avg_latency_ms=avg_lat,
        total_tokens=total_tokens,
        estimated_cost_usd=total_cost,
    )
    return EvalReport(
        dataset_version=dataset.version,
        guardrail_version=__version__,
        mode=effective_mode,
        model_name=model_name,
        prompt_version=prompt_version if use_ai else "none",
        timestamp=datetime.now(timezone.utc).isoformat(),
        metrics=metrics,
        cases=outcomes,
    )
