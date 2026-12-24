"""Text, JSON, and Markdown formatters for analysis and evaluation reports."""

from __future__ import annotations

import json
from typing import TYPE_CHECKING

from guardrail.models import AnalysisResult
from guardrail.policies.policy import PolicyDecision

if TYPE_CHECKING:
    from guardrail.evaluation.runner import EvalReport


def format_analysis(
    result: AnalysisResult,
    fmt: str = "text",
    decision: PolicyDecision | None = None,
) -> str:
    """Format an AnalysisResult as text, json, or markdown."""
    if fmt == "json":
        payload = result.to_dict()
        if decision is not None:
            payload["policy"] = decision.to_dict()
        return json.dumps(payload, indent=2)

    if fmt == "markdown":
        lines = [
            "## AI-First PR Diff Guardrail Report",
            f"- **Risk:** `{result.risk}`",
            f"- **Files changed:** {result.files_changed} | **Added:** +{result.lines_added} | **Removed:** -{result.lines_removed}",
        ]
        if decision is not None:
            lines.append(f"- **Policy Gate:** **{decision.status}**")
            if decision.reasons:
                lines.append(f"- **Decision Reasons:** {'; '.join(decision.reasons)}")
        if result.ai_status == "failed" and result.ai_error:
            lines.append(f"- **AI Review Error:** `{result.ai_error}`")
        if result.summary:
            lines.append(f"\n### AI Summary\n{result.summary}")
        if result.findings:
            lines.append("\n### Findings")
            lines.append("| Severity | Rule | File | Line | Context | Evidence | Message |")
            lines.append("|---|---|---|---|---|---|---|")
            for f in result.findings:
                loc = str(f.line) if f.line is not None else "-"
                ev = (f.evidence or "-").replace("|", "\\|").replace("\n", " ")[:60]
                lines.append(
                    f"| `{f.severity}` | `{f.rule}` | `{f.file}` | {loc} | `{f.detection_context}` | `{ev}` | {f.message} |"
                )
        else:
            lines.append("\nNo findings detected.")
        return "\n".join(lines)

    # Default: text
    lines = [
        f"Risk: {result.risk} | Files: {result.files_changed} | Added: {result.lines_added} | Removed: {result.lines_removed}"
    ]
    if decision is not None:
        lines.append(f"Policy: {decision.status}")
    for f in result.findings:
        loc = f":{f.line}" if f.line is not None else ""
        lines.append(
            f"[{f.severity.upper()}] ({f.source}/{f.detection_context}) {f.rule} at {f.file}{loc}: {f.message}"
        )
    return "\n".join(lines)


def format_evaluation(report: EvalReport, fmt: str = "text") -> str:
    """Format an EvalReport as text or json."""
    if fmt == "json":
        return json.dumps(report.to_dict(), indent=2)

    m = report.metrics
    lines = [
        f"Evaluation Report (Dataset v{report.dataset_version} | Guardrail v{report.guardrail_version})",
        f"Cases: {m.total_cases} | TP: {m.true_positives} | FP: {m.false_positives} | FN: {m.false_negatives}",
        f"Precision: {m.precision:.2%} | Recall: {m.recall:.2%} | F1: {m.f1:.2%}",
        f"FPR: {m.false_positive_rate:.2%} | Severity Acc: {m.severity_accuracy:.2%} | Evidence Acc: {m.evidence_accuracy:.2%}",
    ]
    return "\n".join(lines)
