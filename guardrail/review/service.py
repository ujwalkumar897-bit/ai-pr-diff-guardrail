"""Shared 10-step PR diff review orchestration pipeline."""

from __future__ import annotations

import time
from dataclasses import dataclass
from typing import Any

from guardrail.ai.provider import LLMProvider, MockLLMProvider, OpenAICompatibleProvider
from guardrail.ai.reviewer import PROMPT_VERSION, AIReviewer
from guardrail.db.database import Database
from guardrail.diff.parser import parse_unified_diff
from guardrail.models import AnalysisResult
from guardrail.observability.telemetry import get_logger, metrics
from guardrail.policies.policy import PolicyDecision, evaluate_policy
from guardrail.reporting.formatter import format_analysis
from guardrail.rules.config import GuardrailConfig
from guardrail.rules.engine import RuleEngine, compute_risk
from guardrail.validation.validator import FindingValidator

logger = get_logger("guardrail.review")


@dataclass
class ReviewOptions:
    """Configuration options for a single review execution."""

    title: str = "Untitled PR Diff"
    repo_name: str = "local/manual"
    branch: str = "main"
    tenant_id: str = "default"
    commit_sha: str = ""
    use_ai: bool = False
    use_ai_mock: bool = False
    output_format: str = "json"
    actor: str = "system"
    persist: bool = False


@dataclass
class ReviewOutcome:
    """Complete structured output of the unified review pipeline."""

    result: AnalysisResult
    decision: PolicyDecision
    formatted_report: str
    record_id: int | None = None

    def to_dict(self) -> dict[str, Any]:
        return {
            "id": self.record_id,
            "correlation_id": self.result.correlation_id,
            "title": self.result.telemetry.get("title", "Untitled PR Diff"),
            "repo_name": self.result.telemetry.get("repo_name", "local/manual"),
            "risk": self.result.risk,
            "files_changed": self.result.files_changed,
            "lines_added": self.result.lines_added,
            "lines_removed": self.result.lines_removed,
            "summary": self.result.summary,
            "ai_status": self.result.ai_status,
            "ai_error": self.result.ai_error,
            "findings": [f.to_dict() for f in self.result.findings],
            "rejected_findings": [f.to_dict() for f in self.result.rejected_findings],
            "suppressed_findings": [f.to_dict() for f in self.result.suppressed_findings],
            "policy": self.decision.to_dict(),
            "telemetry": self.result.telemetry,
        }


class ReviewService:
    """Orchestrates diff parsing, deterministic rules, AI review, validation, policy, and persistence."""

    def __init__(
        self,
        config: GuardrailConfig | None = None,
        db: Database | None = None,
        provider: LLMProvider | None = None,
        validator: FindingValidator | None = None,
    ) -> None:
        self.config = config or GuardrailConfig()
        self.db = db
        self.provider = provider
        self.validator = validator or FindingValidator(
            min_confidence=self.config.policy.min_confidence,
            require_evidence_for_ai=self.config.policy.require_evidence,
        )

    def review(self, diff_text: str, options: ReviewOptions | None = None) -> ReviewOutcome:
        opts = options or ReviewOptions()
        t0 = time.perf_counter()

        # 1. Diff parsing
        file_diffs = parse_unified_diff(diff_text)

        # 2. Deterministic analysis
        result = RuleEngine(config=self.config).analyze_files(file_diffs)

        provider_latency = 0.0
        tokens_used = 0
        cost_usd = 0.0
        model_used = "deterministic-only"
        prompt_ver = "none"
        diff_truncated = False

        # 3-6. Optional AI analysis -> Schema validation -> Evidence/location verification -> Deduplication
        if opts.use_ai or opts.use_ai_mock or self.provider is not None:
            active_provider = self.provider
            if active_provider is None:
                active_provider = (
                    MockLLMProvider() if opts.use_ai_mock else OpenAICompatibleProvider()
                )
            model_used = active_provider.model_name
            prompt_ver = PROMPT_VERSION
            outcome = AIReviewer(active_provider).review_with_telemetry(diff_text)
            diff_truncated = outcome.diff_truncated
            if outcome.error:
                result.ai_status = "failed"
                result.ai_error = outcome.error
            else:
                result.ai_status = "ok"
                result.summary = outcome.summary
                val_report = self.validator.validate(
                    outcome.findings, file_diffs, result.findings
                )
                result.findings.extend(val_report.validated)
                result.rejected_findings.extend(val_report.rejected)

            if outcome.provider_response:
                provider_latency = outcome.provider_response.latency_ms
                tokens_used = (
                    outcome.provider_response.prompt_tokens
                    + outcome.provider_response.completion_tokens
                )
                cost_usd = outcome.provider_response.estimated_cost_usd

        # 7. Risk calculation
        result.risk = compute_risk(result.findings)

        # 8. Policy enforcement
        decision = evaluate_policy(
            result,
            self.config.policy,
            repo_name=opts.repo_name,
            branch=opts.branch,
        )

        duration_ms = round((time.perf_counter() - t0) * 1000.0, 2)
        result.telemetry = {
            "title": opts.title,
            "repo_name": opts.repo_name,
            "commit_sha": opts.commit_sha,
            "model_used": model_used,
            "prompt_version": prompt_ver,
            "ai_status": result.ai_status,
            "diff_truncated": diff_truncated,
            "duration_ms": duration_ms,
            "provider_latency_ms": provider_latency,
            "tokens_used": tokens_used,
            "estimated_cost_usd": cost_usd,
        }

        metrics.record_scan(
            duration_ms=duration_ms,
            policy_status=decision.status,
            severities=[f.severity for f in result.findings],
            provider_latency_ms=provider_latency,
            tokens=tokens_used,
            cost_usd=cost_usd,
            failed=(result.ai_status == "failed"),
        )

        # 9. Persistence & audit logging
        record_id: int | None = None
        if opts.persist and self.db is not None:
            findings_dicts = [f.to_dict() for f in result.findings]
            rejected_dicts = [f.to_dict() for f in result.rejected_findings]
            record_id = self.db.save_analysis(
                title=opts.title,
                risk=result.risk,
                files_changed=result.files_changed,
                lines_added=result.lines_added,
                lines_removed=result.lines_removed,
                policy_status=decision.status,
                summary=result.summary,
                findings=findings_dicts,
                diff_text=diff_text,
                correlation_id=result.correlation_id,
                metadata=result.telemetry,
                repo_name=opts.repo_name,
                rejected_findings=rejected_dicts,
                tenant_id=opts.tenant_id,
            )
            self.db.record_audit(
                actor=opts.actor,
                action="review_completed",
                resource=f"analysis:{record_id}",
                detail=f"repo={opts.repo_name} policy={decision.status} risk={result.risk}",
                tenant_id=opts.tenant_id,
            )

        # 10. Structured reporting
        formatted = format_analysis(
            result, fmt=options.output_format if options else "json", decision=decision
        )
        return ReviewOutcome(
            result=result,
            decision=decision,
            formatted_report=formatted,
            record_id=record_id,
        )
