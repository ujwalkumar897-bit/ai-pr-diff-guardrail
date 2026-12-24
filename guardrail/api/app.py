"""Enterprise FastAPI backend with versioned routes, auth/RBAC, rate limiting, and observability."""

import os
import time
from collections import defaultdict, deque
from pathlib import Path
from typing import Any, Deque, Dict, List, Optional

from fastapi import Depends, FastAPI, Header, HTTPException, Request
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import HTMLResponse, JSONResponse
from pydantic import BaseModel, Field

from guardrail import __version__
from guardrail.ai.provider import MockLLMProvider, OpenAICompatibleProvider, ProviderConfig
from guardrail.ai.reviewer import AIReviewer
from guardrail.db.database import Database
from guardrail.diff.parser import parse_unified_diff
from guardrail.evaluation.dataset import load_dataset
from guardrail.evaluation.runner import run_evaluation
from guardrail.github.client import GitHubClient, review_pull_request
from guardrail.observability.telemetry import get_logger, metrics
from guardrail.policies.policy import evaluate_policy
from guardrail.rules.config import GuardrailConfig, PolicyConfig
from guardrail.rules.engine import RuleEngine, compute_risk
from guardrail.validation.validator import FindingValidator

_WEB_DIR = Path(__file__).resolve().parent.parent / "web"
_MAX_DIFF_BYTES = 512_000
logger = get_logger("guardrail.api")


class AnalyzeRequest(BaseModel):
    title: str = Field(default="Untitled PR Diff", max_length=200)
    diff: str = Field(..., min_length=1, max_length=_MAX_DIFF_BYTES)
    use_ai: bool = False
    use_ai_mock: bool = False
    fail_on_risk: str = Field(default="high", pattern="^(low|medium|high|critical|never)$")


class PolicyUpdateRequest(BaseModel):
    policy_version: str = Field(default="1.0.0", max_length=32)
    max_critical: int = Field(default=0, ge=0)
    max_high: int = Field(default=0, ge=0)
    max_medium: int = Field(default=5, ge=0)
    max_low: int = Field(default=20, ge=0)
    fail_on_risk: str = Field(default="high", pattern="^(low|medium|high|critical|never)$")
    fail_on_ai_error: bool = True


class GitHubReviewRequest(BaseModel):
    repo: str = Field(..., min_length=3, max_length=150)
    pr_number: int = Field(..., ge=1)
    publish: bool = False


class _SlidingWindowLimiter:
    def __init__(self, max_requests: int = 120, window_seconds: int = 60) -> None:
        self.max_requests = max_requests
        self.window_seconds = window_seconds
        self._hits: Dict[str, Deque[float]] = defaultdict(deque)

    def allow(self, key: str) -> bool:
        now = time.monotonic()
        q = self._hits[key]
        while q and now - q[0] > self.window_seconds:
            q.popleft()
        if len(q) >= self.max_requests:
            return False
        q.append(now)
        return True


def _load_api_keys() -> Dict[str, str]:
    """Load API key -> role mapping from GUARDRAIL_API_KEY (admin) or GUARDRAIL_API_KEYS (key:role,...)."""
    keys: Dict[str, str] = {}
    single = os.environ.get("GUARDRAIL_API_KEY", "").strip()
    if single:
        keys[single] = "admin"
    multi = os.environ.get("GUARDRAIL_API_KEYS", "").strip()
    if multi:
        for pair in multi.split(","):
            if ":" in pair:
                k, role = pair.split(":", 1)
                keys[k.strip()] = role.strip()
    return keys


def create_app(
    db_path: str = "guardrail.db",
    rate_limit_rpm: int = 120,
    api_keys: Optional[Dict[str, str]] = None,
) -> FastAPI:
    app = FastAPI(
        title="Guardrail AI — Enterprise PR Security & Evaluation Platform",
        version=__version__,
        docs_url="/api/docs",
        openapi_url="/api/openapi.json",
    )
    db = Database(db_path=db_path)
    limiter = _SlidingWindowLimiter(max_requests=rate_limit_rpm, window_seconds=60)
    configured_keys = api_keys if api_keys is not None else _load_api_keys()

    cors_origins = [
        o.strip()
        for o in os.environ.get(
            "GUARDRAIL_CORS_ORIGINS", "http://127.0.0.1:8000,http://localhost:8000"
        ).split(",")
        if o.strip()
    ]
    app.add_middleware(
        CORSMiddleware,
        allow_origins=cors_origins,
        allow_credentials=False,
        allow_methods=["GET", "POST", "PUT"],
        allow_headers=["Authorization", "Content-Type", "X-API-Key"],
    )

    @app.middleware("http")
    async def rate_limit_middleware(request: Request, call_next: Any) -> Any:
        if request.url.path.startswith("/api/"):
            client_ip = request.client.host if request.client else "unknown"
            if not limiter.allow(client_ip):
                return JSONResponse(
                    status_code=429,
                    content={"detail": "Rate limit exceeded. Try again shortly."},
                )
        return await call_next(request)

    @app.exception_handler(Exception)
    async def global_exception_handler(request: Request, exc: Exception) -> JSONResponse:
        logger.error("Unhandled API exception", extra={"extra_data": {"path": str(request.url.path)}})
        return JSONResponse(status_code=500, content={"detail": "Internal server error"})

    def require_role(allowed_roles: set[str]) -> Any:
        def _dep(
            x_api_key: Optional[str] = Header(default=None),
            authorization: Optional[str] = Header(default=None),
        ) -> str:
            if not configured_keys:
                return "admin"  # Local open mode when no API keys are configured
            token = x_api_key
            if not token and authorization and authorization.lower().startswith("bearer "):
                token = authorization[7:].strip()
            if not token or token not in configured_keys:
                raise HTTPException(status_code=401, detail="Invalid or missing API key")
            role = configured_keys[token]
            if role not in allowed_roles:
                raise HTTPException(status_code=403, detail="Insufficient permissions")
            return role

        return _dep

    @app.get("/", response_class=HTMLResponse)
    def serve_frontend() -> str:
        index_file = _WEB_DIR / "index.html"
        if not index_file.exists():
            return "<h1>Guardrail UI not found</h1>"
        return index_file.read_text(encoding="utf-8")

    # --- Health & Readiness ---
    @app.get("/api/health")
    @app.get("/api/v1/health")
    def health() -> dict:
        return {"status": "ok", "version": __version__}

    @app.get("/api/ready")
    @app.get("/api/v1/ready")
    def ready() -> dict:
        schema_ver = db.get_schema_version()
        return {"status": "ready", "schema_version": schema_ver}

    @app.get("/api/v1/metrics")
    def get_metrics(role: str = Depends(require_role({"admin", "reviewer", "viewer"}))) -> dict:
        return metrics.snapshot()

    @app.get("/api/v1/rules")
    def get_rules(role: str = Depends(require_role({"admin", "reviewer", "viewer"}))) -> dict:
        return {"rules": RuleEngine().list_rules()}

    @app.get("/api/v1/providers/status")
    def provider_status(role: str = Depends(require_role({"admin", "reviewer", "viewer"}))) -> dict:
        cfg = ProviderConfig.from_env()
        return {
            "model": cfg.model,
            "base_url": cfg.base_url,
            "api_key_configured": bool(cfg.api_key),
            "github_token_configured": bool(os.environ.get("GITHUB_TOKEN")),
            "timeout_seconds": cfg.timeout_seconds,
            "max_retries": cfg.max_retries,
        }

    # --- PR Analysis ---
    @app.post("/api/analyze")
    @app.post("/api/v1/analyze")
    def analyze(
        req: AnalyzeRequest,
        role: str = Depends(require_role({"admin", "reviewer"})),
    ) -> dict:
        t0 = time.perf_counter()
        stored_pol = db.get_policy("default")
        pol_cfg = PolicyConfig(fail_on_risk=req.fail_on_risk)
        if stored_pol and stored_pol.get("config"):
            c = stored_pol["config"]
            pol_cfg = PolicyConfig(
                policy_version=stored_pol["version"],
                max_critical=c.get("max_critical", 0),
                max_high=c.get("max_high", 0),
                max_medium=c.get("max_medium", 5),
                max_low=c.get("max_low", 20),
                fail_on_risk=req.fail_on_risk,
                fail_on_ai_error=c.get("fail_on_ai_error", True),
            )

        cfg = GuardrailConfig(policy=pol_cfg)
        file_diffs = parse_unified_diff(req.diff)
        result = RuleEngine(config=cfg).analyze_files(file_diffs)

        provider_latency = 0.0
        tokens_used = 0
        cost_usd = 0.0

        if req.use_ai or req.use_ai_mock:
            provider = MockLLMProvider() if req.use_ai_mock else OpenAICompatibleProvider()
            outcome = AIReviewer(provider).review_with_telemetry(req.diff)
            if outcome.error:
                result.ai_status = "failed"
                result.ai_error = outcome.error
            else:
                result.ai_status = "ok"
                result.summary = outcome.summary
                val_report = FindingValidator().validate(
                    outcome.findings, file_diffs, result.findings
                )
                result.findings.extend(val_report.validated)
                result.rejected_findings.extend(val_report.rejected)
                result.risk = compute_risk(result.findings)
                if outcome.provider_response:
                    provider_latency = outcome.provider_response.latency_ms
                    tokens_used = (
                        outcome.provider_response.prompt_tokens
                        + outcome.provider_response.completion_tokens
                    )
                    cost_usd = outcome.provider_response.estimated_cost_usd

        decision = evaluate_policy(result, cfg.policy)
        duration_ms = round((time.perf_counter() - t0) * 1000.0, 2)
        result.telemetry = {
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

        findings_dicts = [f.to_dict() for f in result.findings]
        record_id = db.save_analysis(
            title=req.title,
            risk=result.risk,
            files_changed=result.files_changed,
            lines_added=result.lines_added,
            lines_removed=result.lines_removed,
            policy_status=decision.status,
            summary=result.summary,
            findings=findings_dicts,
            diff_text=req.diff,
            correlation_id=result.correlation_id,
            metadata=result.telemetry,
        )
        db.record_audit(actor=role, action="analyze", resource=f"analysis:{record_id}")

        return {
            "id": record_id,
            "correlation_id": result.correlation_id,
            "title": req.title,
            "risk": result.risk,
            "files_changed": result.files_changed,
            "lines_added": result.lines_added,
            "lines_removed": result.lines_removed,
            "summary": result.summary,
            "ai_status": result.ai_status,
            "ai_error": result.ai_error,
            "findings": findings_dicts,
            "rejected_findings": [f.to_dict() for f in result.rejected_findings],
            "policy": decision.to_dict(),
            "telemetry": result.telemetry,
        }

    @app.get("/api/analyses")
    @app.get("/api/v1/analyses")
    def list_analyses(
        limit: int = 25,
        offset: int = 0,
        role: str = Depends(require_role({"admin", "reviewer", "viewer"})),
    ) -> dict:
        return {"items": db.list_analyses(limit=min(limit, 100), offset=max(offset, 0))}

    @app.get("/api/analyses/{analysis_id}")
    @app.get("/api/v1/analyses/{analysis_id}")
    def get_analysis(
        analysis_id: int,
        role: str = Depends(require_role({"admin", "reviewer", "viewer"})),
    ) -> dict:
        item = db.get_analysis(analysis_id)
        if item is None:
            raise HTTPException(status_code=404, detail="Analysis not found")
        return item

    # --- Evaluation ---
    @app.post("/api/evaluate")
    @app.post("/api/v1/evaluate")
    def evaluate(
        dataset_path: Optional[str] = None,
        role: str = Depends(require_role({"admin", "reviewer"})),
    ) -> dict:
        path = dataset_path or "evals/datasets/v1.json"
        if ".." in path:
            raise HTTPException(status_code=400, detail="Invalid dataset path")
        dataset = load_dataset(path)
        report = run_evaluation(dataset)
        report_dict = report.to_dict()
        eval_id = db.save_evaluation(report_dict)
        report_dict["id"] = eval_id
        db.record_audit(actor=role, action="evaluate", resource=f"eval:{eval_id}")
        return report_dict

    @app.get("/api/evaluations")
    @app.get("/api/v1/evaluations")
    def list_evaluations(
        limit: int = 10,
        offset: int = 0,
        role: str = Depends(require_role({"admin", "reviewer", "viewer"})),
    ) -> dict:
        return {"items": db.list_evaluations(limit=min(limit, 50), offset=max(offset, 0))}

    # --- Policies ---
    @app.get("/api/v1/policies")
    def get_policies(role: str = Depends(require_role({"admin", "reviewer", "viewer"}))) -> dict:
        stored = db.get_policy("default")
        if stored:
            return stored
        default = PolicyConfig()
        return {
            "name": "default",
            "version": default.policy_version,
            "config": {
                "max_critical": default.max_critical,
                "max_high": default.max_high,
                "max_medium": default.max_medium,
                "max_low": default.max_low,
                "fail_on_risk": default.fail_on_risk,
                "fail_on_ai_error": default.fail_on_ai_error,
            },
        }

    @app.put("/api/v1/policies")
    def update_policies(
        req: PolicyUpdateRequest,
        role: str = Depends(require_role({"admin"})),
    ) -> dict:
        cfg = req.model_dump()
        ver = cfg.pop("policy_version")
        db.save_policy("default", ver, cfg)
        db.record_audit(actor=role, action="update_policy", resource="policy:default")
        return {"status": "updated", "version": ver, "config": cfg}

    # --- GitHub Integration ---
    @app.post("/api/v1/github/review")
    def github_review(
        req: GitHubReviewRequest,
        role: str = Depends(require_role({"admin", "reviewer"})),
    ) -> dict:
        try:
            return review_pull_request(
                repo=req.repo,
                pr_number=req.pr_number,
                client=GitHubClient(),
                publish=req.publish,
            )
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc
        except Exception as exc:
            raise HTTPException(status_code=502, detail=f"GitHub API error: {exc}") from exc

    return app


app = create_app()
