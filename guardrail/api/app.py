"""Enterprise FastAPI backend with versioned routes, hashed RBAC, rate limiting, and ReviewService."""

from __future__ import annotations

import hashlib
import hmac
import os
import time
from collections import defaultdict, deque
from pathlib import Path
from typing import Any

from fastapi import Depends, FastAPI, Header, HTTPException, Request
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import HTMLResponse, JSONResponse
from pydantic import BaseModel, Field

from guardrail import __version__
from guardrail.ai.provider import ProviderConfig
from guardrail.db.database import Database
from guardrail.evaluation.dataset import load_dataset
from guardrail.evaluation.runner import run_evaluation
from guardrail.github.client import GitHubClient, review_pull_request
from guardrail.observability.telemetry import get_logger, metrics
from guardrail.review.service import ReviewOptions, ReviewService
from guardrail.rules.config import GuardrailConfig, PolicyConfig
from guardrail.rules.engine import RuleEngine

_WEB_DIR = Path(__file__).resolve().parent.parent / "web"
_ALLOWED_DATASETS_DIR = Path("evals/datasets").resolve()
_VALID_ROLES = {"admin", "reviewer", "viewer"}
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
    use_ai: bool = False
    publish: bool = False
    publish_inline: bool = False


class _SlidingWindowLimiter:
    def __init__(self, max_requests: int = 120, window_seconds: int = 60) -> None:
        self.max_requests = max_requests
        self.window_seconds = window_seconds
        self._hits: dict[str, deque[float]] = defaultdict(deque)

    def allow(self, key: str) -> bool:
        now = time.monotonic()
        q = self._hits[key]
        while q and now - q[0] > self.window_seconds:
            q.popleft()
        if len(q) >= self.max_requests:
            return False
        q.append(now)
        return True


def _hash_key(raw_key: str) -> str:
    return hashlib.sha256(raw_key.encode("utf-8")).hexdigest()


def _load_hashed_api_keys() -> dict[str, str]:
    """Load SHA-256 hashed API key -> validated role mapping."""
    keys: dict[str, str] = {}
    single = os.environ.get("GUARDRAIL_API_KEY", "").strip()
    if single:
        keys[_hash_key(single)] = "admin"
    multi = os.environ.get("GUARDRAIL_API_KEYS", "").strip()
    if multi:
        for pair in multi.split(","):
            if ":" in pair:
                k, role = pair.split(":", 1)
                role_clean = role.strip().lower()
                if role_clean not in _VALID_ROLES:
                    raise ValueError(f"Invalid role '{role_clean}' in GUARDRAIL_API_KEYS")
                keys[_hash_key(k.strip())] = role_clean
    return keys


def _resolve_dataset_path(dataset_path: str | None) -> Path:
    if not dataset_path:
        return _ALLOWED_DATASETS_DIR / "v1.json"
    candidate = Path(dataset_path).resolve()
    try:
        candidate.relative_to(_ALLOWED_DATASETS_DIR)
    except ValueError as exc:
        raise HTTPException(
            status_code=400,
            detail="Dataset path must reside within evals/datasets/",
        ) from exc
    if not candidate.exists():
        raise HTTPException(status_code=404, detail="Dataset file not found")
    return candidate


def create_app(
    db_path: str = "guardrail.db",
    rate_limit_rpm: int = 120,
    heavy_rate_limit_rpm: int = 30,
    api_keys: dict[str, str] | None = None,
    dev_mode: bool | None = None,
) -> FastAPI:
    app = FastAPI(
        title="Guardrail AI — Enterprise PR Security & Evaluation Platform",
        version=__version__,
        docs_url="/api/docs",
        openapi_url="/api/openapi.json",
    )
    db = Database(db_path=db_path)
    read_limiter = _SlidingWindowLimiter(max_requests=rate_limit_rpm, window_seconds=60)
    heavy_limiter = _SlidingWindowLimiter(max_requests=heavy_rate_limit_rpm, window_seconds=60)

    if api_keys is not None:
        hashed_keys = {_hash_key(k): r for k, r in api_keys.items()}
        for role in hashed_keys.values():
            if role not in _VALID_ROLES:
                raise ValueError(f"Invalid role '{role}'")
    else:
        hashed_keys = _load_hashed_api_keys()

    env_name = os.environ.get("GUARDRAIL_ENV", "development").strip().lower()
    is_dev = dev_mode if dev_mode is not None else env_name in ("development", "dev", "test")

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
        path = request.url.path
        if path.startswith("/api/"):
            client_ip = request.client.host if request.client else "unknown"
            is_heavy = request.method in ("POST", "PUT") and any(
                seg in path for seg in ("/analyze", "/evaluate", "/github/review")
            )
            limiter = heavy_limiter if is_heavy else read_limiter
            if not limiter.allow(f"{client_ip}:{'heavy' if is_heavy else 'read'}"):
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
            x_api_key: str | None = Header(default=None),
            authorization: str | None = Header(default=None),
        ) -> str:
            if not hashed_keys:
                if is_dev:
                    return "admin"
                raise HTTPException(
                    status_code=401,
                    detail="Authentication required: configure GUARDRAIL_API_KEY in non-development mode",
                )
            token = x_api_key
            if not token and authorization and authorization.lower().startswith("bearer "):
                token = authorization[7:].strip()
            if not token:
                raise HTTPException(status_code=401, detail="Invalid or missing API key")

            token_hash = _hash_key(token)
            matched_role: str | None = None
            for stored_hash, role in hashed_keys.items():
                if hmac.compare_digest(token_hash, stored_hash):
                    matched_role = role
                    break

            if matched_role is None:
                raise HTTPException(status_code=401, detail="Invalid or missing API key")
            if matched_role not in allowed_roles:
                raise HTTPException(status_code=403, detail="Insufficient permissions")
            return matched_role

        return _dep

    @app.get("/", response_class=HTMLResponse)
    def serve_frontend() -> str:
        index_file = _WEB_DIR / "index.html"
        if not index_file.exists():
            return "<h1>Guardrail UI not found</h1>"
        return index_file.read_text(encoding="utf-8")

    @app.get("/api/health")
    @app.get("/api/v1/health")
    def health() -> dict[str, str]:
        return {"status": "ok", "version": __version__}

    @app.get("/api/ready")
    @app.get("/api/v1/ready")
    def ready() -> dict[str, Any]:
        schema_ver = db.get_schema_version()
        return {"status": "ready", "schema_version": schema_ver, "dev_mode": is_dev}

    @app.get("/api/v1/metrics")
    def get_metrics(role: str = Depends(require_role({"admin", "reviewer", "viewer"}))) -> dict[str, Any]:
        return metrics.snapshot()

    @app.get("/api/v1/rules")
    def get_rules(role: str = Depends(require_role({"admin", "reviewer", "viewer"}))) -> dict[str, Any]:
        return {"rules": RuleEngine().list_rules()}

    @app.get("/api/v1/providers/status")
    def provider_status(role: str = Depends(require_role({"admin", "reviewer", "viewer"}))) -> dict[str, Any]:
        cfg = ProviderConfig.from_env()
        return {
            "model": cfg.model,
            "base_url": cfg.base_url,
            "api_key_configured": bool(cfg.api_key),
            "github_token_configured": bool(os.environ.get("GITHUB_TOKEN")),
            "timeout_seconds": cfg.timeout_seconds,
            "max_retries": cfg.max_retries,
        }

    @app.post("/api/analyze")
    @app.post("/api/v1/analyze")
    def analyze(
        req: AnalyzeRequest,
        role: str = Depends(require_role({"admin", "reviewer"})),
    ) -> dict[str, Any]:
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
        service = ReviewService(config=cfg, db=db)
        outcome = service.review(
            req.diff,
            ReviewOptions(
                title=req.title,
                use_ai=req.use_ai,
                use_ai_mock=req.use_ai_mock,
                actor=role,
                persist=True,
            ),
        )
        return outcome.to_dict()

    @app.get("/api/analyses")
    @app.get("/api/v1/analyses")
    def list_analyses(
        limit: int = 25,
        offset: int = 0,
        role: str = Depends(require_role({"admin", "reviewer", "viewer"})),
    ) -> dict[str, Any]:
        return {"items": db.list_analyses(limit=min(limit, 100), offset=max(offset, 0))}

    @app.get("/api/analyses/{analysis_id}")
    @app.get("/api/v1/analyses/{analysis_id}")
    def get_analysis(
        analysis_id: int,
        role: str = Depends(require_role({"admin", "reviewer", "viewer"})),
    ) -> dict[str, Any]:
        item = db.get_analysis(analysis_id)
        if item is None:
            raise HTTPException(status_code=404, detail="Analysis not found")
        return item

    @app.post("/api/evaluate")
    @app.post("/api/v1/evaluate")
    def evaluate(
        dataset_path: str | None = None,
        role: str = Depends(require_role({"admin", "reviewer"})),
    ) -> dict[str, Any]:
        resolved = _resolve_dataset_path(dataset_path)
        dataset = load_dataset(str(resolved))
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
    ) -> dict[str, Any]:
        return {"items": db.list_evaluations(limit=min(limit, 50), offset=max(offset, 0))}

    @app.get("/api/v1/policies")
    def get_policies(role: str = Depends(require_role({"admin", "reviewer", "viewer"}))) -> dict[str, Any]:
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
    ) -> dict[str, Any]:
        cfg = req.model_dump()
        ver = cfg.pop("policy_version")
        db.save_policy("default", ver, cfg)
        db.record_audit(actor=role, action="update_policy", resource="policy:default")
        return {"status": "updated", "version": ver, "config": cfg}

    @app.post("/api/v1/github/review")
    def github_review(
        req: GitHubReviewRequest,
        role: str = Depends(require_role({"admin", "reviewer"})),
    ) -> dict[str, Any]:
        try:
            return review_pull_request(
                repo=req.repo,
                pr_number=req.pr_number,
                client=GitHubClient(),
                db=db,
                use_ai=req.use_ai,
                publish=req.publish,
                publish_inline=req.publish_inline,
            )
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc
        except Exception as exc:
            raise HTTPException(status_code=502, detail=f"GitHub API error: {exc}") from exc

    return app


app = create_app()
