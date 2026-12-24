"""Enterprise FastAPI backend with versioned routes, hashed RBAC, rate limiting, and ReviewService."""

from __future__ import annotations

import hashlib
import hmac
import json
import os
import secrets
import time
from collections import defaultdict, deque
from pathlib import Path
from typing import Any

from fastapi import Depends, FastAPI, Header, HTTPException, Request
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import HTMLResponse, JSONResponse
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel, Field

from guardrail import __version__
from guardrail.ai.provider import MockLLMProvider, ProviderConfig
from guardrail.db.database import Database
from guardrail.evaluation.dataset import load_dataset
from guardrail.evaluation.runner import run_evaluation
from guardrail.github.client import GitHubClient, review_pull_request
from guardrail.models import AnalysisResult, Finding
from guardrail.observability.telemetry import get_logger, metrics
from guardrail.policies.policy import evaluate_policy
from guardrail.review.service import ReviewOptions, ReviewService
from guardrail.rules.config import GuardrailConfig, PolicyConfig
from guardrail.rules.engine import RuleEngine

_WEB_DIR = Path(__file__).resolve().parent.parent / "web"
_FRONTEND_DIST = Path(__file__).resolve().parent.parent.parent / "frontend" / "dist"
_SAMPLES_DIR = Path(__file__).resolve().parent.parent.parent / "samples"
_ALLOWED_DATASETS_DIRS = [
    Path("evals/datasets").resolve(),
    Path("samples/datasets").resolve(),
]
_VALID_ROLES = {"admin", "reviewer", "viewer"}
_VALID_TRIAGE = {"open", "acknowledged", "resolved", "false_positive"}
_MAX_DIFF_BYTES = 512_000
logger = get_logger("guardrail.api")


class AnalyzeRequest(BaseModel):
    title: str = Field(default="Untitled PR Diff", max_length=200)
    repo_name: str = Field(default="local/manual", max_length=150)
    diff: str = Field(..., min_length=1, max_length=_MAX_DIFF_BYTES)
    use_ai: bool = False
    use_ai_mock: bool = False
    fail_on_risk: str = Field(default="high", pattern="^(low|medium|high|critical|never)$")


class RepositoryCreateRequest(BaseModel):
    name: str = Field(..., min_length=3, max_length=150, pattern=r"^[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+$")
    default_branch: str = Field(default="main", max_length=80)
    status: str = Field(default="active", pattern="^(active|paused)$")


class FindingTriageRequest(BaseModel):
    triage_status: str = Field(..., pattern="^(open|acknowledged|resolved|false_positive)$")


class PolicyUpdateRequest(BaseModel):
    policy_version: str = Field(default="1.1.0", max_length=32)
    max_critical: int = Field(default=0, ge=0)
    max_high: int = Field(default=0, ge=0)
    max_medium: int = Field(default=5, ge=0)
    max_low: int = Field(default=20, ge=0)
    fail_on_risk: str = Field(default="high", pattern="^(low|medium|high|critical|never)$")
    min_confidence: float = Field(default=0.3, ge=0.0, le=1.0)
    require_evidence: bool = True
    fail_on_ai_error: bool = True
    blocked_cwes: list[str] = Field(default_factory=list)
    blocked_owasp: list[str] = Field(default_factory=list)


class GitHubReviewRequest(BaseModel):
    repo: str = Field(..., min_length=3, max_length=150)
    pr_number: int = Field(..., ge=1)
    use_ai: bool = False
    use_ai_mock: bool = False
    publish: bool = False
    publish_inline: bool = False


class APIKeyCreateRequest(BaseModel):
    name: str = Field(..., min_length=2, max_length=80)
    role: str = Field(default="reviewer", pattern="^(admin|reviewer|viewer)$")


class DemoAnalyzeRequest(BaseModel):
    pr_id: str | None = Field(default=None, max_length=120)
    diff: str | None = Field(default=None, max_length=_MAX_DIFF_BYTES)
    title: str = Field(default="Demo PR", max_length=200)
    use_ai_mock: bool = False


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
        return _ALLOWED_DATASETS_DIRS[0] / "v1.json"
    candidate = Path(dataset_path).resolve()
    allowed = False
    for base in _ALLOWED_DATASETS_DIRS:
        try:
            candidate.relative_to(base)
            allowed = True
            break
        except ValueError:
            continue
    if not allowed:
        raise HTTPException(
            status_code=400,
            detail="Dataset path must reside within evals/datasets/ or samples/datasets/",
        )
    if not candidate.exists():
        raise HTTPException(status_code=404, detail="Dataset file not found")
    return candidate


def _load_policy_config(db: Database, fail_on_risk_override: str | None = None) -> PolicyConfig:
    stored = db.get_policy("default")
    if stored and stored.get("config"):
        c = stored["config"]
        return PolicyConfig(
            policy_version=stored["version"],
            max_critical=c.get("max_critical", 0),
            max_high=c.get("max_high", 0),
            max_medium=c.get("max_medium", 5),
            max_low=c.get("max_low", 20),
            fail_on_risk=fail_on_risk_override or c.get("fail_on_risk", "high"),
            min_confidence=c.get("min_confidence", 0.3),
            require_evidence=c.get("require_evidence", True),
            fail_on_ai_error=c.get("fail_on_ai_error", True),
            blocked_cwes=c.get("blocked_cwes", []),
            blocked_owasp=c.get("blocked_owasp", []),
        )
    return PolicyConfig(fail_on_risk=fail_on_risk_override or "high")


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
        env_hashed_keys = {_hash_key(k): r for k, r in api_keys.items()}
        for role in env_hashed_keys.values():
            if role not in _VALID_ROLES:
                raise ValueError(f"Invalid role '{role}'")
    else:
        env_hashed_keys = _load_hashed_api_keys()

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
        allow_methods=["GET", "POST", "PUT", "PATCH", "DELETE"],
        allow_headers=["Authorization", "Content-Type", "X-API-Key"],
    )

    @app.middleware("http")
    async def rate_limit_middleware(request: Request, call_next: Any) -> Any:
        path = request.url.path
        if path.startswith("/api/"):
            client_ip = request.client.host if request.client else "unknown"
            is_heavy = request.method in ("POST", "PUT", "PATCH") and any(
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
            all_keys = dict(env_hashed_keys)
            all_keys.update(db.get_active_api_key_hashes())
            if not all_keys:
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
            for stored_hash, role in all_keys.items():
                if hmac.compare_digest(token_hash, stored_hash):
                    matched_role = role
                    break

            if matched_role is None:
                raise HTTPException(status_code=401, detail="Invalid or missing API key")
            if matched_role not in allowed_roles:
                raise HTTPException(status_code=403, detail="Insufficient permissions")
            return matched_role

        return _dep

    assets_dir = _FRONTEND_DIST / "assets"
    if assets_dir.exists():
        app.mount("/assets", StaticFiles(directory=str(assets_dir)), name="assets")

    @app.get("/", response_class=HTMLResponse)
    def serve_frontend() -> str:
        dist_index = _FRONTEND_DIST / "index.html"
        if dist_index.exists():
            return dist_index.read_text(encoding="utf-8")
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

    @app.get("/api/v1/auth/me")
    def auth_me(role: str = Depends(require_role({"admin", "reviewer", "viewer"}))) -> dict[str, Any]:
        has_keys = bool(env_hashed_keys or db.get_active_api_key_hashes())
        return {"role": role, "auth_enforced": has_keys or not is_dev, "dev_mode": is_dev}

    @app.get("/api/v1/auth/keys")
    def list_keys(role: str = Depends(require_role({"admin"}))) -> dict[str, Any]:
        return {"items": db.list_api_keys()}

    @app.post("/api/v1/auth/keys")
    def create_key(
        req: APIKeyCreateRequest,
        role: str = Depends(require_role({"admin"})),
    ) -> dict[str, Any]:
        raw = f"grd_{secrets.token_urlsafe(24)}"
        key_id = db.create_api_key(
            name=req.name,
            key_prefix=raw[:10],
            key_hash=_hash_key(raw),
            role=req.role,
        )
        db.record_audit(actor=role, action="api_key_created", resource=f"key:{key_id}", detail=req.name)
        return {"id": key_id, "name": req.name, "role": req.role, "api_key": raw, "key_prefix": raw[:10]}

    @app.delete("/api/v1/auth/keys/{key_id}")
    def revoke_key(key_id: int, role: str = Depends(require_role({"admin"}))) -> dict[str, Any]:
        if not db.revoke_api_key(key_id):
            raise HTTPException(status_code=404, detail="API key not found or already revoked")
        db.record_audit(actor=role, action="api_key_revoked", resource=f"key:{key_id}")
        return {"status": "revoked", "id": key_id}

    @app.get("/api/v1/dashboard/stats")
    def dashboard_stats(
        role: str = Depends(require_role({"admin", "reviewer", "viewer"})),
    ) -> dict[str, Any]:
        stats = db.get_dashboard_stats()
        stats["repositories"] = db.list_repositories()[:8]
        stats["recent_reviews"] = db.list_analyses(limit=6)
        return stats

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

    # --- Repositories ---
    @app.get("/api/v1/repositories")
    def list_repositories(
        search: str | None = None,
        role: str = Depends(require_role({"admin", "reviewer", "viewer"})),
    ) -> dict[str, Any]:
        return {"items": db.list_repositories(search=search)}

    @app.post("/api/v1/repositories")
    def upsert_repository(
        req: RepositoryCreateRequest,
        role: str = Depends(require_role({"admin", "reviewer"})),
    ) -> dict[str, Any]:
        repo = db.upsert_repository(
            name=req.name, default_branch=req.default_branch, status=req.status
        )
        db.record_audit(actor=role, action="repository_connected", resource=req.name)
        return repo

    # --- PR Analysis ---
    @app.post("/api/analyze")
    @app.post("/api/v1/analyze")
    def analyze(
        req: AnalyzeRequest,
        role: str = Depends(require_role({"admin", "reviewer"})),
    ) -> dict[str, Any]:
        pol_cfg = _load_policy_config(db, fail_on_risk_override=req.fail_on_risk)
        cfg = GuardrailConfig(policy=pol_cfg)
        service = ReviewService(config=cfg, db=db)
        outcome = service.review(
            req.diff,
            ReviewOptions(
                title=req.title,
                repo_name=req.repo_name,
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
        repo_name: str | None = None,
        role: str = Depends(require_role({"admin", "reviewer", "viewer"})),
    ) -> dict[str, Any]:
        return {
            "items": db.list_analyses(
                limit=min(limit, 100), offset=max(offset, 0), repo_name=repo_name
            )
        }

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

    # --- Findings Explorer ---
    @app.get("/api/v1/findings")
    def list_findings(
        limit: int = 50,
        offset: int = 0,
        severity: str | None = None,
        rule: str | None = None,
        source: str | None = None,
        validation_status: str | None = None,
        triage_status: str | None = None,
        search: str | None = None,
        role: str = Depends(require_role({"admin", "reviewer", "viewer"})),
    ) -> dict[str, Any]:
        items = db.list_findings(
            limit=min(limit, 200),
            offset=max(offset, 0),
            severity=severity,
            rule=rule,
            source=source,
            validation_status=validation_status,
            triage_status=triage_status,
            search=search,
        )
        return {"items": items}

    @app.patch("/api/v1/findings/{finding_id}")
    def update_finding_triage(
        finding_id: str,
        req: FindingTriageRequest,
        role: str = Depends(require_role({"admin", "reviewer"})),
    ) -> dict[str, Any]:
        if req.triage_status not in _VALID_TRIAGE:
            raise HTTPException(status_code=400, detail="Invalid triage status")
        if not db.update_finding_status(finding_id, req.triage_status):
            raise HTTPException(status_code=404, detail="Finding not found")
        db.record_audit(
            actor=role,
            action="finding_triaged",
            resource=f"finding:{finding_id}",
            detail=f"status={req.triage_status}",
        )
        return {"id": finding_id, "triage_status": req.triage_status}

    # --- Evaluation ---
    @app.get("/api/v1/evaluations/datasets")
    def list_datasets(
        role: str = Depends(require_role({"admin", "reviewer", "viewer"})),
    ) -> dict[str, Any]:
        items = []
        for base, prefix in [
            (_ALLOWED_DATASETS_DIRS[0], "evals/datasets"),
            (_ALLOWED_DATASETS_DIRS[1], "samples/datasets"),
        ]:
            if base.exists():
                for f in sorted(base.glob("*.json")):
                    items.append({"name": f.name, "path": f"{prefix}/{f.name}"})
        return {"items": items}

    @app.post("/api/evaluate")
    @app.post("/api/v1/evaluate")
    def evaluate(
        dataset_path: str | None = None,
        mode: str = "deterministic",
        role: str = Depends(require_role({"admin", "reviewer"})),
    ) -> dict[str, Any]:
        resolved = _resolve_dataset_path(dataset_path)
        dataset = load_dataset(str(resolved))
        provider = MockLLMProvider() if mode == "ai" else None
        report = run_evaluation(dataset, mode=mode, provider=provider)
        report_dict = report.to_dict()
        eval_id = db.save_evaluation(report_dict)
        report_dict["id"] = eval_id
        db.record_audit(
            actor=role,
            action="evaluate",
            resource=f"eval:{eval_id}",
            detail=f"dataset={resolved.name} mode={mode}",
        )
        return report_dict

    @app.get("/api/evaluations")
    @app.get("/api/v1/evaluations")
    def list_evaluations(
        limit: int = 20,
        offset: int = 0,
        role: str = Depends(require_role({"admin", "reviewer", "viewer"})),
    ) -> dict[str, Any]:
        return {"items": db.list_evaluations(limit=min(limit, 50), offset=max(offset, 0))}

    # --- Policies ---
    @app.get("/api/v1/policies")
    def get_policies(role: str = Depends(require_role({"admin", "reviewer", "viewer"}))) -> dict[str, Any]:
        pol = _load_policy_config(db)
        return {
            "name": "default",
            "version": pol.policy_version,
            "config": {
                "max_critical": pol.max_critical,
                "max_high": pol.max_high,
                "max_medium": pol.max_medium,
                "max_low": pol.max_low,
                "fail_on_risk": pol.fail_on_risk,
                "min_confidence": pol.min_confidence,
                "require_evidence": pol.require_evidence,
                "fail_on_ai_error": pol.fail_on_ai_error,
                "blocked_cwes": pol.blocked_cwes,
                "blocked_owasp": pol.blocked_owasp,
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
        db.record_audit(actor=role, action="policy_updated", resource="policy:default", detail=f"v{ver}")
        return {"status": "updated", "version": ver, "config": cfg}

    @app.post("/api/v1/policies/preview")
    def preview_policy(
        req: PolicyUpdateRequest,
        role: str = Depends(require_role({"admin", "reviewer", "viewer"})),
    ) -> dict[str, Any]:
        pol = PolicyConfig(
            policy_version=req.policy_version,
            max_critical=req.max_critical,
            max_high=req.max_high,
            max_medium=req.max_medium,
            max_low=req.max_low,
            fail_on_risk=req.fail_on_risk,
            min_confidence=req.min_confidence,
            require_evidence=req.require_evidence,
            fail_on_ai_error=req.fail_on_ai_error,
            blocked_cwes=req.blocked_cwes,
            blocked_owasp=req.blocked_owasp,
        )
        sample_scenarios = {
            "critical_cmd_injection": [
                Finding(rule="command-injection-risk", severity="critical", cwe="CWE-78", message="OS command injection", evidence="command-injection sample evidence")
            ],
            "high_hardcoded_secret": [
                Finding(rule="possible-secret", severity="high", cwe="CWE-798", message="Hardcoded key", evidence="secret-key sample evidence")
            ],
            "medium_missing_tests": [
                Finding(rule="security-change-without-test-hint", severity="medium", cwe="CWE-693", message="No test hint", evidence="app/auth.py")
            ],
            "low_pending_marker": [
                Finding(rule="unfinished-change", severity="low", message="Pending cleanup marker", evidence="unfinished-change sample evidence")
            ],
        }
        previews = {}
        for name, f_list in sample_scenarios.items():
            res = AnalysisResult(risk=f_list[0].severity, files_changed=1, lines_added=1, lines_removed=0, findings=f_list)
            previews[name] = evaluate_policy(res, pol).to_dict()
        return {"policy_version": req.policy_version, "previews": previews}

    # --- Audit Logs ---
    @app.get("/api/v1/audit-logs")
    def list_audit_logs(
        limit: int = 50,
        offset: int = 0,
        search: str | None = None,
        action: str | None = None,
        role: str = Depends(require_role({"admin", "reviewer", "viewer"})),
    ) -> dict[str, Any]:
        return {
            "items": db.list_audit_logs(
                limit=min(limit, 200), offset=max(offset, 0), search=search, action=action
            )
        }

    # --- GitHub Integration ---
    @app.get("/api/v1/github/pulls")
    def list_github_pulls(
        repo: str,
        state: str = "open",
        role: str = Depends(require_role({"admin", "reviewer", "viewer"})),
    ) -> dict[str, Any]:
        try:
            pulls = GitHubClient().list_pull_requests(repo=repo, state=state)
            return {"repo": repo, "items": pulls}
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc
        except Exception as exc:
            raise HTTPException(status_code=502, detail=f"GitHub API error: {exc}") from exc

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
                use_ai_mock=req.use_ai_mock,
                publish=req.publish,
                publish_inline=req.publish_inline,
            )
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc
        except Exception as exc:
            raise HTTPException(status_code=502, detail=f"GitHub API error: {exc}") from exc

    # --- Interactive Demo Mode (Isolated from Customer DB) ---
    @app.get("/api/v1/demo/workspace")
    def demo_workspace(
        role: str = Depends(require_role({"admin", "reviewer", "viewer"})),
    ) -> dict[str, Any]:
        repos = []
        repo_dir = _SAMPLES_DIR / "repositories"
        if repo_dir.exists():
            for d in sorted(repo_dir.iterdir()):
                if d.is_dir():
                    files = [p.name for p in sorted(d.iterdir()) if p.is_file()]
                    repos.append(
                        {
                            "name": f"acme/{d.name}",
                            "folder": d.name,
                            "default_branch": "main",
                            "status": "demo",
                            "files": files,
                        }
                    )

        prs = []
        pr_dir = _SAMPLES_DIR / "pull_requests"
        if pr_dir.exists():
            for d in sorted(pr_dir.iterdir()):
                meta_file = d / "metadata.json"
                diff_file = d / "diff.patch"
                if d.is_dir() and meta_file.exists() and diff_file.exists():
                    meta = json.loads(meta_file.read_text(encoding="utf-8"))
                    meta["diff"] = diff_file.read_text(encoding="utf-8")
                    prs.append(meta)

        prov = ProviderConfig.from_env()
        return {
            "is_demo": True,
            "ai_available": bool(prov.api_key),
            "repositories": repos,
            "pull_requests": prs,
        }

    @app.post("/api/v1/demo/analyze")
    def demo_analyze(
        req: DemoAnalyzeRequest,
        role: str = Depends(require_role({"admin", "reviewer", "viewer"})),
    ) -> dict[str, Any]:
        diff_text = req.diff or ""
        title = req.title
        repo_name = "acme/demo-repo"
        if req.pr_id:
            pr_path = (_SAMPLES_DIR / "pull_requests" / req.pr_id).resolve()
            try:
                pr_path.relative_to((_SAMPLES_DIR / "pull_requests").resolve())
            except ValueError as exc:
                raise HTTPException(status_code=400, detail="Invalid sample PR ID") from exc
            diff_file = pr_path / "diff.patch"
            meta_file = pr_path / "metadata.json"
            if not diff_file.exists():
                raise HTTPException(status_code=404, detail="Sample PR not found")
            diff_text = diff_file.read_text(encoding="utf-8")
            if meta_file.exists():
                meta = json.loads(meta_file.read_text(encoding="utf-8"))
                title = str(meta.get("title", title))
                repo_name = str(meta.get("repository", repo_name))

        if not diff_text.strip():
            raise HTTPException(status_code=400, detail="Provide pr_id or non-empty diff")

        prov = ProviderConfig.from_env()
        service = ReviewService(config=GuardrailConfig(policy=_load_policy_config(db)))
        outcome = service.review(
            diff_text,
            ReviewOptions(
                title=title,
                repo_name=repo_name,
                use_ai=bool(prov.api_key) and not req.use_ai_mock,
                use_ai_mock=req.use_ai_mock,
                actor="demo-user",
                persist=False,  # Isolated from real customer DB
            ),
        )
        payload = outcome.to_dict()
        payload["is_demo"] = True
        payload["ai_available"] = bool(prov.api_key)
        payload["diff_text"] = diff_text
        return payload

    # --- GitHub Webhook Receiver ---
    @app.post("/api/v1/github/webhook")
    async def github_webhook(
        request: Request,
        x_github_event: str = Header(default="ping"),
        x_hub_signature_256: str | None = Header(default=None),
    ) -> dict[str, Any]:
        body = await request.body()
        secret = os.environ.get("GITHUB_WEBHOOK_SECRET", "").strip()
        if secret:
            if not x_hub_signature_256 or not x_hub_signature_256.startswith("sha256="):
                raise HTTPException(status_code=401, detail="Missing webhook signature")
            expected = "sha256=" + hmac.new(
                secret.encode("utf-8"), body, hashlib.sha256
            ).hexdigest()
            if not hmac.compare_digest(expected, x_hub_signature_256):
                raise HTTPException(status_code=401, detail="Invalid webhook signature")

        payload = json.loads(body.decode("utf-8") or "{}")
        if x_github_event == "ping":
            return {"status": "pong"}
        if x_github_event == "pull_request":
            action = str(payload.get("action", ""))
            pr_num = payload.get("number")
            repo = str(payload.get("repository", {}).get("full_name", ""))
            db.record_audit(
                actor="github-webhook",
                action="webhook_received",
                resource=f"{repo}#{pr_num}",
                detail=f"action={action}",
            )
            return {"status": "accepted", "event": x_github_event, "action": action, "repo": repo, "pr_number": pr_num}
        return {"status": "ignored", "event": x_github_event}

    return app


app = create_app()
