"""FastAPI backend serving the REST API and SaaS frontend."""

from pathlib import Path
from typing import Optional

from fastapi import FastAPI, HTTPException
from fastapi.responses import HTMLResponse
from pydantic import BaseModel, Field

from guardrail import __version__
from guardrail.ai.provider import MockLLMProvider
from guardrail.ai.reviewer import AIReviewer
from guardrail.db.database import Database
from guardrail.evaluation.dataset import load_dataset
from guardrail.evaluation.runner import run_evaluation
from guardrail.policies.policy import evaluate_policy
from guardrail.rules.config import GuardrailConfig, PolicyConfig
from guardrail.rules.engine import analyze_diff

_WEB_DIR = Path(__file__).resolve().parent.parent / "web"


class AnalyzeRequest(BaseModel):
    title: str = Field(default="Untitled PR Diff", max_length=200)
    diff: str = Field(..., min_length=1)
    use_ai_mock: bool = False
    fail_on_risk: str = "high"


def create_app(db_path: str = "guardrail.db") -> FastAPI:
    app = FastAPI(
        title="AI-First PR Diff Guardrail & Evaluation Runner",
        version=__version__,
    )
    db = Database(db_path=db_path)

    @app.get("/", response_class=HTMLResponse)
    def serve_frontend() -> str:
        index_file = _WEB_DIR / "index.html"
        if not index_file.exists():
            return "<h1>Guardrail UI not found</h1>"
        return index_file.read_text(encoding="utf-8")

    @app.get("/api/health")
    def health() -> dict:
        return {"status": "ok", "version": __version__}

    @app.post("/api/analyze")
    def analyze(req: AnalyzeRequest) -> dict:
        cfg = GuardrailConfig(policy=PolicyConfig(fail_on_risk=req.fail_on_risk))
        result = analyze_diff(req.diff, config=cfg)

        if req.use_ai_mock:
            summary, ai_findings = AIReviewer(MockLLMProvider()).review(req.diff)
            result.summary = summary
            result.findings.extend(ai_findings)

        decision = evaluate_policy(result, cfg.policy)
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
        )
        return {
            "id": record_id,
            "title": req.title,
            "risk": result.risk,
            "files_changed": result.files_changed,
            "lines_added": result.lines_added,
            "lines_removed": result.lines_removed,
            "summary": result.summary,
            "findings": findings_dicts,
            "policy": {"status": decision.status, "reasons": decision.reasons},
        }

    @app.get("/api/analyses")
    def list_analyses(limit: int = 25) -> dict:
        return {"items": db.list_analyses(limit=limit)}

    @app.get("/api/analyses/{analysis_id}")
    def get_analysis(analysis_id: int) -> dict:
        item = db.get_analysis(analysis_id)
        if item is None:
            raise HTTPException(status_code=404, detail="Analysis not found")
        return item

    @app.post("/api/evaluate")
    def evaluate(dataset_path: Optional[str] = None) -> dict:
        path = dataset_path or "evals/datasets/v1.json"
        dataset = load_dataset(path)
        report = run_evaluation(dataset)
        report_dict = report.to_dict()
        eval_id = db.save_evaluation(report_dict)
        report_dict["id"] = eval_id
        return report_dict

    @app.get("/api/evaluations")
    def list_evaluations(limit: int = 10) -> dict:
        return {"items": db.list_evaluations(limit=limit)}

    return app


app = create_app()
