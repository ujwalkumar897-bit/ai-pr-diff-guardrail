"""Command-line interface for AI-First PR Diff Guardrail & Evaluation Runner."""

from __future__ import annotations

import argparse
import json
import os
import sys
from pathlib import Path

from guardrail import __version__
from guardrail.ai.provider import ProviderConfig
from guardrail.db.database import Database
from guardrail.evaluation.dataset import load_dataset
from guardrail.evaluation.runner import run_evaluation
from guardrail.github.client import review_pull_request
from guardrail.reporting.formatter import format_evaluation
from guardrail.review.service import ReviewOptions, ReviewService
from guardrail.rules.config import load_config
from guardrail.rules.engine import RuleEngine


def _build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="guardrail",
        description="AI-First PR Diff Guardrail & Evaluation Runner",
    )
    parser.add_argument("--diff", help="Path to unified diff file (legacy shortcut)")
    parser.add_argument("--format", choices=["text", "json", "markdown"], default="text")
    parser.add_argument("--config", help="Path to .guardrail.json config file")
    parser.add_argument(
        "--use-ai", "--ai", dest="use_ai", action="store_true", help="Enable AI-assisted review"
    )
    parser.add_argument("--ai-mock", action="store_true", help="Use mock AI provider")
    parser.add_argument(
        "--enforce-policy", action="store_true", help="Exit non-zero if policy blocks/errors"
    )

    subparsers = parser.add_subparsers(dest="command")

    # analyze
    analyze_p = subparsers.add_parser("analyze", help="Analyze a unified diff")
    analyze_p.add_argument("--diff", required=True, help="Path to unified diff file")
    analyze_p.add_argument("--format", choices=["text", "json", "markdown"], default="text")
    analyze_p.add_argument("--config", help="Path to .guardrail.json config file")
    analyze_p.add_argument(
        "--use-ai", "--ai", dest="use_ai", action="store_true", help="Enable AI-assisted review"
    )
    analyze_p.add_argument("--ai-mock", action="store_true", help="Use mock AI provider")
    analyze_p.add_argument(
        "--enforce-policy", action="store_true", help="Exit non-zero if policy blocks/errors"
    )

    # eval
    eval_p = subparsers.add_parser("eval", help="Run evaluation suite against a dataset")
    eval_p.add_argument("--dataset", default="evals/datasets/v1.json", help="Path to dataset JSON")
    eval_p.add_argument("--format", choices=["text", "json"], default="text")
    eval_p.add_argument("--config", help="Path to .guardrail.json config file")

    # github
    gh_p = subparsers.add_parser("github", help="GitHub pull request commands")
    gh_sub = gh_p.add_subparsers(dest="github_command")
    gh_rev = gh_sub.add_parser("review", help="Review a GitHub pull request")
    gh_rev.add_argument("--repo", required=True, help="owner/repository")
    gh_rev.add_argument("--pr", type=int, required=True, help="Pull request number")
    gh_rev.add_argument("--use-ai", action="store_true", help="Enable AI-assisted PR review")
    gh_rev.add_argument("--publish", action="store_true", help="Publish summary comment to PR")
    gh_rev.add_argument("--publish-inline", action="store_true", help="Publish inline comments")
    gh_rev.add_argument("--format", choices=["text", "json"], default="text")

    # history
    hist_p = subparsers.add_parser("history", help="List recent persisted PR analyses")
    hist_p.add_argument("--limit", type=int, default=15)
    hist_p.add_argument("--db", default=os.environ.get("GUARDRAIL_DB_PATH", "guardrail.db"))
    hist_p.add_argument("--format", choices=["text", "json"], default="text")

    # rules
    rules_p = subparsers.add_parser("rules", help="Inspect deterministic rules")
    rules_sub = rules_p.add_subparsers(dest="rules_command")
    rules_list = rules_sub.add_parser("list", help="List all configured rules")
    rules_list.add_argument("--config", help="Path to .guardrail.json config file")
    rules_list.add_argument("--format", choices=["text", "json"], default="text")

    # doctor
    subparsers.add_parser("doctor", help="Check system, database, and integration readiness")

    # serve
    serve_p = subparsers.add_parser("serve", help="Start the web dashboard & REST API server")
    serve_p.add_argument("--host", default="127.0.0.1", help="Bind host")
    serve_p.add_argument("--port", type=int, default=8000, help="Bind port")

    return parser


def main(argv: list[str] | None = None) -> int:
    parser = _build_parser()
    args = parser.parse_args(argv)

    if args.command == "serve":
        import uvicorn

        uvicorn.run("guardrail.api.app:app", host=args.host, port=args.port, reload=False)
        return 0

    if args.command == "eval":
        config = load_config(args.config)
        dataset = load_dataset(args.dataset)
        eval_report = run_evaluation(dataset, config=config)
        print(format_evaluation(eval_report, fmt=args.format))
        return 0

    if args.command == "github":
        if args.github_command == "review":
            res = review_pull_request(
                repo=args.repo,
                pr_number=args.pr,
                use_ai=args.use_ai,
                publish=args.publish,
                publish_inline=args.publish_inline,
            )
            if args.format == "json":
                print(json.dumps(res, indent=2))
            else:
                print(res["comment_body"])
            return int(res["policy"]["exit_code"])
        parser.print_help()
        return 2

    if args.command == "history":
        db = Database(db_path=args.db)
        items = db.list_analyses(limit=args.limit)
        if args.format == "json":
            print(json.dumps(items, indent=2))
        else:
            if not items:
                print("No scan history recorded.")
            for item in items:
                print(
                    f"#{item['id']} [{item['policy_status']}] ({item['risk']}) "
                    f"{item['title']} - {len(item['findings'])} findings"
                )
        return 0

    if args.command == "rules" and args.rules_command == "list":
        config = load_config(args.config)
        rules = RuleEngine(config=config).list_rules()
        if args.format == "json":
            print(json.dumps(rules, indent=2))
        else:
            for r in rules:
                status = "ON" if r["enabled"] else "OFF"
                cwe = f" ({r['cwe']})" if r["cwe"] else ""
                print(f"[{status}] {r['id']} [{r['severity']}]{cwe}: {r['message']}")
        return 0

    if args.command == "doctor":
        prov = ProviderConfig.from_env()
        db_path = os.environ.get("GUARDRAIL_DB_PATH", "guardrail.db")
        db = Database(db_path)
        doctor_report = {
            "guardrail_version": __version__,
            "python": sys.version.split()[0],
            "db_path": db_path,
            "db_schema_version": db.get_schema_version(),
            "llm_model": prov.model,
            "llm_api_key_set": bool(prov.api_key),
            "github_token_set": bool(os.environ.get("GITHUB_TOKEN")),
        }
        print(json.dumps(doctor_report, indent=2))
        return 0

    diff_path = getattr(args, "diff", None)
    if not diff_path:
        parser.print_help()
        return 2

    raw_bytes = Path(diff_path).read_bytes()
    if raw_bytes.startswith((b"\xff\xfe", b"\xfe\xff")):
        diff_text = raw_bytes.decode("utf-16")
    else:
        diff_text = raw_bytes.decode("utf-8", errors="replace")
    config = load_config(args.config)
    service = ReviewService(config=config)
    outcome = service.review(
        diff_text,
        ReviewOptions(
            title=Path(diff_path).name,
            use_ai=args.use_ai,
            use_ai_mock=args.ai_mock,
            output_format=args.format,
            actor="cli",
            persist=False,
        ),
    )
    print(outcome.formatted_report)

    if args.enforce_policy:
        return outcome.decision.exit_code
    return 0
