"""Command-line interface for AI-First PR Diff Guardrail & Evaluation Runner."""

import argparse
import sys
from pathlib import Path
from typing import List, Optional

from guardrail.ai.provider import MockLLMProvider, OpenAICompatibleProvider
from guardrail.ai.reviewer import AIReviewer
from guardrail.evaluation.dataset import load_dataset
from guardrail.evaluation.runner import run_evaluation
from guardrail.policies.policy import evaluate_policy
from guardrail.reporting.formatter import format_analysis, format_evaluation
from guardrail.rules.config import load_config
from guardrail.rules.engine import analyze_diff


def _build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="guardrail",
        description="AI-First PR Diff Guardrail & Evaluation Runner",
    )
    # Backward-compatible top-level flags: `python -m guardrail --diff sample.diff`
    parser.add_argument("--diff", help="Path to unified diff file")
    parser.add_argument("--format", choices=["text", "json", "markdown"], default="text")
    parser.add_argument("--config", help="Path to .guardrail.json config file")
    parser.add_argument("--ai", action="store_true", help="Enable AI-assisted review")
    parser.add_argument("--ai-mock", action="store_true", help="Use mock AI provider")
    parser.add_argument("--enforce-policy", action="store_true", help="Exit non-zero if policy fails")

    subparsers = parser.add_subparsers(dest="command")

    analyze_p = subparsers.add_parser("analyze", help="Analyze a unified diff")
    analyze_p.add_argument("--diff", required=True, help="Path to unified diff file")
    analyze_p.add_argument("--format", choices=["text", "json", "markdown"], default="text")
    analyze_p.add_argument("--config", help="Path to .guardrail.json config file")
    analyze_p.add_argument("--ai", action="store_true", help="Enable AI-assisted review")
    analyze_p.add_argument("--ai-mock", action="store_true", help="Use mock AI provider")
    analyze_p.add_argument("--enforce-policy", action="store_true", help="Exit non-zero if policy fails")

    eval_p = subparsers.add_parser("eval", help="Run evaluation suite against a dataset")
    eval_p.add_argument("--dataset", default="evals/datasets/v1.json", help="Path to dataset JSON")
    eval_p.add_argument("--format", choices=["text", "json"], default="text")
    eval_p.add_argument("--config", help="Path to .guardrail.json config file")

    serve_p = subparsers.add_parser("serve", help="Start the web dashboard & REST API server")
    serve_p.add_argument("--host", default="127.0.0.1", help="Bind host")
    serve_p.add_argument("--port", type=int, default=8000, help="Bind port")

    return parser


def main(argv: Optional[List[str]] = None) -> int:
    parser = _build_parser()
    args = parser.parse_args(argv)

    if args.command == "serve":
        import uvicorn

        uvicorn.run("guardrail.api.app:app", host=args.host, port=args.port, reload=False)
        return 0

    if args.command == "eval":
        config = load_config(args.config)
        dataset = load_dataset(args.dataset)
        report = run_evaluation(dataset, config=config)
        print(format_evaluation(report, fmt=args.format))
        return 0

    diff_path = getattr(args, "diff", None)
    if not diff_path:
        parser.print_help()
        return 2

    diff_text = Path(diff_path).read_text(encoding="utf-8")
    config = load_config(args.config)
    result = analyze_diff(diff_text, config=config)

    if args.ai or args.ai_mock:
        provider = MockLLMProvider() if args.ai_mock else OpenAICompatibleProvider()
        summary, ai_findings = AIReviewer(provider).review(diff_text)
        result.summary = summary
        result.findings.extend(ai_findings)

    decision = evaluate_policy(result, config.policy)
    print(format_analysis(result, fmt=args.format, decision=decision))

    if args.enforce_policy:
        return decision.exit_code
    return 0
