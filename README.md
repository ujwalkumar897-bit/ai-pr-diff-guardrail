# AI-First PR Diff Guardrail & Evaluation Runner

An intelligent, production-oriented **Pull Request Security, Quality, and Evaluation Platform** built with Python, FastAPI, Pydantic, and SQLite.

## Problem Statement

Modern engineering teams rely on AI coding assistants that accelerate delivery but can introduce hardcoded secrets, injection flaws, disabled TLS checks, missing tests, and subtle regressions. Traditional CI pipelines verify whether tests pass—not whether a pull request introduces security risks or whether an AI reviewer is accurate.

## Architecture

```mermaid
flowchart LR
    PR[Unified Git Diff / GitHub PR] --> Parser[Diff Parser]
    Parser --> Rules[Deterministic Rule Engine]
    Parser --> AI[AI Reviewer - OpenAI Compatible]
    AI --> Validator[Finding Validation Layer]
    Rules --> Aggregator[Finding Aggregator]
    Validator --> Aggregator
    Aggregator --> Policy[Policy Gate: PASS / WARN / BLOCK / ERROR]
    Aggregator --> DB[(SQLite / PostgreSQL-ready)]
    Eval[Versioned Eval Runner] --> Rules
```

## Key Features

- **Deterministic Security & Quality Engine**: Detects secrets (`CWE-798`), SQL injection (`CWE-89`), command injection (`CWE-78`), path traversal (`CWE-22`), unsafe deserialization (`CWE-502`), disabled TLS (`CWE-295`), insecure crypto (`CWE-327`), auth bypass (`CWE-287`), info exposure (`CWE-200`), and missing security tests (`CWE-693`), with rule suppressions and custom rules.
- **Provider-Independent AI Reviewer**: OpenAI-compatible HTTP client with retries, timeouts, rate limiting, token/cost tracking, strict Pydantic schema validation, and `<UNTRUSTED_DIFF>` prompt-injection isolation.
- **Finding Validation Engine**: Verifies that AI findings reference real files, changed lines, and verbatim evidence in the diff, deduplicates findings, and records rejection reasons.
- **Enterprise Policy Gate**: Evaluates `PASS`, `WARN`, `BLOCK`, and fail-closed `ERROR` decisions with time-bound exemptions and configurable severity thresholds.
- **Evaluation Runner**: Computes Precision, Recall, F1, False-Positive Rate, False-Negative Rate, Severity Accuracy, Evidence Accuracy, Localization Accuracy, and per-rule/category metrics against versioned datasets (`evals/datasets/v1.json`).
- **GitHub PR Integration**: Fetches PR metadata/diffs and posts idempotent, file-grouped Markdown review comments.
- **Enterprise FastAPI & Web Dashboard**: Versioned `/api/v1/*` endpoints, optional API key RBAC, rate limiting, SQLite migrations, structured JSON logging, and a multi-view developer-security dashboard.

## Quick Start

```bash
pip install -r requirements.txt
python -m guardrail serve --host 127.0.0.1 --port 8000
```

Open `http://127.0.0.1:8000` in your browser.

## CLI Examples

```bash
# Deterministic diff analysis
python -m guardrail analyze --diff sample.diff --format markdown --enforce-policy

# Analyze with AI review (requires GUARDRAIL_LLM_API_KEY or OPENAI_API_KEY)
python -m guardrail analyze --diff sample.diff --use-ai --enforce-policy

# Run evaluation benchmark
python -m guardrail eval --dataset evals/datasets/v1.json

# Review a GitHub PR (dry-run by default; add --publish to post comment)
python -m guardrail github review --repo owner/repository --pr 123

# List rules, check history, or run diagnostics
python -m guardrail rules list
python -m guardrail history
python -m guardrail doctor
```

## Environment Variables

See [`.env.example`](.env.example) for all supported variables (`GUARDRAIL_LLM_API_KEY`, `GUARDRAIL_LLM_MODEL`, `GITHUB_TOKEN`, `GUARDRAIL_API_KEY`, `GUARDRAIL_CORS_ORIGINS`).

## Testing

```bash
python -m pytest -v
```

## Documentation

- [ARCHITECTURE.md](ARCHITECTURE.md) — System layers and design decisions
- [API.md](API.md) — Versioned REST API & RBAC reference
- [SECURITY.md](SECURITY.md) — Threat model & security controls
- [TROUBLESHOOTING.md](TROUBLESHOOTING.md) — Setup, auth, and migration troubleshooting
- [CHANGELOG.md](CHANGELOG.md) — Release history

## Limitations

- Deterministic rules use regex heuristics and are not a replacement for full AST-based SAST or dependency SCA scanners.
- Local persistence uses SQLite by default; production multi-instance deployments should use a managed PostgreSQL backend.
- Docker, `ruff`, and `mypy` are configured for CI/CD and require those tools to be installed locally if run outside GitHub Actions.

## License

MIT License — see [LICENSE](LICENSE).
