# AI-First PR Diff Guardrail (`v1.0.1`)

**An Enterprise-Grade Applied AI Developer Security, Code Review & Evaluation Platform**

AI-First PR Diff Guardrail combines **deterministic CWE/OWASP security rules**, **context-aware fixture classification**, **schema-validated AI code review**, **evidence-grounding validation**, **configurable CI policy gates**, **reproducible AI evaluation benchmarks**, and a **React + TypeScript + FastAPI SaaS dashboard** with an **Interactive Demo Mode** and **6 realistic sample projects**.

---

## Architecture

```mermaid
flowchart LR
    PR[PR Diff / GitHub Webhook / Demo Sample] --> Service[Unified ReviewService]
    Service --> Parser[Unified Diff Parser]
    Parser --> Rules[Deterministic Rule Engine + Context Classifier]
    Parser --> AI[AIReviewer - OpenAI Compatible]
    AI --> Validator[FindingValidator: File, Line, Evidence, Dedup]
    Rules --> Policy[PolicyEngine: PASS / WARN / BLOCK / ERROR]
    Validator --> Policy
    Policy --> DB[(SQLite Migrations v1-v6)]
    Policy --> UI[React + TypeScript + Tailwind + Recharts UI]
```

## Key Features
- **Unified 10-Step Review Pipeline**: Single `ReviewService` powering FastAPI, CLI, GitHub PR reviews, and Demo Mode.
- **Deterministic + Context-Aware Security Engine**: Detects hardcoded secrets (`CWE-798`), SQLi (`CWE-89`), command injection (`CWE-78`), path traversal (`CWE-22`), unsafe deserialization (`CWE-502`), disabled TLS (`CWE-295`), insecure crypto (`CWE-327`), auth bypass (`CWE-287`), info exposure (`CWE-200`), and missing security tests (`CWE-693`), separating `production_code` from `test_fixture` and `eval_dataset`.
- **Evidence-Grounded AI Review**: Pydantic-validated LLM outputs verified against real diff lines and verbatim evidence, with prompt-injection isolation, bounded retries, token/cost tracking, and fail-closed `ERROR` handling.
- **Interactive SaaS Dashboard**: Built with React 18, TypeScript, Vite, Tailwind CSS, Recharts, Lucide Icons, and TanStack Query — 12 sidebar views, Dark/Light themes, Unified/Split diff viewer, Findings triage, Evaluation Center, Benchmark Lab, Policy Live Preview, Audit Logs, and Interactive Demo Mode.
- **6 Realistic Sample Projects & 8 Sample PRs**: Immediate hands-on demonstration under `samples/` with verified expected outputs.

## Technology Stack
- **Backend**: Python 3.10+, FastAPI, Pydantic v2, SQLite (schema migrations v1–v6, tenant-isolated), Uvicorn
- **Frontend**: React 18, TypeScript, Vite, Tailwind CSS, Recharts, TanStack Query, Lucide Icons
- **DevOps**: Multi-stage Docker, Docker Compose, GitHub Actions (Ruff, Mypy, Pytest, Vite build, Evals, Docker build)

## Local Setup & Quick Start

```bash
# 1. Install Python dependencies
pip install -r requirements.txt

# 2. Build the React + TypeScript frontend
cd frontend
npm install
npm run build
cd ..

# 3. Start the full-stack application (open http://127.0.0.1:8000)
python -m guardrail serve --host 127.0.0.1 --port 8000
```

Click **Launch Interactive Demo** in the dashboard to test all 8 sample PRs immediately without configuring external API keys or GitHub tokens.

## CLI Usage

```bash
python -m guardrail analyze --diff samples/diffs/sql_injection.diff --format markdown --enforce-policy
python -m guardrail eval --dataset evals/datasets/v1.json
python -m guardrail eval --dataset samples/datasets/security_regression.json
python -m guardrail rules list
python -m guardrail doctor
```

## Measured Benchmark Results

Evaluated deterministically via `python -m guardrail eval` against our curated synthetic & regression datasets (3–8 cases per suite; does not imply 100% recall on unseen real-world repositories):

| Dataset | Cases | Precision | Recall | F1 | FPR |
|---|---|---|---|---|---|
| `evals/datasets/v1.json` | 8 | 100.00% | 100.00% | 100.00% | 0.00% |
| `evals/datasets/v2_regression.json` | 4 | 100.00% | 100.00% | 100.00% | 0.00% |
| `samples/datasets/security_regression.json` | 3 | 100.00% | 100.00% | 100.00% | 0.00% |
| `samples/datasets/secure_code_examples.json` | 2 | 100.00% | 100.00% | 100.00% | 0.00% |
| `samples/datasets/mixed_vulnerability_cases.json` | 3 | 100.00% | 100.00% | 100.00% | 0.00% |

## Known Limitations & Roadmap

- **Limitations**: Deterministic rules rely on regex/context heuristics and complement—rather than replace—full AST-based SAST and dependency SCA scanners. Default local persistence uses SQLite (PostgreSQL multi-node adapter planned).
- **Roadmap**: PostgreSQL backend driver, AST/tree-sitter rule analyzers, and multi-LLM benchmark leaderboard.

## Documentation
- [docs/architecture.md](docs/architecture.md)
- [docs/api-reference.md](docs/api-reference.md)
- [docs/security-model.md](docs/security-model.md)
- [docs/ai-evaluation.md](docs/ai-evaluation.md)
- [docs/demo-guide.md](docs/demo-guide.md)
- [docs/deployment.md](docs/deployment.md)
- [docs/troubleshooting.md](docs/troubleshooting.md)
- [docs/contributing.md](docs/contributing.md)

## Testing

```bash
ruff check guardrail tests
mypy guardrail
python -m pytest -v
cd frontend && npm run typecheck && npm run build
```

## License
MIT License — see [LICENSE](LICENSE).
