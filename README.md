# AI-First PR Diff Guardrail (`v1.0.1`)

**Enterprise-Grade Applied AI Pull Request Security, Code Review & Evaluation Platform**

AI-First PR Diff Guardrail is a full-stack developer security and AI engineering platform built to analyze unified Git diffs before merge. It combines **14 deterministic CWE/OWASP rules**, **context-aware test & dataset classification**, **schema-validated AI code review**, **evidence-grounding validation**, **fail-closed CI policy gates**, **reproducible evaluation benchmarks**, and a **React + TypeScript + FastAPI SaaS dashboard** featuring an **Interactive Demo Mode** with **6 realistic sample projects**.

---

## Why This Project Exists

Modern engineering teams ship AI-generated and human-authored code rapidly, creating recurring review bottlenecks:

- AI coding assistants can introduce subtle injection flaws, unsafe deserialization, hardcoded secrets, or disabled TLS checks.
- Large pull requests compress human review time and skip security test verification.
- Raw LLM reviewers frequently hallucinate file paths, line numbers, or unsupported vulnerability claims.
- Teams lack reproducible benchmark harnesses to measure reviewer precision, recall, and regression rate before shipping prompt or rule updates.

**AI-First PR Diff Guardrail** puts a deterministic, evidence-verified, policy-enforced quality gate between code generation, pull-request review, and merge.

---

## System Architecture

A single unified 10-step **`ReviewService`** orchestration pipeline (`guardrail/review/service.py`) powers the REST API, CLI, GitHub PR automation, and Demo Mode:

```mermaid
flowchart LR
    Input["PR Diff / GitHub PR / Webhook / Demo Sample"] --> Service["Unified ReviewService (10-Step Pipeline)"]
    Service --> Parser["Unified Diff Parser (Added, Removed, Renamed, Binary)"]
    Parser --> Rules["Deterministic Rule Engine (14 Rules + Context Classifier)"]
    Parser --> AI["AIReviewer (OpenAI-Compatible + Prompt-Injection Guard)"]
    AI --> Validator["FindingValidator (Schema, File/Line Grounding, Evidence, Dedup)"]
    Rules --> Policy["PolicyEngine (PASS / WARN / BLOCK / ERROR)"]
    Validator --> Policy
    Policy --> DB[("SQLite Schema v1-v6 (Tenant-Isolated)")]
    Policy --> UI["React 18 + TypeScript + Tailwind + Recharts SaaS Dashboard"]
```

### Unified Pipeline Stages
1. **Diff Ingestion & Parsing**: Extracts changed files, hunk line numbers, renames, deletions, and binary markers without executing untrusted repository code.
2. **Deterministic Analysis**: Runs CWE/OWASP-mapped pattern rules plus context classification (`production_code`, `test_fixture`, `eval_dataset`, `documentation`).
3. **Optional AI Review**: Sends bounded diffs wrapped in `<UNTRUSTED_DIFF>` isolation boundaries to any OpenAI-compatible chat completions API with retry/timeout controls.
4. **Schema Validation**: Enforces strict Pydantic schemas and bounded JSON fence recovery on raw LLM outputs.
5. **Evidence & Location Grounding (`FindingValidator`)**: Rejects hallucinated file paths, path-traversal attempts, un-added line numbers, invalid CWE IDs, low-confidence noise, and ungrounded quotes—preserving rejected findings for auditability.
6. **Deduplication**: Merges deterministic and AI findings without duplicating `(rule, file, line)` reports.
7. **Risk Scoring**: Computes aggregate PR risk (`low` | `medium` | `high` | `critical`).
8. **Policy Enforcement**: Evaluates `PASS`, `WARN`, `BLOCK`, or `ERROR` (fail-closed `exit_code=2` on AI errors when configured) with per-repo, per-branch, CWE, OWASP, and time-bound non-critical exemptions.
9. **Audit Persistence**: Stores tenant-scoped scan history, findings triage state, repositories, and compliance audit logs in SQLite (`schema_version = 6`).
10. **Structured Reporting**: Outputs terminal text, machine-readable JSON, or Markdown PR review summaries with inline comment publishing support.

---

## Core Capabilities

### 1. Deterministic Security Rule Engine (`14` Built-in Rules)
Configured via `GuardrailConfig` (supports severity overrides, custom regex rules, file exclusions, and time-bound justified suppressions):

| Rule ID | Severity | CWE | OWASP Top 10 (2021) | Target Risk |
|---|---|---|---|---|
| `command-injection-risk` | Critical | `CWE-78` | `A03:2021-Injection` | OS command injection via formatted `subprocess`/`os.system`/`os.popen` |
| `possible-secret` | High | `CWE-798` | `A07:2021-Identification and Authentication Failures` | Hardcoded keys, tokens, passwords, AWS/GitHub/private key signatures |
| `tls-verification-disabled` | High | `CWE-295` | `A02:2021-Cryptographic Failures` | `verify=False`, `NODE_TLS_REJECT_UNAUTHORIZED=0`, `InsecureSkipVerify` |
| `sql-injection-risk` | High | `CWE-89` | `A03:2021-Injection` | Dynamic SQL formatting inside `execute`/`query`/`raw` calls |
| `dangerous-exec` | High | `CWE-94` | `A03:2021-Injection` | `eval()`, `exec()`, `shell=True`, `os.system()` |
| `path-traversal-risk` | High | `CWE-22` | `A01:2021-Broken Access Control` | Unvalidated `../` or request-controlled paths in file operations |
| `unsafe-deserialization` | High | `CWE-502` | `A08:2021-Software and Data Integrity Failures` | Python `pickle.loads`, unsafe `yaml.load`, `marshal.loads` |
| `xss-risk` | High | `CWE-79` | `A03:2021-Injection` | `innerHTML`, `document.write`, `dangerouslySetInnerHTML`, `render_template_string` |
| `weak-auth-check` | High | `CWE-287` | `A07:2021-Identification and Authentication Failures` | Auth bypass flags (`allow_all=True`, `auth_required=False`, `skip_auth=True`) |
| `insecure-crypto` | Medium | `CWE-327` | `A02:2021-Cryptographic Failures` | `MD5`/`SHA1`/`DES`/`ARC4`, weak PRNG tokens, disabled JWT signature checks |
| `sensitive-info-exposure` | Medium | `CWE-200` | `A01:2021-Broken Access Control` | `DEBUG=True`, logging passwords/tokens/secrets |
| `insecure-dependency-or-config` | Medium | `CWE-732` | `A05:2021-Security Misconfiguration` | `privileged: true`, `--allow-root`, `0.0.0.0/0`, `chmod 777` |
| `security-change-without-test-hint` | Medium | `CWE-693` | `A04:2021-Insecure Design` | Security/auth/RBAC modifications without test file updates in diff |
| `unfinished-change` | Low | — | — | `TODO`, `FIXME`, `XXX`, `HACK` markers introduced in diff |

> **Context-Aware Fixture Handling**: Genuine credential prefixes (`AKIA...`, `ghp_...`, private keys) and production code remain strict `BLOCK` findings, while synthetic test payloads in `tests/`, validated evaluation datasets (`evals/datasets/`, `samples/datasets/`), and docs are tagged with `detection_context` (`test_fixture` / `eval_dataset` / `documentation`) so advisory fixtures do not break CI pipelines.

---

### 2. Enterprise SaaS Dashboard (`12` Interactive Views)
Built with **React 18, TypeScript, Vite, Tailwind CSS, Recharts, TanStack Query, and Lucide Icons**:

- **Overview**: KPI cards (repositories, PRs reviewed, active/critical/high findings, blocked PRs, AI success rate, average latency, estimated AI cost), severity & policy charts, repo risk ranking, date-range filtering, and one-click **Launch Interactive Demo**.
- **Repositories**: Search & connect repositories with tenant-scoped risk tracking (or inspect all 6 bundled demo repositories).
- **Pull Requests**: Interactive diff editor with **Unified & Split Diff Viewer**, inline annotations, CWE/OWASP tags, severity/source/validation/CWE/file filters, Markdown clipboard export, and JSON download.
- **AI Code Reviews**: Model, prompt version, latency, token usage, cost, truncation status, and deterministic vs. AI breakdown.
- **Security Findings Explorer**: Filterable vulnerability workspace with persisted triage (`open`, `acknowledged`, `resolved`, `false_positive`), inspection modal, and read-only Demo Mode support.
- **Evaluation Center**: Execute reproducible deterministic or AI benchmarks against bundled datasets with case-level pass/fail and per-category breakdown.
- **Benchmark Lab**: Historical Recharts comparisons of Precision, Recall, and F1 across dataset runs.
- **Policy Management**: Live editor for risk thresholds, max findings per severity, blocked CWEs, min confidence, fail-closed AI toggle, and **Live Policy Impact Preview**.
- **Audit Logs**: Filterable compliance trail across scans, triage decisions, policy updates, API keys, and GitHub webhooks.
- **Integrations**: GitHub PR listing, dry-run/publish PR reviews, Actions snippets, and HMAC webhook docs.
- **Documentation & Settings**: Built-in CLI reference, provider runtime status, API key RBAC lifecycle (`admin` / `reviewer` / `viewer`), and live deterministic rule catalog.

---

### 3. Bundled Sample Projects & Interactive Demo Mode (`samples/`)
Explore the platform immediately without configuring GitHub tokens or external LLM API keys:

- **6 Sample Repositories** (`samples/repositories/`):
  - `secure-python-api` · `vulnerable-python-api` · `nodejs-ecommerce-api`
  - `secure-auth-service` · `vulnerable-auth-service` · `payment-processing-service`
- **8 Realistic Sample PRs** (`samples/pull_requests/`):
  - `pr_001_sql_injection` · `pr_002_hardcoded_secrets` · `pr_003_command_injection` · `pr_004_weak_authentication`
  - `pr_005_insecure_crypto` · `pr_006_secure_refactoring` · `pr_007_path_traversal` · `pr_008_unsafe_deserialization`
- **Complete Tenant & Demo Isolation**: `/api/v1/demo/*` executes live reviews against `samples/` with `persist=False`, never touching customer SQLite tables.

---

## Project Structure

```text
ai-pr-diff-guardrail/
├── .github/workflows/
│   ├── ci.yml                  # Ruff, Mypy, Pytest, 3 Eval Benchmarks, Frontend build, Docker build
│   └── pr-review.yml           # Self-gating PR diff analysis & idempotent summary comment
├── guardrail/
│   ├── ai/                     # OpenAI-compatible & Mock providers, AIReviewer, prompt injection guards
│   ├── api/                    # FastAPI v1 REST API, RBAC auth, rate limiter, Demo & Webhook endpoints
│   ├── cli/                    # CLI (analyze, eval, github review, history, rules list, doctor, serve)
│   ├── db/                     # SQLite repository & versioned migrations (v1-v6, tenant-isolated)
│   ├── diff/                   # Unified diff parser (added/removed lines, renames, deletions, binary)
│   ├── evaluation/             # Dataset loader, metrics (Precision/Recall/F1/FPR/Localization), runner
│   ├── github/                 # Least-privilege GitHub REST API client & idempotent comment publisher
│   ├── observability/          # Structured JSON logger & in-memory metrics collector
│   ├── policies/               # PolicyConfig, overrides, exemptions & PASS/WARN/BLOCK/ERROR evaluator
│   ├── reporting/              # Text, JSON, and Markdown PR formatters
│   ├── review/                 # Unified 10-step ReviewService orchestrator
│   ├── rules/                  # 14 deterministic CWE/OWASP rules + context classifier + suppressions
│   ├── validation/             # FindingValidator (path normalization, line/evidence grounding, dedup)
│   ├── web/                    # Fallback HTML UI if frontend/dist is not built
│   └── models.py               # Core dataclasses and enums
├── frontend/                   # React 18 + TypeScript + Vite + Tailwind + Recharts + TanStack Query UI
├── samples/                    # 6 sample repos, 8 PRs, 6 standalone diffs, 3 eval datasets, expected outputs
├── evals/datasets/             # v1.json & v2_regression.json ground-truth evaluation datasets
├── tests/                      # 56 unit, API, DB migration, tenant isolation, security & demo tests
├── docs/                       # Architecture, API, Security Model, AI Eval, Demo, Deployment, Troubleshooting
├── Dockerfile                  # Multi-stage Node 20 frontend build + non-root Python 3.11 runtime
├── docker-compose.yml          # Container config with persistent /app/data SQLite volume
├── pyproject.toml              # Package metadata, console script entrypoint, Ruff, Mypy, Pytest config
├── requirements.txt            # Core Python runtime dependencies
└── .env.example                # Environment variable template
```

---

## Quick Start

### Option 1: Local Development (Backend + React Frontend)

**Prerequisites:** Python 3.10+, Node.js 18+, npm, Git.

```bash
# 1. Clone the repository
git clone https://github.com/ujwalkumar897-bit/ai-pr-diff-guardrail.git
cd ai-pr-diff-guardrail

# 2. Install Python dependencies (and editable package for console CLI if desired)
python -m venv .venv
# Windows: .venv\Scripts\activate
# Linux/macOS: source .venv/bin/activate
pip install -r requirements.txt

# 3. Build the React + TypeScript frontend
cd frontend
npm ci
npm run build
cd ..

# 4. Start the full-stack server (API + built SaaS UI)
python -m guardrail serve --host 127.0.0.1 --port 8000
```

Open **http://127.0.0.1:8000** in your browser and click **Launch Interactive Demo** (top banner) to analyze the bundled PRs immediately, or explore OpenAPI interactive docs at **http://127.0.0.1:8000/api/docs**.

> During active frontend UI development, run `uvicorn guardrail.api.app:app --reload` on port `8000` and `cd frontend && npm run dev` on port `5173`.

---

### Option 2: Docker & Docker Compose

```bash
# Multi-stage production container (Node 20 frontend build + non-root Python 3.11 runtime)
docker build -t ai-pr-diff-guardrail:v1.0.1 .
docker run -p 8000:8000 --env-file .env.example ai-pr-diff-guardrail:v1.0.1

# Or using Docker Compose (persists DB at /app/data/guardrail.db)
docker compose up --build
```

For production deployments, switch `GUARDRAIL_ENV=production` and configure `GUARDRAIL_API_KEY` (or `GUARDRAIL_API_KEYS`), `GITHUB_WEBHOOK_SECRET`, and an explicit `GUARDRAIL_CORS_ORIGINS`.

---

## Configuration Reference

| Variable | Default | Description |
|---|---|---|
| `GUARDRAIL_ENV` | `development` | Set to `production` to enforce API key & webhook secret authentication |
| `GUARDRAIL_DB_PATH` | `guardrail.db` | SQLite database file path (Docker Compose sets `/app/data/guardrail.db`) |
| `GUARDRAIL_API_KEY` | *(unset)* | Single bootstrap admin API key (`default` tenant) |
| `GUARDRAIL_API_KEYS` | *(unset)* | Comma-separated `key:role[:tenant]` entries (`admin`, `reviewer`, `viewer`) |
| `GUARDRAIL_CORS_ORIGINS` | `http://127.0.0.1:8000,...` | Allowed browser origins for CORS |
| `GUARDRAIL_LLM_API_KEY` / `OPENAI_API_KEY` | *(unset)* | API key for OpenAI-compatible LLM review |
| `GUARDRAIL_LLM_BASE_URL` | `https://api.openai.com/v1` | OpenAI-compatible chat completions base URL (`http`/`https`) |
| `GUARDRAIL_LLM_MODEL` | `gpt-4o-mini` | Model identifier used by `AIReviewer` |
| `GUARDRAIL_LLM_TIMEOUT` | `30` | Request timeout in seconds |
| `GUARDRAIL_LLM_MAX_RETRIES` | `2` | Bounded retry attempts for transient HTTP/network failures |
| `GUARDRAIL_LLM_RPM` | `60` | Thread-safe client-side rate limit (requests/min) |
| `GITHUB_TOKEN` | *(unset)* | GitHub token for private repos and publishing PR comments |
| `GITHUB_WEBHOOK_SECRET` | *(unset)* | Secret used to verify `X-Hub-Signature-256` HMAC-SHA256 webhooks |
| `GUARDRAIL_LOG_FORMAT` | `json` | Structured logging output (`json` or plain) |
| `GUARDRAIL_LOG_LEVEL` | `INFO` | Logging verbosity (`INFO`, `WARNING`, `DEBUG`, etc.) |

---

## CLI Usage

```bash
# Analyze a diff file with policy gate enforcement
python -m guardrail analyze --diff samples/diffs/sql_injection.diff --format markdown --enforce-policy
python -m guardrail analyze --diff samples/diffs/secure_refactoring.diff --format json --enforce-policy

# Analyze with offline mock AI or configured OpenAI-compatible provider
python -m guardrail analyze --diff sample.diff --ai-mock --enforce-policy
python -m guardrail analyze --diff sample.diff --use-ai --enforce-policy

# Run reproducible evaluation datasets
python -m guardrail eval --dataset evals/datasets/v1.json
python -m guardrail eval --dataset evals/datasets/v2_regression.json
python -m guardrail eval --dataset samples/datasets/security_regression.json --format json

# Review a GitHub PR (dry-run by default; add --publish / --publish-inline to comment)
python -m guardrail github review --repo owner/repository --pr 42

# Inspect history, rule catalog, and environment readiness
python -m guardrail history --limit 15
python -m guardrail rules list
python -m guardrail doctor
```

**CLI Exit Codes (`--enforce-policy`):** `0` = `PASS`/`WARN`, `1` = `BLOCK` (policy threshold violated), `2` = `ERROR` (fail-closed infrastructure/AI failure) or invalid invocation.

---

## REST API Overview (`/api/v1`)

Interactive OpenAPI documentation is available at `/api/docs`.

- **Health & Readiness**: `GET /api/v1/health`, `GET /api/v1/ready`
- **Auth & RBAC Keys**: `GET /api/v1/auth/me`, `GET/POST /api/v1/auth/keys`, `DELETE /api/v1/auth/keys/{key_id}`
- **Dashboard & Observability**: `GET /api/v1/dashboard/stats?days=7`, `GET /api/v1/metrics`, `GET /api/v1/rules`, `GET /api/v1/providers/status`
- **Repositories**: `GET/POST /api/v1/repositories`
- **PR Analysis & Findings**: `POST /api/v1/analyze`, `GET /api/v1/analyses`, `GET /api/v1/analyses/{id}`, `GET /api/v1/findings`, `PATCH /api/v1/findings/{id}`
- **Policies & Audit**: `GET/PUT /api/v1/policies`, `POST /api/v1/policies/preview`, `GET /api/v1/audit-logs`
- **Evaluation Runner**: `GET /api/v1/evaluations/datasets`, `POST /api/v1/evaluate?mode=deterministic|ai`, `GET /api/v1/evaluations`
- **GitHub & Webhooks**: `GET /api/v1/github/pulls`, `POST /api/v1/github/review`, `POST /api/v1/github/webhook`
- **Interactive Demo (Isolated)**: `GET /api/v1/demo/workspace`, `GET /api/v1/demo/stats`, `POST /api/v1/demo/analyze`

---

## Measured Evaluation Benchmarks

Executed deterministically via `python -m guardrail eval` on `v1.0.1` against the 5 bundled ground-truth & regression datasets:

| Dataset | Cases | Precision | Recall | F1 | FPR | Localization Acc |
|---|---:|---:|---:|---:|---:|---:|
| [`evals/datasets/v1.json`](evals/datasets/v1.json) | 8 | 100.00% | 100.00% | 100.00% | 0.00% | 100.00% |
| [`evals/datasets/v2_regression.json`](evals/datasets/v2_regression.json) | 4 | 100.00% | 100.00% | 100.00% | 0.00% | 100.00% |
| [`samples/datasets/security_regression.json`](samples/datasets/security_regression.json) | 3 | 100.00% | 100.00% | 100.00% | 0.00% | 100.00% |
| [`samples/datasets/secure_code_examples.json`](samples/datasets/secure_code_examples.json) | 2 | 100.00% | 100.00% | 100.00% | 0.00% | 100.00% |
| [`samples/datasets/mixed_vulnerability_cases.json`](samples/datasets/mixed_vulnerability_cases.json) | 3 | 100.00% | 100.00% | 100.00% | 0.00% | 100.00% |

> **Methodology & Caveat**: `is_exact_case_pass` requires exact rule ID, severity, normalized file path, changed line localization, non-empty evidence, and zero duplicates. These `100%` scores reflect curated synthetic & regression test cases (`2–8` cases per suite) and do **not** guarantee `100%` detection on arbitrary real-world repositories.

---

## Security & Multi-Tenancy Controls

- **Fail-Closed Authentication (`GUARDRAIL_ENV=production`)**: Open access is disabled outside development/test mode. API keys are SHA-256 hashed at rest and compared in constant time via `hmac.compare_digest`.
- **Role-Based Access Control (RBAC)**: Enforces `viewer` (read-only), `reviewer` (analyze, triage, evaluate, GitHub review), and `admin` (policies, API keys) permissions.
- **Database-Level Tenant Isolation (`v6`)**: `analyses`, `repositories`, `findings` (`PRIMARY KEY (tenant_id, id)`), `policies`, `evaluations`, `audit_logs`, and `api_keys` are tenant-scoped; `X-Tenant-ID` format is validated and header spoofing across key-bound tenants returns HTTP `403`.
- **Untrusted Input & SSRF Controls**: Repository diffs are never executed and are wrapped in `<UNTRUSTED_DIFF>` tags; dataset/demo paths are confined cleanly to allowed base directories; GitHub/LLM base URLs enforce `http`/`https`; webhooks enforce HMAC-SHA256 verification and size bounds.
- **Fail-Closed Policy Decisions**: Provider errors, timeouts, or malformed LLM payloads set `ai_status="failed"` and policy `ERROR` (`exit_code=2`) when `fail_on_ai_error=True`, preventing silent approvals on errors.

---

## Testing & CI Verification

Run the full local quality & verification suite:

```bash
# Backend lint, static typing, and 56 unit/integration/security tests
python -m ruff check guardrail tests
python -m mypy guardrail
python -m pytest -v

# Frontend TypeScript check and Vite production bundle
cd frontend
npm run typecheck
npm run build
```

Verified on `v1.0.1`: Ruff passes, Mypy passes (`33` source files), `56` pytest tests pass, Vite build passes, all 5 evaluation datasets pass, and GitHub Actions CI (`ruff`, `mypy`, `pytest`, `evals`, `frontend` build, `docker build`, and `pr-review`) passes.

---

## Known Limitations & Roadmap

- **Limitations**:
  - Deterministic rules are single-line pattern/context heuristics and complement—rather than replace—full AST/dataflow SAST and dependency SCA tooling.
  - Default persistence uses local SQLite and an in-memory sliding-window rate limiter; multi-replica horizontal scaling requires externalizing persistence and rate state.
- **Planned Roadmap**:
  - PostgreSQL + Alembic production persistence backend and Redis distributed rate limiting.
  - AST / tree-sitter multi-line taint analyzers across Python, TypeScript, and Go.
  - Live multi-LLM evaluation comparison leaderboard.

---

## Additional Documentation

- [`docs/architecture.md`](docs/architecture.md) · [`docs/api-reference.md`](docs/api-reference.md) · [`docs/security-model.md`](docs/security-model.md)
- [`docs/ai-evaluation.md`](docs/ai-evaluation.md) · [`docs/demo-guide.md`](docs/demo-guide.md) · [`docs/deployment.md`](docs/deployment.md)
- [`docs/troubleshooting.md`](docs/troubleshooting.md) · [`docs/contributing.md`](docs/contributing.md) · [`CHANGELOG.md`](CHANGELOG.md)

---

## License & Author

Distributed under the **MIT License** — see [`LICENSE`](LICENSE).

Built by **Ujwal Kumar** ([@ujwalkumar897-bit](https://github.com/ujwalkumar897-bit)) — [AI-First PR Diff Guardrail & Evaluation Runner](https://github.com/ujwalkumar897-bit/ai-pr-diff-guardrail).
