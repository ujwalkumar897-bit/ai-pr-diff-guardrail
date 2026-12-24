# Changelog

## 1.0.1 — Production Readiness Audit & Security Hardening
- **Multi-Tenant Isolation & Migration v6 (`guardrail/db/database.py`)**: Migrated `repositories`, `findings` (composite `(tenant_id, id)` primary key), and `policies` to tenant-scoped unique constraints; fixed `github_review` -> `review_pull_request` to forward `tenant_id` consistently across analyses, findings, repositories, and audit logs.
- **Security Hardening (`guardrail/api/app.py`, `guardrail/ai/provider.py`, `guardrail/github/client.py`)**: Validated `X-Tenant-ID` format, enforced configured `GITHUB_WEBHOOK_SECRET` in non-dev mode, bounded rate-limiter memory and extended heavy rate limits to `/demo/analyze` and `/auth/keys`, validated HTTP(S) schemes on external GitHub/LLM base URLs, validated `mode` on `/api/v1/evaluate`, and handled malformed webhook JSON cleanly with HTTP 400.
- **Persistence Configuration (`docker-compose.yml`, `guardrail/cli/main.py`)**: Wired `GUARDRAIL_DB_PATH` across API startup, CLI `history`/`doctor`, and Docker Compose `/app/data` volume.
- **Frontend Audit (`frontend/src/`)**: Wired Demo Mode cleanly in `FindingsPage` (read-only sample findings) and `AIReviewsPage`, added loading/error states, CWE/file diff filters, responsive table scrolling, blob URL cleanup, `try/catch` around clipboard and API key revocation, and `/` search shortcut.
- **Documentation Accuracy**: Updated DB schema references (v1–v6), deterministic rule counts, benchmark caveats, and `v1.0.1` version metadata.

## 1.0.0 — Enterprise Release
- **React + TypeScript + Vite SaaS Frontend (`frontend/`)**: Complete enterprise UI built with React 18, TypeScript, Tailwind CSS, Recharts, TanStack Query, and Lucide Icons across 12 functional pages (Overview, Repositories, Pull Requests with Unified/Split Diff Viewer, AI Code Reviews, Security Findings Explorer, Evaluation Center, Benchmark Lab, Policy Management + Live Preview, Audit Logs, Integrations, Documentation, and Settings) with Dark/Light themes.
- **6 Realistic Sample Projects & Interactive Demo Mode (`samples/`)**: Added 6 sample repositories (Secure Python API, Vulnerable Python API, Node.js E-commerce API, Secure Auth Service, Vulnerable Auth Service, Payment Processing Service), 8 pull requests, 6 `.diff` files, 3 evaluation datasets, verified expected results, and isolated `/api/v1/demo/*` endpoints.
- **GitHub Webhook Receiver**: Added `POST /api/v1/github/webhook` with HMAC-SHA256 `X-Hub-Signature-256` signature verification.
- **Multi-Stage Docker & CI**: Updated `Dockerfile` to build `frontend/dist` and copy `samples/`, and updated `.github/workflows/ci.yml` to run TypeScript check, Vite build, and sample evaluation benchmarks.
- **Full Documentation Suite (`docs/`)**: Added architecture, API reference, security model, AI evaluation, demo guide, deployment, troubleshooting, and contributing docs.

## 0.4.1 — Context-Aware Security Fixtures & PR Validation
- Added `detection_context` (`production_code`, `test_fixture`, `eval_dataset`, `documentation`) to `Finding` and Markdown PR reports.
- Added controlled `EvalDataset` provenance validation (`_validate_eval_dataset_provenance`) so ground-truth vulnerable cases in `evals/datasets/*.json` are classified as `eval_dataset` advisory fixtures while non-eval JSON files and real credential prefixes (`AKIA...`, `ghp_...`, private keys) remain strict `high`/`BLOCK`.
- Added comment-line filtering for execution rules in `RuleEngine`.
- Updated `pr-review.yml` to run on PRs targeting `main` and `feat/**`, handle empty diffs safely, and preserve strict non-zero exit codes.
- Added regression tests in `tests/test_context_and_regressions.py`.

## 0.4.0 — Enterprise Product Release
- **Context-Aware Test Fixture Handling**: Differentiated synthetic test-fixture payloads inside `tests/` and `evals/` from production vulnerabilities without globally disabling `possible-secret` or `dangerous-exec`.
- **Database Migration v4**: Added `repositories`, `findings` (with triage status), and `api_keys` tables with indexed queries and live dashboard aggregations.
- **Enterprise API v0.4.0**: Added `/api/v1/dashboard/stats`, `/api/v1/repositories`, `/api/v1/findings` (search/filter/triage), `/api/v1/evaluations/datasets`, `/api/v1/policies/preview`, `/api/v1/audit-logs`, `/api/v1/github/pulls`, and `/api/v1/auth/keys` (DB-backed RBAC key lifecycle).
- **Evaluation Platform**: Added `evals/datasets/v2_regression.json`, `hallucination_rate`, `per_severity`, latency, token, and cost metrics.
- **Enterprise SaaS UI Redesign**: Complete Linear/Vercel/Sentry-inspired dark/light theme interface with collapsible sidebar, top search/auth/notifications, interactive diff viewer with inline findings, Finding Explorer, AI Reviews, Evaluation Center, Benchmarks, Policy Editor + Live Preview, Audit Logs, GitHub Integrations, and Settings.
- **Documentation**: Added `API.md` and `TROUBLESHOOTING.md`.

## 0.3.1 (Hardening & CI Fixes)
- Fixed all Ruff lint issues and Mypy type errors for Python 3.10+ compatibility.
- Introduced unified `ReviewService` (`guardrail/review/service.py`) shared across API, CLI, and GitHub PR integration.
- Hardened `FindingValidator` with path normalization, traversal rejection, CWE format checks, confidence thresholds, and required evidence checks.
- Upgraded `EvaluationRunner` with exact case-level pass criteria (rule, severity, file, line, evidence, duplicates) and separate `deterministic` vs `ai` evaluation modes.
- Upgraded `GitHubClient` with `ReviewService`, inline PR review comments, and rate-limit retries.
- Hardened `FastAPI` with non-dev auth enforcement, SHA-256 hashed API keys, constant-time comparison, resource-aware rate limiting, and dataset path traversal protection.
- Added AI truncation reporting, empty-response detection, bounded JSON recovery, and prompt versioning.

## 0.3.0
- Added `FindingValidator` layer verifying file existence, changed line numbers, verbatim evidence, and deduplication.
- Expanded deterministic rules with CWE/OWASP mappings, language awareness, and time-bound suppressions.
- Upgraded `OpenAICompatibleProvider` with retries, timeouts, rate limiting, and token/cost telemetry; added strict Pydantic validation in `AIReviewer`.
- Added `GitHubClient` for PR metadata/diff fetching and idempotent review comments.
- Upgraded `PolicyConfig` / `evaluate_policy` with `PASS`/`WARN`/`BLOCK`/`ERROR` states and time-bound exemptions.
- Added SQLite schema migrations, audit logs, and retention pruning.
- Upgraded FastAPI to `/api/v1/*` with RBAC, rate limiting, readiness checks, and observability metrics.
- Upgraded CLI with `github review`, `history`, `rules list`, and `doctor`.
- Upgraded Web Dashboard with Finding Explorer, Eval Benchmarks, Policy Gate, GitHub PRs, and System/Rules views.

## 0.2.0
- Added FastAPI backend, SQLite persistence, and SaaS Web Dashboard.

## 0.1.0
- Initial deterministic diff analyzer CLI, evaluation runner, and unit tests.
