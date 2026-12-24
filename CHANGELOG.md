# Changelog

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
