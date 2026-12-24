# Changelog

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
