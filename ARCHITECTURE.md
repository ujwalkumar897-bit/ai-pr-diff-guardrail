# Architecture

## Layer Separation

| Layer | Package | Responsibility |
|---|---|---|
| Core Domain | `guardrail/models.py` | `FileDiff`, `Finding`, `AnalysisResult`, `ValidationStatus`, `Severity` |
| Review Orchestration | `guardrail/review/` | Shared 10-step `ReviewService` pipeline used by API, CLI, and GitHub |
| Diff Processing | `guardrail/diff/` | Unified Git diff parsing with accurate line numbers |
| Deterministic Rules | `guardrail/rules/` | CWE/OWASP-mapped heuristic rules, language filters, suppressions |
| AI Review | `guardrail/ai/` | Provider abstraction, retries, rate limiting, Pydantic schema validation |
| Finding Validation | `guardrail/validation/` | Evidence verification, file/line grounding, deduplication |
| Policy Enforcement | `guardrail/policies/` | `PASS` / `WARN` / `BLOCK` / `ERROR` decisions & exemptions |
| Evaluation | `guardrail/evaluation/` | Versioned datasets, localization/severity/F1 metrics |
| GitHub Integration | `guardrail/github/` | PR diff fetching and idempotent comment publishing |
| Persistence | `guardrail/db/` | SQLite repository with versioned schema migrations & audit logs |
| Observability | `guardrail/observability/` | Structured JSON logging and in-process telemetry counters |
| API & Dashboard | `guardrail/api/`, `guardrail/web/` | Versioned FastAPI REST API, RBAC, rate limiting, SaaS UI |
| CLI | `guardrail/cli/` | `analyze`, `eval`, `github review`, `history`, `rules list`, `doctor`, `serve` |

## Key Design Decisions

1. **Deterministic First**: Known security anti-patterns are detected without an LLM so the system works offline with zero API cost.
2. **Untrusted Diffs & Fail-Closed AI**: Diffs are wrapped in `<UNTRUSTED_DIFF>` tags; AI outputs are validated via Pydantic and `FindingValidator`; AI failures produce `ERROR` under `fail_on_ai_error=True` rather than silently passing.
3. **Zero-Dependency Core**: Core diff parsing, rules, GitHub REST calls, and OpenAI-compatible HTTP calls use Python stdlib (`urllib`, `sqlite3`, `re`) to minimize supply-chain surface.
