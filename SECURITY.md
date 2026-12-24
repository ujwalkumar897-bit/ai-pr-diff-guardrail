# Security Policy & Threat Model

## Security Controls

- **Untrusted Input Isolation**: Pull request diffs, comments, and commit metadata are treated as untrusted data and isolated inside `<UNTRUSTED_DIFF>` boundaries.
- **No Code Execution**: Diff analysis never executes submitted repository code.
- **Strict Output Validation**: All AI responses are parsed through Pydantic schemas (`AIReviewSchema`) and verified by `FindingValidator` against actual diff lines and files.
- **Fail-Closed Policy**: When `fail_on_ai_error` is enabled, LLM failures return `ERROR` (exit code 2) rather than a silent `PASS`.
- **Credential Hygiene**: API keys (`GUARDRAIL_LLM_API_KEY`, `GITHUB_TOKEN`, `GUARDRAIL_API_KEY`) are read from environment variables and never logged or returned in API responses.
- **API Hardening**: Supports API key RBAC (`admin`, `reviewer`, `viewer`), sliding-window rate limiting, 500 KB diff payload limits, and restricted CORS origins.

## Reporting a Vulnerability

Please report security issues privately to the repository maintainer via GitHub Security Advisories rather than opening a public issue.
