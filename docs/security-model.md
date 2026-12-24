# Security Model & Threat Controls

1. **Untrusted Input Isolation**: Diffs and PR metadata are treated strictly as untrusted data wrapped in `<UNTRUSTED_DIFF>` boundaries; submitted repository code is never executed.
2. **Fail-Closed AI Policy**: Malformed/empty LLM responses or provider errors return `ai_status: "failed"` and `ERROR` (exit code 2) under `fail_on_ai_error: true`.
3. **Finding Validation**: `FindingValidator` rejects hallucinated files, out-of-range lines, missing evidence, invalid CWE formats, and low-confidence noise.
4. **Authentication & RBAC**: Non-development environments (`GUARDRAIL_ENV=production`) disable open access; API keys are SHA-256 hashed and compared via `hmac.compare_digest`.
5. **Webhook & Path Traversal Hardening**: `POST /api/v1/github/webhook` enforces HMAC-SHA256 `X-Hub-Signature-256` when `GITHUB_WEBHOOK_SECRET` is set; dataset & sample IDs are resolved and confined to their base directories.
