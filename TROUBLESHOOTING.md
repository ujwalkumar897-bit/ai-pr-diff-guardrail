# Troubleshooting Guide

## Common Issues

1. **`401 Authentication required` in production mode**
   - Set `GUARDRAIL_API_KEY=<your-secret-key>` (or `GUARDRAIL_API_KEYS=key1:admin,key2:reviewer`), or set `GUARDRAIL_ENV=development` for local development.
   - In the Web Dashboard, click **🔑 Auth** in the top bar and paste your API key.

2. **`ModuleNotFoundError: No module named 'pydantic'` or `'fastapi'`**
   - Install dependencies with `pip install -r requirements.txt`.

3. **AI Review returns `ai_status: "failed"` and `policy.status: "ERROR"`**
   - Under fail-closed policy (`fail_on_ai_error: true`), missing/invalid LLM keys (`GUARDRAIL_LLM_API_KEY` / `OPENAI_API_KEY`) return `ERROR` rather than silently passing. Use `--ai-mock` for offline testing or omit `--use-ai` for deterministic analysis.

4. **GitHub PR review returns `403` / `502`**
   - Ensure `GITHUB_TOKEN` is set with `contents:read` and `pull-requests:write` (if publishing comments).

5. **SQLite schema upgrades**
   - Migrations (`v1` -> `v4`) run automatically on startup via `Database.init_db()`. Back up `guardrail.db` before upgrading production instances.
