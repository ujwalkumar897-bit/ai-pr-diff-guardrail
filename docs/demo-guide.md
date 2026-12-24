# Interactive Demo Mode Guide

1. Start the server (`python -m guardrail serve --host 127.0.0.1 --port 8000`) and open `http://127.0.0.1:8000`.
2. Click **Launch Interactive Demo** on the Overview page (or **Demo Mode** in the top bar).
3. Switch to **Pull Requests** and click any of the 8 bundled sample PRs (`pr_001_sql_injection` through `pr_008_unsafe_deserialization`) to inspect unified/split code diffs, inline findings, CWE/OWASP tags, policy gates, and remediation guidance.
4. Demo Mode runs against actual bundled diffs in `samples/` with `persist=False`, keeping your real customer SQLite database completely isolated.
