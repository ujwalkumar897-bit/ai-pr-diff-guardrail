# API Reference (`v1.0.1`)

OpenAPI interactive docs are served at `/api/docs`.

- `GET /api/v1/health`, `GET /api/v1/ready`: Liveness and DB migration readiness checks (schema v6).
- `GET /api/v1/dashboard/stats?days=7`: Aggregated KPIs, severity/policy distributions, repo rankings, and recent reviews (tenant-isolated, optional day window).
- `POST /api/v1/analyze`: Analyze a diff through `ReviewService` and persist to SQLite.
- `GET /api/v1/demo/workspace`, `GET /api/v1/demo/stats`, `POST /api/v1/demo/analyze`: Isolated interactive Demo Mode powered by `samples/`.
- `GET /api/v1/findings`, `PATCH /api/v1/findings/{id}`: Search, filter, and triage security findings.
- `GET /api/v1/evaluations/datasets`, `POST /api/v1/evaluate`, `GET /api/v1/evaluations`: Run and compare benchmarks.
- `GET/PUT /api/v1/policies`, `POST /api/v1/policies/preview`: Enterprise policy configuration & live preview.
- `GET /api/v1/github/pulls`, `POST /api/v1/github/review`, `POST /api/v1/github/webhook`: GitHub PR review & HMAC-SHA256 webhook receiver.
- `GET/POST/DELETE /api/v1/auth/keys`: Admin API key lifecycle management (SHA-256 hashed, constant-time verified).
