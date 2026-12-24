# REST API Reference (`v0.4.0`)

Interactive OpenAPI docs are available at `/api/docs` when running `python -m guardrail serve`.

## Authentication

- **Development mode** (`GUARDRAIL_ENV=development`): open access unless `GUARDRAIL_API_KEY`, `GUARDRAIL_API_KEYS`, or DB API keys are configured.
- **Production mode** (`GUARDRAIL_ENV=production`): requires `X-API-Key: <key>` or `Authorization: Bearer <key>`. Keys are hashed with SHA-256 and verified using constant-time `hmac.compare_digest`.
- **Roles**: `viewer` (read-only), `reviewer` (analyze, evaluate, triage, PR review), `admin` (manage policies and API keys).

## Endpoints

| Method | Path | Role | Purpose |
|---|---|---|---|
| `GET` | `/api/v1/health` | Public | Liveness check (`status`, `version`) |
| `GET` | `/api/v1/ready` | Public | Readiness & DB schema version |
| `GET` | `/api/v1/dashboard/stats` | `viewer+` | Overview KPIs, severity/policy distributions, recent reviews |
| `GET` / `POST` | `/api/v1/repositories` | `viewer+` / `reviewer+` | List or connect repositories |
| `POST` | `/api/v1/analyze` | `reviewer+` | Run unified `ReviewService` pipeline on a diff |
| `GET` | `/api/v1/analyses` | `viewer+` | Paginated PR scan history |
| `GET` | `/api/v1/findings` | `viewer+` | Search/filter findings across scans |
| `PATCH` | `/api/v1/findings/{id}` | `reviewer+` | Update finding triage status |
| `GET` | `/api/v1/evaluations/datasets` | `viewer+` | List evaluation datasets |
| `POST` | `/api/v1/evaluate` | `reviewer+` | Run deterministic or AI evaluation benchmark |
| `GET` | `/api/v1/evaluations` | `viewer+` | Historical evaluation runs |
| `GET` / `PUT` | `/api/v1/policies` | `viewer+` / `admin` | Read or update enterprise policy |
| `POST` | `/api/v1/policies/preview` | `viewer+` | Preview policy decisions on sample scenarios |
| `GET` | `/api/v1/audit-logs` | `viewer+` | Searchable security audit trail |
| `GET` | `/api/v1/github/pulls` | `viewer+` | List open PRs on GitHub |
| `POST` | `/api/v1/github/review` | `reviewer+` | Review a GitHub PR (dry-run by default) |
| `GET`/`POST`/`DELETE` | `/api/v1/auth/keys` | `admin` | Manage DB-backed API keys |
