# Deployment Guide

## Docker (Multi-Stage React + FastAPI)
```bash
docker build -t ai-pr-diff-guardrail:v1.0.1 .
docker run -p 8000:8000 --env-file .env.example ai-pr-diff-guardrail:v1.0.1
```
Or with Docker Compose:
```bash
docker compose up --build
```

## Production Checklist
- Set `GUARDRAIL_ENV=production` and configure `GUARDRAIL_API_KEY` or `GUARDRAIL_API_KEYS`.
- Set `GUARDRAIL_DB_PATH=/app/data/guardrail.db` when mounting `/app/data` (configured automatically in `docker-compose.yml`).
- Set `GUARDRAIL_CORS_ORIGINS` to your exact frontend origin.
- Set `GITHUB_WEBHOOK_SECRET` if receiving webhooks at `/api/v1/github/webhook`.
- Mount `/app/data` or back up `guardrail.db` regularly.
