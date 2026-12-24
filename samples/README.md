# Guardrail Sample Projects, PR Diffs & Evaluation Datasets

This directory contains 6 realistic sample repositories, 8 pull-request diffs, standalone `.diff` fixtures, evaluation datasets, and verified expected outputs for demonstrating and testing **AI PR Diff Guardrail v1.0.0**.

## Sample Repositories
1. `repositories/secure-python-api/` — Production-style FastAPI service with parameterized queries, token hashing, and structured logging.
2. `repositories/vulnerable-python-api/` — Intentionally vulnerable Python service (SQLi, hardcoded placeholder secret, command injection, path traversal, pickle deserialization, debug exposure) for scanner validation.
3. `repositories/nodejs-ecommerce-api/` — Express.js e-commerce API (products, cart, orders, auth) with secure & vulnerable diff scenarios.
4. `repositories/secure-auth-service/` — Secure JWT/RBAC authentication service.
5. `repositories/vulnerable-auth-service/` — Weak auth flags & insecure MD5 hashing demo.
6. `repositories/payment-processing-service/` — Mocked payment gateway integration with idempotency keys & log redaction.

## Quick CLI Test
```bash
python -m guardrail analyze --diff samples/diffs/sql_injection.diff --format markdown --enforce-policy
python -m guardrail analyze --diff samples/diffs/secure_refactoring.diff --format markdown --enforce-policy
python -m guardrail eval --dataset samples/datasets/security_regression.json
```
