# Contributing

1. Fork and create a feature branch from `main`.
2. Run backend checks: `ruff check guardrail tests`, `mypy guardrail`, `pytest -v`.
3. Run frontend checks: `cd frontend && npm run typecheck && npm run build`.
4. Run evaluation benchmarks: `python -m guardrail eval --dataset evals/datasets/v1.json`.
5. Never commit `.env`, API keys, `node_modules/`, or `*.db` files.
