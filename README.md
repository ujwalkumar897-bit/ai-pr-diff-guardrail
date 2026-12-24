# AI-First PR Diff Guardrail & Evaluation Runner

An intelligent, commercial-ready code-review quality gate for safer pull requests—with a **FastAPI backend**, **SQLite database**, **SaaS web dashboard**, **CLI**, and **Evaluation Runner**.

## Quick Start (Web Dashboard + API)

```bash
pip install -r requirements.txt
python -m guardrail serve --host 127.0.0.1 --port 8000
```

Open **`http://127.0.0.1:8000`** in your browser to use the dashboard:
- **Dashboard**: Pick a 1-click sample (`Secrets & TLS`, `SQLi & Shell`, `Auth (No Tests)`, `Clean PR`) or paste any `git diff`, run analysis with optional AI review, and export Markdown/JSON reports.
- **Evaluation Suite**: Benchmark Precision, Recall, F1, False-Positive Rate, Severity Accuracy, and Evidence Accuracy against `evals/datasets/v1.json`.
- **Scan History**: Browse persisted SQLite scan records (`guardrail.db`).
- **Plans & Pricing**: Commercial SaaS tier overview.

## CLI Usage

```bash
python -m guardrail analyze --diff sample.diff --format markdown --enforce-policy
python -m guardrail eval --dataset evals/datasets/v1.json
```

## Running Tests

```bash
python -m pytest -v
```

## License

MIT License — see [LICENSE](LICENSE).
