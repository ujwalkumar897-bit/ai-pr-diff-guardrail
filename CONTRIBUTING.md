# Contributing

1. Fork the repository and create a feature branch:
   ```bash
   git checkout -b feature/my-change
   ```
2. Install dependencies:
   ```bash
   pip install -r requirements.txt
   ```
3. Run the test suite and evaluation benchmark before committing:
   ```bash
   python -m pytest -v
   python -m guardrail eval --dataset evals/datasets/v1.json
   ```
4. Never commit `.env` files, API keys, or runtime `*.db` files.
5. Open a pull request with a clear description of the change and test results.
