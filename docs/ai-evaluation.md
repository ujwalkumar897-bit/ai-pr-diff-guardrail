# AI Evaluation & Benchmarking Methodology

- **Exact Case Matching**: A case passes only when expected rules, severities, normalized file paths, changed line numbers, non-empty evidence, and duplicate-free counts all match.
- **Modes**: `deterministic` (rule engine only) and `ai` (rule engine + `AIReviewer` + `FindingValidator`).
- **Metrics**: Precision, Recall, F1, False-Positive Rate (on safe cases), False-Negative Rate, Localization Accuracy, Severity Accuracy, Evidence Accuracy, Hallucination Rate (`rejected AI / total AI`), Latency, Tokens, and Cost.
- **Datasets**: `evals/datasets/v1.json`, `evals/datasets/v2_regression.json`, and `samples/datasets/*.json`.
