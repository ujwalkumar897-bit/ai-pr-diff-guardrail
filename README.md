# AI-First PR Diff Guardrail & Evaluation Runner

An intelligent code-review quality gate for safer, more reliable pull requests.

## Architecture

The platform separates deterministic security/quality checks from AI-assisted review and versioned evaluation:

1. **Diff Intelligence (`guardrail/diff/`)**: Parses unified Git diffs into structured `FileDiff` and `DiffLine` models.
2. **Deterministic Rule Engine (`guardrail/rules/`)**: Evaluates added lines against configurable built-in and custom regex rules (`possible-secret`, `tls-verification-disabled`, `sql-injection-risk`, `dangerous-exec`, `unfinished-change`, `security-change-without-test-hint`).
3. **AI-Assisted Review (`guardrail/ai/`)**: Provider-independent `LLMProvider` interface (`MockLLMProvider`, `OpenAICompatibleProvider`) with prompt-injection-safe `<UNTRUSTED_DIFF>` framing.
4. **Evaluation Runner (`guardrail/evaluation/`)**: Measures Precision, Recall, F1, False-Positive Rate, Severity Accuracy, and Evidence Accuracy against versioned datasets (`evals/datasets/v1.json`).
5. **CI Policy Engine & Reporting (`guardrail/policies/`, `guardrail/reporting/`)**: Enforces configurable thresholds (`PASS`, `WARN`, `FAIL`) and formats output as `text`, `json`, or `markdown`.

## Quick Start

```bash
# Analyze a unified diff (text, json, or markdown)
python -m guardrail analyze --diff sample.diff --format text
python -m guardrail analyze --diff sample.diff --format json --enforce-policy

# Run with mock AI review
python -m guardrail analyze --diff sample.diff --ai-mock --format markdown

# Run the evaluation suite
python -m guardrail eval --dataset evals/datasets/v1.json
```

## Running Tests

```bash
python -m unittest discover -s tests -v
```

## Roadmap

| Phase | Deliverable | Status |
|---|---|---|
| 1 | Diff analysis CLI | Implemented |
| 2 | Initial heuristic security rules | Implemented |
| 3 | Unit tests and CI workflow | Implemented |
| 4 | Rule configuration and expanded detection | Implemented |
| 5 | GitHub pull-request integration | Implemented |
| 6 | AI review engine (provider-independent) | Implemented |
| 7 | Versioned evaluation datasets | Implemented |
| 8 | Evaluation metrics and regression reports | Implemented |
| 9 | Configurable CI policy enforcement | Implemented |
| 10 | Docker deployment & packaging | Implemented |

## License

MIT License — see [LICENSE](LICENSE).
