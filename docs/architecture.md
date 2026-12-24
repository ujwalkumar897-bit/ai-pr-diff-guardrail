# Architecture (`v1.0.1`)

```mermaid
flowchart LR
    Input[PR Diff / GitHub Webhook / Demo Sample] --> Service[Unified ReviewService]
    Service --> Parser[Unified Diff Parser]
    Parser --> Rules[Deterministic Rule Engine + Context Classifier]
    Parser --> AI[AIReviewer + OpenAI-Compatible Provider]
    AI --> Validator[FindingValidator: Schema, File/Line, Evidence, Dedup]
    Rules --> Policy[PolicyEngine: PASS / WARN / BLOCK / ERROR]
    Validator --> Policy
    Policy --> DB[(SQLite Migrations v1-v6)]
    Policy --> UI[React + Vite + Tailwind + Recharts SaaS Dashboard]
```

## Core Modules
- `guardrail/review/service.py`: Single orchestration pipeline shared by FastAPI, CLI, GitHub PR reviews, and Demo Mode.
- `guardrail/rules/engine.py`: 14 deterministic rules (13 CWE/OWASP-mapped pattern rules + missing-test heuristic) + context classification (`production_code`, `test_fixture`, `eval_dataset`, `documentation`).
- `guardrail/validation/validator.py`: Grounds AI findings in real diff files, changed lines, and verbatim evidence.
- `guardrail/ai/`: Provider abstraction with bounded retries, timeouts, rate limiting, prompt versioning, token/cost tracking, and Pydantic schema validation.
- `guardrail/evaluation/`: Deterministic and AI benchmark engine computing Precision, Recall, F1, FPR, FNR, Localization, Severity, Evidence, and Hallucination metrics.
- `frontend/`: React 18 + TypeScript + Vite + Tailwind CSS + Recharts + TanStack Query enterprise dashboard.
