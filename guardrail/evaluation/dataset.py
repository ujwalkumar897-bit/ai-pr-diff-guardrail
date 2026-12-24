"""Versioned evaluation dataset loader."""

import json
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any


@dataclass
class ExpectedFinding:
    rule: str
    severity: str
    file: str = ""
    line: int | None = None


@dataclass
class EvalCase:
    id: str
    category: str  # vulnerable | safe | missing-test | regression
    description: str
    diff: str
    expected_findings: list[ExpectedFinding] = field(default_factory=list)


@dataclass
class EvalDataset:
    version: str
    description: str
    cases: list[EvalCase] = field(default_factory=list)


def load_dataset(path: str) -> EvalDataset:
    """Load a versioned JSON evaluation dataset."""
    raw: dict[str, Any] = json.loads(Path(path).read_text(encoding="utf-8"))
    cases: list[EvalCase] = []
    for item in raw.get("cases", []):
        expected = [ExpectedFinding(**ef) for ef in item.get("expected_findings", [])]
        cases.append(
            EvalCase(
                id=item["id"],
                category=item.get("category", "general"),
                description=item.get("description", ""),
                diff=item["diff"],
                expected_findings=expected,
            )
        )
    return EvalDataset(
        version=raw.get("version", "1.0.0"),
        description=raw.get("description", ""),
        cases=cases,
    )
