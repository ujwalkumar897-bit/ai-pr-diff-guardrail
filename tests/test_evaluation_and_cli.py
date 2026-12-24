"""Integration tests for the evaluation runner and CLI."""

import json
import unittest
from io import StringIO
from unittest.mock import patch

from guardrail.ai.provider import MockLLMProvider
from guardrail.cli.main import main
from guardrail.evaluation.dataset import load_dataset
from guardrail.evaluation.runner import run_evaluation


class TestEvaluationAndCLI(unittest.TestCase):
    def test_evaluation_runner_v1_dataset(self) -> None:
        dataset = load_dataset("evals/datasets/v1.json")
        report = run_evaluation(dataset)
        self.assertEqual(report.mode, "deterministic")
        self.assertEqual(report.metrics.total_cases, 8)
        self.assertEqual(report.metrics.precision, 1.0)
        self.assertEqual(report.metrics.recall, 1.0)
        self.assertEqual(report.metrics.false_positive_rate, 0.0)
        self.assertEqual(report.metrics.localization_accuracy, 1.0)
        self.assertTrue(all(c.passed for c in report.cases))

    def test_evaluation_runner_ai_mode(self) -> None:
        dataset = load_dataset("evals/datasets/v1.json")
        report = run_evaluation(dataset, mode="ai", provider=MockLLMProvider())
        self.assertEqual(report.mode, "ai")
        self.assertEqual(report.model_name, "mock-llm-v1")
        self.assertEqual(report.metrics.f1, 1.0)

    def test_cli_exit_codes(self) -> None:
        self.assertEqual(main([]), 2)
        with patch("sys.stdout", StringIO()):
            self.assertEqual(main(["analyze", "--diff", "sample.diff", "--enforce-policy"]), 0)

    def test_cli_analyze_json_output(self) -> None:
        buf = StringIO()
        with patch("sys.stdout", buf):
            code = main(["analyze", "--diff", "sample.diff", "--format", "json"])
        self.assertEqual(code, 0)
        data = json.loads(buf.getvalue())
        self.assertEqual(data["risk"], "low")
        self.assertEqual(data["policy"]["status"], "PASS")

    def test_cli_eval_json_output(self) -> None:
        buf = StringIO()
        with patch("sys.stdout", buf):
            code = main(["eval", "--dataset", "evals/datasets/v1.json", "--format", "json"])
        self.assertEqual(code, 0)
        data = json.loads(buf.getvalue())
        self.assertEqual(data["metrics"]["f1"], 1.0)


if __name__ == "__main__":
    unittest.main()
