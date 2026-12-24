"""Full-stack integration tests for FastAPI backend, SQLite DB, and frontend."""

import tempfile
import unittest
from pathlib import Path

from fastapi.testclient import TestClient

from guardrail.api.app import create_app


class TestAPIAndDB(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        db_path = str(Path(self._tmp.name) / "test.db")
        self.client = TestClient(create_app(db_path=db_path))

    def tearDown(self) -> None:
        self._tmp.cleanup()

    def test_frontend_serves_html(self) -> None:
        resp = self.client.get("/")
        self.assertEqual(resp.status_code, 200)
        self.assertIn("AI-First PR Diff Guardrail", resp.text)

    def test_health_endpoint(self) -> None:
        resp = self.client.get("/api/health")
        self.assertEqual(resp.status_code, 200)
        self.assertEqual(resp.json()["status"], "ok")

    def test_analyze_persists_to_sqlite(self) -> None:
        diff = (
            "diff --git a/app/auth.py b/app/auth.py\n"
            "--- a/app/auth.py\n"
            "+++ b/app/auth.py\n"
            "@@ -1,1 +1,2 @@\n"
            "+API_KEY = 'sk_live_secret_12345'\n"
        )
        resp = self.client.post(
            "/api/analyze",
            json={"title": "Test PR", "diff": diff, "use_ai_mock": True},
        )
        self.assertEqual(resp.status_code, 200)
        data = resp.json()
        self.assertEqual(data["risk"], "high")
        self.assertEqual(data["policy"]["status"], "FAIL")

        history = self.client.get("/api/analyses").json()["items"]
        self.assertEqual(len(history), 1)
        self.assertEqual(history[0]["title"], "Test PR")

    def test_evaluate_persists_to_sqlite(self) -> None:
        resp = self.client.post("/api/evaluate")
        self.assertEqual(resp.status_code, 200)
        data = resp.json()
        self.assertEqual(data["metrics"]["f1"], 1.0)

        evals = self.client.get("/api/evaluations").json()["items"]
        self.assertEqual(len(evals), 1)
        self.assertEqual(evals[0]["f1"], 1.0)


if __name__ == "__main__":
    unittest.main()
