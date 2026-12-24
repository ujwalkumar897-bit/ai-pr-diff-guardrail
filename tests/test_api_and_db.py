"""Full-stack integration tests for FastAPI backend, auth/RBAC, rate limit, and SQLite DB."""

import tempfile
import unittest
from pathlib import Path

from fastapi.testclient import TestClient

from guardrail.api.app import create_app


class TestAPIAndDB(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.db_path = str(Path(self._tmp.name) / "test.db")
        self.client = TestClient(create_app(db_path=self.db_path))

    def tearDown(self) -> None:
        self._tmp.cleanup()

    def test_frontend_serves_html(self) -> None:
        resp = self.client.get("/")
        self.assertEqual(resp.status_code, 200)
        self.assertIn("Guardrail AI", resp.text)

    def test_health_and_ready_endpoints(self) -> None:
        self.assertEqual(self.client.get("/api/v1/health").status_code, 200)
        ready = self.client.get("/api/v1/ready")
        self.assertEqual(ready.status_code, 200)
        self.assertGreaterEqual(ready.json()["schema_version"], 3)

    def test_analyze_persists_to_sqlite(self) -> None:
        diff = (
            "diff --git a/app/auth.py b/app/auth.py\n"
            "--- a/app/auth.py\n"
            "+++ b/app/auth.py\n"
            "@@ -1,1 +1,2 @@\n"
            "+API_KEY = 'sk_live_secret_12345'\n"
        )
        resp = self.client.post(
            "/api/v1/analyze",
            json={"title": "Test PR", "diff": diff, "use_ai_mock": True},
        )
        self.assertEqual(resp.status_code, 200)
        data = resp.json()
        self.assertEqual(data["risk"], "high")
        self.assertEqual(data["policy"]["status"], "BLOCK")

        history = self.client.get("/api/v1/analyses").json()["items"]
        self.assertEqual(len(history), 1)
        self.assertEqual(history[0]["title"], "Test PR")

    def test_evaluate_and_policies_endpoints(self) -> None:
        resp = self.client.post("/api/v1/evaluate")
        self.assertEqual(resp.status_code, 200)
        self.assertEqual(resp.json()["metrics"]["f1"], 1.0)

        put_pol = self.client.put(
            "/api/v1/policies",
            json={"policy_version": "1.2.0", "max_high": 1, "fail_on_risk": "critical"},
        )
        self.assertEqual(put_pol.status_code, 200)
        get_pol = self.client.get("/api/v1/policies").json()
        self.assertEqual(get_pol["version"], "1.2.0")

    def test_api_key_auth_and_rbac(self) -> None:
        secured = TestClient(
            create_app(
                db_path=self.db_path,
                api_keys={"viewer-key": "viewer", "admin-key": "admin"},
            )
        )
        self.assertEqual(secured.get("/api/v1/analyses").status_code, 401)
        self.assertEqual(
            secured.get("/api/v1/analyses", headers={"X-API-Key": "viewer-key"}).status_code,
            200,
        )
        self.assertEqual(
            secured.put(
                "/api/v1/policies",
                json={"policy_version": "2.0.0"},
                headers={"X-API-Key": "viewer-key"},
            ).status_code,
            403,
        )
        self.assertEqual(
            secured.put(
                "/api/v1/policies",
                json={"policy_version": "2.0.0"},
                headers={"X-API-Key": "admin-key"},
            ).status_code,
            200,
        )

    def test_rate_limiting(self) -> None:
        limited = TestClient(create_app(db_path=self.db_path, rate_limit_rpm=2))
        self.assertEqual(limited.get("/api/v1/health").status_code, 200)
        self.assertEqual(limited.get("/api/v1/health").status_code, 200)
        self.assertEqual(limited.get("/api/v1/health").status_code, 429)

    def test_non_dev_mode_disables_open_auth(self) -> None:
        prod_app = TestClient(create_app(db_path=self.db_path, dev_mode=False, api_keys={}))
        self.assertEqual(prod_app.get("/api/v1/analyses").status_code, 401)

    def test_dataset_path_traversal_and_oversized_diff_rejected(self) -> None:
        trav = self.client.post("/api/v1/evaluate?dataset_path=../../etc/passwd")
        self.assertEqual(trav.status_code, 400)

        oversized = self.client.post(
            "/api/v1/analyze",
            json={"title": "Huge", "diff": "+" * 600_000},
        )
        self.assertEqual(oversized.status_code, 422)


if __name__ == "__main__":
    unittest.main()
