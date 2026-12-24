"""Tests for GitHub integration (mocked network) and extended CLI commands."""

import json
import unittest
from io import StringIO
from unittest.mock import MagicMock, patch

from guardrail.cli.main import main
from guardrail.github.client import GitHubClient, review_pull_request


class TestGitHubAndCLI(unittest.TestCase):
    def test_invalid_repo_format_rejected(self) -> None:
        client = GitHubClient(token="dummy")
        with self.assertRaises(ValueError):
            client.fetch_pr_metadata("../../evil", 1)

    def test_review_pull_request_mocked_and_idempotent(self) -> None:
        client = GitHubClient(token="dummy")
        diff_text = (
            "diff --git a/app/db.py b/app/db.py\n"
            "--- a/app/db.py\n"
            "+++ b/app/db.py\n"
            "@@ -1,1 +1,2 @@\n"
            "+cursor.execute(f'SELECT * FROM users WHERE id={uid}')\n"
        )
        mock_responses = [
            {"number": 42, "title": "Fix query", "head": {"sha": "abc12345"}, "base": {"ref": "main"}, "user": {"login": "dev"}, "html_url": "https://github.com/o/r/pull/42"},
            diff_text,
            [{"id": 999, "body": "<!-- guardrail-ai-pr-review -->\nold comment"}],
            {"id": 999},
            {"id": 777},
        ]
        client._request = MagicMock(side_effect=mock_responses)  # type: ignore[method-assign]

        out = review_pull_request("owner/repo", 42, client=client, publish=True, publish_inline=True)
        self.assertEqual(out["policy"]["status"], "BLOCK")
        self.assertEqual(out["comment_id"], 999)
        self.assertEqual(out["inline_review_id"], 777)
        # Verify PATCH was called for summary comment and POST for inline review
        self.assertEqual(client._request.call_args_list[-2].args[0], "PATCH")
        self.assertEqual(client._request.call_args_list[-1].args[0], "POST")

    def test_cli_rules_list_and_doctor(self) -> None:
        buf = StringIO()
        with patch("sys.stdout", buf):
            code = main(["rules", "list", "--format", "json"])
        self.assertEqual(code, 0)
        rules = json.loads(buf.getvalue())
        self.assertTrue(any(r["id"] == "sql-injection-risk" for r in rules))

        buf2 = StringIO()
        with patch("sys.stdout", buf2):
            code2 = main(["doctor"])
        self.assertEqual(code2, 0)
        doc = json.loads(buf2.getvalue())
        self.assertIn("db_schema_version", doc)


if __name__ == "__main__":
    unittest.main()
