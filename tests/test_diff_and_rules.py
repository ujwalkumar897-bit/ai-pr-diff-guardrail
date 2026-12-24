"""Unit tests for unified diff parsing and deterministic rule engine."""

import unittest

from guardrail.diff.parser import parse_unified_diff
from guardrail.rules.config import CustomRule, GuardrailConfig
from guardrail.rules.engine import analyze_diff


class TestDiffAndRules(unittest.TestCase):
    def test_parse_unified_diff_line_numbers(self) -> None:
        diff = (
            "diff --git a/app/foo.py b/app/foo.py\n"
            "--- a/app/foo.py\n"
            "+++ b/app/foo.py\n"
            "@@ -1,2 +1,3 @@\n"
            " x = 1\n"
            "+y = 2\n"
        )
        files = parse_unified_diff(diff)
        self.assertEqual(len(files), 1)
        self.assertEqual(files[0].path, "app/foo.py")
        self.assertEqual(len(files[0].added_lines), 1)
        self.assertEqual(files[0].added_lines[0].line_number, 2)

    def test_detects_possible_secret(self) -> None:
        diff = (
            "diff --git a/app/settings.py b/app/settings.py\n"
            "--- a/app/settings.py\n"
            "+++ b/app/settings.py\n"
            "@@ -1,1 +1,2 @@\n"
            "+API_KEY = 'super_secret_token_123'\n"
        )
        result = analyze_diff(diff)
        self.assertEqual(result.risk, "high")
        self.assertTrue(any(f.rule == "possible-secret" for f in result.findings))

    def test_clean_diff_is_low_risk(self) -> None:
        diff = (
            "diff --git a/app/math.py b/app/math.py\n"
            "--- a/app/math.py\n"
            "+++ b/app/math.py\n"
            "@@ -1,1 +1,2 @@\n"
            "+def add(a, b): return a + b\n"
        )
        result = analyze_diff(diff)
        self.assertEqual(result.risk, "low")
        self.assertEqual(len(result.findings), 0)

    def test_custom_rule_and_ignore_paths(self) -> None:
        cfg = GuardrailConfig(
            ignore_paths=["docs/*"],
            custom_rules=[
                CustomRule(
                    id="no-print",
                    pattern=r"\bprint\(",
                    severity="low",
                    message="Avoid print() in production code",
                )
            ],
        )
        diff = (
            "diff --git a/docs/readme.py b/docs/readme.py\n"
            "--- a/docs/readme.py\n"
            "+++ b/docs/readme.py\n"
            "@@ -1,1 +1,2 @@\n"
            "+print('ignored')\n"
            "diff --git a/app/main.py b/app/main.py\n"
            "--- a/app/main.py\n"
            "+++ b/app/main.py\n"
            "@@ -1,1 +1,2 @@\n"
            "+print('flagged')\n"
        )
        result = analyze_diff(diff, config=cfg)
        self.assertEqual(result.files_changed, 1)
        self.assertEqual(len(result.findings), 1)
        self.assertEqual(result.findings[0].rule, "no-print")

    def test_synthetic_test_fixture_downgraded_while_prod_stays_high(self) -> None:
        test_diff = (
            "diff --git a/tests/test_sec.py b/tests/test_sec.py\n"
            "--- a/tests/test_sec.py\n"
            "+++ b/tests/test_sec.py\n"
            "@@ -1,1 +1,3 @@\n"
            "+    '+\"API_KEY = \\'sk_live_secret_12345\\'\"'\n"
            "+    '+    eval(user)\\n'\n"
        )
        res = analyze_diff(test_diff)
        self.assertEqual(res.risk, "low")
        self.assertTrue(all(f.severity == "low" for f in res.findings))

        prod_diff = (
            "diff --git a/app/handler.py b/app/handler.py\n"
            "--- a/app/handler.py\n"
            "+++ b/app/handler.py\n"
            "@@ -1,1 +1,2 @@\n"
            "+eval(user_input)\n"
        )
        prod_res = analyze_diff(prod_diff)
        self.assertEqual(prod_res.risk, "high")

    def test_xss_detection_and_diff_edge_cases(self) -> None:
        xss_diff = (
            "diff --git a/ui/widget.tsx b/ui/widget.tsx\n"
            "--- a/ui/widget.tsx\n"
            "+++ b/ui/widget.tsx\n"
            "@@ -1,1 +1,2 @@\n"
            "+el.innerHTML = userBio;\n"
        )
        res = analyze_diff(xss_diff)
        self.assertEqual(res.findings[0].rule, "xss-risk")
        self.assertEqual(res.findings[0].cwe, "CWE-79")

        edge_diff = (
            "diff --git a/old.py b/new.py\n"
            "similarity index 100%\n"
            "rename from old.py\n"
            "rename to new.py\n"
            "diff --git a/assets/logo.png b/assets/logo.png\n"
            "Binary files a/assets/logo.png and b/assets/logo.png differ\n"
            "diff --git a/dead.py b/dead.py\n"
            "deleted file mode 100644\n"
            "--- a/dead.py\n"
            "+++ /dev/null\n"
            "@@ -1,1 +0,0 @@\n"
            "-x = 1\n"
        )
        parsed = parse_unified_diff(edge_diff)
        self.assertEqual([f.status for f in parsed], ["renamed", "binary", "deleted"])
        self.assertTrue(parsed[1].is_binary)
        self.assertEqual(analyze_diff("").files_changed, 0)


if __name__ == "__main__":
    unittest.main()
