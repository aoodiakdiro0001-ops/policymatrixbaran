# -*- coding: utf-8 -*-
"""Tests for PolicyMatrixBaran - standard library only."""
import contextlib
import io
import json
import os
import sys
import tempfile
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
sys.path.insert(0, ROOT)

import path_fuzzer  # noqa: E402
import policymatrixbaran as cli  # noqa: E402
import schema_lint  # noqa: E402


def write(tmp, name, value):
    path = os.path.join(tmp, name)
    os.makedirs(os.path.dirname(path) or tmp, exist_ok=True)
    with open(path, "w", encoding="utf-8") as fh:
        fh.write(value if isinstance(value, str) else json.dumps(value))
    return path


class SchemaLintTests(unittest.TestCase):
    def test_strip_jsonc_keeps_strings(self):
        text = '{"a": "http://x", // comment\n "b": 1 /* block */}'
        cleaned = schema_lint.strip_jsonc(text)
        self.assertIn("http://x", cleaned)
        self.assertNotIn("comment", cleaned)
        self.assertNotIn("block", cleaned)

    def test_valid_json_has_no_findings(self):
        with tempfile.TemporaryDirectory() as tmp:
            data, findings = schema_lint.load_json(write(tmp, "s.json", {"a": 1}))
        self.assertEqual(data, {"a": 1})
        self.assertEqual(findings, [])

    def test_trailing_comma_is_critical(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = write(tmp, "s.json", '{\n "a": 1,\n "b": 2,\n}\n')
            _data, findings = schema_lint.load_json(path)
        self.assertEqual(len(findings), 1)
        self.assertEqual(findings[0]["rule"], "PM-01")
        self.assertEqual(findings[0]["severity"], "CRITICAL")
        self.assertEqual(findings[0]["line"], 4)

    def test_missing_file_is_high(self):
        _data, findings = schema_lint.load_json("/definitely/not/here.json")
        self.assertEqual(findings[0]["rule"], "PM-00")

    def test_claude_broad_and_dangerous_allow(self):
        settings = {"permissions": {"allow": ["Bash(*)", "Bash(rm -rf:*)"]}}
        with tempfile.TemporaryDirectory() as tmp:
            rules = {item["rule"] for item in schema_lint.lint_claude(
                write(tmp, "settings.json", settings))}
        self.assertIn("PM-03", rules)
        self.assertIn("PM-04", rules)

    def test_claude_bypass_mode_and_mcp(self):
        settings = {"permissions": {"defaultMode": "bypassPermissions"},
                    "enableAllProjectMcpServers": True}
        with tempfile.TemporaryDirectory() as tmp:
            findings = schema_lint.lint_claude(write(tmp, "settings.json", settings))
        rules = {item["rule"]: item["severity"] for item in findings}
        self.assertEqual(rules.get("PM-05"), "CRITICAL")
        self.assertEqual(rules.get("PM-06"), "MEDIUM")

    def test_claude_hooks_conflict(self):
        settings = {"hooks": {"PreToolUse": []}, "disableAllHooks": True}
        with tempfile.TemporaryDirectory() as tmp:
            rules = {item["rule"] for item in schema_lint.lint_claude(
                write(tmp, "settings.json", settings))}
        self.assertIn("PM-07", rules)

    def test_opencode_worktree_remove_gap(self):
        config = {"permission": {"edit": "allow"}}
        with tempfile.TemporaryDirectory() as tmp:
            rules = {item["rule"] for item in schema_lint.lint_opencode(
                write(tmp, "opencode.json", config))}
        self.assertIn("PM-08", rules)

        config = {"permission": {"edit": "allow", "worktree_remove": "deny"}}
        with tempfile.TemporaryDirectory() as tmp:
            rules = {item["rule"] for item in schema_lint.lint_opencode(
                write(tmp, "opencode.json", config))}
        self.assertNotIn("PM-08", rules)

    def test_opencode_bash_and_latest_mcp(self):
        config = {"permission": {"bash": "allow"},
                  "mcp": {"github": {"command": "npx", "args": ["-y", "srv@latest"]}}}
        with tempfile.TemporaryDirectory() as tmp:
            rules = {item["rule"] for item in schema_lint.lint_opencode(
                write(tmp, "opencode.json", config))}
        self.assertIn("PM-09", rules)
        self.assertIn("PM-11", rules)

    def test_opencode_accepts_jsonc(self):
        text = '{\n // project config\n "permission": {"edit": "ask"}\n}\n'
        with tempfile.TemporaryDirectory() as tmp:
            _data, findings = schema_lint.load_json(
                write(tmp, "opencode.json", text), allow_comments=True)
        self.assertEqual(findings, [])


class PathFuzzerTests(unittest.TestCase):
    def test_wildcard_pattern_has_bypasses(self):
        with tempfile.TemporaryDirectory() as tmp:
            rows = path_fuzzer.fuzz(tmp, ["*"])
        self.assertTrue(rows)
        self.assertTrue(any(".." in row["path"] for row in rows))

    def test_narrow_pattern_has_no_bypass(self):
        with tempfile.TemporaryDirectory() as tmp:
            rows = path_fuzzer.fuzz(tmp, ["safe/*.txt"])
        self.assertEqual(rows, [])

    def test_prefix_pattern_is_bypassable(self):
        # fnmatch's * crosses "/", so "src/*" also matches "src/../../x".
        with tempfile.TemporaryDirectory() as tmp:
            rows = path_fuzzer.fuzz(tmp, ["src/*"])
        self.assertTrue(any(".." in row["path"] for row in rows))

    def test_symlink_probe_creates_and_removes_the_link(self):
        with tempfile.TemporaryDirectory() as tmp:
            rows = path_fuzzer.symlink_probe(tmp, ["*"])
            self.assertFalse(os.path.lexists(os.path.join(tmp, "escape-link")))
        self.assertTrue(rows)
        self.assertTrue(rows[0]["resolved"].startswith(os.path.dirname(os.path.realpath(tmp))))


class CliTests(unittest.TestCase):
    def test_lint_claude_exit_codes(self):
        with tempfile.TemporaryDirectory() as tmp:
            bad = write(tmp, "bad.json", '{"permissions": {"defaultMode": "bypassPermissions"}}')
            good = write(tmp, "good.json", {"permissions": {"allow": ["Bash(git status)"]}})
            with contextlib.redirect_stdout(io.StringIO()):
                self.assertEqual(cli.main(["lint-claude", bad]), 1)
                self.assertEqual(cli.main(["lint-claude", good]), 0)

    def test_fuzz_cli_exit_codes(self):
        with tempfile.TemporaryDirectory() as tmp:
            with contextlib.redirect_stdout(io.StringIO()):
                self.assertEqual(cli.main(["fuzz", "--root", tmp, "--pattern", "*"]), 1)
                self.assertEqual(cli.main(["fuzz", "--root", tmp, "--pattern", "safe/*.txt"]), 0)

    def test_ci_aggregates(self):
        with tempfile.TemporaryDirectory() as tmp:
            claude = write(tmp, "settings.json", '{"permissions": {"defaultMode": "bypassPermissions"}}')
            buffer = io.StringIO()
            with contextlib.redirect_stdout(buffer):
                code = cli.main(["ci", "--claude", claude, "--root", tmp,
                                 "--pattern", "*", "--fail-on-bypass", "--json"])
            rows = json.loads(buffer.getvalue())
        self.assertEqual(code, 1)
        self.assertTrue(any(item["rule"] == "PM-05" for item in rows))
        self.assertTrue(any(item["rule"] == "PM-20" for item in rows))


if __name__ == "__main__":
    unittest.main()
