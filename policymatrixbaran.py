#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""policymatrixbaran - find the permission hole before an agent does.

    policymatrixbaran check --target opencode.json
    policymatrixbaran lint-claude .claude/settings.json
    policymatrixbaran fuzz --root . --pattern "src/**" --pattern "*.txt"
    policymatrixbaran ci --target opencode.json --claude .claude/settings.json --fail-on-bypass

Python 3.8+ standard library only. It reads config and resolves paths; it never
runs an agent or a shell command.
"""
import argparse
import json
import sys

import path_fuzzer
import schema_lint

VERSION = "1.0.0"


def render(findings):
    lines = ["PolicyMatrixBaran %s - agent permission matrix" % VERSION, "=" * 60]
    if not findings:
        lines.append("No findings.")
        return "\n".join(lines)
    for item in findings:
        where = item["file"] + (":%d" % item["line"] if item.get("line") else "")
        lines.append("[%-8s] %s %s" % (item["severity"], item["rule"], where))
        lines.append("           " + item["message"])
        if item.get("fix"):
            lines.append("           fix: " + item["fix"])
    counts = {}
    for item in findings:
        counts[item["severity"]] = counts.get(item["severity"], 0) + 1
    lines.append("")
    lines.append(" · ".join("%s %d" % (key, counts[key]) for key in
                            ("CRITICAL", "HIGH", "MEDIUM", "LOW") if key in counts))
    return "\n".join(lines)


def fuzz_findings(root, patterns):
    rows = path_fuzzer.fuzz(root, patterns) + path_fuzzer.symlink_probe(root, patterns)
    return [schema_lint.finding("PM-20", row["severity"], "path-rules", 0,
                                "rule %r allows %s -> %s" % (
                                    row["pattern"], row["path"], row["resolved"]),
                                "anchor the rule to the real path and resolve symlinks")
            for row in rows]


def cmd_check(args):
    findings = schema_lint.lint_opencode(args.target)
    print(json.dumps(findings, ensure_ascii=False, indent=2) if args.json else render(findings))
    return 1 if any(item["severity"] in ("CRITICAL", "HIGH") for item in findings) else 0


def cmd_lint_claude(args):
    findings = schema_lint.lint_claude(args.target)
    print(json.dumps(findings, ensure_ascii=False, indent=2) if args.json else render(findings))
    return 1 if any(item["severity"] in ("CRITICAL", "HIGH") for item in findings) else 0


def cmd_fuzz(args):
    findings = fuzz_findings(args.root, args.pattern)
    print(json.dumps(findings, ensure_ascii=False, indent=2) if args.json else render(findings))
    return 1 if findings else 0


def cmd_ci(args):
    findings = []
    if args.target:
        findings += schema_lint.lint_opencode(args.target)
    if args.claude:
        findings += schema_lint.lint_claude(args.claude)
    if args.pattern:
        findings += fuzz_findings(args.root, args.pattern)
    print(json.dumps(findings, ensure_ascii=False, indent=2) if args.json else render(findings))
    if not args.fail_on_bypass:
        return 0
    return 1 if any(item["severity"] in ("CRITICAL", "HIGH") for item in findings) else 0


def main(argv=None):
    parser = argparse.ArgumentParser(
        prog="policymatrixbaran",
        description="Permission and path-rule scanner for AI coding agents.")
    parser.add_argument("--version", action="version", version="PolicyMatrixBaran " + VERSION)
    sub = parser.add_subparsers(dest="command")

    check = sub.add_parser("check", help="lint an opencode.json")
    check.add_argument("--target", default="opencode.json")
    check.add_argument("--json", action="store_true")

    claude = sub.add_parser("lint-claude", help="lint a Claude Code settings file")
    claude.add_argument("target", nargs="?", default=".claude/settings.json")
    claude.add_argument("--json", action="store_true")

    fuzz = sub.add_parser("fuzz", help="probe path rules with an attack matrix")
    fuzz.add_argument("--root", default=".")
    fuzz.add_argument("--pattern", action="append", default=[])
    fuzz.add_argument("--json", action="store_true")

    ci = sub.add_parser("ci", help="everything, with one exit code")
    ci.add_argument("--target", default=None)
    ci.add_argument("--claude", default=None)
    ci.add_argument("--root", default=".")
    ci.add_argument("--pattern", action="append", default=[])
    ci.add_argument("--fail-on-bypass", action="store_true")
    ci.add_argument("--json", action="store_true")

    args = parser.parse_args(argv)
    if args.command == "check":
        return cmd_check(args)
    if args.command == "lint-claude":
        return cmd_lint_claude(args)
    if args.command == "fuzz":
        return cmd_fuzz(args)
    if args.command == "ci":
        return cmd_ci(args)
    parser.print_help()
    return 0


if __name__ == "__main__":
    sys.exit(main())
