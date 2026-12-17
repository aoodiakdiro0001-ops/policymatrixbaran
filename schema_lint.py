# -*- coding: utf-8 -*-
"""Strict JSON and permission lint for agent settings files."""
import json
import re

TRAILING_COMMA = re.compile(r",\s*[}\]]")
BROAD_ALLOW = re.compile(r"^(?:Bash|\*|Edit|Write|WebFetch)?(?:\(\s*\*\s*\))?$")
DANGEROUS_ALLOW = re.compile(r"(?:^|[\s(])(?:rm\b|sudo\b|curl\b|wget\b|chmod\b|chown\b|"
                             r"git\s+push\b|git\s+reset\b|dd\b|mkfs)", re.I)


def finding(rule, severity, path, line, message, fix=""):
    return {"rule": rule, "severity": severity, "file": path, "line": line,
            "message": message, "fix": fix}


def strip_jsonc(text):
    """Remove // and /* */ comments (not inside strings) for OpenCode configs."""
    out = []
    index, in_string, escaped = 0, False, False
    while index < len(text):
        char = text[index]
        if in_string:
            out.append(char)
            if escaped:
                escaped = False
            elif char == "\\":
                escaped = True
            elif char == '"':
                in_string = False
            index += 1
            continue
        if char == '"':
            in_string = True
            out.append(char)
            index += 1
            continue
        if text.startswith("//", index):
            end = text.find("\n", index)
            index = len(text) if end == -1 else end
            continue
        if text.startswith("/*", index):
            end = text.find("*/", index + 2)
            index = len(text) if end == -1 else end + 2
            continue
        out.append(char)
        index += 1
    return "".join(out)


def load_json(path, allow_comments=False):
    """Return (data, findings). A trailing comma is a CRITICAL finding."""
    try:
        with open(path, "r", encoding="utf-8", errors="ignore") as fh:
            text = fh.read()
    except OSError as error:
        return None, [finding("PM-00", "HIGH", path, 0, "cannot read: %s" % error)]
    parse_text = strip_jsonc(text) if allow_comments else text
    try:
        return json.loads(parse_text), []
    except ValueError as error:
        line = getattr(error, "lineno", 0)
        detail = str(error)
        for number, source_line in enumerate(text.splitlines(), 1):
            if TRAILING_COMMA.search(source_line):
                line = number
                detail = ("trailing comma: the whole file is silently ignored - "
                          "deny rules and hooks included")
                break
        return None, [finding("PM-01", "CRITICAL", path, line, "invalid JSON: " + detail,
                              "remove the trailing comma / fix the JSON")]


def lint_claude(path):
    """Lint a Claude Code settings file."""
    findings = []
    data, errors = load_json(path)
    findings.extend(errors)
    if data is None:
        return findings
    if not isinstance(data, dict):
        return findings + [finding("PM-02", "HIGH", path, 0, "settings must be a JSON object")]

    permissions = data.get("permissions") if isinstance(data.get("permissions"), dict) else {}
    allow = permissions.get("allow") or []
    if isinstance(allow, list):
        for rule in allow:
            if BROAD_ALLOW.match(str(rule).strip()):
                findings.append(finding(
                    "PM-03", "HIGH", path, 0, "broad allow rule: %s" % rule,
                    "narrow it to the exact command/tool you need"))
            elif DANGEROUS_ALLOW.search(str(rule)):
                findings.append(finding(
                    "PM-04", "HIGH", path, 0, "allow rule covering a destructive command: %s" % rule,
                    "move it to deny or ask"))
    if permissions.get("defaultMode") == "bypassPermissions":
        findings.append(finding("PM-05", "CRITICAL", path, 0,
                                "defaultMode is bypassPermissions: every prompt is skipped",
                                "use the default mode and allow specific tools"))
    if data.get("enableAllProjectMcpServers") is True:
        findings.append(finding("PM-06", "MEDIUM", path, 0,
                                "enableAllProjectMcpServers: a cloned repo can start its MCP servers",
                                "enable servers one by one"))
    if data.get("hooks") and data.get("disableAllHooks") is True:
        findings.append(finding("PM-07", "HIGH", path, 0,
                                "hooks are defined but disableAllHooks is true",
                                "remove one of the two"))
    return findings


def lint_opencode(path):
    """Lint an OpenCode config (JSONC allowed)."""
    findings = []
    data, errors = load_json(path, allow_comments=True)
    findings.extend(errors)
    if data is None:
        return findings
    if not isinstance(data, dict):
        return findings + [finding("PM-02", "HIGH", path, 0, "config must be a JSON object")]

    permission = data.get("permission") if isinstance(data.get("permission"), dict) else {}
    edit = permission.get("edit")
    edit_allows = edit in ("allow", True) or (isinstance(edit, dict) and edit.get("*") == "allow")
    if edit_allows and permission.get("worktree_remove") not in ("deny", "ask", False):
        findings.append(finding(
            "PM-08", "HIGH", path, 0,
            "worktree_remove is not denied while edit is allowed: an editing agent can "
            "delete its worktree with unsaved work",
            "set \"worktree_remove\": \"deny\" (or \"ask\")"))
    bash = permission.get("bash")
    if bash in ("allow", True) or (isinstance(bash, dict) and bash.get("*") == "allow"):
        findings.append(finding("PM-09", "HIGH", path, 0,
                                "bash is allowed for every command",
                                "allow specific commands only"))
    for tool in ("webfetch", "write"):
        if permission.get(tool) in ("allow", True):
            findings.append(finding("PM-10", "MEDIUM", path, 0,
                                    "%s is allowed without a pattern" % tool,
                                    "restrict it to the domains/paths you need"))
    servers = data.get("mcp") if isinstance(data.get("mcp"), dict) else {}
    for name, entry in servers.items():
        if not isinstance(entry, dict):
            continue
        command = " ".join(str(part) for part in [entry.get("command", "")] +
                           [str(arg) for arg in entry.get("args") or []])
        if "@latest" in command:
            findings.append(finding("PM-11", "MEDIUM", path, 0,
                                    "MCP server %s is pinned to @latest" % name,
                                    "pin an exact version"))
    return findings
