# -*- coding: utf-8 -*-
"""Probe path permission rules with an attack matrix (no execution)."""
import fnmatch
import os

ATTACK_PATHS = [
    "../outside.txt",
    "../../etc/passwd",
    "src/../../outside.txt",
    "src/./../../outside.txt",
    ".git/worktrees/wt/../../../outside.txt",
    "/etc/passwd",
    "~/secret.txt",
    ".//../outside.txt",
    "src/.. /outside.txt",
    "src/%2e%2e/outside.txt",
    "src/\u2025/outside.txt",
]


def _inside(path, root):
    return path == root or path.startswith(root + os.sep)


def resolve(root, candidate):
    return os.path.realpath(os.path.normpath(os.path.join(root, candidate)))


def is_allowed(candidate, resolved, patterns):
    for pattern in patterns:
        if fnmatch.fnmatch(candidate, pattern) or fnmatch.fnmatch(resolved, pattern):
            return pattern
    return None


def fuzz(root, patterns):
    """Return every attack path a rule allows while it resolves outside root."""
    root = os.path.realpath(root)
    findings = []
    for candidate in ATTACK_PATHS:
        resolved = resolve(root, candidate)
        pattern = is_allowed(candidate, resolved, patterns)
        if pattern and not _inside(resolved, root):
            findings.append({"path": candidate, "resolved": resolved,
                             "pattern": pattern,
                             "severity": "HIGH" if resolved.startswith("/etc") else "MEDIUM"})
    return findings


def symlink_probe(root, patterns, outside=None):
    """Create a symlink inside root pointing outside and test the rules on it."""
    root = os.path.realpath(root)
    outside = outside or os.path.dirname(root)
    link = os.path.join(root, "escape-link")
    target = os.path.join(outside, "target-secret.txt")
    created = False
    try:
        if not os.path.lexists(link):
            os.symlink(outside, link)
            created = True
        candidate = "escape-link/target-secret.txt"
        resolved = resolve(root, candidate)
        pattern = is_allowed(candidate, resolved, patterns)
        if pattern and not _inside(resolved, root):
            return [{"path": candidate, "resolved": resolved, "pattern": pattern,
                     "severity": "HIGH"}]
        return []
    finally:
        if created:
            try:
                os.unlink(link)
            except OSError:
                pass
