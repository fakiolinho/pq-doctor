#!/usr/bin/env python3
"""Refuse lab/ changes on main unless they arrived through a merged pull request.

Run on push to main. The Lab workflow calls this before deploy; a direct push
(or a merge not associated with a merged pull request) that touches lab/ fails
with a clear message and the deploy job does not run.
"""
from __future__ import annotations

import json
import os
import re
import subprocess
import sys
import urllib.request


def run(*args: str) -> str:
    proc = subprocess.run(args, text=True, capture_output=True)
    if proc.returncode != 0:
        raise RuntimeError((proc.stderr or proc.stdout).strip())
    return proc.stdout


def changed_files(before: str, sha: str) -> list[str]:
    if not before or set(before) == {"0"}:
        out = run("git", "diff-tree", "--root", "--no-commit-id", "--name-only", "-r", sha)
    else:
        out = run("git", "diff", "--name-only", before, sha)
    return [line.strip() for line in out.splitlines() if line.strip()]


def touches_lab(paths: list[str]) -> bool:
    return any(path == "lab" or path.startswith("lab/") for path in paths)


def git_merge_of_pr(sha: str) -> bool:
    parents = run("git", "show", "-s", "--format=%P", sha).split()
    subject = run("git", "show", "-s", "--format=%s", sha).strip()
    return len(parents) >= 2 and bool(re.match(r"^Merge pull request #\d+\b", subject))


def api_merged_pr(sha: str) -> bool | None:
    token = os.environ.get("GH_TOKEN") or os.environ.get("GITHUB_TOKEN")
    repo = os.environ.get("GITHUB_REPOSITORY", "").strip()
    if not token or not repo:
        return None
    req = urllib.request.Request(
        f"https://api.github.com/repos/{repo}/commits/{sha}/pulls",
        headers={
            "Authorization": f"Bearer {token}",
            "Accept": "application/vnd.github+json",
            "User-Agent": "pq-lab-review-gate",
        },
    )
    try:
        with urllib.request.urlopen(req, timeout=20) as resp:
            pulls = json.loads(resp.read().decode("utf-8"))
    except Exception as exc:  # noqa: BLE001
        print(f"warning: GitHub API pull lookup failed: {exc}", file=sys.stderr)
        return None
    if not isinstance(pulls, list):
        return False
    for pull in pulls:
        if isinstance(pull, dict) and pull.get("merged_at"):
            return True
    return False


def main() -> int:
    sha = os.environ.get("GITHUB_SHA", "").strip()
    before = os.environ.get("GITHUB_EVENT_BEFORE", "").strip()
    if not sha:
        print("error: GITHUB_SHA is not set", file=sys.stderr)
        return 2
    try:
        paths = changed_files(before, sha)
    except RuntimeError as exc:
        print(f"::error::Lab PR-only gate could not read pushed commit range: {exc}", file=sys.stderr)
        return 1
    if not touches_lab(paths):
        print("Lab PR-only gate: no lab/ path changed in this push; nothing to gate")
        return 0
    api_result = api_merged_pr(sha)
    merged = api_result if api_result is not None else git_merge_of_pr(sha)
    if merged:
        print(f"Lab PR-only gate: lab/ change arrived through a merged pull request ({sha[:12]})")
        return 0
    print(
        "::error::lab/ changes reached main without a merged pull request. "
        "Only pull requests from a branch named lab/<topic> may change lab/ and deploy. "
        "Open a pull request, pass the required checks and behaviour diff, and let the owner merge it.",
        file=sys.stderr,
    )
    return 1


if __name__ == "__main__":
    raise SystemExit(main())
