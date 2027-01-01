#!/usr/bin/env python3
"""Refuse lab/ changes on main unless every pushed lab/ commit came through a merged PR.

Run on push to main. The Lab workflow calls this before deploy; a direct push
(or any commit in the pushed range that touches lab/ and is not associated
with a merged pull request) fails with a clear message and the deploy job does
not run. The check fails closed: if the GitHub API cannot answer, the gate
fails instead of trusting the commit subject or a merge commit shape.
"""
from __future__ import annotations

import json
import os
import subprocess
import sys
import urllib.error
import urllib.request


class ApiError(RuntimeError):
    """The GitHub API could not give a trustworthy answer."""


def run(*args: str) -> str:
    proc = subprocess.run(args, text=True, capture_output=True)
    if proc.returncode != 0:
        raise RuntimeError((proc.stderr or proc.stdout).strip())
    return proc.stdout


def pushed_commits(before: str, sha: str) -> list[str]:
    """Commits in the pushed range, newest first."""
    if not before or set(before) == {"0"}:
        out = run("git", "rev-list", sha)
    else:
        out = run("git", "rev-list", f"{before}..{sha}")
    return [line.strip() for line in out.splitlines() if line.strip()]


def commit_changed_files(commit: str) -> list[str]:
    """Paths changed by one commit, relative to its first parent (or root)."""
    parents = run("git", "rev-list", "--parents", "-n", "1", commit).split()[1:]
    if not parents:
        out = run("git", "diff-tree", "--root", "--no-commit-id", "--name-only", "-r", commit)
    else:
        # For a merge commit this is what the merge introduced relative to
        # the branch it merged into (the first parent).
        out = run("git", "diff", "--name-only", parents[0], commit)
    return [line.strip() for line in out.splitlines() if line.strip()]


def touches_lab(paths: list[str]) -> bool:
    return any(path == "lab" or path.startswith("lab/") for path in paths)


def api_merged_pr(sha: str, token: str, repo: str) -> bool:
    """Return True only when the GitHub API says this commit belongs to a merged PR.

    Raises ApiError on any transport, authentication, HTTP or response-shape
    failure. An empty list is an answer (no associated PR) and returns False.
    """
    if not token:
        raise ApiError("GH_TOKEN or GITHUB_TOKEN is not set")
    if not repo:
        raise ApiError("GITHUB_REPOSITORY is not set")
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
            raw = resp.read().decode("utf-8")
    except urllib.error.HTTPError as exc:
        raise ApiError(f"GitHub API returned HTTP {exc.code} for commit {sha[:12]}") from exc
    except Exception as exc:  # noqa: BLE001 - fail closed on any transport error
        raise ApiError(f"GitHub API request failed for commit {sha[:12]}: {exc}") from exc
    try:
        pulls = json.loads(raw)
    except json.JSONDecodeError as exc:
        raise ApiError(f"GitHub API returned invalid JSON for commit {sha[:12]}") from exc
    if not isinstance(pulls, list):
        raise ApiError(f"GitHub API returned no pull request list for commit {sha[:12]}")
    return any(isinstance(pull, dict) and pull.get("merged_at") for pull in pulls)


def main(env: dict[str, str] | None = None, api=None) -> int:
    env = os.environ if env is None else env
    api = api_merged_pr if api is None else api
    sha = env.get("GITHUB_SHA", "").strip()
    before = env.get("GITHUB_EVENT_BEFORE", "").strip()
    token = (env.get("GH_TOKEN") or env.get("GITHUB_TOKEN") or "").strip()
    repo = env.get("GITHUB_REPOSITORY", "").strip()
    if not sha:
        print("error: GITHUB_SHA is not set", file=sys.stderr)
        return 2
    try:
        commits = pushed_commits(before, sha)
    except RuntimeError as exc:
        print(f"::error::Lab PR-only gate could not read pushed commit range: {exc}", file=sys.stderr)
        return 1

    lab_commits: list[str] = []
    for commit in commits:
        try:
            paths = commit_changed_files(commit)
        except RuntimeError as exc:
            print(f"::error::Lab PR-only gate could not inspect commit {commit[:12]}: {exc}", file=sys.stderr)
            return 1
        if touches_lab(paths):
            lab_commits.append(commit)

    if not lab_commits:
        print("Lab PR-only gate: no lab/ path changed in this push; nothing to gate")
        return 0

    failed = False
    for commit in lab_commits:
        try:
            merged = api(commit, token, repo)
        except ApiError as exc:
            print(
                f"::error::Lab PR-only gate could not verify commit {commit[:12]}: {exc}; failing closed",
                file=sys.stderr,
            )
            failed = True
            continue
        if not merged:
            print(
                f"::error::commit {commit[:12]} touches lab/ but is not associated with a merged pull request. "
                "Only pull requests from a branch named lab/<topic> may change lab/ and deploy. "
                "Open a pull request, pass the required checks and behaviour diff, and let the owner merge it.",
                file=sys.stderr,
            )
            failed = True
    if failed:
        return 1

    print(
        f"Lab PR-only gate: all {len(lab_commits)} lab/ commit(s) in the pushed range "
        "belong to merged pull requests"
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
