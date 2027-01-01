#!/usr/bin/env python3
"""Unit tests for check_lab_pr_gate.py (no network access)."""
from __future__ import annotations

import contextlib
import io
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parent))
import check_lab_pr_gate as gate  # noqa: E402


def git(repo: Path, *args: str) -> str:
    proc = subprocess.run(
        ["git", "-C", str(repo), *args],
        text=True,
        capture_output=True,
        env={**os.environ, "GIT_CONFIG_NOSYSTEM": "1"},
    )
    if proc.returncode != 0:
        raise RuntimeError(proc.stderr or proc.stdout)
    return proc.stdout.strip()


class GateTests(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        self.repo = Path(self.tmp.name)
        git(self.repo, "init", "-q")
        git(self.repo, "config", "user.name", "Test")
        git(self.repo, "config", "user.email", "test@example.com")
        (self.repo / "README.md").write_text("base\n", encoding="utf-8")
        git(self.repo, "add", "README.md")
        git(self.repo, "commit", "-q", "-m", "base")
        self.base = git(self.repo, "rev-parse", "HEAD")

    def tearDown(self) -> None:
        self.tmp.cleanup()

    def commit_file(self, name: str, text: str, message: str) -> str:
        path = self.repo / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text, encoding="utf-8")
        git(self.repo, "add", name)
        git(self.repo, "commit", "-q", "-m", message)
        return git(self.repo, "rev-parse", "HEAD")

    def run_gate(self, before: str, sha: str, api) -> tuple[int, str, str]:
        out = io.StringIO()
        err = io.StringIO()
        old_cwd = os.getcwd()
        try:
            os.chdir(self.repo)
            with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
                code = gate.main(
                    {
                        "GITHUB_SHA": sha,
                        "GITHUB_EVENT_BEFORE": before,
                        "GH_TOKEN": "test-token",
                        "GITHUB_REPOSITORY": "owner/repo",
                    },
                    api=api,
                )
        finally:
            os.chdir(old_cwd)
        return code, out.getvalue(), err.getvalue()

    def test_direct_push_fails(self) -> None:
        sha = self.commit_file("lab/foo.txt", "x\n", "direct lab change")
        code, _out, err = self.run_gate(self.base, sha, lambda _sha, _token, _repo: False)
        self.assertEqual(code, 1)
        self.assertIn("not associated with a merged pull request", err)
        self.assertIn(sha[:12], err)

    def test_multi_commit_push_with_one_direct_commit_fails(self) -> None:
        first = self.commit_file("lab/one.txt", "1\n", "merged lab change")
        second = self.commit_file("lab/two.txt", "2\n", "direct lab change")
        seen: list[str] = []

        def api(sha: str, _token: str, _repo: str) -> bool:
            seen.append(sha)
            return sha == first

        code, _out, err = self.run_gate(self.base, second, api)
        self.assertEqual(code, 1)
        self.assertEqual(set(seen), {first, second})
        self.assertIn(second[:12], err)
        self.assertIn("not associated with a merged pull request", err)

    def test_merged_pull_request_passes(self) -> None:
        sha = self.commit_file("lab/foo.txt", "x\n", "merged lab change")
        code, out, err = self.run_gate(self.base, sha, lambda _sha, _token, _repo: True)
        self.assertEqual(code, 0)
        self.assertEqual(err, "")
        self.assertIn("belong to merged pull requests", out)

    def test_api_failure_fails_closed(self) -> None:
        sha = self.commit_file("lab/foo.txt", "x\n", "lab change")

        def api(_sha: str, _token: str, _repo: str) -> bool:
            raise gate.ApiError("GitHub API returned HTTP 502")

        code, _out, err = self.run_gate(self.base, sha, api)
        self.assertEqual(code, 1)
        self.assertIn("failing closed", err)
        self.assertIn("HTTP 502", err)

    def test_api_missing_token_fails_closed(self) -> None:
        sha = self.commit_file("lab/foo.txt", "x\n", "lab change")
        with self.assertRaises(gate.ApiError):
            gate.api_merged_pr(sha, "", "owner/repo")

    def test_api_transport_error_fails_closed(self) -> None:
        sha = self.commit_file("lab/foo.txt", "x\n", "lab change")
        with mock.patch.object(
            gate.urllib.request, "urlopen", side_effect=OSError("network down")
        ):
            with self.assertRaises(gate.ApiError) as ctx:
                gate.api_merged_pr(sha, "token", "owner/repo")
        self.assertIn("network down", str(ctx.exception))


if __name__ == "__main__":
    unittest.main(verbosity=2)
