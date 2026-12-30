#!/usr/bin/env python3
"""Unit tests for the pq-doctor bot."""

from __future__ import annotations

import json
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "pq-bot"))

import pq_bot  # noqa: E402


def make_index() -> dict:
    def product(pid, name, versions, category="", deciding="", line_depth=1):
        return {
            "id": pid,
            "name": name,
            "category": category,
            "line_depth": line_depth,
            "deciding_component": deciding or f"{name} TLS stack decides",
            "url": f"https://postquantumindex.org/{pid}/",
            "versions": versions,
            "cases": [],
        }

    def version(ver, state, kex="", variants=None, lts=False):
        return {
            "version": ver,
            "state": state,
            "headline": "PQ ready by default" if state == "ready" else "Not PQ ready" if state == "not_ready" else "PQ ready after configuration",
            "key_exchange": kex,
            "url": f"https://postquantumindex.org/x/{ver}/",
            "variants": variants or [],
            "lts": lts,
        }

    index = {
        "schema": "postquantumindex.verdicts",
        "schema_version": "1.0",
        "generated_at": "2026-12-28T00:01:01Z",
        "products": [
            product("nginx", "nginx", [
                version("1.31", "ready", "X25519MLKEM768", [{"variant": "debian", "state": "ready", "case_key": "nginx/1.31/server/default/debian", "evidence_url": "https://postquantumindex.org/nginx/1.31/#case-nginx-1.31-server-default-debian"}], True),
                version("1.30", "ready", "X25519MLKEM768", [{"variant": "debian", "state": "ready"}, {"variant": "alpine", "state": "ready"}]),
                version("1.27", "not_ready", "X25519", [{"variant": "debian", "state": "not_ready"}, {"variant": "alpine", "state": "not_ready"}]),
            ], "web", "base image OpenSSL build decides"),
            product("mysql", "MySQL", [
                version("9.7", "ready", "X25519MLKEM768"),
                version("8.4", "not_ready", "X25519"),
            ], "databases", "MySQL TLS defaults decide"),
            product("python", "Python", [
                version("3.14", "ready", "X25519MLKEM768", [{"variant": "debian-slim", "state": "ready"}, {"variant": "alpine", "state": "ready"}]),
                version("3.11", "ready", "X25519MLKEM768", [{"variant": "debian-slim", "state": "ready"}, {"variant": "alpine", "state": "ready"}]),
                version("3.10", "ready", "X25519MLKEM768", [{"variant": "debian-slim", "state": "ready"}]),
                version("3.9", "ready", "X25519MLKEM768", [{"variant": "debian-slim", "state": "ready"}]),
                version("3.8", "not_ready", "X25519", [{"variant": "debian-slim", "state": "not_ready"}, {"variant": "alpine", "state": "not_ready"}]),
            ], "languages", "base image OpenSSL build decides", 2),
            product("alpine", "Alpine Linux", [
                version("3.25", "ready", "X25519MLKEM768"),
                version("3.24", "ready", "X25519MLKEM768"),
                version("3.23", "ready", "X25519MLKEM768"),
                version("3.22", "ready", "X25519MLKEM768"),
                version("3.21", "ready", "X25519MLKEM768"),
                version("3.20", "not_ready", "X25519"),
            ], "linux", "system OpenSSL build and crypto policy decide", 2),
            product("go", "Go", [
                version("1.24", "ready", "X25519MLKEM768"),
                version("1.23", "not_ready", "X25519"),
            ], "languages", "Go toolchain used to build it decides"),
            product("postgresql", "PostgreSQL", [
                version("18", "after_config", "X25519MLKEM768"),
                version("17", "not_ready", "secp256r1"),
            ], "databases", "PostgreSQL ssl_groups and OpenSSL decide"),
            product("node", "Node.js", [
                version("24", "ready", "X25519MLKEM768", [], True),
                version("23", "not_ready", "X25519"),
            ], "languages", "bundled OpenSSL decides"),
            product("rust", "rustls", [
                version("0.23", "ready", "X25519MLKEM768"),
                version("0.22", "not_ready", "X25519"),
            ], "crypto-libraries", "bundled rustls and crypto provider decide"),
            product("php", "PHP", [
                version("8.4", "ready", "X25519MLKEM768"),
            ], "languages", "base image OpenSSL build decides"),
            product("ruby", "Ruby", [
                version("3.4", "ready", "X25519MLKEM768"),
                version("3.3", "not_ready", "X25519"),
            ], "languages", "base image OpenSSL build decides"),
        ],
    }
    index["products"][0]["cases"] = [
        {"key": "nginx/1.31/server/default/debian", "receipt_url": "https://postquantumindex.org/data/signed/results/nginx-1.31-server-default-debian.json"}
    ]
    return index


def git(repo: Path, *args: str) -> None:
    subprocess.run(["git", "-C", str(repo), *args], check=True, capture_output=True, text=True)


def make_repo(files: dict[str, str]) -> tuple[tempfile.TemporaryDirectory, Path]:
    tmp = tempfile.TemporaryDirectory()
    repo = Path(tmp.name)
    git(repo, "init", "-q", "-b", "main")
    git(repo, "config", "user.name", "test")
    git(repo, "config", "user.email", "test@example.invalid")
    for name, text in files.items():
        path = repo / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text, encoding="utf-8")
    git(repo, "add", "-A")
    git(repo, "commit", "-q", "-m", "base")
    return tmp, repo


class PqBotTests(unittest.TestCase):
    def setUp(self):
        self.tmp_index = tempfile.TemporaryDirectory()
        self.index_path = Path(self.tmp_index.name) / "index.json"
        self.index_path.write_text(json.dumps(make_index()), encoding="utf-8")
        self.eol_path = Path(self.tmp_index.name) / "eol.json"
        self.eol_data = {
            "products": {
                "python": {"cycles": {"3.9": {"eol": "2025-10-31"}, "3.10": {"eol": "2026-10-01"}}},
                "alpine": {"cycles": {"3.21": {"eol": "2026-11-01"}, "3.22": {"eol": "2027-05-01"}}},
            }
        }
        self.eol_path.write_text(json.dumps(self.eol_data), encoding="utf-8")
        self.index = pq_bot.load_index(str(self.index_path))

    def tearDown(self):
        self.tmp_index.cleanup()

    def test_config_parser_and_example(self):
        cfg = pq_bot.parse_simple_yaml((ROOT / "examples" / "pq-bot.yml").read_text())
        self.assertEqual(cfg["version"], 1)
        self.assertTrue(cfg["comment"]["enabled"])
        self.assertEqual(cfg["comment"]["fail-on"], "never")
        self.assertFalse(cfg["upgrade"]["enabled"])
        self.assertEqual(cfg["upgrade"]["labels"], ["pq-upgrade"])
        self.assertIn("Dockerfile", cfg["upgrade"]["paths"])

    def test_parses_dockerfile_and_lockfiles(self):
        artifacts = pq_bot.parse_file(
            self.index,
            "Dockerfile",
            "FROM nginx:1.27\nFROM postgres:17\n",
        )
        self.assertEqual([a.ref for a in artifacts], ["nginx:1.27", "postgres:17"])
        self.assertEqual(artifacts[0].state, "not_ready")
        self.assertEqual(artifacts[1].state, "not_ready")
        self.assertEqual(pq_bot.parse_file(self.index, "package.json", '{"engines":{"node":">=24.1"}}')[0].product_id, "node")
        self.assertEqual(pq_bot.parse_file(self.index, "package-lock.json", '{"packages":{"":{"engines":{"node":"23.1.0"}}}}')[0].state, "not_ready")
        self.assertEqual(pq_bot.parse_file(self.index, "pyproject.toml", 'requires-python = ">=3.12"\n')[0].product_id, "python")
        self.assertEqual(pq_bot.parse_file(self.index, "go.mod", "module x\n\ngo 1.24\n")[0].product_id, "go")
        self.assertEqual(pq_bot.parse_file(self.index, "Cargo.lock", '[[package]]\nname = "rustls"\nversion = "0.22.1"\n')[0].product_id, "rust")
        self.assertEqual(pq_bot.parse_file(self.index, "composer.json", '{"require":{"php":"^8.4"}}')[0].product_id, "php")
        self.assertEqual(pq_bot.parse_file(self.index, "Gemfile", 'ruby "3.4.1"\n')[0].product_id, "ruby")
        self.assertEqual(pq_bot.parse_file(self.index, "requirements.txt", "python==3.12\n")[0].product_id, "python")

    def test_comment_rows_detect_improvement_and_evidence(self):
        tmp, repo = make_repo({"Dockerfile": "FROM nginx:1.27\n"})
        try:
            base = subprocess.check_output(["git", "-C", str(repo), "rev-parse", "HEAD"], text=True).strip()
            (repo / "Dockerfile").write_text("FROM nginx:1.31\n", encoding="utf-8")
            git(repo, "add", "Dockerfile")
            git(repo, "commit", "-q", "-m", "bump")
            head = subprocess.check_output(["git", "-C", str(repo), "rev-parse", "HEAD"], text=True).strip()
            rows = pq_bot.build_comment_rows(self.index, repo, base, head, ["Dockerfile"])
            self.assertEqual(len(rows), 1)
            self.assertEqual(rows[0]["before_state"], "not_ready")
            self.assertEqual(rows[0]["after_state"], "ready")
            self.assertEqual(rows[0]["change"], "improved")
            self.assertIn("nginx/1.31", rows[0]["evidence_url"])
            self.assertIn("signed/results/nginx-1.31", rows[0]["receipt_url"])
            body = pq_bot.render_comment(self.index, rows, False, "never")
            self.assertIn(pq_bot.COMMENT_MARKER, body)
            self.assertIn("improved", body)
            self.assertIn("X25519MLKEM768", body)
            self.assertIn("none needed", body)
            self.assertFalse(pq_bot.gate_failed(rows, "not-ready"))
            # A not-ready row names the nearest measured ready target.
            self.assertEqual(pq_bot.suggested_upgrade(self.index, pq_bot.parse_file(self.index, "Dockerfile", "FROM nginx:1.27\n")[0]), "1.30")
        finally:
            tmp.cleanup()

    def test_gate_and_regression(self):
        rows = [{"before_state": "ready", "after_state": "not_ready", "change": "regressed", "after_state": "not_ready"}]
        self.assertTrue(pq_bot.gate_failed(rows, "regression"))
        self.assertTrue(pq_bot.gate_failed(rows, "not-ready"))
        self.assertFalse(pq_bot.gate_failed(rows, "never"))

    def test_upgrade_planner_and_apply(self):
        tmp, repo = make_repo(
            {
                "Dockerfile": "FROM nginx:1.27-alpine\nFROM postgres:17\nFROM bitnami/nginx:1.27\nFROM nginx:1.27@sha256:abc\n",
            }
        )
        try:
            config = {
                "upgrade": {
                    "enabled": True,
                    "labels": ["pq-upgrade"],
                    "ignore": [],
                    "paths": ["Dockerfile"],
                    "max-prs": 5,
                }
            }
            plan = pq_bot.plan_upgrades(self.index, repo, config, self.eol_data)
            self.assertEqual(len(plan.proposals), 1)
            proposal = plan.proposals[0]
            self.assertEqual(proposal.product_id, "nginx")
            self.assertEqual(proposal.old_version, "1.27")
            self.assertEqual(proposal.new_version, "1.30")
            self.assertEqual(proposal.new_tag, "1.30-alpine")
            self.assertEqual(len(proposal.files), 1)
            self.assertEqual(proposal.files[0].line_no, 1)
            self.assertTrue(pq_bot.apply_upgrade(repo, proposal))
            self.assertIn("FROM nginx:1.30-alpine", (repo / "Dockerfile").read_text())
            self.assertIn("FROM postgres:17", (repo / "Dockerfile").read_text())
            body = pq_bot.render_pr_body(proposal, self.index)
            self.assertIn("1.30-alpine", body)
            self.assertIn("Not PQ ready", body)
            self.assertIn("X25519MLKEM768", body)
        finally:
            tmp.cleanup()

    def test_python_manifest_major_line_opens_issue_not_pr(self):
        tmp, repo = make_repo(
            {
                "pyproject.toml": 'requires-python = ">=3.8"\n',
                "Cargo.lock": '[[package]]\nname = "rustls"\nversion = "0.22.1"\n',
            }
        )
        try:
            config = {
                "upgrade": {
                    "enabled": True,
                    "labels": [],
                    "ignore": [],
                    "paths": ["pyproject.toml", "Cargo.lock"],
                    "max-prs": 3,
                }
            }
            plan = pq_bot.plan_upgrades(self.index, repo, config, self.eol_data)
            self.assertEqual(plan.proposals, [])
            self.assertEqual([i.product_id for i in plan.issues], ["python"])
            issue = plan.issues[0]
            self.assertEqual(issue.line, "3.8.x")
            self.assertEqual(issue.target_version, "3.11")
            self.assertEqual("No PQ ready release in the 3.8.x line", pq_bot.issue_title(issue))
        finally:
            tmp.cleanup()

    def test_depth_one_manifest_upgrade_applies(self):
        tmp, repo = make_repo(
            {
                "Gemfile": 'ruby "3.3"\n',
                "Cargo.lock": '[[package]]\nname = "rustls"\nversion = "0.22.1"\n',
            }
        )
        try:
            config = {
                "upgrade": {
                    "enabled": True,
                    "labels": [],
                    "ignore": [],
                    "paths": ["Gemfile", "Cargo.lock"],
                    "max-prs": 3,
                }
            }
            plan = pq_bot.plan_upgrades(self.index, repo, config, self.eol_data)
            self.assertEqual([p.product_id for p in plan.proposals], ["ruby"])
            proposal = plan.proposals[0]
            self.assertEqual(proposal.old_version, "3.3")
            self.assertEqual(proposal.new_version, "3.4")
            self.assertTrue(pq_bot.apply_upgrade(repo, proposal))
            self.assertIn('ruby "3.4"', (repo / "Gemfile").read_text())
            self.assertIn("Change type: **minor**", pq_bot.render_pr_body(proposal, self.index))
        finally:
            tmp.cleanup()

    def test_mysql_major_bump_opens_issue_not_pr(self):
        tmp, repo = make_repo({"Dockerfile": "FROM mysql:8.4\n"})
        try:
            config = {"upgrade": {"enabled": True, "paths": ["Dockerfile"], "max-prs": 3}}
            plan = pq_bot.plan_upgrades(self.index, repo, config, self.eol_data)
            self.assertEqual(plan.proposals, [])
            self.assertEqual([i.product_id for i in plan.issues], ["mysql"])
            issue = plan.issues[0]
            self.assertEqual(issue.major, 8)
            self.assertEqual("No PQ ready release in the 8.x line", pq_bot.issue_title(issue))
            body = pq_bot.render_issue_body(issue, self.index)
            self.assertIn("No PQ ready release in the 8.x line", body)
            self.assertIn(pq_bot.issue_marker(issue), body)
            self.assertIn("evidence", body.lower())
        finally:
            tmp.cleanup()

    def test_untagged_image_picks_lowest_ready_version(self):
        tmp, repo = make_repo({"Dockerfile": "FROM nginx:1.27\n"})
        try:
            config = {"upgrade": {"enabled": True, "paths": ["Dockerfile"], "max-prs": 3}}
            plan = pq_bot.plan_upgrades(self.index, repo, config, self.eol_data)
            self.assertEqual(len(plan.proposals), 1)
            self.assertEqual(plan.proposals[0].new_version, "1.30")
        finally:
            tmp.cleanup()

    def test_ambiguous_untagged_variant_is_skipped(self):
        tmp, repo = make_repo({"Dockerfile": "FROM python:3.8\n"})
        try:
            config = {"upgrade": {"enabled": True, "paths": ["Dockerfile"], "max-prs": 3}}
            plan = pq_bot.plan_upgrades(self.index, repo, config, self.eol_data)
            self.assertEqual(plan.proposals, [])
        finally:
            tmp.cleanup()

    def test_python_slim_is_a_major_line_issue(self):
        tmp, repo = make_repo({"Dockerfile": "FROM python:3.8-slim\n"})
        try:
            config = {"upgrade": {"enabled": True, "paths": ["Dockerfile"], "max-prs": 3}}
            plan = pq_bot.plan_upgrades(self.index, repo, config, self.eol_data)
            self.assertEqual(plan.proposals, [])
            self.assertEqual([i.product_id for i in plan.issues], ["python"])
            issue = plan.issues[0]
            self.assertEqual(issue.line, "3.8.x")
            self.assertEqual(issue.target_version, "3.11")
            self.assertEqual("No PQ ready release in the 3.8.x line", pq_bot.issue_title(issue))
            self.assertEqual("major", pq_bot.change_kind("3.8", "3.10", 2))
        finally:
            tmp.cleanup()

    def test_alpine_320_is_a_major_line_issue(self):
        tmp, repo = make_repo({"Dockerfile": "FROM alpine:3.20\n"})
        try:
            config = {"upgrade": {"enabled": True, "paths": ["Dockerfile"], "max-prs": 3}}
            plan = pq_bot.plan_upgrades(self.index, repo, config, self.eol_data)
            self.assertEqual(plan.proposals, [])
            self.assertEqual([i.product_id for i in plan.issues], ["alpine"])
            issue = plan.issues[0]
            self.assertEqual(issue.line, "3.20.x")
            self.assertEqual(issue.target_version, "3.22")
            self.assertEqual("No PQ ready release in the 3.20.x line", pq_bot.issue_title(issue))
            self.assertEqual("major", pq_bot.change_kind("3.20", "3.22", 2))
        finally:
            tmp.cleanup()

    def test_variant_mismatch_is_skipped(self):
        tmp, repo = make_repo({"Dockerfile": "FROM python:3.8-slim-bookworm\n"})
        try:
            config = {"upgrade": {"enabled": True, "paths": ["Dockerfile"], "max-prs": 3}}
            plan = pq_bot.plan_upgrades(self.index, repo, config, self.eol_data)
            self.assertEqual(plan.proposals, [])
        finally:
            tmp.cleanup()

    def test_digest_pinned_line_is_left_untouched(self):
        tmp, repo = make_repo({"Dockerfile": "FROM nginx:1.27@sha256:abc\n"})
        try:
            config = {"upgrade": {"enabled": True, "paths": ["Dockerfile"], "max-prs": 3}}
            plan = pq_bot.plan_upgrades(self.index, repo, config, self.eol_data)
            self.assertEqual(plan.proposals, [])
            self.assertEqual(plan.issues, [])
            self.assertIn("FROM nginx:1.27@sha256:abc", (repo / "Dockerfile").read_text())
            artifact = pq_bot.parse_file(self.index, "Dockerfile", "FROM nginx:1.27@sha256:abc\n")[0]
            fake = pq_bot.UpgradeProposal(
                "nginx", "nginx", "1.27", "1.30", "1.27", "1.30",
                artifact.match, self.index.products["nginx"].versions[1], [artifact],
            )
            self.assertFalse(pq_bot.apply_upgrade(repo, fake))
            self.assertIn("@sha256:abc", (repo / "Dockerfile").read_text())
        finally:
            tmp.cleanup()

    def test_no_config_upgrade_mode_does_nothing(self):
        tmp, repo = make_repo({"Dockerfile": "FROM nginx:1.27\n"})
        try:
            import io
            from contextlib import redirect_stdout

            out = io.StringIO()
            with redirect_stdout(out):
                code = pq_bot.main([
                    "--mode", "upgrade",
                    "--repo-dir", str(repo),
                    "--config", ".github/pq.yml",
                    "--index-source", str(self.index_path),
                    "--dry-run",
                ])
            self.assertEqual(code, 0)
            self.assertIn("disabled", out.getvalue())
            self.assertNotIn("--- PR", out.getvalue())
        finally:
            tmp.cleanup()

    def test_eol_target_is_never_proposed(self):
        tmp, repo = make_repo({"Dockerfile": "FROM nginx:1.27\n"})
        try:
            eol = {"products": {"nginx": {"cycles": {"1.30": {"eol": "2026-01-01"}}}}}
            config = {"upgrade": {"enabled": True, "paths": ["Dockerfile"], "max-prs": 3}}
            plan = pq_bot.plan_upgrades(self.index, repo, config, eol)
            self.assertEqual(len(plan.proposals), 1)
            self.assertEqual(plan.proposals[0].new_version, "1.31")
            eol_all = {"products": {"nginx": {"cycles": {
                "1.30": {"eol": "2026-01-01"},
                "1.31": {"eol": "2026-01-01"},
            }}}}
            plan = pq_bot.plan_upgrades(self.index, repo, config, eol_all)
            self.assertEqual(plan.proposals, [])
        finally:
            tmp.cleanup()

    def test_pr_body_contains_change_type_deciding_component_and_warning(self):
        tmp, repo = make_repo({"Dockerfile": "FROM nginx:1.27\n"})
        try:
            config = {"upgrade": {"enabled": True, "paths": ["Dockerfile"], "max-prs": 3}}
            plan = pq_bot.plan_upgrades(self.index, repo, config, self.eol_data)
            body = pq_bot.render_pr_body(plan.proposals[0], self.index)
            self.assertIn("Change type: **minor**", body)
            self.assertIn("Deciding component:", body)
            self.assertIn("base image OpenSSL build decides", body)
            self.assertIn("Read the upstream release notes before merging.", body)
            self.assertNotIn("This PR only updates the version tag.", body)
        finally:
            tmp.cleanup()

    def test_gitlab_and_bitbucket_provider_apis(self):
        class FakeGitLab(pq_bot.GitLabAPI):
            def __init__(self):
                super().__init__("https://gitlab.example/api/v4", "42", "token")
                self.calls = []

            def request(self, method, path, data=None):
                self.calls.append((method, path, data))
                if method == "GET" and "/notes" in path:
                    return [{"id": 7, "body": "<!-- pq-doctor-bot --> old"}]
                if method == "GET" and "/merge_requests?" in path:
                    return []
                return {}

        gl = FakeGitLab()
        self.assertEqual(gl.upsert_comment(9, "new"), "updated")
        self.assertEqual(gl.calls[-1][0], "PUT")
        self.assertIn("/merge_requests/9/notes/7", gl.calls[-1][1])
        self.assertEqual(gl.upsert_pull_request("pq-bot/nginx", "main", "title", "body"), "created")
        self.assertEqual(gl.calls[-1][0], "POST")
        self.assertEqual(gl.calls[-1][2]["source_branch"], "pq-bot/nginx")

        class FakeBitbucket(pq_bot.BitbucketAPI):
            def __init__(self):
                super().__init__("workspace/repo", token="token")
                self.calls = []

            def request(self, method, path, data=None):
                self.calls.append((method, path, data))
                if method == "GET" and "/comments" in path:
                    return {"values": [{"id": 5, "content": {"raw": "<!-- pq-doctor-bot --> old"}}]}
                if method == "GET" and "/pullrequests?" in path:
                    return {"values": []}
                return {}

        bb = FakeBitbucket()
        self.assertEqual(bb.upsert_comment(4, "new"), "updated")
        self.assertEqual(bb.calls[-1][0], "PUT")
        self.assertIn("/comments/5", bb.calls[-1][1])
        self.assertEqual(bb.upsert_pull_request("pq-bot/nginx", "main", "title", "body"), "created")
        self.assertEqual(bb.calls[-1][0], "POST")
        self.assertEqual(bb.calls[-1][2]["source"]["branch"]["name"], "pq-bot/nginx")

    def test_gitlab_and_bitbucket_contexts(self):
        env = {
            "GITLAB_CI": "true",
            "CI_PROJECT_ID": "42",
            "CI_PROJECT_PATH": "group/repo",
            "CI_API_V4_URL": "https://gitlab.example/api/v4",
            "CI_MERGE_REQUEST_IID": "9",
            "CI_MERGE_REQUEST_DIFF_BASE_SHA": "abc",
            "CI_COMMIT_SHA": "def",
            "CI_DEFAULT_BRANCH": "main",
            "CI_MERGE_REQUEST_SOURCE_BRANCH_NAME": "feature",
            "CI_MERGE_REQUEST_TARGET_BRANCH_NAME": "main",
        }
        with mock.patch.dict(os.environ, env, clear=True):
            ctx = pq_bot.gitlab_context(Path("."))
        self.assertEqual(ctx["provider"], "gitlab")
        self.assertEqual(ctx["project_id"], "42")
        self.assertEqual(ctx["pr_number"], "9")
        self.assertEqual(ctx["base_sha"], "abc")
        bb_env = {
            "BITBUCKET_REPO_FULL_NAME": "workspace/repo",
            "BITBUCKET_PR_ID": "4",
            "BITBUCKET_COMMIT": "abc",
            "BITBUCKET_PR_DESTINATION_BRANCH": "main",
            "BITBUCKET_PR_DESTINATION_COMMIT": "def",
        }
        with mock.patch.dict(os.environ, bb_env, clear=True):
            bb = pq_bot.bitbucket_context(Path("."))
        self.assertEqual(bb["provider"], "bitbucket")
        self.assertEqual(bb["repo"], "workspace/repo")
        self.assertEqual(bb["pr_number"], "4")
        self.assertEqual(bb["base_sha"], "def")

    def test_dry_run_comment_cli(self):
        tmp, repo = make_repo({"Dockerfile": "FROM nginx:1.27\n"})
        try:
            base = subprocess.check_output(["git", "-C", str(repo), "rev-parse", "HEAD"], text=True).strip()
            (repo / "Dockerfile").write_text("FROM nginx:1.31\n", encoding="utf-8")
            git(repo, "add", "Dockerfile")
            git(repo, "commit", "-q", "-m", "bump")
            head = subprocess.check_output(["git", "-C", str(repo), "rev-parse", "HEAD"], text=True).strip()
            import io
            from contextlib import redirect_stdout

            out = io.StringIO()
            with redirect_stdout(out):
                code = pq_bot.main([
                    "--mode", "comment",
                    "--repo-dir", str(repo),
                    "--config", ".github/pq.yml",
                    "--index-source", str(self.index_path),
                    "--base-ref", base,
                    "--head-ref", head,
                    "--changed-files", "Dockerfile",
                    "--dry-run",
                ])
            self.assertEqual(code, 0)
            self.assertIn("PQ Doctor Bot", out.getvalue())
            self.assertIn("nginx/1.31", out.getvalue())
        finally:
            tmp.cleanup()


if __name__ == "__main__":
    unittest.main()
