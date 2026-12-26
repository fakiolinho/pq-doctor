#!/usr/bin/env python3
"""Unit tests for the Post-Quantum Index generator and CI helpers."""

from __future__ import annotations

import json
import subprocess
import sys
import tempfile
import unittest
from datetime import datetime, timezone
from pathlib import Path
from unittest import mock

import yaml

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT / "scripts") not in sys.path:
    sys.path.insert(0, str(ROOT / "scripts"))

import build_index  # noqa: E402
import index_ci  # noqa: E402
import index_lib as lib  # noqa: E402


def product(case_list, *, pid="demo", published=True):
    return {
        "id": pid,
        "name": "Demo",
        "category": "web",
        "homepage": "https://example.invalid/",
        "security_contact": "security@example.invalid",
        "wave": 1,
        "summary": "Demo product.",
        "published": published,
        "cases": case_list,
    }


def case(version="1.0", config="default", **extra):
    data = {
        "version": version,
        "platform": "docker.io/library/demo:1.0",
        "role": "server",
        "harness": "server-tls",
        "target": "https://subject:443",
        "check": "tls",
        "config": config,
    }
    data.update(extra)
    return data


class IndexTests(unittest.TestCase):
    def test_case_key_and_duplicate_detection(self):
        p = product([case()])
        self.assertEqual(lib.case_key(p, p["cases"][0]), "demo/1.0/server/default/docker")
        with self.assertRaises(ValueError):
            lib.all_case_keys([p, product([case()])])

    def test_verdict_mapping_and_selection(self):
        self.assertEqual(lib.verdict_from_status("pq"), "ready")
        self.assertEqual(lib.verdict_from_status("not_pq"), "not_ready")
        self.assertEqual(lib.verdict_from_status("partial"), "partial")
        self.assertEqual(lib.verdict_from_status("unknown"), "unknown")
        report = {
            "findings": [
                {"id": "a:one", "check": "other", "status": "not_pq", "detail": "x", "evidence": {}},
                {
                    "id": "tls:subject-443",
                    "check": "tls",
                    "status": "pq",
                    "detail": "TLS 1.3, X25519MLKEM768",
                    "evidence": {"key_exchange": "X25519MLKEM768", "signature": "RSA_PSS_SHA256"},
                },
            ]
        }
        p = product([case()])
        result = lib.build_result(
            p,
            p["cases"][0],
            report,
            version_exact="1.0.1",
            platform_digest="sha256:abc",
            tested_at="2027-01-04T05:00:00Z",
            run_url="https://example.invalid/run",
            raw_report="index/results/raw/2027-01-04/demo.json",
            pq_doctor_version="0.61.0",
        )
        self.assertEqual(result["verdict"], "ready")
        self.assertEqual(result["key_exchange"], "X25519MLKEM768")
        self.assertEqual(result["signature"], "RSA_PSS_SHA256")
        self.assertEqual(result["evidence_level"], "negotiated")

    def test_headlines_and_first_ready_versions(self):
        p = product(
            [
                case(version="1.0"),
                case(version="2.0"),
                case(
                    version="2.0",
                    config="hybrid",
                    config_label="ssl_groups = X25519MLKEM768",
                    config_file="harness/server-tls/demo/hybrid.conf",
                    config_doc="https://example.invalid/docs",
                ),
            ]
        )
        results = {
            "demo/1.0/server/default/docker": {
                "key": "demo/1.0/server/default/docker",
                "id": "demo",
                "verdict": "not_ready",
                "tested_at": "2027-01-04T05:00:00Z",
            },
            "demo/2.0/server/default/docker": {
                "key": "demo/2.0/server/default/docker",
                "id": "demo",
                "verdict": "not_ready",
                "tested_at": "2027-01-04T05:00:00Z",
            },
            "demo/2.0/server/hybrid/docker": {
                "key": "demo/2.0/server/hybrid/docker",
                "id": "demo",
                "verdict": "ready",
                "tested_at": "2027-01-04T05:00:00Z",
            },
        }
        info = lib.headline_for_version(p, "2.0", results)
        self.assertEqual(info["headline"], lib.HEADLINE_READY_CONFIG)
        self.assertEqual(lib.first_ready_versions(p, results), (None, "2.0"))
        stale = lib.headline_for_version(p, "1.0", results)
        self.assertEqual(stale["headline"], lib.HEADLINE_NOT_READY)

    def test_lts_versions_are_flagged_only_when_listed(self):
        p = product([case(version="1.0"), case(version="2.0")])
        p["lts_versions"] = ["2.0"]
        self.assertTrue(lib.is_lts(p, "2.0"))
        self.assertFalse(lib.is_lts(p, "1.0"))
        self.assertFalse(lib.is_lts(product([case()]), "1.0"))

    def test_snapshot_manifest_hashes_every_published_file(self):
        import index_snapshot as snapshot
        files = {
            "latest.json": b'{"generated_at":"2027-01-04T05:00:00Z","pq_doctor_version":"0.61.0"}\n',
            "raw/2027-01-04/demo.json": b'{"findings":[]}\n',
        }
        manifest = snapshot.build_manifest(files)
        self.assertEqual(manifest["file_count"], 2)
        self.assertEqual([f["path"] for f in manifest["files"]], ["latest.json", "raw/2027-01-04/demo.json"])
        self.assertEqual(manifest, snapshot.build_manifest(dict(reversed(list(files.items())))))

    def test_evidence_level_without_key_exchange_is_configured(self):
        policy = {"detail": "DEFAULT: OpenSSL group list has no ML-KEM", "status": "not_pq"}
        self.assertEqual(lib.evidence_level_for(policy, "host", ""), "configured")
        inferred = {"detail": "OpenSSL 3.5 supports X25519MLKEM768 (inferred)", "status": "pq"}
        self.assertEqual(lib.evidence_level_for(inferred, "host", "X25519MLKEM768"), "configured")
        handshake = {
            "detail": "TLS 1.3, negotiates X25519MLKEM768",
            "status": "pq",
            "evidence": {"protocol": "tls", "key_exchange": "X25519MLKEM768"},
        }
        self.assertEqual(lib.evidence_level_for(handshake, "server-tls", "X25519MLKEM768"), "negotiated")

    def test_usage_shares_and_compact_dataset(self):
        p = product([case(version="1.0"), case(version="2.0")], pid="demo")
        results = {
            "demo/1.0/server/default/docker": {
                "key": "demo/1.0/server/default/docker", "id": "demo", "version": "1.0",
                "verdict": "not_ready", "tested_at": "2027-01-04T05:00:00Z",
            },
            "demo/2.0/server/default/docker": {
                "key": "demo/2.0/server/default/docker", "id": "demo", "version": "2.0",
                "verdict": "ready", "tested_at": "2027-01-04T05:00:00Z", "key_exchange": "X25519MLKEM768",
            },
        }
        entry = {"weights": {"1.0": 3, "2.0": 1}, "source": "dockerhub", "basis": "test"}
        shares = lib.usage_shares(p, results, entry)["shares"]
        self.assertEqual(shares["ready"], 25.0)
        self.assertEqual(shares["not_ready"], 75.0)
        dataset = lib.build_data_v1([p], {"generated_at": "2027-01-04T05:00:00Z"}, results, {"products": {"demo": entry}})
        self.assertEqual(dataset["schema_version"], "1.0")
        self.assertEqual(dataset["products"][0]["versions"][0]["state"], "ready")

    def test_stale_threshold(self):
        now = datetime(2027, 2, 10, tzinfo=timezone.utc)
        old = {"tested_at": "2027-01-01T00:00:00Z"}
        new = {"tested_at": "2027-02-01T00:00:00Z"}
        self.assertTrue(lib.is_stale(old, 30, now))
        self.assertFalse(lib.is_stale(new, 30, now))

    def test_generator_pages_badges_and_rss(self):
        with tempfile.TemporaryDirectory() as tmp_name:
            tmp = Path(tmp_name)
            products_dir = tmp / "products"
            products_dir.mkdir()
            p = product(
                [
                    case(version="1.0"),
                    case(
                        version="2.0",
                        config="hybrid",
                        config_label="hybrid groups",
                        config_file="cfg.conf",
                        config_doc="https://example.invalid/setting",
                    ),
                ]
            )
            (products_dir / "demo.yaml").write_text(yaml.safe_dump(p, sort_keys=False))
            cfg = tmp / "cfg.conf"
            cfg.write_text("ssl_groups = X25519MLKEM768\n")
            results = {
                "schema_version": "1",
                "generated_at": "2027-01-04T05:12:44Z",
                "pq_doctor_version": "0.61.0",
                "results": [
                    {
                        "key": "demo/1.0/server/default/docker",
                        "id": "demo",
                        "version": "1.0",
                        "version_exact": "1.0.4",
                        "platform": "docker.io/library/demo:1.0",
                        "platform_digest": "sha256:aaaa",
                        "role": "server",
                        "config": "default",
                        "verdict": "not_ready",
                        "evidence_level": "negotiated",
                        "key_exchange": "X25519",
                        "signature": "RSA_PSS_SHA256",
                        "detail": "TLS 1.3, classical only",
                        "finding_id": "tls:subject-443",
                        "pq_doctor_version": "0.61.0",
                        "tested_at": "2027-01-04T05:12:44Z",
                        "run_url": "https://example.invalid/run/1",
                        "raw_report": "index/results/raw/2027-01-04/demo.json",
                    },
                    {
                        "key": "demo/2.0/server/hybrid/docker",
                        "id": "demo",
                        "version": "2.0",
                        "version_exact": "2.0.1",
                        "platform": "docker.io/library/demo:1.0",
                        "platform_digest": "sha256:bbbb",
                        "role": "server",
                        "config": "hybrid",
                        "verdict": "ready",
                        "evidence_level": "negotiated",
                        "key_exchange": "X25519MLKEM768",
                        "signature": "RSA_PSS_SHA256",
                        "detail": "TLS 1.3, X25519MLKEM768",
                        "finding_id": "tls:subject-443",
                        "pq_doctor_version": "0.61.0",
                        "tested_at": "2027-01-04T05:12:44Z",
                        "run_url": "https://example.invalid/run/1",
                        "raw_report": "index/results/raw/2027-01-04/demo.json",
                    },
                ],
            }
            results_path = tmp / "latest.json"
            results_path.write_text(json.dumps(results))
            changelog = tmp / "changelog.yaml"
            changelog.write_text(
                yaml.safe_dump(
                    [
                        {
                            "date": "2027-01-04",
                            "key": "demo/1.0/server/default/docker",
                            "from": "unknown",
                            "to": "not_ready",
                            "cause": "harness",
                            "note": "first measurement",
                            "run_url": "https://example.invalid/run/1",
                        }
                    ],
                    sort_keys=False,
                )
            )
            config = tmp / "config.yaml"
            config.write_text(
                yaml.safe_dump(
                    {
                        "pq_doctor_version": "0.61.0",
                        "site_url": "https://postquantumindex.org/",
                        "stale_days": 30,
                        "notice_days": 0,
                        "data_license": "CC BY 4.0",
                        "attribution": "Post-Quantum Index, pq-doctor, Marios Fakiolas and HelloWorld",
                    }
                )
            )
            out_dir = tmp / "out"
            out_dir.mkdir()
            # Keep the hand-written methodology page across generation.
            (out_dir / "methodology.md").write_text("# Methodology\n", encoding="utf-8")
            with mock.patch.object(lib, "find_config_file", return_value=cfg):
                info = build_index.generate(
                    out_dir=out_dir,
                    products_dir=products_dir,
                    results_path=results_path,
                    changelog_path=changelog,
                    config_path=config,
                    now=datetime(2027, 1, 10, tzinfo=timezone.utc),
                )
            self.assertEqual(info["products"], 1)
            self.assertTrue((out_dir / "index.md").exists())
            self.assertTrue((out_dir / "demo.md").exists())
            self.assertTrue((out_dir / "summary.md").exists())
            self.assertTrue((out_dir / "changelog.xml").exists())
            self.assertTrue((out_dir / "data" / "latest.json").exists())
            badge = json.loads((out_dir / "badges" / "demo-2.0.json").read_text())
            self.assertEqual(badge["message"], "PQ ready after configuration")
            product_page = (out_dir / "demo.md").read_text()
            self.assertIn("Is Demo post-quantum ready?", product_page)
            self.assertIn("ssl_groups = X25519MLKEM768", product_page)
            self.assertIn("https://postquantumindex.org/badges/demo-2.0.json", product_page)
            self.assertIn("last tested", (out_dir / "index.md").read_text().lower())
            methodology = (out_dir / "methodology.md").read_text()
            self.assertEqual(methodology, "# Methodology\n")

    def test_collect_preserves_last_confirmed_verdict_and_drafts_changelog(self):
        with tempfile.TemporaryDirectory() as tmp_name:
            tmp = Path(tmp_name)
            results_dir = tmp / "results"
            results_dir.mkdir()
            previous = {
                "schema_version": "1",
                "generated_at": "2027-01-04T00:00:00Z",
                "pq_doctor_version": "0.61.0",
                "results": [
                    {
                        "key": "demo/1.0/server/default/docker",
                        "id": "demo",
                        "version": "1.0",
                        "version_exact": "1.0.1",
                        "platform": "docker.io/library/demo:1.0",
                        "platform_digest": "sha256:aaaa",
                        "role": "server",
                        "config": "default",
                        "verdict": "not_ready",
                        "evidence_level": "negotiated",
                        "key_exchange": "X25519",
                        "signature": "",
                        "detail": "classical",
                        "finding_id": "tls:x",
                        "pq_doctor_version": "0.61.0",
                        "tested_at": "2027-01-04T00:00:00Z",
                        "run_url": "https://example.invalid/run/old",
                        "raw_report": "index/results/raw/2027-01-04/demo.json",
                    },
                    {
                        "key": "demo/1.0/client/default/docker",
                        "id": "demo",
                        "version": "1.0",
                        "version_exact": "1.0.1",
                        "platform": "docker.io/library/demo:1.0",
                        "platform_digest": "sha256:aaaa",
                        "role": "client",
                        "config": "default",
                        "verdict": "not_ready",
                        "evidence_level": "negotiated",
                        "key_exchange": "X25519",
                        "signature": "",
                        "detail": "classical",
                        "finding_id": "tls:x",
                        "pq_doctor_version": "0.61.0",
                        "tested_at": "2027-01-04T00:00:00Z",
                        "run_url": "https://example.invalid/run/old",
                        "raw_report": "index/results/raw/2027-01-04/demo.json",
                    },
                ],
            }
            (results_dir / "latest.json").write_text(json.dumps(previous))
            incoming = tmp / "incoming"
            for name, verdict, error in [
                ("server", "unknown", "service timed out"),
                ("client", "ready", None),
            ]:
                out = incoming / f"artifact-{name}"
                out.mkdir(parents=True)
                key = f"demo/1.0/{name}/default/docker"
                record = {
                    "key": key,
                    "id": "demo",
                    "version": "1.0",
                    "version_exact": "1.0.1",
                    "platform": "docker.io/library/demo:1.0",
                    "platform_digest": "sha256:aaaa",
                    "role": name,
                    "config": "default",
                    "verdict": verdict,
                    "evidence_level": "negotiated",
                    "key_exchange": "",
                    "signature": "",
                    "detail": error or "TLS 1.3 ready",
                    "finding_id": None if error else "tls:x",
                    "pq_doctor_version": "0.61.0",
                    "tested_at": "2027-01-11T05:00:00Z",
                    "run_url": "https://example.invalid/run/new",
                    "raw_report": None if error else f"index/results/raw/2027-01-11/{name}.json",
                    "error": error,
                }
                (out / "result.json").write_text(json.dumps(record))
                if not error:
                    (out / "raw.json").write_text(json.dumps({"findings": []}))
            changelog = tmp / "changelog.yaml"
            changelog.write_text("[]\n")
            config = tmp / "config.yaml"
            config.write_text(
                yaml.safe_dump({"pq_doctor_version": "0.61.0", "stale_days": 30, "notice_days": 0})
            )
            args = argparse_namespace(
                incoming=str(incoming),
                results_dir=str(results_dir),
                changelog=str(changelog),
                config=str(config),
                result_schema=str(lib.INDEX_DIR / "schema" / "result.schema.json"),
                date="2027-01-11",
                now="2027-01-11T05:00:00Z",
                run_url="https://example.invalid/run/new",
                pq_doctor_version="0.61.0",
                diff_json=str(tmp / "diff.json"),
                summary_out=str(tmp / "summary.md"),
                github_summary="",
            )
            self.assertEqual(index_ci.cmd_collect(args), 0)
            latest = json.loads((results_dir / "latest.json").read_text())
            by_key = lib.result_map(latest["results"])
            server = by_key["demo/1.0/server/default/docker"]
            self.assertEqual(server["verdict"], "not_ready")
            self.assertEqual(server["last_confirmed"], "2027-01-04T00:00:00Z")
            self.assertIn("service timed out", server["last_attempt"]["error"])
            client = by_key["demo/1.0/client/default/docker"]
            self.assertEqual(client["verdict"], "ready")
            self.assertEqual(
                client["raw_report"],
                str(results_dir / "raw" / "2027-01-11" / "demo-1.0-client-default-docker.json"),
            )
            self.assertTrue(Path(client["raw_report"]).exists())
            entries = lib.load_changelog(changelog)
            self.assertEqual(len(entries), 1)
            self.assertEqual(entries[0]["from"], "not_ready")
            self.assertEqual(entries[0]["to"], "ready")
            self.assertEqual(entries[0]["cause"], "")
            # An empty cause fails the changelog gate; setting it passes.
            cl_args = argparse_namespace(file=str(changelog))
            self.assertEqual(index_ci.cmd_check_changelog(cl_args), 1)
            entries[0]["cause"] = "software"
            changelog.write_text(yaml.safe_dump(entries, sort_keys=False))
            self.assertEqual(index_ci.cmd_check_changelog(cl_args), 0)

    def test_changelog_and_notices_gate(self):
        with tempfile.TemporaryDirectory() as tmp_name:
            tmp = Path(tmp_name)
            changelog = tmp / "changelog.yaml"
            changelog.write_text(
                yaml.safe_dump(
                    [
                        {
                            "date": "2027-01-11",
                            "key": "demo/1.0/server/default/docker",
                            "from": "not_ready",
                            "to": "ready",
                            "cause": "",
                            "run_url": "https://example.invalid/run",
                        }
                    ]
                )
            )
            self.assertEqual(
                index_ci.cmd_check_changelog(argparse_namespace(file=str(changelog))), 1
            )
            notices = tmp / "notices.yaml"
            notices.write_text("{}\n")
            results = tmp / "latest.json"
            results.write_text(
                json.dumps(
                    {
                        "schema_version": "1",
                        "generated_at": "2027-01-11T00:00:00Z",
                        "results": [
                            {
                                "key": "demo/1.0/server/default/docker",
                                "id": "demo",
                                "verdict": "not_ready",
                            }
                        ],
                    }
                )
            )
            config = tmp / "config.yaml"
            config.write_text(yaml.safe_dump({"notice_days": 14}))
            products_dir = tmp / "products"
            products_dir.mkdir()
            (products_dir / "demo.yaml").write_text(
                yaml.safe_dump(product([case()]), sort_keys=False)
            )
            args = argparse_namespace(
                notices=str(notices),
                results=str(results),
                config=str(config),
                products_dir=str(products_dir),
                now="2027-01-11T00:00:00Z",
            )
            self.assertEqual(index_ci.cmd_check_notices(args), 1)
            notices.write_text(
                yaml.safe_dump({"demo": {"notified_at": "2026-12-20"}})
            )
            self.assertEqual(index_ci.cmd_check_notices(args), 0)


def argparse_namespace(**kwargs):
    class Namespace:
        pass

    ns = Namespace()
    for key, value in kwargs.items():
        setattr(ns, key, value)
    return ns


if __name__ == "__main__":
    unittest.main()
