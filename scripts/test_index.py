#!/usr/bin/env python3
"""Unit tests for the Post-Quantum Index generator and CI helpers."""

from __future__ import annotations

import argparse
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
import build_index_site  # noqa: E402
import index_ci  # noqa: E402
import index_lib as lib  # noqa: E402
import index_profile  # noqa: E402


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
        self.assertEqual(result["signature_verdict"], "not_ready")
        self.assertEqual(result["evidence_level"], "negotiated")

    def test_signature_measurement_tls_and_ssh(self):
        p = product([case()])
        base = dict(
            version_exact="1.0.1",
            platform_digest="sha256:abc",
            tested_at="2027-01-04T05:00:00Z",
            run_url="https://example.invalid/run",
            raw_report="index/results/raw/2027-01-04/demo.json",
            pq_doctor_version="0.65.4",
        )
        classical = lib.build_result(
            p,
            p["cases"][0],
            {
                "findings": [{
                    "id": "tls:subject-443", "check": "tls", "status": "pq",
                    "detail": "TLS 1.3, X25519MLKEM768",
                    "evidence": {
                        "key_exchange": "X25519MLKEM768",
                        "signature": "RSA_PSS_SHA256",
                        "cert": {
                            "key_algorithm": "RSA", "key_size": 2048,
                            "signature_algorithm": "sha256WithRSAEncryption",
                        },
                        "chain": [{
                            "key_algorithm": "RSA", "signature_algorithm": "sha256WithRSAEncryption",
                        }],
                    },
                }]
            },
            **base,
        )
        self.assertEqual(classical["signature_verdict"], "not_ready")
        self.assertEqual(classical["certificate_key"], "RSA-2048")
        self.assertEqual(classical["certificate_signature"], "sha256WithRSAEncryption")
        pq = lib.build_result(
            p,
            p["cases"][0],
            {
                "findings": [{
                    "id": "tls:subject-443", "check": "tls", "status": "pq",
                    "detail": "TLS 1.3, X25519MLKEM768",
                    "evidence": {
                        "key_exchange": "X25519MLKEM768",
                        "signature": "ML_DSA_65",
                        "cert": {
                            "key_algorithm": "ML-DSA-65",
                            "signature_algorithm": "ML-DSA-65",
                        },
                    },
                }]
            },
            **base,
        )
        self.assertEqual(pq["signature_verdict"], "ready")
        ssh_product = product([case(check="ssh-host-key")])
        ssh = lib.build_result(
            ssh_product,
            ssh_product["cases"][0],
            {
                "findings": [{
                    "id": "ssh:subject:22", "check": "ssh-host-key", "status": "not_pq",
                    "detail": "SSH",
                    "evidence": {"ssh_host_keys": ["ssh-ed25519", "rsa-sha2-512"]},
                }]
            },
            **base,
        )
        self.assertEqual(ssh["signature_verdict"], "not_ready")
        self.assertEqual(ssh["ssh_host_keys"], ["ssh-ed25519", "rsa-sha2-512"])
        signing_product = product([case(harness="signing", check="blockchain-signature")])
        signing = lib.build_result(
            signing_product,
            signing_product["cases"][0],
            {
                "findings": [{
                    "id": "blockchain-signature:demo", "check": "blockchain-signature", "status": "not_pq",
                    "detail": "Demo test message signed with Ed25519",
                    "evidence": {"protocol": "blockchain", "signature": "Ed25519"},
                }]
            },
            **base,
        )
        self.assertEqual(signing["signature_verdict"], "not_ready")
        self.assertEqual(signing["signature_detail"], "Test message signed with Ed25519 (classical); not PQ ready.")
        override = lib.build_result(
            p,
            p["cases"][0],
            {
                "findings": [{
                    "id": "tls:subject-8443", "check": "tls", "status": "pq",
                    "detail": "TLS negotiated X25519MLKEM768",
                    "signature_verdict": "ready",
                    "signature_detail": "ML-DSA handshake completed",
                    "certificate_key": "ML-DSA-65",
                    "certificate_signature": "ML-DSA-65",
                    "evidence": {"key_exchange": "X25519MLKEM768"},
                }]
            },
            **base,
        )
        self.assertEqual(override["signature_verdict"], "ready")
        self.assertEqual(override["certificate_key"], "ML-DSA-65")
        host_case = case(harness="host", check="https-local")
        host_product = product([host_case])
        host_result = lib.build_result(
            host_product,
            host_product["cases"][0],
            {
                "findings": [{
                    "id": "https-local:https-on-this-box", "check": "https-local", "status": "pq",
                    "detail": "https local",
                    "evidence": {
                        "signature": "RSA_PSS_SHA256",
                        "cert": {"key_algorithm": "RSA", "key_size": 2048, "signature_algorithm": "sha256WithRSAEncryption"},
                    },
                }]
            },
            **base,
        )
        self.assertEqual(host_result["signature_verdict"], "not_measured")
        self.assertIn("harness test certificate is RSA", host_result["signature_detail"])
        cnsa_override = lib.build_result(
            p,
            p["cases"][0],
            {
                "findings": [{
                    "id": "tls:subject-8443", "check": "tls", "status": "pq",
                    "detail": "TLS negotiated X25519MLKEM768",
                    "cnsa2_verdict": "ready",
                    "cnsa2_detail": "pure ML-KEM-1024 handshake completed",
                    "cnsa2_key_exchange": "MLKEM1024",
                    "evidence": {"key_exchange": "X25519MLKEM768"},
                }]
            },
            **base,
        )
        self.assertEqual(cnsa_override["cnsa2_verdict"], "ready")
        self.assertEqual(cnsa_override["cnsa2_key_exchange"], "MLKEM1024")

    def test_client_failure_classification_and_sanitization(self):
        verdict, detail = lib.classify_client_failure(
            "curl: (35) TLS connect error: error:0A000410:SSL routines::ssl/tls alert handshake failure"
        )
        self.assertEqual(verdict, "not_ready")
        self.assertEqual(detail, "TLS alert: handshake failure.")
        verdict, detail = lib.classify_client_failure(
            "Unable to connect: ConnectionRefused https://subject:8443/cdn-cgi/trace"
        )
        self.assertEqual(verdict, "unknown")
        self.assertTrue(detail.startswith("Could not test:"))
        self.assertNotIn("/cdn-cgi/trace", detail)
        self.assertNotIn("subject:8443", detail)
        verdict, detail = lib.classify_client_failure("CA load failed")
        self.assertEqual(verdict, "unknown")
        self.assertEqual(detail, "Could not test: CA load failed.")
        verdict, detail = lib.classify_client_failure(
            "\x1b[31mSSLV3_ALERT_HANDSHAKE_FAILURE\x1b[0m at /harness/clients/deno/request.js"
        )
        self.assertEqual(verdict, "not_ready")
        self.assertEqual(detail, "TLS alert: handshake failure.")
        self.assertNotIn("\x1b", detail)
        detail = lib.short_error(
            '{"level":"error","ts":123,"msg":"loading initial config: failed to parse private key: x509: unsupported"}'
        )
        self.assertEqual(detail, "failed to parse private key: x509: unsupported")
        detail = lib.short_error(
            'Error: Cannot read certificate file {"attr":{"error":"digital envelope routines::decode error"}}'
        )
        self.assertEqual(detail, "Cannot read certificate file")
        self.assertNotIn("{", detail)
        self.assertEqual(
            lib.short_error("Error: The signature algorithm is not supported"),
            "Error: The signature algorithm is not supported",
        )
        self.assertEqual(lib.short_error("[Warning] Failed to validate certificate"), "no error output")
        self.assertEqual(
            lib.extract_probe_detail('service did not become probeable: {"detail": "TLS handshake failed: handshake_failure"}'),
            "TLS handshake failed: handshake_failure",
        )

    def test_no_client_row_says_load_an_mldsa_key(self):
        for row in lib.load_results()["results"]:
            if row.get("role") != "client":
                continue
            detail = str(row.get("signature_detail") or "")
            self.assertNotIn("load an ML-DSA key", detail, row.get("key"))
            if row.get("signature_verdict") == "not_ready":
                self.assertTrue(
                    detail in (
                        "Server found no common signature algorithm",
                        "Client hello offers no ML-DSA signature algorithm",
                        "CA load failed: default build does not include ML-DSA.",
                    )
                    or detail.startswith("Client rejected the ML-DSA certificate:")
                    or detail.startswith("Client rejected the ML-DSA handshake signature:"),
                    row.get("key"),
                )

    def test_signature_not_ready_requires_captured_evidence(self):
        p = product([case()])
        base = dict(
            version_exact="1.0.1",
            platform_digest="sha256:abc",
            tested_at="2027-01-04T05:00:00Z",
            run_url="https://example.invalid/run",
            raw_report="index/results/raw/2027-01-04/demo.json",
            pq_doctor_version="0.65.4",
        )
        for detail in ("", "   ", "ML-DSA-65 test certificate handshake failed."):
            result = lib.build_result(
                p,
                p["cases"][0],
                {"findings": [{
                    "id": "tls:subject-443", "check": "tls", "status": "not_pq",
                    "detail": "TLS 1.3, X25519",
                    "signature_verdict": "not_ready",
                    "signature_detail": detail,
                    "evidence": {"key_exchange": "X25519"},
                }]},
                **base,
            )
            self.assertEqual(result["signature_verdict"], "unknown")
            self.assertTrue(result["signature_detail"].startswith("Could not test:"))
        client_product = product([case(role="client", harness="client-tls", check="outbound-tls")])
        client = lib.build_result(
            client_product,
            client_product["cases"][0],
            {"findings": [{
                "id": "tls:subject-443", "check": "outbound-tls", "status": "not_pq",
                "detail": "TLS 1.3, X25519",
                "signature_verdict": "not_ready",
                "signature_detail": "Cannot load an ML-DSA key: ML-DSA-65 test certificate handshake failed.",
                "evidence": {"key_exchange": "X25519"},
            }]},
            **base,
        )
        self.assertEqual(client["signature_verdict"], "unknown")
        self.assertNotIn("load an ML-DSA key", client["signature_detail"])

    def test_client_hello_signature_algorithm_parsing_and_validation_gap(self):
        trace_13 = (ROOT / "index/results/evidence/bun-mldsa-trace/mldsa-bun-1.3.14/server.log").read_text()
        trace_14 = (ROOT / "index/results/evidence/bun-mldsa-trace/mldsa-bun-1.4.5/server.log").read_text()
        self.assertEqual(len(lib.parse_client_hello_signature_algorithms(trace_13)), 9)
        algorithms = lib.parse_client_hello_signature_algorithms(trace_14)
        self.assertEqual(len(algorithms), 11)
        self.assertNotIn("ML-DSA-65", algorithms)
        self.assertEqual(lib.mldsa_signature_algorithms(algorithms), [])
        self.assertEqual(lib.extract_server_signature_failure(trace_14), "no suitable signature algorithm")
        self.assertEqual(lib.extract_server_signature_failure("peer is incompatible: NoSignatureSchemesInCommon"), "")

    def test_go_127_interop_gap_manual_review_and_stage_wording(self):
        rows = {row["key"]: row for row in lib.load_results()["results"]}
        exact = (
            "Offers ML-DSA-44/65/87 in signature_algorithms but omits ML-DSA from signature_algorithms_cert. "
            "Completes with a Go 1.27.5 server. OpenSSL 3.5.10 stops before ServerHello: no suitable signature algorithm."
        )
        for key in ("go/1.27/client/default/alpine", "go/1.27/client/default/debian"):
            row = rows[key]
            self.assertEqual(row["signature_verdict"], "interop_gap")
            self.assertEqual(row["signature_detail"], exact)
            self.assertEqual(row["report_url"], "/reports/go-1.27-mldsa-interop-gap/")
            self.assertIn("ML-DSA-65", row["signature_algorithms"])
            self.assertNotIn("ML-DSA-65", row["signature_algorithms_cert"])
            self.assertEqual(row["signature_mldsa_chain"]["signature_verdict"], "unknown")
            self.assertEqual(row["signature_mldsa_chain"]["stop_point"], "before_server_hello")
            self.assertEqual(row["signature_mixed_chain"]["signature_verdict"], "ready")
            self.assertEqual(row["signature_mixed_chain"]["stop_point"], "completed")
            gap = row["interop_gap_evidence"]
            self.assertNotEqual(gap["completed"]["server"], gap["failed"]["server"])
            self.assertTrue((ROOT / gap["completed"]["evidence"]).exists())
            self.assertTrue((ROOT / gap["failed"]["evidence"]).exists())
        go_raw = json.loads((ROOT / "index/results/raw/2026-12-30/go-1.27-client-default-alpine.json").read_text())
        go_chain = go_raw["findings"][0]["signature_evidence"]["mldsa_chain"]
        self.assertNotIn("ML-DSA-65", lib.parse_client_hello_signature_algorithms_cert(go_chain["server_log"]))
        self.assertEqual(go_raw["findings"][0]["signature_detail"], exact)
        curl_raw = json.loads((ROOT / "index/results/raw/2026-12-30/curl-8.13-client-default-alpine.json").read_text())
        curl_chain = curl_raw["findings"][0]["signature_evidence"]["mldsa_chain"]
        self.assertIsNone(lib.parse_client_hello_signature_algorithms_cert(curl_chain["server_log"]))
        self.assertIsNone(curl_chain["signature_algorithms_cert"])
        self.assertEqual(lib.client_handshake_stage("", "TLS alert: handshake failure."), "before_client_hello")
        self.assertEqual(lib.client_handshake_stage(go_chain["server_log"], ""), "after_client_hello")

    def _client_validation_fixture(self, tmp: Path, **overrides: object) -> Path:
        algorithms = ["ML-DSA-44", "ML-DSA-65", "ML-DSA-87"]
        cert_algorithms = out = overrides.get("signature_algorithms_cert") if "signature_algorithms_cert" in overrides else None
        mldsa_cert = overrides.get("mldsa_signature_algorithms_cert") if "mldsa_signature_algorithms_cert" in overrides else (
            None if cert_algorithms is None else lib.mldsa_signature_algorithms(cert_algorithms)
        )
        mldsa_chain = overrides.get("signature_mldsa_chain") if "signature_mldsa_chain" in overrides else {
            "signature_verdict": "unknown",
            "signature_detail": "Server found no common signature algorithm",
            "stop_point": "before_server_hello",
            "certificate_key": "ML-DSA-65",
            "certificate_signature": "ML-DSA-65",
        }
        mixed_chain = overrides.get("signature_mixed_chain") if "signature_mixed_chain" in overrides else {
            "signature_verdict": "ready",
            "signature_detail": "TLS handshake completed with an ML-DSA-65 leaf certificate signed by a classical ECDSA P-256 CA.",
            "stop_point": "completed",
            "certificate_key": "ML-DSA-65",
            "certificate_signature": "ecdsa-with-SHA256",
        }
        gap = overrides.get("interop_gap_evidence") if "interop_gap_evidence" in overrides else {
            "completed": {
                "server": "Go 1.27.5 server",
                "handshake": "all-ML-DSA",
                "evidence": "index/results/evidence/go-1.27-mldsa-clienthello/go-server-control.txt",
            },
            "failed": {
                "server": "OpenSSL 3.5.10 s_server",
                "handshake": "all-ML-DSA",
                "evidence": "index/results/evidence/go-1.27-mldsa-clienthello/go-1.27-debian-clienthello.hex",
            },
        }
        row = {
            "key": "go/1.27/client/default/debian",
            "role": "client",
            "signature_verdict": "interop_gap",
            "signature_detail": "Offers ML-DSA-44/65/87 in signature_algorithms but omits ML-DSA from signature_algorithms_cert.",
            "signature_algorithms": algorithms,
            "mldsa_signature_algorithms": algorithms,
            "signature_algorithms_cert": cert_algorithms,
            "mldsa_signature_algorithms_cert": mldsa_cert,
            "signature_mldsa_chain": mldsa_chain,
            "signature_mixed_chain": mixed_chain,
            "interop_gap_evidence": gap,
            "build_flags": "",
        }
        row.update({k: v for k, v in overrides.items() if k in ("signature_verdict", "signature_detail", "report_url")})
        server_log_extra = "" if cert_algorithms is None else (
            "        extension_type=signature_algorithms_cert(50), length=4\n"
            "          0000 - 00 02 04 03                                    ....\n"
        )
        raw_path = tmp / "raw.json"
        raw = {
            "findings": [{
                "signature_verdict": row["signature_verdict"],
                "signature_detail": row["signature_detail"],
                "signature_evidence": {
                    "mldsa_chain": {
                        "client_stdout": "",
                        "client_stderr": "remote error: tls: handshake failure",
                        "client_exit_code": 1,
                        "server_log": "ClientHello, Length=10\nno suitable signature algorithm\n" + server_log_extra,
                        "signature_algorithms": algorithms,
                        "signature_algorithms_cert": cert_algorithms,
                    },
                    "mixed_chain": {
                        "client_stdout": "kex=ML-DSA-65\n",
                        "client_stderr": "",
                        "client_exit_code": 0,
                        "server_log": "ClientHello, Length=10\nCertificateVerify, Length=10\n" + server_log_extra,
                        "signature_algorithms": algorithms,
                        "signature_algorithms_cert": cert_algorithms,
                    },
                },
            }],
            "signature_test": {"signature_verdict": row["signature_verdict"], "signature_detail": row["signature_detail"]},
        }
        raw_path.write_text(json.dumps(raw))
        row["raw_report"] = str(raw_path)
        results_path = tmp / "latest.json"
        results_path.write_text(json.dumps({
            "schema_version": "1",
            "generated_at": "2026-12-30T00:00:00Z",
            "pq_doctor_version": "0.65.4",
            "results": [row],
        }))
        return results_path

    def test_validation_interop_gap_rules_and_manual_review(self):
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            index_ci.validate_signature_evidence(self._client_validation_fixture(tmp_path))
            with self.assertRaises(SystemExit) as exc:
                index_ci.validate_signature_evidence(self._client_validation_fixture(
                    tmp_path, signature_verdict="not_ready", signature_detail="Server found no common signature algorithm"
                ))
            self.assertIn("must be interop_gap or could not test", str(exc.exception))
            same_gap = {
                "completed": {"server": "OpenSSL", "handshake": "all-ML-DSA", "evidence": "index/results/evidence/go-1.27-mldsa-clienthello.md"},
                "failed": {"server": "OpenSSL", "handshake": "all-ML-DSA", "evidence": "index/results/evidence/go-1.27-mldsa-clienthello.md"},
            }
            with self.assertRaises(SystemExit) as exc:
                index_ci.validate_signature_evidence(self._client_validation_fixture(tmp_path, interop_gap_evidence=same_gap))
            self.assertIn("different server implementations", str(exc.exception))
            # Absent versus empty signature_algorithms_cert remains distinct.
            index_ci.validate_signature_evidence(self._client_validation_fixture(tmp_path, signature_algorithms_cert=[]))
            failed_chain = {
                "signature_verdict": "unknown",
                "signature_detail": "Server found no common signature algorithm",
                "stop_point": "before_server_hello",
            }
            with tempfile.TemporaryDirectory() as tmp2:
                path = self._client_validation_fixture(
                    Path(tmp2),
                    signature_verdict="unknown",
                    signature_detail="Could not test: under investigation",
                    signature_mldsa_chain=failed_chain,
                    signature_mixed_chain=failed_chain,
                    report_url="/reports/go-1.27-mldsa-interop-gap/",
                )
                index_ci.validate_signature_evidence(path)

    def test_mobile_schema_limits_and_validation(self):
        p = product([case(
            version="36",
            platform="system-images;android-36;google_apis;x86_64",
            role="client",
            harness="mobile-android",
            target="https://10.0.2.2:8443/cdn-cgi/trace",
            check="outbound-tls",
            api_level=36,
            image_flavor="google_apis",
            evidence_level="emulator",
            variant="google-apis",
        )], pid="android-platform")
        p["category"] = "mobile"
        c = p["cases"][0]
        evidence = {
            "protocol": "tls",
            "key_exchange": "X25519MLKEM768",
        }
        report = {
            "findings": [{
                "id": "tls:subject-8443", "check": "outbound-tls", "status": "pq",
                "detail": "TLS negotiated X25519MLKEM768",
                "key_exchange": "X25519MLKEM768",
                "evidence": evidence,
                "clienthello": {
                    "supported_groups": ["X25519MLKEM768", "X25519"],
                    "key_share_groups": ["X25519MLKEM768"],
                    "signature_algorithms": ["ML-DSA-65", "ecdsa_secp256r1_sha256"],
                    "signature_algorithms_cert": ["ML-DSA-65"],
                    "alpn": ["http/1.1"],
                },
                "signature_verdict": "ready",
                "signature_detail": "completed",
            }]
        }
        extra = {
            "platform_image_id": lib.mobile_platform_image_id({
                "api_level": 36, "image_flavor": "google_apis", "abi": "x86_64",
                "system_image": c["platform"], "security_patch": "2026-12-01",
                "conscrypt_module_version": "1.2.3",
            }),
            "android_release": "16",
            "security_patch": "2026-12-01",
            "conscrypt_module_version": "1.2.3",
            "abi": "x86_64",
            "clienthello": report["findings"][0]["clienthello"],
            "tls_stack_kind": "platform",
            "tls_stack_evidence": {
                "oldest": {"clienthello": {"supported_groups": ["X25519"]}},
                "newest": {"clienthello": {"supported_groups": ["X25519MLKEM768", "X25519"]}},
            },
        }
        result = lib.build_result(
            p, c, report,
            version_exact="36",
            platform_digest="unused",
            tested_at="2026-12-30T00:00:00Z",
            run_url="https://example.invalid/run",
            raw_report="index/results/raw/2026-12-30/android.json",
            pq_doctor_version="0.65.4",
            extra_fields=extra,
        )
        self.assertEqual(result["evidence_level"], "emulator")
        self.assertNotIn("base_image_digest", result)
        self.assertTrue(result["platform_image_id"])
        self.assertEqual(result["tls_stack_kind"], "platform")
        validator = index_ci.load_validator(lib.INDEX_DIR / "schema" / "result.schema.json")
        payload = {"schema_version": "1", "generated_at": "2026-12-30T00:00:00Z", "results": [result]}
        schema_errors = list(validator.iter_errors(payload))
        self.assertEqual(schema_errors, [])
        self.assertEqual(lib.decide_tls_stack_kind(["X25519"], ["X25519MLKEM768", "X25519"]), "platform")
        self.assertEqual(lib.decide_tls_stack_kind(["X25519MLKEM768"], ["X25519MLKEM768"]), "bundled")

        # Validation fails without a captured ClientHello.
        bad = dict(result)
        bad.pop("clienthello", None)
        raw = json.loads(json.dumps(report))
        raw["findings"][0].pop("clienthello", None)
        with tempfile.TemporaryDirectory() as tmp:
            raw_path = Path(tmp) / "raw.json"
            raw_path.write_text(json.dumps(raw))
            bad["raw_report"] = str(raw_path)
            errors = index_ci.validate_mobile_results({"results": [bad]})
            self.assertTrue(any("captured ClientHello" in e for e in errors), errors)
            # tls_stack_kind needs both captures.
            one_capture = dict(result)
            one_capture["tls_stack_evidence"] = {"oldest": {"clienthello": {"supported_groups": ["X25519"]}}}
            errors = index_ci.validate_mobile_results({"results": [one_capture]})
            self.assertTrue(any("two captured ClientHellos" in e for e in errors), errors)

        # Emulator/simulator rows render the limits block and mobile totals are separate.
        results = {lib.case_key(p, c): result}
        now = datetime(2026, 12, 30, tzinfo=timezone.utc)
        page = build_index_site.render_product_page(p, [p], results, {"stale_days": 30, "pq_doctor_version": "0.65.4"}, now, "https://postquantumindex.org/")
        self.assertIn("Results come from emulator or simulator images unless marked", page)
        self.assertIn("What decides this", page)
        self.assertIn("At a glance: OS version and client", page)
        summary = build_index_site.render_summary([p], results, "https://postquantumindex.org/")
        self.assertIn("Mobile platforms and clients (counted separately)", summary)
        self.assertIn("fails with some servers", summary)

    def test_go_126_wording_and_java_cert_extension_capture(self):
        rows = {r["key"]: r for r in lib.load_results()["results"]}
        for key in ("go/1.26/client/default/alpine", "go/1.26/client/default/debian"):
            row = rows[key]
            self.assertEqual(row["mldsa_signature_algorithms"], [])
            self.assertEqual(row["signature_detail"], "Client hello offers no ML-DSA signature algorithm")
            self.assertEqual(row["signature_mldsa_chain"]["signature_detail"], "Client hello offers no ML-DSA signature algorithm")
            self.assertEqual(row["signature_mixed_chain"]["signature_detail"], "Client hello offers no ML-DSA signature algorithm")
        for key in ("go/1.27/client/default/alpine", "go/1.27/client/default/debian"):
            row = rows[key]
            self.assertTrue(row["mldsa_signature_algorithms"])
            self.assertNotEqual(row["signature_mldsa_chain"]["signature_detail"], "Client hello offers no ML-DSA signature algorithm")
        java_keys = [k for k in rows if k.startswith("java/") and rows[k].get("role") == "client"]
        self.assertTrue(java_keys)
        for key in java_keys:
            row = rows[key]
            self.assertIsInstance(row["signature_algorithms_cert"], list, key)
            self.assertTrue(row["signature_algorithms_cert"], key)
            raw = json.loads((ROOT / row["raw_report"]).read_text())
            log = raw["findings"][0]["signature_evidence"]["mldsa_chain"]["server_log"]
            self.assertIn("signature_algorithms_cert(50), length=44", log, key)
        empty = [r["key"] for r in rows.values() if r.get("role") == "client" and r.get("signature_algorithms_cert") == []]
        self.assertEqual(empty, [])

    def test_http_docs_are_released_and_package_readme_has_esm(self):
        http_ref = (ROOT / "docs" / "reference" / "http.md").read_text()
        guide = (ROOT / "docs" / "guides" / "pq-only-requests.md").read_text()
        self.assertNotIn("Unreleased", http_ref)
        self.assertNotIn("Unreleased", guide)
        self.assertIn("different origin (scheme, host or port)", http_ref)
        self.assertIn("dated claim", guide)
        readme = (ROOT / "packages" / "npm" / "README.md").read_text()
        self.assertIn("require('postquantumindex-data')", readme)
        self.assertIn("import index from 'postquantumindex-data'", readme)
        script = (ROOT / "scripts" / "check_http_docs.py").read_text()
        self.assertIn('"--live"', script)

    def test_version_table_generator_rejects_line_conflicts(self):
        import importlib.util, subprocess, sys, tempfile
        spec = importlib.util.spec_from_file_location("genvt", lib.ROOT / "scripts/generate_version_table.py")
        mod = importlib.util.module_from_spec(spec); spec.loader.exec_module(mod)
        cfg = __import__("yaml").safe_load((lib.ROOT / "index/version_thresholds.yaml").read_text())
        rows = [
            {"key": "java/25/client/default/a", "version": "25", "role": "client", "config": "default", "verdict": "ready", "version_exact": "25.0.5"},
            {"key": "java/25/client/default/b", "version": "25", "role": "client", "config": "default", "verdict": "not_ready", "version_exact": "25.0.5"},
        ]
        with self.assertRaises(SystemExit) as cm:
            mod.build_table(rows, cfg)
        self.assertNotEqual(cm.exception.code, 0)
        # The PHP 8.1 alpine/debian-cli conflict is expected for base_image products.
        rows = [
            {"key": "php/8.1/client/default/alpine", "version": "8.1", "role": "client", "config": "default", "verdict": "not_ready", "version_exact": "8.1.34", "tls_library_version": "3.3.5"},
            {"key": "php/8.1/client/default/debian-cli", "version": "8.1", "role": "client", "config": "default", "verdict": "ready", "version_exact": "8.1.34", "tls_library_version": "3.5.4"},
        ]
        rules, base = mod.build_table(rows, cfg)
        self.assertEqual(rules, [])
        self.assertEqual(len(base), 2)

    def test_version_matrix_links_every_threshold_and_resolves_php_81(self):
        import re

        text = (ROOT / "docs" / "reference" / "version-matrix.md").read_text(encoding="utf-8")
        lines = [line for line in text.splitlines() if line.startswith("| **")]
        self.assertGreater(len(lines), 20)
        for line in lines:
            cells = [cell.strip() for cell in line.strip("|").split("|")]
            self.assertIn(len(cells), (3, 5), line)
            # Languages table: Technology | decides | threshold | why | check.
            # Library/platform tables: Technology | threshold | conditions.
            threshold = cells[2] if len(cells) == 5 else cells[1]
            self.assertRegex(threshold, r"\]\(https?://", line)
        php_line = next(line for line in lines if line.startswith("| **PHP / Laravel**"))
        self.assertIn("PHP 8.1 is not a version threshold", php_line)
        self.assertIn("postquantumindex.org/php/8.1/", php_line)

    def test_workflow_versions_have_matching_tags(self):
        import subprocess, sys
        r = subprocess.run([sys.executable, str(lib.ROOT / "scripts/check_workflow_versions.py")], capture_output=True, text=True)
        self.assertEqual(r.returncode, 0, r.stderr)

    def test_unpublished_mobile_is_hidden_and_home_counts_only_measured(self):
        all_products = lib.load_products()
        mobile = [p for p in all_products if p.get("category") == "mobile"]
        self.assertTrue(mobile)
        for product in mobile:
            self.assertIs(product.get("published"), False, product["id"])
            text = (str(product.get("cause") or "") + " " + str(product.get("tls_stack_kind") or "")).lower()
            for guess in ("conscrypt module decide", "uses its own tls configuration", "bundles chromium", "uses the dart sdk tls stack"):
                self.assertNotIn(guess, text, product["id"])
        products = [p for p in all_products if p.get("published", True) is not False]
        latest = lib.load_results()
        results = lib.result_map(latest.get("results", []))
        overview = build_index_site.render_overview(
            products, latest, results, {"stale_days": 30, "pq_doctor_version": "0.65.4"},
            datetime(2026, 12, 30, tzinfo=timezone.utc), "https://postquantumindex.org/",
        )
        measured_versions = sum(
            1 for product in products for version in lib.product_versions(product)
            if any(lib.case_key(product, c) in results for c in lib.cases_for_version(product, version))
        )
        measured_products = sum(
            1 for product in products if any(lib.case_key(product, c) in results for c in (product.get("cases") or []))
        )
        self.assertIn(f"{measured_versions} measured product versions across {measured_products} products", overview)
        self.assertNotIn("Mobile platforms and clients", overview)
        self.assertNotIn("Android platform TLS", overview)
        summary = build_index_site.render_summary(products, results, "https://postquantumindex.org/")
        self.assertNotIn("Mobile platforms and clients", summary)
        data_v1 = lib.current_data_v1()
        self.assertFalse(any(p.get("category") == "mobile" for p in data_v1["products"]))
        self.assertNotIn("mobile_signature_verdicts", data_v1)
        self.assertEqual(len(data_v1["products"]), 54)
        self.assertEqual(data_v1["signature_verdicts"].get("not_measured"), 1)

    def test_requests_page_uses_usage_ranking_sources(self):
        import build_index_site

        page = build_index_site.render_requests([], "https://postquantumindex.org/")
        self.assertIn("DB-Engines Ranking", page)
        self.assertIn("W3Techs Technology Usage", page)
        self.assertIn("DB-Engines Ranking #3", page)
        self.assertIn("LiteSpeed Web Server", page)
        self.assertIn("top 500", page)
        self.assertIn("/data/popularity.json", page)
        popularity = json.loads((lib.INDEX_DIR / "popularity.json").read_text())
        counts = {source["id"]: source["entry_count"] for source in popularity["sources"]}
        self.assertGreaterEqual(counts["db-engines"], 400)
        self.assertGreaterEqual(counts["w3techs"], 500)

    def test_client_rows_record_hello_signature_algorithms(self):
        for row in lib.load_results()["results"]:
            if row.get("role") != "client":
                continue
            key = row.get("key")
            self.assertIsInstance(row.get("signature_algorithms"), list, key)
            self.assertIsInstance(row.get("mldsa_signature_algorithms"), list, key)
            algorithms = row.get("signature_algorithms") or []
            mldsa = row.get("mldsa_signature_algorithms") or []
            self.assertEqual(mldsa, lib.mldsa_signature_algorithms(algorithms), key)
            self.assertIn("signature_algorithms_cert", row, key)
            cert_algorithms = row.get("signature_algorithms_cert")
            self.assertTrue(cert_algorithms is None or isinstance(cert_algorithms, list), key)
            if cert_algorithms is not None:
                self.assertEqual(row.get("mldsa_signature_algorithms_cert"), lib.mldsa_signature_algorithms(cert_algorithms), key)
            else:
                self.assertIsNone(row.get("mldsa_signature_algorithms_cert"), key)
            self.assertIsInstance(row.get("signature_mldsa_chain"), dict, key)
            self.assertIsInstance(row.get("signature_mixed_chain"), dict, key)
            if row.get("signature_verdict") == "ready":
                self.assertIn("ML-DSA-65", algorithms, key)
            if not algorithms:
                self.assertIn(row["signature_mldsa_chain"]["stop_point"], ("before_client_hello", "before_server_hello"), key)

    def test_no_mldsa_certificate_with_classical_handshake_signature(self):
        results = lib.load_results()["results"]
        self.assertEqual(len(results), 296)
        for row in results:
            if row.get("certificate_key") == "ML-DSA-65":
                handshake = str(row.get("signature") or "")
                mldsa = str(row.get("signature_mldsa") or "")
                self.assertTrue(
                    not handshake or lib.is_pq_signature_name(handshake),
                    f"{row.get('key')}: classical handshake signature {handshake!r} with ML-DSA certificate",
                )
                self.assertTrue(
                    not mldsa or lib.is_pq_signature_name(mldsa),
                    f"{row.get('key')}: classical ML-DSA handshake signature {mldsa!r}",
                )
            self.assertIn("signature_default", row)
            self.assertIn("signature_mldsa", row)

    def test_signature_load_failure_classification(self):
        for detail in (
            "failed to parse private key",
            "tls: failed to parse private key",
            "Cannot read certificate file: error:03000072:digital envelope routines::decode error",
            "Unable to get certificate from '/tmp/pq-tls/tls.crt'",
            "Failed to load certificate chain from /harness/tls/tls.crt",
            "Failed to create SSL context using Native transport",
            "failed: 2.16.840.1.101.3.4.3.18 KeyFactory not available",
        ):
            self.assertTrue(lib.signature_product_load_failure(detail), detail)
        for detail in ("No such file or directory", "permission denied", "connection refused", "timed out"):
            self.assertFalse(lib.signature_product_load_failure(detail), detail)
            self.assertTrue(lib.signature_harness_error_is_untestable(detail), detail)
        self.assertEqual(lib.signature_product_load_detail("tls: failed to parse private key"), "failed to parse private key.")
        self.assertEqual(
            lib.signature_product_load_detail("Cannot read certificate file: error:03000072:digital envelope routines::decode error"),
            "OpenSSL decode error.",
        )
        self.assertEqual(
            lib.signature_product_load_detail("Unable to get certificate from '/tmp/pq-tls/tls.crt'"),
            "could not load the ML-DSA-65 certificate and key.",
        )
        self.assertEqual(
            lib.signature_product_load_detail("Failed to load certificate chain from /harness/tls/tls.crt"),
            "failed to load the ML-DSA-65 certificate chain.",
        )
        self.assertEqual(
            lib.signature_product_load_detail("Failed to create SSL context using Native transport"),
            "failed to create an SSL context with the ML-DSA-65 keystore.",
        )

    def test_blockchain_protocol_block_replaces_verdict_box(self):
        import build_index_site

        p = product([case(version="1.0", harness="signing", check="blockchain-signature")], pid="chain")
        p["measurement"] = "transaction-signatures"
        p["protocol"] = {
            "scheme": "ECDSA secp256k1",
            "proposals": [
                {
                    "title": "BIP-360: Pay-to-Merkle-Root (P2MR)",
                    "status": "Draft",
                    "source": "https://github.com/bitcoin/bips/blob/master/bip-0360.mediawiki",
                    "checked": "2026-12-29",
                },
                {
                    "title": "BIP-361: Post Quantum Migration and Legacy Signature Sunset",
                    "status": "Draft",
                    "source": "https://github.com/bitcoin/bips/blob/master/bip-0361.mediawiki",
                    "checked": "2026-12-29",
                },
            ],
        }
        p["upstream"] = [{
            "label": "Example tracker issue",
            "url": "https://example.invalid/issues/1",
            "note": "Maintainer confirmed the measured behavior.",
        }]
        markup = build_index_site.protocol_fact_markup(p)
        self.assertIn("Scheme", markup)
        self.assertIn("ECDSA secp256k1", markup)
        self.assertIn("BIP-360", markup)
        self.assertIn("BIP-361", markup)
        self.assertIn("Proposal status", markup)
        self.assertIn("Proposal checked", markup)
        self.assertIn("2026-12-29", markup)
        self.assertIn("https://github.com/bitcoin/bips/blob/master/bip-0360.mediawiki", markup)
        self.assertIn("https://github.com/bitcoin/bips/blob/master/bip-0361.mediawiki", markup)
        upstream = build_index_site.upstream_callout(p)
        self.assertIn("Example tracker issue", upstream)
        self.assertIn("https://example.invalid/issues/1", upstream)
        self.assertIn("Maintainer confirmed the measured behavior.", upstream)
        page = build_index.make_product_page(
            p,
            {},
            [],
            {"pq_doctor_version": "0.63.0", "stale_days": 30},
            datetime(2026, 12, 29, tzinfo=timezone.utc),
        )
        self.assertIn("**Scheme:** `ECDSA secp256k1`", page)
        self.assertIn("BIP-360", page)
        self.assertIn("BIP-361", page)
        self.assertIn("Example tracker issue", page)
        self.assertNotIn("**Latest signature verdict:**", page)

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

    def test_line_depth_is_declared_per_product(self):
        products = {p["id"]: p for p in lib.load_products()}
        self.assertGreaterEqual(len(products), 65)
        for pid, p in products.items():
            self.assertIn(p.get("line_depth"), (1, 2), pid)
        for pid in ("python", "alpine", "go", "ruby", "erlang", "php"):
            self.assertEqual(products[pid]["line_depth"], 2, pid)
        self.assertEqual(products["nginx"]["line_depth"], 1)
        self.assertEqual(products["node"]["line_depth"], 1)

    def test_v2_validator_fails_missing_b_item(self):
        row = {
            "key": "demo/1.0/server/default/docker",
            "id": "demo", "version": "1.0", "version_exact": "1.0.1",
            "role": "server", "config": "default", "variant": "docker",
            "platform": "docker.io/library/demo:1.0", "platform_digest": "sha256:abc",
            "base_image_digest": "sha256:abc", "base_os": "Demo", "tls_library": "OpenSSL",
            "tls_library_version": "3.5.10", "command": "pq-doctor probe ...",
            "pq_doctor_version": "0.65.1", "tested_at": "2027-01-04T00:00:00Z",
            "run_url": "https://example.invalid/run", "raw_report": None,
            "methodology_version": "2",
        }
        errors = index_ci.validate_v2_rows({"results": [row]})
        joined = "\n".join(errors)
        self.assertIn("B1 read-command provenance", joined)
        self.assertIn("B2 harness commit / runner image", joined)
        self.assertIn("B3 handshake pcap", joined)
        self.assertIn("B4 default/PQ-only/classical-only/hybrid-keyshare cases", joined)
        self.assertIn("B5 default/all-ML-DSA-44-65-87/mixed/mTLS cases", joined)
        self.assertIn("B7 positive/negative/ML-DSA controls", joined)
        self.assertIn("B9 three repetitions", joined)
        self.assertIn("B11 evidence file SHA-256 list", joined)
        # Existing v1 rows are tracked in the gap report, not silently rejected.
        row["methodology_version"] = "1"
        self.assertEqual(index_ci.validate_v2_rows({"results": [row]}), [])

    def test_gap_report_covers_every_existing_row(self):
        import gap_report_v2
        latest = lib.load_results()
        report, summary = gap_report_v2.build_report(latest)
        self.assertEqual(summary["rows"], len(latest["results"]))
        self.assertGreaterEqual(summary["rows"], 296)
        for code in ("B1", "B2", "B3", "B4", "B5", "B6", "B7", "B8", "B9", "B10", "B11", "B12"):
            self.assertIn(code, summary["counts"])
            self.assertIn(f"| {code} |", report)
        gap = (ROOT / "index/results/evidence/gap-report-v2.md").read_text()
        self.assertIn(f"Rows audited: **{summary['rows']}**", gap)
        self.assertTrue(all(d["methodology_version"] == "1" for d in summary["details"]))

    def test_floor_objects_and_generated_remarks(self):
        products = lib.load_products()
        results = lib.result_map(lib.load_results()["results"])
        for p in products:
            floor = lib.product_floor(p, results)
            self.assertIn("line", floor, p["id"])
            self.assertIn("cause", floor, p["id"])
            self.assertIn("evidence_keys", floor, p["id"])
            self.assertIn("backport_check", floor, p["id"])
            self.assertIn("base_images", floor, p["id"])
            self.assertTrue((ROOT / "index/results/evidence" / p["id"] / "floor-check.md").exists(), p["id"])
            self.assertIn(p["name"], lib.floor_remark_text(p, results))
        java = next(p for p in products if p["id"] == "java")
        node = next(p for p in products if p["id"] == "node")
        java_text = lib.floor_remark_text(java, results)
        node_text = lib.floor_remark_text(node, results)
        self.assertIn("We measured down to Java (OpenJDK) 17.", java_text)
        self.assertIn("21 and 17 are not ready because", java_text)
        self.assertIn("Readiness is not in version order here: 25 is ready and 26, which is newer, is not.", java_text)
        self.assertIn("Readiness is not in version order here: 22 is ready and 23, which is newer, is not.", node_text)
        data_v1 = lib.current_data_v1()
        self.assertTrue(all("floor" in product for product in data_v1["products"]))
        self.assertTrue(any(product["floor"]["status"] == "established" for product in data_v1["products"]))
        # Every generated product page carries the remark.
        site = build_index_site.SITE
        self.assertTrue((site / "java/index.html").exists(), "run scripts/build_index_site.py before tests")
        page = (site / "java/index.html").read_text()
        self.assertIn("floor-remark", page)
        self.assertIn("Readiness is not in version order here", page)

    def test_profile_checks_mapping_and_rows(self):
        import index_profile

        legacy_ids = ["K1", "K2", "K3", "K4", "A1", "A2", "A3", "A4", "A5", "A6", "R1"]
        ids = legacy_ids + [
            "C1", "C2", "C3", "C4", "C5", "C6",
            "S1", "S2", "S3",
            "M1", "M2", "M3",
        ]
        document = yaml.safe_load((ROOT / "index/profile/checks.yaml").read_text(encoding="utf-8"))
        self.assertEqual(document["profile_version"], "1.2")
        self.assertEqual(index_profile.load_profile_version(), "1.2")
        self.assertEqual(
            document["result_values"],
            ["pass", "fail", "not_tested", "could_not_test", "interop_gap", "not_applicable"],
        )
        self.assertEqual(
            document["dated_result_values"],
            [
                "pass", "fail", "deprecated", "not_in_nist_catalog",
                "not_tested", "could_not_test", "interop_gap", "not_applicable",
            ],
        )
        checks = document["checks"]
        self.assertEqual([c["id"] for c in checks], ids)
        by_id = {c["id"]: c for c in checks}
        for check in checks:
            for field in (
                "id", "group", "title", "applies_to", "protocols", "pass_condition",
                "required_evidence", "source_fields", "dated", "measurable_now",
            ):
                self.assertIn(field, check, check.get("id"))
            self.assertTrue(check.get("title"), check.get("id"))
            self.assertTrue(check.get("pass_condition"), check.get("id"))
            self.assertTrue(check.get("required_evidence"), check.get("id"))
            self.assertIsInstance(check.get("protocols"), list, check.get("id"))
            self.assertTrue(check["protocols"], check.get("id"))
            self.assertIsInstance(check.get("source_fields"), list, check.get("id"))
            self.assertTrue(check["source_fields"], check.get("id"))
            self.assertIn(check["applies_to"], ("both", "client", "server"), check.get("id"))
            self.assertIsInstance(check["dated"], bool, check.get("id"))
            self.assertIsInstance(check["measurable_now"], bool, check.get("id"))
        for legacy in legacy_ids:
            self.assertTrue(by_id[legacy].get("level"), legacy)
        self.assertEqual({by_id[c]["group"] for c in ("C1", "C2", "C3", "C4", "C5", "C6")}, {"C"})
        self.assertEqual({by_id[c]["group"] for c in ("S1", "S2", "S3")}, {"S"})
        self.assertEqual({by_id[c]["group"] for c in ("M1", "M2", "M3")}, {"M"})
        self.assertEqual({by_id[c]["dated"] for c in ("C1", "C2", "C3")}, {True})
        self.assertFalse(any(by_id[c]["dated"] for c in ids if c not in ("C1", "C2", "C3")))
        self.assertEqual({by_id[c]["measurable_now"] for c in ("M1", "M2", "M3")}, {False})
        self.assertTrue(all(by_id[c]["measurable_now"] for c in ids if c not in ("M1", "M2", "M3")))
        self.assertIn("P-384", by_id["A3"]["pass_condition"])
        self.assertIn("RSA 3072", by_id["A3"]["pass_condition"])
        self.assertIn("test_chain.ca_key", by_id["A3"]["pass_condition"])
        self.assertIn("test_chain.ca_key", by_id["A3"]["source_fields"])
        self.assertIn("Server: accepts a ClientHello that offers only post-quantum groups", by_id["K2"]["pass_condition"])
        self.assertIn("Client: completes against a server that accepts only post-quantum groups", by_id["K2"]["pass_condition"])
        self.assertIn("pq_only_offer", by_id["K2"]["pass_condition"])
        self.assertIn("pq_only_offer", by_id["K2"]["source_fields"])
        self.assertIn("method", by_id["K1"]["source_fields"])
        self.assertIn("mlkem768x25519", by_id["K1"]["pass_condition"])
        self.assertIn("sntrup761x25519", by_id["K1"]["pass_condition"])
        self.assertIn("p256_ca_in_chain", by_id["C3"]["pass_condition"])
        self.assertIn("2027-03-15", by_id["C3"]["pass_condition"])
        self.assertIn("IKE groups 22 to 24", by_id["C5"]["pass_condition"])
        self.assertIn("ssh-dss", by_id["C5"]["pass_condition"])
        self.assertIn("diffie-hellman-group1-sha1", by_id["C5"]["pass_condition"])
        self.assertIn("group-exchange with a minimum under 2048 bits", by_id["C5"]["pass_condition"])
        self.assertIn("not_in_nist_catalog", by_id["C1"]["pass_condition"])
        self.assertIn("legacy_use", by_id["C1"]["pass_condition"])
        self.assertIn("certificate_origin", by_id["C2"]["pass_condition"])
        self.assertIn("certificate supplied by the harness", by_id["C2"]["pass_condition"])
        self.assertIn("ssh", by_id["C2"]["protocols"])
        self.assertIn("host-key", by_id["C2"]["pass_condition"])
        self.assertIn("certificate_origin", by_id["C3"]["pass_condition"])
        self.assertIn("certificate supplied by the harness", by_id["C3"]["pass_condition"])
        self.assertEqual(by_id["C6"]["applies_to"], "client")
        self.assertEqual(by_id["C6"]["protocols"], ["tls"])
        self.assertIn("P-384 or RSA 3072", by_id["C6"]["pass_condition"])
        self.assertIn("classical_path_exercised", by_id["C6"]["pass_condition"])
        self.assertIn("no ML-KEM-1024 key exchange method offered by this implementation", by_id["K4"]["pass_condition"])
        self.assertIn("Never fail on SSH", by_id["K4"]["pass_condition"])
        self.assertIn("in the default configuration as shipped", by_id["S1"]["pass_condition"])
        for mid in ("M1", "M2", "M3"):
            ref = by_id[mid].get("reference", "")
            self.assertIn("draft-ietf-plants-merkle-tree-certs-09", ref, mid)
            self.assertIn("Chrome Quantum-resistant Root Program Policy", ref, mid)
        mapping = (ROOT / "index/profile/MAPPING.md").read_text(encoding="utf-8")
        self.assertIn("Profile version: **1.2**", mapping)
        for cid in ids:
            self.assertIn(f"| {cid} |", mapping)
        self.assertIn("## Applicability matrix", mapping)
        for phrase in (
            "TLS-only products", "SSH products", "Blockchain", "all 23 checks are",
            "always read with its `as_of` date", "certificate supplied by the harness",
            "## Applicability matrix",
        ):
            self.assertIn(phrase, mapping)
        latest = lib.load_results()
        for row in latest["results"]:
            self.assertEqual(row.get("profile_version"), "1.0", row["key"])
            self.assertEqual(set((row.get("checks") or {}).keys()), set(legacy_ids), row["key"])
            self.assertEqual(set((row.get("levels") or {}).keys()), {"1", "2"}, row["key"])
            for cid in legacy_ids:
                payload = row["checks"][cid]
                self.assertIn(payload["result"], ("pass", "fail", "not_tested", "not_applicable", "could_not_test", "interop_gap"))
                self.assertIn("evidence", payload)
                self.assertIn("peers", payload)
                self.assertEqual(payload["repeats"], 1)
                self.assertIsNone(payload["controls_passed"])
            self.assertIn(row["levels"]["1"], ("pass", "fail", "incomplete"))
            self.assertIn(row["levels"]["2"], ("pass", "fail", "incomplete"))
        v1 = lib.current_data_v1()
        self.assertEqual(v1["schema_version"], "1.3")
        self.assertEqual(v1["profile_version"], "1.0")
        for p in v1["products"]:
            for case_row in p["cases"]:
                self.assertEqual(set(case_row["checks"]), set(legacy_ids))
                self.assertIn("levels", case_row)
        gap = (ROOT / "index/results/evidence/gap-report-v2.md").read_text(encoding="utf-8")
        self.assertIn("## Per-check coverage", gap)
        self.assertIn("| K1 |", gap)
        site = build_index_site.SITE
        profile_page = (site / "profile" / "index.html").read_text(encoding="utf-8")
        for cid in legacy_ids:
            self.assertIn(cid, profile_page)
            self.assertIn(by_id[cid]["title"], profile_page)
        render = build_index_site.render_profile_page(
            checks, {"pq_doctor_version": "0.65.4"}, "https://postquantumindex.org/", []
        )
        for check in checks:
            self.assertIn(check["id"], render)
            self.assertIn(check["title"], render)
        self.assertIn('class="cite-this"', profile_page)
        php_page = (site / "php" / "8.1" / "index.html").read_text(encoding="utf-8")
        self.assertIn('class="check-grid"', php_page)
        for cid in legacy_ids:
            self.assertIn(f'data-check="{cid}"', php_page)
        self.assertIn("Not tested", php_page)
        self.assertIn('class="level-summary"', php_page)

    def test_profile_1_1_schema_allows_twenty_three_checks_and_dated_results(self):
        import copy
        import index_ci

        legacy_ids = ["K1", "K2", "K3", "K4", "A1", "A2", "A3", "A4", "A5", "A6", "R1"]
        new_ids = ["C1", "C2", "C3", "C4", "C5", "C6", "S1", "S2", "S3", "M1", "M2", "M3"]
        latest = lib.load_results()
        row = copy.deepcopy(latest["results"][0])
        base = {
            "result": "not_tested",
            "evidence": [],
            "peers": [],
            "repeats": 1,
            "controls_passed": None,
        }
        checks = {}
        for cid in legacy_ids + new_ids:
            payload = dict(base)
            if cid == "K1":
                payload.update(result="pass", method="mlkem768x25519-sha256")
            if cid == "K2":
                payload.update(result="not_tested", pq_only_offer=False)
            if cid == "A3":
                payload.update(result="pass", test_chain={"ca_key": "P-384"})
            if cid == "C1":
                payload.update(result="pass", as_of="2026-12-31", catalog_version="0.1.0")
            if cid == "C2":
                payload.update(result="deprecated", changes_on="2028-01-01", as_of="2026-12-31", catalog_version="0.1.0", certificate_origin="product_default")
            if cid == "C3":
                payload.update(result="pass", as_of="2026-12-31", catalog_version="0.1.0", p256_ca_in_chain=False, certificate_origin="product_default")
            if cid == "C6":
                payload.update(result="pass", classical_path_exercised=False)
            checks[cid] = payload
        row["profile_version"] = "1.1"
        row["checks"] = checks
        validator = index_ci.load_validator(lib.INDEX_DIR / "schema" / "result.schema.json")
        document = {"schema_version": "1", "generated_at": "2026-12-31T00:00:00Z", "results": [row]}
        self.assertEqual(list(validator.iter_errors(document)), [])
        broken = copy.deepcopy(row)
        del broken["checks"]["C1"]["as_of"]
        self.assertTrue(list(validator.iter_errors({"schema_version": "1", "generated_at": "2026-12-31T00:00:00Z", "results": [broken]})))
        broken = copy.deepcopy(row)
        del broken["checks"]["C2"]["changes_on"]
        self.assertTrue(list(validator.iter_errors({"schema_version": "1", "generated_at": "2026-12-31T00:00:00Z", "results": [broken]})))
        broken = copy.deepcopy(row)
        broken["checks"]["C4"]["result"] = "deprecated"
        self.assertTrue(list(validator.iter_errors({"schema_version": "1", "generated_at": "2026-12-31T00:00:00Z", "results": [broken]})))
        broken = copy.deepcopy(row)
        broken["checks"]["C1"].update(result="not_in_nist_catalog", reason="not in NIST catalog")
        self.assertEqual(list(validator.iter_errors({"schema_version": "1", "generated_at": "2026-12-31T00:00:00Z", "results": [broken]})), [])
        broken = copy.deepcopy(row)
        broken["checks"]["C1"].update(result="not_in_nist_catalog")
        self.assertTrue(list(validator.iter_errors({"schema_version": "1", "generated_at": "2026-12-31T00:00:00Z", "results": [broken]})))
        broken = copy.deepcopy(row)
        broken["checks"]["C2"]["certificate_origin"] = "generated"
        self.assertTrue(list(validator.iter_errors({"schema_version": "1", "generated_at": "2026-12-31T00:00:00Z", "results": [broken]})))
        broken = copy.deepcopy(row)
        del broken["checks"]["M3"]
        self.assertTrue(list(validator.iter_errors({"schema_version": "1", "generated_at": "2026-12-31T00:00:00Z", "results": [broken]})))
        v1 = copy.deepcopy(lib.current_data_v1())
        case = v1["products"][0]["cases"][0]
        case["profile_version"] = "1.1"
        case["checks"] = checks
        data_validator = index_ci.load_validator(lib.INDEX_DIR / "schema" / "data_v1.schema.json")
        self.assertEqual(list(data_validator.iter_errors(v1)), [])

    def test_profile_1_1_overlay_computes_23_cells_without_mutating_snapshot(self):
        import copy
        import index_ci

        overlay_dir = ROOT / "index/results/overlays/profile-1.1"
        index = json.loads((overlay_dir / "index.json").read_text(encoding="utf-8"))
        self.assertEqual(index["format"], "postquantumindex-profile-1.1-overlay-index/1")
        self.assertEqual(index["profile_version"], "1.1")
        self.assertTrue(index["provisional"])
        self.assertEqual(index["frozen_snapshot"], "1.1.7")
        self.assertEqual(index["rows"], 296)
        self.assertEqual(index["rows_at_profile_1_1"], 0)
        cases = {}
        for path in sorted((overlay_dir / "cases").glob("*.json")):
            payload = json.loads(path.read_text(encoding="utf-8"))
            self.assertEqual(payload["profile_version"], "1.1")
            cases.update(payload["cases"])
        latest = lib.load_results()
        rows = {row["key"]: row for row in latest["results"]}
        self.assertEqual(set(cases), set(rows))
        ids = [
            "K1", "K2", "K3", "K4", "A1", "A2", "A3", "A4", "A5", "A6", "R1",
            "C1", "C2", "C3", "C4", "C5", "C6", "S1", "S2", "S3", "M1", "M2", "M3",
        ]
        validator = index_ci.load_validator(lib.INDEX_DIR / "schema" / "result.schema.json")
        c1 = {}
        for key, item in cases.items():
            self.assertEqual(set(item["checks"]), set(ids), key)
            self.assertEqual(set(item["levels"]), {"1", "2"}, key)
            row = copy.deepcopy(rows[key])
            row["profile_version"] = "1.1"
            row["checks"] = item["checks"]
            row["levels"] = item["levels"]
            errors = list(validator.iter_errors({
                "schema_version": "1", "generated_at": "2027-01-01T00:00:00Z", "results": [row],
            }))
            self.assertEqual(errors, [], key)
            c1[item["checks"]["C1"]["result"]] = c1.get(item["checks"]["C1"]["result"], 0) + 1
            if item["protocol"] == "ssh":
                self.assertNotEqual(item["checks"]["K4"]["result"], "fail", key)
                if item["checks"]["K4"]["result"] == "not_tested":
                    self.assertEqual(
                        item["checks"]["K4"]["reason"],
                        "no ML-KEM-1024 key exchange method offered by this implementation",
                        key,
                    )
            if item["checks"]["C2"].get("certificate_origin") == "harness":
                self.assertEqual(item["checks"]["C2"]["result"], "not_tested", key)
                self.assertEqual(item["checks"]["C2"]["reason"], "certificate supplied by the harness", key)
                self.assertEqual(item["checks"]["C3"]["result"], "not_tested", key)
                self.assertEqual(item["checks"]["C3"]["reason"], "certificate supplied by the harness", key)
            if item["protocol"] == "blockchain":
                self.assertTrue(all(value["result"] == "not_applicable" for value in item["checks"].values()), key)
        self.assertEqual(c1.get("not_in_nist_catalog"), 75)
        self.assertEqual(c1.get("pass"), 195)
        self.assertEqual(c1.get("deprecated"), 10)
        self.assertEqual(c1.get("not_tested"), 11)
        product_default_origins = [
            key for key, item in cases.items()
            for cid in ("C2", "C3")
            if item["checks"][cid].get("certificate_origin") == "product_default"
        ]
        self.assertEqual(product_default_origins, [])
        for key, item in cases.items():
            if item["protocol"] == "tls" and item["role"] == "server" and key.split("/", 1)[0] not in {"bitcoin-core", "ethereum-geth", "solana"}:
                self.assertEqual(item["checks"]["C2"].get("certificate_origin"), "harness", key)
                self.assertEqual(item["checks"]["C2"]["result"], "not_tested", key)
                self.assertEqual(item["checks"]["C2"].get("reason"), "certificate supplied by the harness", key)
                self.assertEqual(item["checks"]["C3"]["result"], "not_tested", key)
                self.assertEqual(item["checks"]["C3"].get("reason"), "certificate supplied by the harness", key)
        pilot = cases["elixir/1.19/client/default/debian-slim"]
        self.assertEqual(pilot["checks"]["A3"]["result"], "pass")
        self.assertEqual(pilot["checks"]["A3"]["test_chain"]["ca_key"], "P-384")
        self.assertEqual(pilot["checks"]["C4"]["result"], "fail")
        self.assertEqual(pilot["checks"]["C6"]["result"], "pass")
        self.assertIn("classical_path_exercised", pilot["checks"]["C6"])
        self.assertEqual(pilot["checks"]["K2"]["result"], "pass")
        self.assertIsInstance(pilot["checks"]["K2"].get("pq_only_offer"), bool)
        # Existing published rows stay profile 1.0 in latest.json.
        for row in latest["results"]:
            self.assertEqual(row["profile_version"], "1.0", row["key"])
            self.assertEqual(len(row["checks"]), 11, row["key"])

    def test_profile_1_2_definition_measurement_hash_and_level_rule(self):
        import copy
        import index_profile

        document = yaml.safe_load((ROOT / "index/profile/checks.yaml").read_text(encoding="utf-8"))
        self.assertEqual(document["profile_version"], "1.2")
        self.assertEqual(document["levels"], {
            "1": {"checks": ["K1", "K2", "K3"]},
            "2": {"checks": ["A1", "A2", "A3", "A4", "A5", "A6"], "requires": "1"},
        })
        self.assertEqual(document["level_values"], ["pass", "fail", "incomplete", "not_evaluated"])
        self.assertEqual(document["reported_separately"], ["K4"])
        by_id = {item["id"]: item for item in document["checks"]}
        self.assertEqual(by_id["K4"]["level"], "higher_parameter_sets")
        self.assertIn(
            "K3 applies only when a retry onto a post-quantum group can be triggered, which requires the client to offer a post-quantum group without sending its key share.",
            by_id["K3"]["pass_condition"],
        )
        old_hashes = {
            "K1": "312885c14d00b6123b480c8afdf8dbfdb68e7494b7748283da9feb31f0035e3b",
            "K2": "db1eea576c5a3286496710ab8ee2571c86266bd782ca806c00eb23b085eb1c5d",
            "K3": "d1a934979a15751893dd6470b8cc54b47bc4d9b29a27f0578b540774f9c93eb2",
            "K4": "8aa4d477b3546f5e9a44075da1cc43f344905452af0c54d716ebe2bfb977d67e",
            "A1": "f7965f9ff0169beef247a0bd8c9b1b95d776f303111d07cce3828e7cc6da1e02",
            "A2": "a33b785ec137a3c39d2758dfce131eb5e9183f9665af853bf8c2345fb497058c",
            "A3": "474b3a6f157ba3ac8b22e85725d9fa6f03deb387d388b5a8dfd980dc90297da7",
            "A4": "33d6360d3839985e148c7b1be7795a5e9a60d715f5964c3adf83ad29c69af2b5",
            "A5": "bf7c170ca25d420014a6448b6ea45fa2b8a84300d08504f0a5fe141d46812018",
            "A6": "d9e7e9543921468a35986891ccb79c55f7881cb80130467a3388e015cc19f7a3",
            "R1": "b45beae58f3f10a7a17feac2c04a2d12f265ceb3110578a9f9d594b306f5af4f",
            "C1": "1741fe4471efe345cc999c8c818409db3877e5114849237b22795a79d86b388e",
            "C2": "c0e8e285de339a5371780d8c6a7472a1e0d038e596b4a6a06a94604d83db6a83",
            "C3": "039b9a0838305f8a96771baa11a5fbc5ecc21a6131e4221d320553d99ce1a3af",
            "C4": "1447aaf660283c9bfa164202757fe0f4be73eae25289696c60f513dc0fd0fca5",
            "C5": "3277bd0223a24e72473d7a52551165119b037e158a3e8465849451928bc6fd38",
            "C6": "ae40337f7c37b83dfb09b011db476e46472bd459892b54a8bc63898c2e28a8e8",
            "S1": "750b967b026a6666ab99c5d1c5f4f804c24a73102d8f9a83f49b94adaa9537fb",
            "S2": "62ddfe3859725c6bfaf418f5950776b844e3243f890b50ade3ab01f7a90264c3",
            "S3": "de7a2a65d368bb9f69a9102754a98893b150fe9f5d813b1153b99f41fffd4357",
            "M1": "f546bd6f37a38a0d5a47de5392be44e351ce29f190d53b99f5f7c26f4a7db0c0",
            "M2": "f8c0f327c33ae7f257e8898aaa0042874893edd6d37debf8a6e374dc1458731d",
            "M3": "c29bd0e375216e1f6e1745dfb3e2f280eade4be4d119eb66a9c2110eaf474caf",
        }
        for cid, old_hash in old_hashes.items():
            current = index_profile.measurement_hash(cid)
            if cid == "K3":
                self.assertNotEqual(current, old_hash, cid)
            else:
                self.assertEqual(current, old_hash, cid)
        k1 = copy.deepcopy(by_id["K1"])
        base_hash = index_profile.measurement_hash_for_definition(k1)
        for field, value in (("level", "9"), ("group", "Z"), ("title", "Other title"), ("reference", "changed"), ("order", 99)):
            changed = copy.deepcopy(k1)
            changed[field] = value
            self.assertEqual(index_profile.measurement_hash_for_definition(changed), base_hash, field)
        changed = copy.deepcopy(k1)
        changed["pass_condition"] = changed["pass_condition"] + " changed"
        self.assertNotEqual(index_profile.measurement_hash_for_definition(changed), base_hash)

        def checks(**results):
            return {cid: {"result": value} for cid, value in results.items()}

        all_client = {
            "K1": "pass", "K2": "pass", "K3": "pass",
            "A1": "pass", "A2": "pass", "A3": "pass", "A5": "pass", "A6": "pass",
        }
        self.assertEqual(
            index_profile.compute_profile_levels(checks(**all_client), role="client", protocol="tls")["levels"],
            {"1": "pass", "2": "pass"},
        )
        failed = dict(all_client, K1="fail")
        self.assertEqual(
            index_profile.compute_profile_levels(checks(**failed), role="client", protocol="tls")["levels"],
            {"1": "fail", "2": "not_evaluated"},
        )
        incomplete = dict(all_client, K3="not_tested")
        self.assertEqual(
            index_profile.compute_profile_levels(checks(**incomplete), role="client", protocol="tls")["levels"],
            {"1": "incomplete", "2": "not_evaluated"},
        )
        no_k3 = dict(all_client, K3="not_applicable")
        self.assertEqual(
            index_profile.compute_profile_levels(checks(**no_k3), role="client", protocol="tls")["levels"],
            {"1": "pass", "2": "pass"},
        )
        k4_fail = dict(all_client, K4="fail")
        self.assertEqual(
            index_profile.compute_profile_levels(checks(**k4_fail), role="client", protocol="tls")["levels"],
            {"1": "pass", "2": "pass"},
        )
        level = index_profile.compute_profile_levels(checks(**k4_fail), role="client", protocol="tls")
        self.assertEqual(level["higher_parameter_sets"], "fail")

    def test_profile_1_2_overlay_is_a_rule_change_without_remeasurement(self):
        import profile_1_2_overlay as overlay12
        import profile_1_1_overlay as overlay11

        index12 = json.loads((ROOT / "index/results/overlays/profile-1.2/index.json").read_text(encoding="utf-8"))
        self.assertEqual(index12["format"], "postquantumindex-profile-1.2-overlay-index/1")
        self.assertEqual(index12["profile_version"], "1.2")
        self.assertEqual(index12["rows"], 296)
        self.assertEqual(index12["rows_at_profile_1_2"], 0)

        def load_cases(directory, expected):
            out = {}
            for path in sorted((directory / "cases").glob("*.json")):
                payload = json.loads(path.read_text(encoding="utf-8"))
                self.assertEqual(payload["profile_version"], expected)
                out.update(payload["cases"])
            return out

        cases11 = load_cases(ROOT / "index/results/overlays/profile-1.1", "1.1")
        cases12 = load_cases(ROOT / "index/results/overlays/profile-1.2", "1.2")
        self.assertEqual(set(cases11), set(cases12))
        ids = [
            "K1", "K2", "K3", "K4", "A1", "A2", "A3", "A4", "A5", "A6", "R1",
            "C1", "C2", "C3", "C4", "C5", "C6", "S1", "S2", "S3", "M1", "M2", "M3",
        ]
        changed = []
        for key, old in cases11.items():
            new = cases12[key]
            self.assertEqual(new["profile_version"], "1.2", key)
            self.assertEqual(new["higher_parameter_sets"], new["checks"]["K4"]["result"], key)
            self.assertEqual(
                new["levels"],
                index_profile.compute_levels(new["checks"], role=new["role"], protocol=new["protocol"]),
                key,
            )
            self.assertEqual(set(new["checks"]), set(ids), key)
            for cid in ids:
                old_cell = old["checks"][cid]
                new_cell = new["checks"][cid]
                if old_cell.get("result") != new_cell.get("result") or old_cell.get("reason") != new_cell.get("reason"):
                    changed.append((key, cid, old, old_cell, new_cell))
        self.assertEqual(len(changed), 109)
        old_evidence = {}
        for key, old in cases11.items():
            old_evidence[key] = set(str(p) for p in (old["checks"]["K1"].get("evidence") or []) + (old["checks"]["K3"].get("evidence") or []))
        for key, cid, old, old_cell, new_cell in changed:
            self.assertEqual(cid, "K3", key)
            self.assertEqual(old["role"], "client", key)
            self.assertEqual(old_cell["result"], "not_tested", key)
            self.assertEqual(new_cell["result"], "not_applicable", key)
            self.assertEqual(new_cell["reason"], "client offers no hybrid without a key share, retry cannot be triggered", key)
            self.assertEqual(new_cell.get("derived_from"), "K1", key)
            self.assertTrue(new_cell.get("supported_groups"), key)
            self.assertTrue(new_cell.get("key_share_groups"), key)
            self.assertTrue(set(new_cell["evidence"]).issubset(old_evidence[key]), key)
            self.assertFalse(overlay12.can_trigger_retry(new_cell["supported_groups"], new_cell["key_share_groups"]), key)
        measured11 = [key for key, item in cases11.items() if item["role"] == "client" and item["checks"]["K3"]["result"] == "pass"]
        self.assertEqual(len(measured11), 17)
        for key in measured11:
            self.assertEqual(cases12[key]["checks"]["K3"], cases11[key]["checks"]["K3"], key)
        self.assertEqual(
            {cases12[key]["checks"]["K3"]["result"] for key in cases12 if cases12[key]["role"] == "client"},
            {"pass", "not_applicable"},
        )

    def test_profile_1_2_site_surfaces_level_rule_and_higher_parameter_sets(self):
        import build_index_site
        checks = index_profile.load_checks()
        page = build_index_site.render_profile_page(
            checks, {"pq_doctor_version": "0.65.4"}, "https://postquantumindex.org/", []
        )
        self.assertIn("Level 1 covers K1–K3", page)
        self.assertIn("not evaluated", page)
        self.assertIn("Higher parameter sets", page)
        self.assertNotIn("Level 1 covers K1–K4", page)
        html = build_index_site.level_summary_html({
            "levels": {"1": "pass", "2": "not_evaluated"},
            "higher_parameter_sets": "fail",
            "checks": {"K4": {"result": "fail"}},
        })
        self.assertIn("Level 2: not evaluated", html)
        self.assertIn('class="level-chip level-not_evaluated"', html)
        self.assertIn("Higher parameter sets: Fail", html)
        css = (ROOT / "index/site/styles.css").read_text(encoding="utf-8")
        self.assertIn(".level-not_evaluated", css)

    def test_profile_1_1_overlay_consistency_gates_pass(self):
        import profile_1_1_overlay as overlay

        cases = {}
        for path in sorted((ROOT / "index/results/overlays/profile-1.1/cases").glob("*.json")):
            data = json.loads(path.read_text(encoding="utf-8"))
            cases.update(data.get("cases") or {})
        violations = overlay.consistency_gate_violations(cases, lib.load_results().get("results") or [])
        self.assertEqual(
            {name: items for name, items in violations.items() if items},
            {},
            json.dumps(violations, indent=2),
        )

    def test_attempt_attribution_gate_rejects_swapped_server_logs(self):
        import tempfile
        import profile_1_1_overlay as overlay

        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)

            def make_logs(attempt_id: str, peer: str, random_hex: str, remote: str) -> dict[str, str]:
                client_out = tmp_path / f"{attempt_id}.stdout.txt"
                client_err = tmp_path / f"{attempt_id}.stderr.txt"
                server = tmp_path / f"{attempt_id}.server.log"
                client_out.write_text("kex=reference\n", encoding="utf-8")
                client_err.write_text(f"attempt_id={attempt_id}\n", encoding="utf-8")
                if peer == "openssl":
                    raw_bytes = bytes([1, 0, 1, 0x64, 3, 3]) + bytes.fromhex(random_hex) + bytes([0] * 100)
                    lines = ["<<< TLS 1.3, Handshake [length 0168], ClientHello"]
                    for off in range(0, len(raw_bytes), 16):
                        lines.append("    " + " ".join(f"{b:02x}" for b in raw_bytes[off:off + 16]))
                    lines.append(">>> TLS 1.3, Handshake [length 0002], ServerHello")
                    raw = "\n".join(lines) + "\n"
                    proxy = (
                        f"attempt_id={attempt_id} proxy_accept client=172.26.0.4:40000 "
                        f"upstream=172.26.0.3:8443 upstream_local={remote} client_hello_random={random_hex}\n"
                    )
                else:
                    raw = f"tcp_accept remote={remote}\nrequest kex=X25519MLKEM768\n"
                    proxy = (
                        f"attempt_id={attempt_id} proxy_accept client=172.26.0.4:40000 "
                        f"upstream=172.26.0.3:8443 upstream_local={remote} client_hello_random={random_hex}\n"
                    )
                server.write_text(
                    proxy + f"attempt_id={attempt_id} proxy_close\n"
                    + f"attempt_id={attempt_id} raw_server_log_begin\n" + raw
                    + f"attempt_id={attempt_id} raw_server_log_end\n",
                    encoding="utf-8",
                )
                return {
                    "peer": peer, "attempt_id": attempt_id, "attempt": 1,
                    "client_stdout": str(client_out), "client_stderr": str(client_err),
                    "server_log": str(server), "resumption_disabled": True,
                }

            a = make_logs("a-aaaaaaaaaaaaaaaa", "openssl", "11" * 32, "172.26.0.2:50001")
            b = make_logs("a-bbbbbbbbbbbbbbbb", "openssl", "22" * 32, "172.26.0.2:50002")
            case = {
                "checks": {
                    "K2": {
                        "result": "pass", "evidence": [], "peers": [], "repeats": 1,
                        "controls_passed": True, "evidence_commit": "b6c88a5e",
                        "attempt_attribution": [a, b],
                    }
                }
            }
            before = overlay.consistency_gate_violations({"row/key": case}, [])
            self.assertEqual(before["attempt_attribution"], [])
            # Negative test: swap the two server logs.
            log_a = Path(a["server_log"])
            log_b = Path(b["server_log"])
            text_a = log_a.read_text(encoding="utf-8")
            log_a.write_text(log_b.read_text(encoding="utf-8"), encoding="utf-8")
            log_b.write_text(text_a, encoding="utf-8")
            after = overlay.consistency_gate_violations({"row/key": case}, [])
            self.assertTrue(after["attempt_attribution"], after)

    def test_measurement_classification_patterns(self):
        import measure_profile_checks as mpc

        for text in ("FailedToOpenSocket", "ECONNREFUSED", "ECONNRESET", "getaddrinfo ENOTFOUND subject", "timed out after 40s"):
            self.assertTrue(mpc.could_not_test_text(text), text)
        self.assertNotIn("alert", mpc.could_not_test_text("FailedToOpenSocket").lower())
        self.assertTrue(mpc.has_tls_alert(">>> TLS 1.3, Alert [length 0002], fatal certificate_required"))
        self.assertFalse(mpc.has_tls_alert("failed to open socket"))
        for text in (
            "tls: failed to parse private key",
            "TlsException: Failure in useCertificateChainBytes (OS Error: UNSUPPORTED_ALGORITHM)",
            "curl: (58) could not load PEM client certificate ... decode error",
            "ssl_config:group_pairs function_clause",
        ):
            self.assertTrue(mpc.runtime_client_cert_error("", text), text)
        self.assertFalse(mpc.runtime_client_cert_error("", "FailedToOpenSocket"))

    def test_tls_alert_capture_records_sender_and_named_alert(self):
        import measure_profile_checks as mpc

        server_trace = (
            "<<< TLS 1.3, Handshake [length 0123], ClientHello\n"
            ">>> TLS 1.3, Alert [length 0002], fatal handshake_failure\n"
        )
        self.assertEqual(
            mpc.parse_openssl_trace_alerts(server_trace),
            [("reference", "handshake_failure")],
        )
        client_sent = "<<< TLS 1.3, Alert [length 0002], fatal certificate_required\n"
        self.assertEqual(
            mpc.parse_openssl_trace_alerts(client_sent),
            [("subject", "certificate_required")],
        )
        go_remote = "2027/01/01 00:00:00 remote error: tls: unknown certificate authority\n"
        self.assertEqual(
            mpc.parse_go_tls_alerts(go_remote),
            [("subject", "unknown_ca")],
        )
        go_local = "2027/01/01 00:00:00 local error: tls: no cipher suite supported by both client and server\n"
        self.assertEqual(
            mpc.parse_go_tls_alerts(go_local),
            [("reference", "handshake_failure")],
        )
        # A named failure alert beats close_notify or an unnamed alert line.
        sender, name = mpc.extract_alert_details(
            "openssl",
            server_trace,
            "",
            "Error: received fatal alert: certificate_required\n",
        )
        self.assertEqual((sender, name), ("reference", "handshake_failure"))
        sender, name = mpc.extract_alert_details(
            "go",
            go_local,
            "",
            "tls: failed to verify certificate: x509: certificate signed by unknown authority\n",
        )
        self.assertEqual((sender, name), ("reference", "handshake_failure"))
        sender, name = mpc.extract_alert_details(
            "openssl",
            ">>> TLS 1.3, Alert [length 0002], close_notify\n",
            "",
            "",
        )
        self.assertEqual((sender, name), ("reference", "close_notify"))
        # Plaintext TLS Alert records captured by the attempt proxy are the
        # primary source: description number + direction map to name/sender.
        marker = (
            "attempt_id=a-test proxy_alert direction=server_to_client level=2 description=40\n"
            "attempt_id=a-test proxy_alert direction=client_to_server level=2 description=116\n"
        )
        alerts = mpc.parse_proxy_plaintext_alerts(marker)
        self.assertEqual(
            alerts,
            [
                {"sender": "reference", "name": "handshake_failure", "direction": "server_to_client", "level": 2, "description": 40},
                {"sender": "subject", "name": "certificate_required", "direction": "client_to_server", "level": 2, "description": 116},
            ],
        )
        # Go server handshake errors and client log spellings share one table.
        self.assertEqual(
            mpc.parse_go_tls_alerts(
                "2027/01/01 http: TLS handshake error from 172.29.0.2:40048: "
                "tls: peer doesn't support any of the certificate's signature algorithms\n"
            ),
            [("reference", "handshake_failure")],
        )
        self.assertEqual(
            mpc.parse_client_alerts(
                "error:14094410:SSL routines:ssl3_read_bytes:sslv3 alert handshake failure in /x.php on line 17\n"
            ),
            [("reference", "handshake_failure")],
        )
        self.assertEqual(mpc.parse_client_alerts("received fatal alert: HandshakeFailure"), [("reference", "handshake_failure")])
        allowed = set(mpc.TLS_ALERT_DESCRIPTIONS.values()) | {"no_suitable_signature_algorithm"}
        for spelling, canonical in mpc.TLS_ALERT_SPELLING_TABLE.items():
            self.assertIn(canonical, allowed, spelling)
            self.assertEqual(mpc.normalize_alert_name(spelling), canonical, spelling)

    def test_a5_client_key_products_and_cert_presentation_phrasing(self):
        import measure_profile_checks as mpc

        self.assertTrue({"go", "bun", "boringssl"} <= set(mpc.SEED_ONLY_CLIENT_KEY_PRODUCTS))
        source = (ROOT / "scripts/measure_profile_checks.py").read_text(encoding="utf-8")
        self.assertNotIn("harness cannot present a client certificate", source)
        # With a client certificate supplied, certificate_required is a fail with
        # captured client error evidence rather than a harness gap.
        self.assertIn("client_certificate_not_used", source)
        self.assertIn("client could not present a usable client certificate", source)
        import index_profile
        checks = {item["id"]: item for item in index_profile.load_checks()}
        a5_text = " ".join(str(checks["A5"].get(k) or "") for k in ("pass_condition", "required_evidence"))
        for phrase in (
            "A client with no ML-DSA signature support fails",
            "The attempt is still run and the captured refusal is the evidence",
            "Never derived from A1",
            "classical P-384 client-certificate control",
            "Control passes and ML-DSA fails: A5 fail stands",
            "Control also fails: A5 is could_not_test",
        ):
            self.assertIn(phrase, a5_text)
        r1_text = " ".join(str(checks["R1"].get(k) or "") for k in ("pass_condition", "required_evidence"))
        for phrase in (
            "refusing side sent a named TLS alert",
            "exited within the handshake limit",
            "Missing either half: fail",
            "Half not observable: could_not_test",
            "alert_sender (subject or reference)",
            "seconds to exit",
        ):
            self.assertIn(phrase, r1_text)
        c4_text = " ".join(str(checks["C4"].get(k) or "") for k in ("pass_condition", "required_evidence"))
        for phrase in (
            "decided by the negotiated group alone",
            "both reference peers negotiate secp384r1 or larger: pass",
            "both peers negotiate a smaller curve: fail",
            "peers negotiate different tiers: interop_gap",
            "classical_key_shares and hrr are recorded facts, not conditions",
            "classical_preference_first",
        ):
            self.assertIn(phrase, c4_text)

    def test_c4_rule_a3_preference_negotiated_and_hrr(self):
        import profile_1_1_overlay as overlay

        def payload(supported, shares, negotiated, hrr=False, peers=None):
            groups = peers if peers is not None else {"openssl": [negotiated], "go": [negotiated]}
            return {
                "peer_attempts": {
                    peer: [
                        {
                            "attempt": 1,
                            "supported_groups": supported,
                            "key_share_groups": shares,
                            "hello_retry_request": hrr,
                            "negotiated_group": group,
                        }
                    ]
                    for peer, values in groups.items()
                    for group in [values[0]]
                }
            }

        pref = ["X25519MLKEM768", "SecP384r1", "SecP521r1", "X25519", "SecP256r1"]
        passing = overlay.c4_rule_a3(payload(pref, ["X25519MLKEM768", "SecP384r1"], "SecP384r1"))
        self.assertEqual(passing["result"], "pass")
        self.assertEqual(passing["classical_preference_first"], "SecP384r1")
        self.assertEqual(passing["highest_preference_classical_group"], "SecP384r1")
        self.assertEqual(passing["classical_key_shares"], ["SecP384r1"])
        self.assertFalse(passing["hrr"])
        # HRR and preference are recorded facts, not conditions.
        hrr_pass = overlay.c4_rule_a3(payload(pref, ["X25519MLKEM768"], "SecP384r1", hrr=True))
        self.assertEqual(hrr_pass["result"], "pass")
        self.assertTrue(hrr_pass["hrr"])
        weak = overlay.c4_rule_a3(payload(["X25519MLKEM768", "X25519", "SecP384r1"], ["X25519"], "X25519"))
        self.assertEqual(weak["result"], "fail")
        self.assertEqual(weak["classical_preference_first"], "X25519")
        # Strong preference but both peers land on X25519 is fail (deno 2.9 case).
        strong_pref_small_landing = overlay.c4_rule_a3(payload(pref, ["X25519"], "X25519"))
        self.assertEqual(strong_pref_small_landing["result"], "fail")
        # Peers negotiating different tiers stay interop_gap (elixir/erlang case).
        peers_disagree = overlay.c4_rule_a3(
            payload(pref, ["X25519"], "SecP384r1", peers={"openssl": ["SecP384r1"], "go": ["X25519"]})
        )
        self.assertEqual(peers_disagree["result"], "interop_gap")

    def test_every_consistency_gate_can_fail(self):
        import profile_1_1_overlay as overlay

        cases = {
            "row/a2a6": {
                "checks": {
                    "A2": {"result": "pass"},
                    "A6": {"result": "fail", "parameter_sets": {"all_mldsa_65": "fail"}, "reason": "x"},
                }
            },
            "row/commit": {
                "checks": {
                    "K2": {"result": "pass", "evidence": [], "evidence_commit": "00000000"},
                }
            },
            "row/capture": {
                "checks": {
                    "K2": {
                        "result": "fail", "reason": "client error", "evidence": [],
                        "attempt_attribution": [],
                    }
                }
            },
            "row/reason": {
                "checks": {
                    "A5": {"result": "fail", "reason": "", "evidence": []},
                }
            },
            "row/attribution": {
                "checks": {
                    "K2": {
                        "result": "pass", "reason": None, "evidence": [],
                        "evidence_commit": "b6c88a5e", "attempt_attribution": [],
                    }
                }
            },
        }
        rows = [{"key": "row/a2a6", "certificate_key": "ML-DSA-65", "signature_mldsa_chain": {"certificate_key": "ML-DSA-65"}}]
        violations = overlay.consistency_gate_violations(cases, rows)
        self.assertTrue(violations["a2_a6"])
        self.assertTrue(violations["evidence_commit"])
        self.assertTrue(violations["fail_without_capture"])
        self.assertTrue(violations["missing_reason"])
        self.assertTrue(violations["attempt_attribution"])
        self.assertTrue(violations["evidence_or_source"])

    def test_evidence_or_source_gate_rejects_empty_evidence_without_snapshot_source(self):
        import profile_1_1_overlay as overlay

        bad = {
            "row/empty": {
                "checks": {
                    "K1": {"result": "pass", "evidence": []},
                }
            }
        }
        violations = overlay.consistency_gate_violations(bad, [])
        self.assertEqual(len(violations["evidence_or_source"]), 1)
        self.assertEqual(violations["evidence_or_source"][0]["check"], "K1")

        with_evidence = {
            "row/evidence": {
                "checks": {
                    "K1": {"result": "pass", "evidence": ["index/results/raw/2026-12-30/example.json"]},
                }
            }
        }
        self.assertEqual(overlay.consistency_gate_violations(with_evidence, [])["evidence_or_source"], [])

        snapshot = {
            "row/snapshot": {
                "checks": {
                    "K1": {
                        "result": "pass", "evidence": [],
                        "source": "snapshot", "measured_at": "2026-12-30T13:36:47Z",
                    },
                }
            }
        }
        self.assertEqual(overlay.consistency_gate_violations(snapshot, [])["evidence_or_source"], [])

        missing_date = {
            "row/snapshot-no-date": {
                "checks": {
                    "K1": {"result": "pass", "evidence": [], "source": "snapshot"},
                }
            }
        }
        self.assertEqual(len(overlay.consistency_gate_violations(missing_date, [])["evidence_or_source"]), 1)

    def test_health_and_dirty_gates_can_fail(self):
        from unittest import mock
        import profile_fast as fast

        accepted = {
            "row/a": {"checks": {"K2": {"result": "pass"}, "A2": {"result": "pass"}}},
            "row/b": {"checks": {"K2": {"result": "fail"}, "A2": {"result": "fail"}}},
        }
        latest = {"row/a": {"certificate_key": "ML-DSA-65", "signature_mldsa_chain": {"certificate_key": "ML-DSA-65"}}}

        def fake_values(prep, key):
            if key == "row/a":
                return {"K2": "could_not_test", "A6": "could_not_test"}, {"all_mldsa_65": "fail"}, True
            return {"K2": "could_not_test"}, {"all_mldsa_65": "pass"}, True

        with mock.patch.object(fast, "current_row_values", side_effect=fake_values):
            health = fast.evaluate_health_gate(None, ["row/a", "row/b"], accepted, latest)
        gates = {item["gate"] for item in health["violations"]}
        self.assertFalse(health["passed"])
        self.assertIn("could_not_test", gates)
        self.assertIn("pass_drop", gates)
        self.assertIn("a2_a6_parameter", gates)

        # Dirty harness tree refuses reuse/provenance and returns RC 3.
        with mock.patch.object(fast.cells, "dirty_harness_files", return_value=["scripts/measure_profile_checks.py"]),              mock.patch.object(fast.sys, "argv", ["profile_fast.py", "--workers", "1", "--cells-file", "/dev/null"]):
            # /dev/null causes cells-file parse failure before dirty check; use a temp valid spec.
            import tempfile
            with tempfile.NamedTemporaryFile("w", suffix=".json", delete=False) as fh:
                fh.write("{}")
                spec = fh.name
            with mock.patch.object(fast.sys, "argv", ["profile_fast.py", "--workers", "1", "--cells-file", spec]):
                rc = fast.main()
        self.assertEqual(rc, 3)

    def test_origin_run_verification_fails_when_run_id_is_not_on_origin(self):
        import subprocess
        from unittest import mock
        import profile_fast as fast

        def fake_run(cmd, **kwargs):
            if cmd[:2] == ["git", "fetch"]:
                return subprocess.CompletedProcess(cmd, 0, "", "")
            if cmd[:2] == ["git", "rev-parse"]:
                return subprocess.CompletedProcess(cmd, 0, "deadbeef\n", "")
            if cmd[:2] == ["git", "cat-file"]:
                return subprocess.CompletedProcess(cmd, 1, "", "missing")
            return subprocess.CompletedProcess(cmd, 1, "", "")

        with mock.patch.object(fast.subprocess, "run", side_effect=fake_run):
            ok, detail = fast.verify_origin_overlay("20990101T000000Z-abcdef")
        self.assertFalse(ok)
        self.assertIn("does not contain", detail)

        def fake_run_ok(cmd, **kwargs):
            if cmd[:2] == ["git", "fetch"]:
                return subprocess.CompletedProcess(cmd, 0, "", "")
            if cmd[:2] == ["git", "rev-parse"]:
                return subprocess.CompletedProcess(cmd, 0, "deadbeef\n", "")
            if cmd[:2] == ["git", "cat-file"]:
                return subprocess.CompletedProcess(cmd, 0, "", "")
            if cmd[:2] == ["git", "show"]:
                return subprocess.CompletedProcess(cmd, 0, json.dumps({"run_id": "20990101T000000Z-abcdef"}), "")
            if cmd[:2] == ["git", "grep"]:
                return subprocess.CompletedProcess(cmd, 0, "", "")
            return subprocess.CompletedProcess(cmd, 1, "", "")

        with mock.patch.object(fast.subprocess, "run", side_effect=fake_run_ok):
            ok, detail = fast.verify_origin_overlay("20990101T000000Z-abcdef")
        self.assertTrue(ok)
        self.assertIn("contains and cites run", detail)

    def test_c4_first_key_share_evidence_helper(self):
        import measure_profile_1_1 as mp11

        evidence = mp11.first_key_share_evidence(
            ["X25519MLKEM768", "SecP384r1"],
            ["SecP384r1", "SecP521r1"],
            "SecP384r1",
            False,
        )
        self.assertEqual(evidence["first_key_share"], "X25519MLKEM768")
        self.assertEqual(evidence["first_supported_key_share"], "SecP384r1")
        self.assertTrue(evidence["reference_server_accepted_first_key_share"])
        self.assertEqual(evidence["selection_basis"], "first key share")
        # A HelloRetryRequest or a different negotiated group is not first-key-share acceptance.
        retry = mp11.first_key_share_evidence(
            ["X25519MLKEM768"], ["SecP384r1"], "SecP384r1", True,
        )
        self.assertFalse(retry["reference_server_accepted_first_key_share"])
        self.assertEqual(retry["first_key_share"], "X25519MLKEM768")
        not_first = mp11.first_key_share_evidence(
            ["X25519MLKEM768", "X25519"], ["X25519", "SecP384r1"], "SecP384r1", False,
        )
        self.assertFalse(not_first["reference_server_accepted_first_key_share"])

    def test_profile_1_1_endpoint_overlay_uses_public_origin_and_dates(self):
        path = ROOT / "index/results/overlays/profile-1.1/endpoints.json"
        if not path.exists():
            self.skipTest("Q6 endpoint overlay not generated yet")
        data = json.loads(path.read_text(encoding="utf-8"))
        ids = [
            "K1", "K2", "K3", "K4", "A1", "A2", "A3", "A4", "A5", "A6", "R1",
            "C1", "C2", "C3", "C4", "C5", "C6", "S1", "S2", "S3", "M1", "M2", "M3",
        ]
        self.assertEqual(data["profile_version"], "1.1")
        self.assertTrue(data["provisional"])
        self.assertEqual(len(data["endpoints"]), 40)
        for endpoint_id, entry in data["endpoints"].items():
            self.assertEqual(set(entry["checks"]), set(ids), endpoint_id)
            self.assertEqual(entry["checks"]["C2"].get("certificate_origin"), "public", endpoint_id)
            self.assertEqual(entry["checks"]["C3"].get("certificate_origin"), "public", endpoint_id)
            for dated in ("C1", "C2", "C3"):
                self.assertTrue(entry["checks"][dated].get("as_of"), endpoint_id)
                self.assertTrue(entry["checks"][dated].get("catalog_version"), endpoint_id)
            if entry["checks"]["C3"].get("p256_ca_in_chain") is True:
                self.assertEqual(entry["checks"]["C3"].get("chrome_date"), "2027-03-15", endpoint_id)
            self.assertEqual(entry["checks"]["C4"]["result"], "not_applicable", endpoint_id)
            self.assertEqual(entry["checks"]["S1"]["result"], "not_applicable", endpoint_id)

    def test_c5_dsa_matcher_is_exact_algorithm_not_substring(self):
        import profile_1_1_overlay as overlay

        for value in ("dsa_sha1", "dsa_sha224", "dsa_sha256", "dsa_sha384", "dsa_sha512", "DSA", "ssh-dss"):
            self.assertTrue(overlay.is_dsa_algorithm(value), value)
        for value in ("ecdsa_secp256r1_sha256", "ML-DSA-65", "ecdsa-sha2-nistp256", "not_dsa_sha256"):
            self.assertFalse(overlay.is_dsa_algorithm(value), value)

    def test_staged_profile_checks_are_structured_and_complete(self):
        import hashlib
        import index_profile
        import measure_profile_checks

        key = "elixir/1.19/client/default/debian-slim"
        staged = index_profile.load_staged_evidence()
        self.assertIn(key, staged)
        import profile_1_1_overlay as overlay

        evidence_path = ROOT / "index/results/evidence/profile-checks-v2" / key.replace("/", "-") / "profile-checks.json"
        for root in reversed(overlay.fast_pass_evidence_roots()):
            candidate = root / "profile-checks-v2" / key.replace("/", "-") / "profile-checks.json"
            if candidate.is_file():
                evidence_path = candidate
                break
        data = json.loads(evidence_path.read_text(encoding="utf-8"))
        self.assertEqual(data["case_key"], key)
        self.assertEqual(data["profile_checks_version"], "v2")
        self.assertTrue(data["repetitions_stable"])
        self.assertEqual(len(data["repetitions"]), 3)
        self.assertTrue(all(item["verdict"] == "pass" for item in data["repetitions"]))
        for name in ("pq_only_handshake", "retry_handshake", "mtls_handshake"):
            payload = data[name]
            self.assertEqual(payload["result"], "pass", name)
            self.assertTrue(payload["controls_passed"], name)
            self.assertEqual(payload["repeats"], 3, name)
            self.assertEqual(len(payload["peers"]), 2, name)
            self.assertEqual(set(payload["runs"]), {"openssl", "go"})
            for peer_runs in payload["runs"].values():
                self.assertEqual(len(peer_runs), 3)
                self.assertTrue(all(run["passed"] for run in peer_runs))
                for run in peer_runs:
                    for ref in run["probe_output"].values():
                        self.assertTrue((ROOT / ref).exists(), ref)
                    self.assertTrue(run["server_command"])
                    self.assertTrue(run["client_command"])
        retry = data["retry_handshake"]["retry_evidence"]["openssl"]
        self.assertTrue(retry["hello_retry_request"])
        self.assertIn("X25519MLKEM768", retry["supported_groups"])
        self.assertNotIn("X25519MLKEM768", retry["key_share_groups"])
        self.assertEqual(retry["selected_group"], "X25519MLKEM768")
        for name in ("all_mldsa_44", "all_mldsa_65", "all_mldsa_87", "mtls_peer_mldsa"):
            payload = data["signature_cases"][name]
            self.assertEqual(payload["result"], "pass", name)
            self.assertEqual(payload["repeats"], 3, name)
            self.assertEqual(len(payload["peers"]), 2, name)
            self.assertTrue(payload["certificate"]["leaf_sha256"])
            self.assertTrue(payload["certificate"]["ca_sha256"])
        for control in ("positive_pq", "negative_classical", "mldsa"):
            self.assertTrue(data["controls"][control]["passed"])
            self.assertTrue((ROOT / data["controls"][control]["evidence"]).exists())
        self.assertFalse(data["pq_only_handshake"]["peers"][0].get("result") == "")
        for item in data["evidence_files"]:
            path = ROOT / item["path"]
            self.assertTrue(path.exists(), item["path"])
            self.assertEqual(hashlib.sha256(path.read_bytes()).hexdigest(), item["sha256"])
        # The K3 server trace really contains the HRR and hybrid final ServerHello.
        k3_log = (ROOT / data["retry_handshake"]["runs"]["openssl"][0]["probe_output"]["server_log"]).read_text(encoding="utf-8")
        parsed = measure_profile_checks.parse_openssl_trace(k3_log)
        self.assertTrue(parsed["hello_retry_request"])
        self.assertEqual(parsed["selected_group"], "X25519MLKEM768")

        products = {p["id"]: p for p in lib.load_products()}
        latest = lib.load_results()
        row = next(item for item in latest["results"] if item["key"] == key)
        self.assertEqual(row["methodology_version"], "1")
        self.assertNotIn("pq_only_handshake", row)
        mapped = dict(row)
        mapped.update(staged[key])
        index_profile.map_row(mapped, products.get(row["id"]))
        self.assertEqual(mapped["levels"], {"1": "pass", "2": "pass"})
        validator = index_ci.load_validator(lib.INDEX_DIR / "schema" / "result.schema.json")
        document = {"schema_version": "1", "generated_at": "2026-12-31T00:00:00Z", "results": [mapped]}
        self.assertEqual(list(validator.iter_errors(document)), [])
        for cid in ("K2", "K3", "A5", "A6"):
            payload = mapped["checks"][cid]
            self.assertEqual(payload["result"], "pass", cid)
            self.assertEqual(payload["repeats"], 3, cid)
            self.assertIs(payload["controls_passed"], True, cid)
            self.assertEqual(len(payload["peers"]), 2, cid)
            self.assertTrue(payload["evidence"], cid)

    def test_structured_profile_checks_reject_incomplete_controls_or_repeats(self):
        import index_profile

        payload = {
            "result": "pass",
            "peers": [{"stack": "a", "result": "pass"}, {"stack": "b", "result": "pass"}],
            "repeats": 3,
            "controls_passed": True,
            "evidence": ["evidence.log"],
        }
        row = {"pq_only_handshake": dict(payload)}
        self.assertEqual(index_profile.check_result("K2", row, transport=True), "pass")
        row["pq_only_handshake"]["controls_passed"] = False
        self.assertEqual(index_profile.check_result("K2", row, transport=True), "could_not_test")
        row["pq_only_handshake"]["controls_passed"] = True
        row["pq_only_handshake"]["repeats"] = 2
        self.assertEqual(index_profile.check_result("K2", row, transport=True), "could_not_test")
        row["pq_only_handshake"]["repeats"] = 3
        row["pq_only_handshake"]["result"] = "unstable"
        self.assertEqual(index_profile.check_result("K2", row, transport=True), "could_not_test")
        cases = {"all_mldsa_44": payload, "all_mldsa_65": payload}
        self.assertEqual(index_profile.check_result("A6", {"signature_cases": cases}, transport=True), "could_not_test")
        cases["all_mldsa_87"] = payload
        self.assertEqual(index_profile.check_result("A6", {"signature_cases": cases}, transport=True), "pass")
        cases["all_mldsa_87"] = {**payload, "result": "fail", "evidence": ["fail.log"]}
        self.assertEqual(index_profile.check_result("A6", {"signature_cases": cases}, transport=True), "fail")

    def test_gap_report_overlay_counts_staged_profile_checks(self):
        import gap_report_v2

        report, summary = gap_report_v2.build_report(lib.load_results())
        key = "elixir/1.19/client/default/debian-slim"
        self.assertIn(key, summary["staged_keys"])
        lines = {line.split("|")[1].strip(): line for line in report.splitlines() if line.startswith("| K") or line.startswith("| A")}
        for cid in ("K2", "K3", "A5", "A6"):
            columns = [part.strip() for part in lines[cid].strip("|").split("|")]
            self.assertGreaterEqual(int(columns[2]), 1, cid)
            self.assertGreaterEqual(int(columns[6]), 1, cid)
        detail = next(item for item in summary["details"] if item["key"] == key)
        self.assertEqual(detail["methodology_version"], "1")
        self.assertIn("B11 evidence files not in signed manifest", detail["missing"])
        self.assertNotIn("B7 positive/negative/ML-DSA controls", detail["missing"])
        self.assertNotIn("B9 three repetitions", detail["missing"])

    def test_paper_tables_rebuild_and_match_draft(self):
        import paper_tables
        payload = paper_tables.build_tables()
        markdown = paper_tables.render_markdown(payload)
        self.assertEqual(markdown, (ROOT / "index/paper/tables.md").read_text(encoding="utf-8"))
        self.assertEqual(json.dumps(payload, indent=2) + "\n", (ROOT / "index/paper/tables.json").read_text(encoding="utf-8"))
        self.assertEqual(payload["snapshot"]["date"], "2026-12-30")
        self.assertEqual(payload["snapshot"]["sha256"], "39c0c9e76c828e30eeca87633c7683ba7d2c61c9f7589abf35412c5880a3b3d0")
        baseline = {r["metric"]: r["value"] for r in payload["tables"]["cases_products_versions"]["rows"]}
        self.assertEqual(baseline, {"cases": 296, "products": 57, "product_versions": 220, "transport_cases": 292})
        k1 = {r["role"]: r for r in payload["tables"]["k1_by_role"]["rows"]}
        self.assertEqual((k1["client"]["pass"], k1["client"]["fail"], k1["client"]["partial"]), (93, 33, 0))
        self.assertEqual((k1["server"]["pass"], k1["server"]["fail"], k1["server"]["partial"]), (108, 57, 1))
        splits = {r["scope"]: r for r in payload["tables"]["clients_a1_a2"]["rows"]}
        self.assertEqual((splits["clients that pass K1"]["complete"], splits["clients that pass K1"]["offer_no_mldsa"], splits["clients that pass K1"]["interop_gap"]), (73, 18, 2))
        self.assertEqual((splits["all clients"]["complete"], splits["all clients"]["offer_no_mldsa"], splits["all clients"]["interop_gap"]), (73, 51, 2))
        a4 = {r["result"]: r["count"] for r in payload["tables"]["a4_servers"]["rows"]}
        self.assertEqual((a4["pass"], a4["fail"], a4["partly"], a4["not measured"]), (91, 68, 6, 1))
        groups = {r["group"]: r["count"] for r in payload["tables"]["negotiated_groups"]["rows"]}
        self.assertEqual(groups["X25519MLKEM768"], 192)
        libs = {r["library"]: r["count"] for r in payload["tables"]["tls_libraries"]["rows"]}
        self.assertEqual(libs["OpenSSL"], 213)
        self.assertEqual([r["product"] for r in payload["tables"]["nonmonotonic_lines"]["rows"]], ["java", "node"])
        self.assertEqual([r["product"] for r in payload["tables"]["mixed_defaults_by_base_image"]["rows"]][:1], ["dotnet"])
        base_change_rows = payload["tables"]["version_and_base_image_change_together"]["rows"]
        self.assertTrue(base_change_rows)
        self.assertTrue(all(row["version_confounded_with_base"] is True for row in base_change_rows))

    def test_100_product_coverage_is_complete_and_does_not_invent_results(self):
        import check_coverage_100
        data = check_coverage_100.validate()
        self.assertEqual(data["counts"], {"measured": 54, "defined_not_measured": 8, "new": 38})
        self.assertGreaterEqual(data.get("new_defined", 0), 30)
        self.assertEqual(len(data["products"]), 100)
        self.assertEqual([p["rank"] for p in sorted(data["products"], key=lambda x: x["rank"])], list(range(1, 101)))
        self.assertEqual(len(data["unverified"]), 37)
        manifest = data["manifest"]
        self.assertFalse(manifest["list_frozen"])
        self.assertEqual(manifest["list_status"], "working")
        new_rows = [p for p in data["products"] if p["status"] == "new"]
        self.assertEqual(len(new_rows), 38)
        for row in new_rows:
            self.assertEqual(row["measurement_status"], "not_tested")
            self.assertNotIn("verdict", row)
            self.assertEqual(row["required_profile_checks"],
                             ["K1", "K2", "K3", "K4", "A1", "A2", "A3", "A4", "A5", "A6", "R1"])
            self.assertEqual(row["required_evidence"], "measurement-rules-v2 B1-B12")
            self.assertTrue(row["planned_harness"])
        roadmap = lib.load_roadmap()
        roadmap_names = {str(e.get("name")) for items in roadmap.values() for e in items if isinstance(e, dict)}
        for row in new_rows:
            self.assertIn(row["name"], roadmap_names, row["product_id"])
        report = check_coverage_100.render_report(data)
        self.assertEqual(report, (ROOT / "index/coverage/100-report.md").read_text(encoding="utf-8"))
        self.assertIn("List status: **working**", report)
        self.assertIn("no verdict", report)
        self.assertIn("New-product definitions started", report)
        site = build_index_site.SITE
        self.assertTrue((site / "coverage" / "index.html").exists(), "run scripts/build_index_site.py before tests")
        page = (site / "coverage" / "index.html").read_text(encoding="utf-8")
        self.assertIn("The 100-product coverage list", page)
        self.assertIn("New — not tested", page)
        self.assertIn("Chromium", page)
        self.assertIn("macOS", page)
        self.assertIn('class="cite-this"', page)
        self.assertIn(
            '<tr class="is-clickable"><td>1</td><td><a class="row-link" href="/python/"><strong>Python</strong></a></td>',
            page,
        )
        self.assertIn('<tr class="is-clickable"><td>2</td><td><a class="row-link" href="/node/"><strong>Node.js</strong></a></td>', page)
        self.assertGreaterEqual(page.count('<tr class="is-clickable">'), 54)
        self.assertNotIn('href="/macos/"', page)

    def test_new_product_batch_definitions_are_unpublished_and_wired(self):
        batch = {
            "wget": "harness/clients/wget/request.sh",
            "grafana": "harness/server-tls/grafana/enable-tls.sh",
            "prometheus": "harness/server-tls/prometheus/enable-tls.sh",
            "docker-registry": "harness/server-tls/docker-registry/enable-tls.sh",
            "keycloak": "harness/server-tls/keycloak/enable-tls.sh",
            "tomcat": "harness/server-tls/tomcat/enable-tls.sh",
            "memcached": "harness/server-tls/memcached/enable-tls.sh",
            "mosquitto": "harness/server-tls/mosquitto/enable-tls.sh",
            "dropbear": "harness/server-ssh/dropbear/enable-ssh.sh",
        }
        products = {p["id"]: p for p in lib.load_products()}
        results = lib.result_map(lib.load_results()["results"])
        for pid, required in batch.items():
            product = products[pid]
            self.assertIs(product.get("published"), False, pid)
            self.assertTrue(product.get("cases"), pid)
            self.assertTrue((ROOT / "index" / required).exists(), pid)
            if required.startswith("harness/clients/"):
                self.assertTrue((ROOT / "index" / "harness" / "clients" / pid / "Dockerfile").exists(), pid)
            elif required.startswith("harness/server-ssh/"):
                self.assertTrue((ROOT / "index" / "harness" / "server-ssh" / pid / "Dockerfile").exists(), pid)
            for case in product["cases"]:
                key = lib.case_key(product, case)
                self.assertNotIn(key, results, f"unmeasured new product row must not have a result: {key}")
                self.assertTrue(str(case.get("client_file") or required).endswith(required.split("/")[-1]), pid)

    def test_new_product_batch_2_definitions_are_unpublished_and_wired(self):
        batch = {
            "influxdb": "harness/server-tls/influxdb/enable-tls.sh",
            "neo4j": "harness/server-tls/neo4j/enable-tls.sh",
            "openlitespeed": "harness/server-tls/openlitespeed/enable-tls.sh",
            "elasticsearch": "harness/server-tls/elasticsearch/enable-tls.sh",
            "opensearch": "harness/server-tls/opensearch/enable-tls.sh",
            "sqlserver": "harness/server-tls/sqlserver/enable-tls.sh",
        }
        products = {p["id"]: p for p in lib.load_products()}
        results = lib.result_map(lib.load_results()["results"])
        for pid, required in batch.items():
            product = products[pid]
            self.assertIs(product.get("published"), False, pid)
            self.assertTrue((ROOT / "index" / required).exists(), pid)
            for case in product["cases"]:
                self.assertNotIn(lib.case_key(product, case), results, pid)

    def test_new_product_batch_3_definitions_are_unpublished_and_wired(self):
        batch = {
            "zookeeper": "harness/server-tls/zookeeper/enable-tls.sh",
            "openldap": "harness/server-tls/openldap/enable-tls.sh",
            "postfix": "harness/server-tls/postfix/enable-tls.sh",
            "exim": "harness/server-tls/exim/enable-tls.sh",
        }
        products = {p["id"]: p for p in lib.load_products()}
        results = lib.result_map(lib.load_results()["results"])
        for pid, required in batch.items():
            product = products[pid]
            self.assertIs(product.get("published"), False, pid)
            self.assertTrue((ROOT / "index" / required).exists(), pid)
            for case in product["cases"]:
                self.assertNotIn(lib.case_key(product, case), results, pid)

    def test_new_product_batch_4_definitions_are_unpublished_and_wired(self):
        batch = {
            "nss": "harness/clients/nss/request.sh",
            "mbedtls": "harness/clients/mbedtls/Dockerfile",
            "bouncy-castle": "harness/clients/bouncy-castle/Dockerfile",
            "s2n-tls": "harness/clients/s2n-tls/Dockerfile",
            "red-hat-ubi": "e2e/Dockerfile.ubi10",
        }
        products = {p["id"]: p for p in lib.load_products()}
        results = lib.result_map(lib.load_results()["results"])
        for pid, required in batch.items():
            product = products[pid]
            self.assertIs(product.get("published"), False, pid)
            self.assertTrue((ROOT / "index" / required).exists() or (ROOT / required).exists(), pid)
            for case in product["cases"]:
                self.assertNotIn(lib.case_key(product, case), results, pid)

    def test_new_product_batch_5_definitions_are_unpublished_and_wired(self):
        batch = {
            "chromium": "harness/clients/chromium/request.sh",
            "firefox": "harness/clients/firefox/request.sh",
            "swift": "harness/clients/swift/Dockerfile",
            "netty": "harness/clients/netty/pom.xml",
        }
        products = {p["id"]: p for p in lib.load_products()}
        results = lib.result_map(lib.load_results()["results"])
        for pid, required in batch.items():
            product = products[pid]
            self.assertIs(product.get("published"), False, pid)
            self.assertTrue((ROOT / "index" / required).exists(), pid)
            for case in product["cases"]:
                self.assertNotIn(lib.case_key(product, case), results, pid)

    def test_new_product_batch_6_definitions_are_unpublished_and_wired(self):
        batch = {
            "minio": "harness/server-tls/minio/enable-tls.sh",
            "kubernetes-apiserver": "harness/server-tls/kubernetes-apiserver/enable-tls.sh",
        }
        products = {p["id"]: p for p in lib.load_products()}
        results = lib.result_map(lib.load_results()["results"])
        for pid, required in batch.items():
            product = products[pid]
            self.assertIs(product.get("published"), False, pid)
            self.assertTrue((ROOT / "index" / required).exists(), pid)
            for case in product["cases"]:
                self.assertNotIn(lib.case_key(product, case), results, pid)

    def test_product_support_dates_have_source_links(self):
        for p in lib.load_products():
            self.assertIn("support_dates", p, p["id"])
            self.assertTrue(p["support_dates"].get("source"), p["id"])
            self.assertIn("versions", p["support_dates"], p["id"])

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
        self.assertEqual(dataset["schema_version"], "1.3")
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
                        "base_image_digest": "sha256:aaaa",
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
                        "methodology_version": "1",
                    },
                    {
                        "key": "demo/2.0/server/hybrid/docker",
                        "id": "demo",
                        "version": "2.0",
                        "version_exact": "2.0.1",
                        "platform": "docker.io/library/demo:1.0",
                        "platform_digest": "sha256:bbbb",
                        "base_image_digest": "sha256:bbbb",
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
                        "methodology_version": "1",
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
                        "attribution": "Post-Quantum Index, pq-doctor and HelloWorld PC",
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

    def test_endpoint_rows_have_kind_and_stats_follow_data(self):
        import build_index_site

        endpoints = yaml.safe_load((lib.INDEX_DIR / "endpoints.yaml").read_text())["endpoints"]
        self.assertGreaterEqual(len(endpoints), 40)
        for endpoint in endpoints:
            self.assertTrue(str(endpoint.get("kind") or "").strip(), endpoint.get("id"))
        latest = json.loads((lib.INDEX_DIR / "endpoints" / "latest.json").read_text())
        for row in latest["results"]:
            self.assertTrue(str(row.get("kind") or "").strip(), row.get("id"))
        rows = {str(row.get("id")): row for row in latest["results"]}
        self.assertEqual(rows["infura"]["verdict"], "not_ready")
        for row in latest["results"]:
            self.assertNotEqual(row.get("verdict"), "varies_by_edge", row.get("id"))
        rendered = build_index_site.render_endpoints_page([], "https://postquantumindex.org/")
        self.assertIn("<th>Kind</th>", rendered)
        self.assertIn("Infura region check", rendered)
        self.assertIn("requires at least two completed handshakes negotiating different groups", rendered)
        with tempfile.TemporaryDirectory() as tmp:
            index_dir = Path(tmp)
            (index_dir / "endpoints").mkdir()
            (index_dir / "endpoints" / "latest.json").write_text(json.dumps({
                "generated_at": "2027-01-02T00:00:00Z",
                "pq_doctor_version": "0.65.4",
                "results": [
                    {"verdict": "ready"}, {"verdict": "ready"},
                    {"verdict": "not_ready"}, {"verdict": "varies_by_edge"},
                ],
            }))
            with mock.patch.object(lib, "INDEX_DIR", index_dir):
                stats = build_index_site.endpoint_run_stats()
            self.assertEqual(stats, {
                "ready": 2, "not_ready": 1, "total": 4, "date": "2027-01-02", "pq_doctor_version": "0.65.4",
            })

    def test_signature_algorithms_cert_absent_vs_empty_and_stop_point_wordings(self):
        absent = "extension_type=signature_algorithms(13), length=4\n" \
                 "          ecdsa_secp256r1_sha256 (0x0403)\n" \
                 "          rsa_pss_rsae_sha256 (0x0804)\n"
        self.assertIsNone(lib.parse_client_hello_signature_algorithms_cert(absent))
        empty_trace = absent + (
            "        extension_type=signature_algorithms_cert(50), length=2\n"
            "          0000 - 00 00                                             ..\n"
        )
        self.assertEqual(lib.parse_client_hello_signature_algorithms_cert(empty_trace), [])
        self.assertEqual(lib.client_failure_detail("before_server_hello"),
                         "Server found no common signature algorithm")
        self.assertEqual(lib.client_failure_detail("after_certificate", "handshake failure"),
                         "Client rejected the ML-DSA certificate: handshake failure")
        self.assertEqual(lib.client_failure_detail("after_certificate_verify", "decrypt error"),
                         "Client rejected the ML-DSA handshake signature: decrypt error")
        self.assertEqual(lib.client_handshake_stop_point("ClientHello, Length=10\nCertificate, Length=10\nCertificateVerify", False),
                         "after_certificate_verify")
        self.assertEqual(lib.client_handshake_stop_point("ClientHello, Length=10\nCertificate, Length=10\n", False),
                         "after_certificate")
        self.assertEqual(lib.client_handshake_stop_point("ClientHello, Length=10\n", False),
                         "before_server_hello")
        self.assertEqual(lib.client_handshake_stop_point("ClientHello, Length=10\n", True), "completed")

    def test_endpoint_history_freshness_check(self):
        import build_index_site
        from datetime import datetime, timezone

        with tempfile.TemporaryDirectory() as tmp:
            history = Path(tmp)
            (history / "2026-12-30.json").write_text(json.dumps({"generated_at": "2026-12-30T04:00:00Z"}))
            self.assertEqual(
                build_index_site.check_endpoint_history_freshness(
                    history_dir=history, now=datetime(2026, 12, 31, 12, tzinfo=timezone.utc)
                ),
                "2026-12-30.json",
            )
            with self.assertRaises(SystemExit) as exc:
                build_index_site.check_endpoint_history_freshness(
                    history_dir=history, now=datetime(2027, 1, 2, 12, tzinfo=timezone.utc)
                )
            self.assertIn("newest file 2026-12-30.json", str(exc.exception))
            with mock.patch.dict("os.environ", {"PQ_REQUIRE_FRESH_ENDPOINTS": ""}):
                self.assertIsNone(
                    build_index_site.enforce_endpoint_history_freshness(
                        history_dir=history, now=datetime(2027, 1, 2, 12, tzinfo=timezone.utc)
                    )
                )
            with mock.patch.dict("os.environ", {"PQ_REQUIRE_FRESH_ENDPOINTS": "1"}):
                with self.assertRaises(SystemExit):
                    build_index_site.enforce_endpoint_history_freshness(
                        history_dir=history, now=datetime(2027, 1, 2, 12, tzinfo=timezone.utc)
                    )

    def test_notice_code_is_highlighted_and_notice_heading_has_no_top_gap(self):
        import build_index_site

        body = build_index_site.render_markdown_body("```text\ngnutls-cli --list 2>&1 | grep '^Groups:'\n```")
        self.assertIn('<span class="nf">gnutls-cli</span>', body)
        self.assertIn('<span class="o">|</span>', body)
        self.assertIn('<span class="nf">grep</span>', body)
        dockerfile = build_index_site.code_block("# in the Dockerfile\nFROM nginx:1.31.11")
        self.assertIn('class="language-docker"', dockerfile)
        self.assertIn('<span', dockerfile)
        sql = build_index_site.code_block("SET PERSIST tls_version = 'TLSv1.3';\nALTER INSTANCE RELOAD TLS;")
        self.assertIn('class="language-sql"', sql)
        self.assertIn('<span', sql)
        css = (ROOT / "index" / "site" / "styles.css").read_text()
        self.assertIn(".notice-card .notice-head h2 { margin: 0; padding-top: 0;", css)
        self.assertIn(".notice-card {", css)
        self.assertNotIn(".evidence-card > summary::after", css)
        for selector in (
            ".evidence-card > summary::before",
            ".verify-receipt > summary::before",
            ".raw-json > summary::before",
            ".notice-plain > summary::before",
            ".endpoint-history > summary::before",
            ".citation-details > summary::before",
        ):
            self.assertIn(selector, css)

    def test_weekly_endpoint_report_is_generated_from_live_data(self):
        import build_weekly_endpoint_report as weekly

        endpoints = {
            "generated_at": "2027-01-04T04:00:00Z",
            "pq_doctor_version": "0.65.4",
            "vantage": "GitHub Actions hosted runner (linux x64)",
            "results": [
                {"id": "one", "name": "One", "target": "https://one.example", "verdict": "ready", "key_exchange": "X25519MLKEM768"},
                {"id": "two", "name": "Two", "target": "https://two.example", "verdict": "ready", "key_exchange": "X25519MLKEM768"},
                {"id": "three", "name": "Three", "target": "https://three.example", "verdict": "not_ready", "key_exchange": "X25519"},
            ],
        }
        results = {
            "results": [
                {"verdict": "ready", "evidence_level": "negotiated"},
                {"verdict": "not_ready", "evidence_level": "negotiated"},
                {"verdict": "ready", "evidence_level": "protocol-defined"},
            ]
        }
        with tempfile.TemporaryDirectory() as tmp:
            text = weekly.build_report(endpoints, results, "2027-01-05", Path(tmp))
        self.assertIn('title: "On 4 January, 2 of 3 public TLS services are PQ ready; 1 of 2 measured cases are not"', text)
        self.assertIn('published_at: "2027-01-05"', text)
        self.assertIn("featured: true", text)
        self.assertIn("| Three | `https://three.example` | Not PQ ready | X25519 |", text)
        self.assertIn("1 of 2 measured transport cases are not PQ ready", text)
        self.assertNotIn("\u2014", text)

    def test_social_cards_use_index_branding_and_counts(self):
        import build_index_site

        p = product([case()])
        results = {
            "demo/1.0/server/default/docker": {"verdict": "ready"},
            "demo/2.0/server/default/docker": {"verdict": "not_ready"},
        }
        with mock.patch.object(
            build_index_site,
            "endpoint_run_stats",
            return_value={"ready": 7, "not_ready": 1, "total": 8, "date": "2027-01-01", "pq_doctor_version": "0.65.4"},
        ):
            cards = build_index_site.social_card_svgs([p], results)
        self.assertIn("1 products.", cards[build_index_site.SOCIAL_CARD_HOME])
        self.assertIn("2 measured cases.", cards[build_index_site.SOCIAL_CARD_HOME])
        self.assertIn("1 PQ ready by default. 1 not PQ ready.", cards[build_index_site.SOCIAL_CARD_HOME])
        self.assertIn("leave ML-KEM off", cards[build_index_site.SOCIAL_CARD_REPORT_CRYPTO_POLICY])
        self.assertIn("7 of 8", cards[build_index_site.SOCIAL_CARD_REPORT_ENDPOINTS])
        self.assertIn("2027-01-01", cards[build_index_site.SOCIAL_CARD_REPORT_ENDPOINTS])
        self.assertIn("1 of 2", cards[build_index_site.SOCIAL_CARD_REPORT_ENDPOINTS])
        for svg in cards.values():
            self.assertNotIn("fakiolinho.github.io/pq-doctor", svg)
            self.assertIn("POST-QUANTUM INDEX", svg)

    def test_shell_social_metadata_uses_post_quantum_index_cards(self):
        import build_index_site

        page = build_index_site.shell(
            title="Post-Quantum Index",
            description="Measured.",
            products=[],
            active="overview",
            breadcrumbs=[("Overview", None)],
            body="<p>Body</p>",
            canonical="https://postquantumindex.org/",
            site_base="https://postquantumindex.org/",
            og_image=build_index_site.SOCIAL_CARD_HOME,
            og_image_alt="Post-Quantum Index: 1 product.",
        )
        self.assertIn('property="og:image" content="https://postquantumindex.org/assets/social-card-home.png"', page)
        self.assertIn('name="twitter:image" content="https://postquantumindex.org/assets/social-card-home.png"', page)
        self.assertNotIn("fakiolinho.github.io/pq-doctor", page.split("</head>", 1)[0])

    def test_about_discloses_sponsor_ownership_and_sector_labels_are_accurate(self):
        import build_index_site

        about = build_index_site.render_about_page([], "https://postquantumindex.org/")
        self.assertIn("Hammer Control</strong> is a HelloWorld product.", about)
        self.assertIn("no say in measurements, verdicts", about)

        p = product([case(version="1.0")])
        results = {
            "demo/1.0/server/default/docker": {
                "key": "demo/1.0/server/default/docker",
                "id": "demo",
                "version": "1.0",
                "verdict": "not_ready",
                "tested_at": "2027-01-04T05:00:00Z",
            }
        }
        sector = build_index_site.render_sector_page(
            "demo",
            {
                "name": "Demo sector",
                "summary": "Demo.",
                "products": ["demo"],
                "sector_note": "Sector-specific rows: Demo deadline applies.",
            },
            [p],
            results,
            "https://postquantumindex.org/",
        )
        self.assertIn("<th>Typical version</th>", sector)
        self.assertIn("<strong>Sector note:</strong> Demo deadline applies.", sector)
        self.assertNotIn("Sector note:</strong> Sector-specific rows:", sector)
        # Sector pages are compiled views, not citable works: they intentionally have no citation block.
        self.assertNotIn('class="cite-this"', sector)
        self.assertNotIn("Cite this", sector)

    def test_package_sources_match_current_index_and_versions(self):
        npm_dir = ROOT / "packages" / "npm"
        pypi_dir = ROOT / "packages" / "pypi"
        expected = lib.current_data_v1()
        self.assertEqual(json.loads((npm_dir / "index.json").read_text()), expected)
        self.assertEqual(json.loads((pypi_dir / "pq_index_data" / "data.json").read_text()), expected)
        npm_pkg = json.loads((npm_dir / "package.json").read_text())
        self.assertEqual(npm_pkg["name"], "postquantumindex-data")
        self.assertEqual(npm_pkg["version"], "1.1.7")
        pyproject = (pypi_dir / "pyproject.toml").read_text()
        self.assertIn('name = "postquantumindex-data"', pyproject)
        self.assertIn('version = "1.1.7"', pyproject)
        init = (pypi_dir / "pq_index_data" / "__init__.py").read_text()
        self.assertIn('__version__ = "1.1.7"', init)
        self.assertIn("def get(", init)
        self.assertEqual(expected["schema_version"], "1.3")
        npm_types = (npm_dir / "index.d.ts").read_text(encoding="utf-8")
        for text in (npm_types, init):
            self.assertIn("not_evaluated", text)
            self.assertIn("higher_parameter_sets", text)
        self.assertIn("version `1.3`", (npm_dir / "README.md").read_text(encoding="utf-8"))
        self.assertIn("version `1.3`", (pypi_dir / "README.md").read_text(encoding="utf-8"))
        for changelog in (npm_dir / "CHANGELOG.md", pypi_dir / "CHANGELOG.md"):
            body = changelog.read_text(encoding="utf-8")
            self.assertIn("schema", body)
            self.assertIn("1.3", body)
            self.assertIn("not_evaluated", body)
            self.assertIn("higher_parameter_sets", body)

    def test_package_files_cannot_change_without_version_bump(self):
        import hashlib
        import io
        import tarfile

        npm_dir = ROOT / "packages" / "npm"
        pypi_dir = ROOT / "packages" / "pypi"
        npm_pkg = json.loads((npm_dir / "package.json").read_text(encoding="utf-8"))
        published = json.loads((ROOT / "packages" / "published.json").read_text(encoding="utf-8"))
        version = npm_pkg["version"]
        self.assertIn(published["latest"], published["versions"])

        def tarball_sha(files: dict[str, bytes]) -> str:
            buf = io.BytesIO()
            with tarfile.open(fileobj=buf, mode="w", format=tarfile.USTAR_FORMAT) as tar:
                for name in sorted(files):
                    data = files[name]
                    info = tarfile.TarInfo(name)
                    info.size = len(data)
                    info.mtime = 0
                    info.mode = 0o644
                    info.uid = 0
                    info.gid = 0
                    info.uname = ""
                    info.gname = ""
                    tar.addfile(info, io.BytesIO(data))
            return hashlib.sha256(buf.getvalue()).hexdigest()

        npm_files = {
            name: (npm_dir / name).read_bytes()
            for name in ["package.json", *npm_pkg["files"]]
            if (npm_dir / name).exists()
        }
        pypi_names = [
            "pyproject.toml", "README.md", "CITATION.cff",
            "pq_index_data/__init__.py", "pq_index_data/cli.py", "pq_index_data/data.json",
            "pq_index_data/py.typed", "pq_index_data/CITATION.cff",
        ]
        pypi_files = {name: (pypi_dir / name).read_bytes() for name in pypi_names}
        npm_data = json.loads((npm_dir / "index.json").read_text(encoding="utf-8"))
        if version in published["versions"] and npm_data.get("schema_version") == "1.2":
            record = published["versions"][version]
            self.assertEqual(tarball_sha(npm_files), record["npm_tarball_sha256"])
            self.assertEqual(tarball_sha(pypi_files), record["pypi_tarball_sha256"])
            self.assertRegex(record["npm_tarball_shasum"], r"^[0-9a-f]{40}$")
            self.assertRegex(record["pypi_sdist_sha256"], r"^[0-9a-f]{64}$")
            self.assertRegex(record["pypi_wheel_sha256"], r"^[0-9a-f]{64}$")
        else:
            # The source tree may carry an unreleased schema update; only a
            # published schema version is pinned to tarball checksums.
            self.assertIn(version, published["versions"])
        self.assertRegex(published["versions"]["1.1.3"]["npm_tarball_shasum"], r"^[0-9a-f]{40}$")
        self.assertRegex(published["versions"]["1.1.3"]["pypi_sdist_sha256"], r"^[0-9a-f]{64}$")

    def test_plan_chunks_matrix_under_github_job_limit(self):
        with tempfile.TemporaryDirectory() as tmp:
            out = Path(tmp) / "github-output.txt"
            args = argparse.Namespace(
                event="workflow_dispatch",
                products="",
                changed_files="",
                changed_products="",
                cases="",
                chunk_size=8,
                products_dir=str(lib.PRODUCTS_DIR),
                schema=str(lib.INDEX_DIR / "schema" / "product.schema.json"),
                github_output=str(out),
            )
            self.assertEqual(index_ci.cmd_plan(args), 0)
            values = dict(
                line.split("=", 1) for line in out.read_text().splitlines()
            )
            self.assertEqual(values["count"], "296")
            self.assertEqual(values["has_cases"], "true")
            matrix = json.loads(values["matrix"])
            self.assertLessEqual(len(matrix["include"]), 256)
            cases = [
                item
                for chunk in matrix["include"]
                for item in json.loads(chunk["cases"])
            ]
            self.assertEqual(len(cases), 296)
            self.assertEqual(len({item["key"] for item in cases}), 296)

    def test_home_featured_report_is_public_endpoints(self):
        import build_index_site

        reports = build_index_site.load_reports()
        featured = [r["slug"] for r in reports if r.get("featured")]
        self.assertEqual(featured, ["public-endpoints-readiness"])
        self.assertNotIn("pqc-tls-lab-selfcheck", featured)
        self.assertNotIn("default-crypto-policy-blocks-mlkem", featured)

    def test_selfcheck_report_has_its_own_label(self):
        import build_index_site

        reports = build_index_site.load_reports()
        selfcheck = next(r for r in reports if r["slug"] == "pqc-tls-lab-selfcheck")
        self.assertEqual(build_index_site.report_status_label("self-check"), "Self-check")
        self.assertEqual(build_index_site.report_status_label("verified"), "Verified report")
        selfcheck_page = build_index_site.render_report([], selfcheck, {}, "https://postquantumindex.org/")
        self.assertIn("Self-check · 2026-12-28", selfcheck_page)
        self.assertNotIn("Verified report · 2026-12-28", selfcheck_page)
        index_page = build_index_site.render_reports_index([], reports, "https://postquantumindex.org/")
        self.assertIn("Self-checks by the pq-doctor developers", index_page)
        self.assertIn("Verified reports and developer self-checks", index_page)

    def test_stack_picker_accepts_extensionless_dockerfile(self):
        import build_index_site

        html = build_index_site.render_stack_page([], "https://postquantumindex.org/")
        self.assertIn('type="file"', html)
        self.assertNotIn("accept=", html)
        self.assertIn("Dockerfile", html)
        for name in ("package.json", "package-lock.json", "requirements.txt", "pyproject.toml", "go.mod", "Cargo.lock", "composer.json", "Gemfile"):
            self.assertIn(name, html)

    def test_every_shell_page_has_signature_scope_line(self):
        import build_index_site

        page = build_index_site.shell(
            title="Test",
            description="Test.",
            products=[],
            active="",
            breadcrumbs=[("Overview", None)],
            body="<p>Body</p>",
            site_base="https://postquantumindex.org/",
        )
        self.assertIn("Key-exchange verdicts; presented certificate and handshake signatures are measured separately per case.", page)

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
                        "base_image_digest": "sha256:aaaa",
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
                        "methodology_version": "1",
                    },
                    {
                        "key": "demo/1.0/client/default/docker",
                        "id": "demo",
                        "version": "1.0",
                        "version_exact": "1.0.1",
                        "platform": "docker.io/library/demo:1.0",
                        "platform_digest": "sha256:aaaa",
                        "base_image_digest": "sha256:aaaa",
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
                        "methodology_version": "1",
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
                    "base_image_digest": "sha256:aaaa",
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
                    "methodology_version": "1",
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

    def test_software_citation_files_match_cargo_and_ci_validates(self):
        import re

        cff = yaml.safe_load((ROOT / "CITATION.cff").read_text(encoding="utf-8"))
        cargo = (ROOT / "Cargo.toml").read_text(encoding="utf-8")
        cargo_version = re.search(r'^version = "([^"]+)"', cargo, re.M).group(1)
        cargo_description = re.search(r'^description = "([^"]+)"', cargo, re.M).group(1)
        self.assertEqual(cff["cff-version"], "1.2.0")
        self.assertEqual(cff["type"], "software")
        self.assertEqual(cff["title"], "pq-doctor")
        self.assertEqual(cff["abstract"], cargo_description)
        self.assertEqual(cff["version"], cargo_version)
        self.assertRegex(str(cff["date-released"]), r"^\d{4}-\d{2}-\d{2}$")
        self.assertEqual(cff["license"], "MIT")
        self.assertEqual(cff["doi"], "10.5281/zenodo.25815052")
        self.assertEqual(
            cff["identifiers"],
            [{"type": "doi", "value": "10.5281/zenodo.25815052", "description": "All versions"}],
        )
        cff_text = (ROOT / "CITATION.cff").read_text(encoding="utf-8")
        self.assertNotIn("10.5281/zenodo.25815053", cff_text)
        self.assertEqual(cff["repository-code"], "https://github.com/fakiolinho/pq-doctor")
        self.assertEqual(cff["url"], "https://fakiolinho.github.io/pq-doctor/")
        self.assertEqual(len(cff["authors"]), 1)
        author = cff["authors"][0]
        self.assertEqual(author["family-names"], "Fakiolas")
        self.assertEqual(author["given-names"], "Marios")
        self.assertEqual(author["affiliation"], "HelloWorld PC")
        self.assertEqual(author["orcid"], "https://orcid.org/0009-0007-8176-5388")
        self.assertEqual(
            cff["keywords"],
            ["post-quantum cryptography", "ML-KEM", "ML-DSA", "TLS", "SSH", "cryptographic inventory"],
        )
        ci = (ROOT / ".github/workflows/ci.yml").read_text(encoding="utf-8")
        self.assertIn("cffconvert --validate -i CITATION.cff", ci)
        self.assertIn("cffconvert --validate -i index/CITATION.cff", ci)
        bump = (ROOT / "scripts/bump_version.py").read_text(encoding="utf-8")
        self.assertIn("CITATION.cff", bump)
        self.assertIn("date-released", bump)

    def test_zenodo_software_metadata_has_one_creator(self):
        import re

        cff = yaml.safe_load((ROOT / "CITATION.cff").read_text(encoding="utf-8"))
        meta = json.loads((ROOT / ".zenodo.json").read_text(encoding="utf-8"))
        self.assertEqual(meta["upload_type"], "software")
        self.assertEqual(meta["title"], "pq-doctor: post-quantum readiness audit, layer by layer")
        self.assertEqual(len(meta["creators"]), 1)
        creator = meta["creators"][0]
        self.assertEqual(creator["name"], "Fakiolas, Marios")
        self.assertEqual(creator["affiliation"], "HelloWorld PC")
        self.assertEqual(creator["orcid"], "0009-0007-8176-5388")
        self.assertNotIn("contributors", meta)
        self.assertNotIn("version", meta)
        self.assertEqual(meta["license"], "MIT")
        self.assertEqual(meta["access_right"], "open")
        self.assertEqual(meta["keywords"], cff["keywords"])
        sentences = [s for s in re.split(r"(?<=[.!?])\s+", meta["description"].strip()) if s]
        self.assertEqual(len(sentences), 3, sentences)
        self.assertIn("https://postquantumindex.org", meta["description"])
        related = {(item["relation"], item["identifier"], item.get("resource_type")) for item in meta["related_identifiers"]}
        self.assertIn(("isSupplementedBy", "https://postquantumindex.org", "dataset"), related)
        self.assertIn(("isDocumentedBy", "https://fakiolinho.github.io/pq-doctor/", None), related)

    def test_dataset_citation_metadata_and_description(self):
        import re

        cff = yaml.safe_load((ROOT / "index" / "CITATION.cff").read_text(encoding="utf-8"))
        snapshot = json.loads((ROOT / "index/results/signed/snapshot.json").read_text(encoding="utf-8"))
        npm = json.loads((ROOT / "packages/npm/package.json").read_text(encoding="utf-8"))
        pyproject = (ROOT / "packages/pypi/pyproject.toml").read_text(encoding="utf-8")
        pypi_version = re.search(r'^version\s*=\s*"([^"]+)"', pyproject, re.M).group(1)
        self.assertEqual(cff["cff-version"], "1.2.0")
        self.assertEqual(cff["type"], "dataset")
        self.assertEqual(cff["title"], "Post-Quantum Index: measured post-quantum readiness of software versions")
        self.assertEqual(cff["license"], "CC-BY-4.0")
        self.assertEqual(cff["url"], "https://postquantumindex.org")
        self.assertEqual(cff["version"], npm["version"])
        self.assertEqual(cff["version"], pypi_version)
        self.assertEqual(str(cff["date-released"]), str(snapshot["generated_at"])[:10])
        self.assertEqual(len(cff["authors"]), 1)
        self.assertEqual(cff["authors"][0]["family-names"], "Fakiolas")
        self.assertEqual(cff["authors"][0]["given-names"], "Marios")
        self.assertEqual(cff["authors"][0]["affiliation"], "HelloWorld PC")
        self.assertEqual(cff["authors"][0]["orcid"], "https://orcid.org/0009-0007-8176-5388")
        dataset_md = (ROOT / "index" / "DATASET.md").read_text(encoding="utf-8")
        self.assertIn("https://postquantumindex.org/methodology/", dataset_md)
        self.assertIn("results/latest.json", dataset_md)
        self.assertIn("signed/snapshot.sig.json", dataset_md)
        self.assertEqual(cff["doi"], "10.5281/zenodo.25835401")
        self.assertEqual(cff["identifiers"], [
            {"type": "doi", "value": "10.5281/zenodo.25835401", "description": "Concept DOI (all versions)"},
            {"type": "doi", "value": "10.5281/zenodo.25835402", "description": "Version DOI (snapshot 1.1.7)"},
        ])
        self.assertNotIn("25815052", (ROOT / "index" / "CITATION.cff").read_text(encoding="utf-8"))
        self.assertIn("https://doi.org/10.5281/zenodo.25835401", dataset_md)
        self.assertIn("https://doi.org/10.5281/zenodo.25835402", dataset_md)
        self.assertIn("https://zenodo.org/records/25835402", dataset_md)
        self.assertIn("postquantumindex-data-1.1.7.zip", dataset_md)
        self.assertNotIn("25815052", dataset_md)
        config = yaml.safe_load((ROOT / "index" / "config.yaml").read_text(encoding="utf-8"))
        self.assertEqual(config["software_doi"], "10.5281/zenodo.25815052")
        self.assertEqual(config["dataset_doi"], "10.5281/zenodo.25835401")
        self.assertEqual(config["dataset_version_doi"], "10.5281/zenodo.25835402")
        self.assertEqual(config["dataset_version"], "1.1.7")

    def test_dataset_deposit_bundle_is_deterministic_and_complete(self):
        import hashlib
        import zipfile
        import build_dataset_deposit as deposit

        with tempfile.TemporaryDirectory() as tmp_name:
            tmp = Path(tmp_name)
            zip1, meta1, digest1 = deposit.write_bundle(tmp / "one")
            zip2, meta2, digest2 = deposit.write_bundle(tmp / "two")
            self.assertEqual(digest1, digest2)
            self.assertEqual(hashlib.sha256(zip1.read_bytes()).hexdigest(), digest1)
            self.assertEqual(zip1.name, "postquantumindex-data-1.1.7.zip")
            self.assertEqual(meta1.name, "zenodo-dataset-metadata.json")
            self.assertEqual(zip1.read_bytes(), zip2.read_bytes())
            self.assertEqual(meta1.read_bytes(), meta2.read_bytes())
            with zipfile.ZipFile(zip1) as archive:
                names = archive.namelist()
                self.assertEqual(names, sorted(names))
                for required in (
                    "results/latest.json",
                    "endpoints/latest.json",
                    "schemas/result.schema.json",
                    "schemas/product.schema.json",
                    "schemas/data_v1.schema.json",
                    "signed/snapshot.json",
                    "signed/snapshot.sig.json",
                    "signed/ed25519.sig",
                    "signed/mldsa65.sig",
                    "signed/public-ed25519.pem",
                    "signed/public-mldsa65.pem",
                    "DATASET.md",
                    "CITATION.cff",
                    "LICENSE-DATA",
                    "SHA256SUMS",
                ):
                    self.assertIn(required, names)
                payloads = {name: archive.read(name) for name in names}
            sums = {}
            for line in payloads["SHA256SUMS"].decode("utf-8").splitlines():
                digest, name = line.split("  ", 1)
                sums[name] = digest
            self.assertEqual(set(sums), set(payloads) - {"SHA256SUMS"})
            for name, digest in sums.items():
                self.assertEqual(hashlib.sha256(payloads[name]).hexdigest(), digest, name)
            metadata = json.loads(meta1.read_text(encoding="utf-8"))
            self.assertEqual(metadata["upload_type"], "dataset")
            self.assertEqual(metadata["license"], "CC-BY-4.0")
            self.assertEqual(len(metadata["creators"]), 1)
            self.assertEqual(metadata["creators"][0]["name"], "Fakiolas, Marios")
            self.assertEqual(metadata["creators"][0]["orcid"], "0009-0007-8176-5388")
            related = {(item["relation"], item["identifier"]) for item in metadata["related_identifiers"]}
            self.assertIn(("isCompiledBy", "https://github.com/fakiolinho/pq-doctor"), related)
            self.assertIn(("isCompiledBy", "10.5281/zenodo.25815052"), related)
            self.assertIn(("isDocumentedBy", "https://postquantumindex.org/methodology/"), related)
            with zipfile.ZipFile(zip1) as archive:
                self.assertTrue(all(info.compress_type == zipfile.ZIP_STORED for info in archive.infolist()))
            script = (ROOT / "scripts" / "build_dataset_deposit.py").read_text(encoding="utf-8")
            self.assertIn("zenodo-dataset-metadata.json", script)
            self.assertNotIn("urllib", script)
            self.assertNotIn("requests", script)

    def test_zenodo_dataset_deposit_creates_unpublished_draft(self):
        import hashlib
        import zenodo_dataset_deposit as deposit

        class FakeResponse:
            def __init__(self, payload):
                self.payload = b"" if payload is None else json.dumps(payload).encode("utf-8")

            def read(self):
                return self.payload

            def __enter__(self):
                return self

            def __exit__(self, exc_type, exc, tb):
                return False

        with tempfile.TemporaryDirectory() as tmp_name:
            tmp = Path(tmp_name)
            bundle = tmp / "postquantumindex-data-1.1.7.zip"
            bundle.write_bytes(b"zip-bytes")
            metadata_path = tmp / "zenodo-dataset-metadata.json"
            metadata_path.write_text(
                json.dumps({
                    "upload_type": "dataset",
                    "title": "Dataset",
                    "version": "old",
                    "publication_date": "1999-01-01",
                }),
                encoding="utf-8",
            )
            responses = [
                FakeResponse({"id": 67890, "conceptrecid": "12345"}),
                FakeResponse({"links": {"latest_draft": "https://sandbox.zenodo.org/api/deposit/depositions/777"}}),
                FakeResponse({
                    "id": 777,
                    "submitted": False,
                    "state": "inprogress",
                    "files": [{"id": "old-file-id", "filename": "old.zip"}],
                    "links": {"bucket": "https://sandbox.zenodo.org/api/files/uuid"},
                }),
                FakeResponse(None),
                FakeResponse({"key": bundle.name, "size": len(b"zip-bytes")}),
                FakeResponse({"id": 777, "submitted": False, "state": "inprogress"}),
                FakeResponse({
                    "id": 777,
                    "submitted": False,
                    "state": "inprogress",
                    "files": [{"filename": bundle.name, "filesize": len(b"zip-bytes")}],
                    "links": {
                        "latest_draft_html": "https://sandbox.zenodo.org/deposit/777",
                        "html": "https://sandbox.zenodo.org/deposit/777",
                    },
                    "metadata": {"version": "1.1.7", "publication_date": "2026-12-30"},
                }),
            ]
            calls = []

            def fake_urlopen(request, timeout=0):
                headers = {k.lower(): v for k, v in request.header_items()}
                calls.append((request.get_method(), request.full_url, headers, request.data))
                return responses.pop(0)

            with mock.patch("urllib.request.urlopen", side_effect=fake_urlopen):
                receipt = deposit.deposit_draft(
                    bundle=bundle,
                    metadata_path=metadata_path,
                    concept_doi="10.5072/zenodo.12345",
                    version="1.1.7",
                    publication_date="2026-12-30",
                    api_base=deposit.SANDBOX_API,
                    token="secret-token-xyz",
                    receipt_path=tmp / "receipt.json",
                )
            self.assertEqual(responses, [])
            self.assertEqual(
                [(method, url) for method, url, _, _ in calls],
                [
                    ("GET", "https://sandbox.zenodo.org/api/records/12345"),
                    ("POST", "https://sandbox.zenodo.org/api/deposit/depositions/67890/actions/newversion"),
                    ("GET", "https://sandbox.zenodo.org/api/deposit/depositions/777"),
                    ("DELETE", "https://sandbox.zenodo.org/api/deposit/depositions/777/files/old-file-id"),
                    ("PUT", "https://sandbox.zenodo.org/api/files/uuid/postquantumindex-data-1.1.7.zip"),
                    ("PUT", "https://sandbox.zenodo.org/api/deposit/depositions/777"),
                    ("GET", "https://sandbox.zenodo.org/api/deposit/depositions/777"),
                ],
            )
            self.assertNotIn("authorization", calls[0][2])
            for method, url, headers, _ in calls[1:]:
                self.assertEqual(headers.get("authorization"), "Bearer secret-token-xyz", (method, url))
            metadata_put = json.loads(calls[5][3].decode("utf-8"))["metadata"]
            self.assertEqual(metadata_put["version"], "1.1.7")
            self.assertEqual(metadata_put["publication_date"], "2026-12-30")
            self.assertEqual(metadata_put["title"], "Dataset")
            self.assertEqual(calls[4][3], b"zip-bytes")
            self.assertEqual(calls[4][2].get("content-type"), "application/zip")
            self.assertFalse(any("/actions/publish" in url for _, url, _, _ in calls))
            self.assertEqual(receipt["status"], "draft_unpublished")
            self.assertFalse(receipt["submitted"])
            self.assertEqual(receipt["environment"], "sandbox")
            self.assertEqual(receipt["previous_record_id"], 67890)
            self.assertEqual(receipt["draft_deposition_id"], 777)
            self.assertEqual(receipt["sha256"], hashlib.sha256(b"zip-bytes").hexdigest())
            receipt_text = (tmp / "receipt.json").read_text(encoding="utf-8")
            self.assertNotIn("secret-token-xyz", receipt_text)
            self.assertIn('"status": "draft_unpublished"', receipt_text)

    def test_zenodo_dataset_deposit_rejects_cross_environment_and_redacts_token(self):
        import io
        import urllib.error
        import zenodo_dataset_deposit as deposit

        with self.assertRaisesRegex(deposit.ZenodoError, "sandbox"):
            deposit.validate_target(deposit.SANDBOX_API, "10.5281/zenodo.12345")
        with self.assertRaisesRegex(deposit.ZenodoError, "zenodo.org"):
            deposit.validate_target(deposit.PRODUCTION_API, "10.5072/zenodo.12345")
        with self.assertRaisesRegex(deposit.ZenodoError, "api base"):
            deposit.validate_target("https://example.invalid/api", "10.5281/zenodo.12345")
        error = urllib.error.HTTPError(
            "https://sandbox.zenodo.org/api/deposit/depositions/1/actions/newversion",
            403,
            "Forbidden",
            {},
            io.BytesIO(b'{"message":"token secret-token-xyz lacks scope"}'),
        )
        with mock.patch("urllib.request.urlopen", side_effect=error):
            with self.assertRaises(deposit.ZenodoError) as raised:
                deposit._request(
                    "POST",
                    "https://sandbox.zenodo.org/api/deposit/depositions/1/actions/newversion",
                    token="secret-token-xyz",
                    data=b"",
                )
        self.assertNotIn("secret-token-xyz", str(raised.exception))
        self.assertIn("[redacted]", str(raised.exception))

    def test_zenodo_dataset_workflow_is_sandbox_first_and_never_publishes(self):
        workflow = (ROOT / ".github" / "workflows" / "zenodo-dataset.yml").read_text(encoding="utf-8")
        self.assertIn('tags: ["data-v*"]', workflow)
        self.assertIn("workflow_dispatch:", workflow)
        self.assertIn("default: sandbox", workflow)
        self.assertIn("https://sandbox.zenodo.org/api", workflow)
        self.assertIn("https://zenodo.org/api", workflow)
        self.assertIn("secrets.ZENODO_SANDBOX_TOKEN", workflow)
        self.assertIn("secrets.ZENODO_TOKEN", workflow)
        self.assertIn("vars.ZENODO_SANDBOX_CONCEPT_DOI", workflow)
        self.assertIn("vars.ZENODO_CONCEPT_DOI", workflow)
        self.assertIn("scripts/build_dataset_deposit.py", workflow)
        self.assertIn("scripts/zenodo_dataset_deposit.py", workflow)
        self.assertNotIn("/actions/publish", workflow)
        self.assertNotIn("gh release create", workflow)
        guard = subprocess.run(
            [sys.executable, str(ROOT / "lab" / "scripts" / "check_tag_guards.py")],
            capture_output=True,
            text=True,
        )
        self.assertEqual(guard.returncode, 0, guard.stdout + guard.stderr)
        self.assertIn("zenodo-dataset.yml only creates unpublished data-v* Zenodo drafts", guard.stdout)

    def test_dataset_deposit_zip_is_stored_and_rebuilds_byte_for_byte(self):
        import hashlib
        import subprocess
        import zipfile
        import build_dataset_deposit as deposit

        with tempfile.TemporaryDirectory() as tmp_name:
            tmp = Path(tmp_name)
            zip1, meta1, digest1 = deposit.write_bundle(tmp / "one")
            zip2, meta2, digest2 = deposit.write_bundle(tmp / "two")
            self.assertEqual(digest1, digest2)
            self.assertEqual(hashlib.sha256(zip1.read_bytes()).hexdigest(), digest1)
            self.assertEqual(zip1.read_bytes(), zip2.read_bytes())
            self.assertEqual(meta1.read_bytes(), meta2.read_bytes())
            with zipfile.ZipFile(zip1) as archive:
                self.assertTrue(all(info.compress_type == zipfile.ZIP_STORED for info in archive.infolist()))
                sums_sha = hashlib.sha256(archive.read("SHA256SUMS")).hexdigest()
            out = tmp / "cli"
            proc = subprocess.run(
                [sys.executable, str(ROOT / "scripts" / "build_dataset_deposit.py"), "--out-dir", str(out)],
                check=True,
                capture_output=True,
                text=True,
            )
            self.assertIn(f"zip_sha256={digest1}", proc.stdout)
            self.assertIn(f"sha256sums_sha256={sums_sha}", proc.stdout)
            self.assertIn("uncompressed", (ROOT / "index" / "DATASET.md").read_text(encoding="utf-8"))

    def test_site_citations_on_home_product_report_and_data(self):
        import html as html_lib
        import re
        import datetime as dt

        p = product([case()])
        results = {
            "demo/1.0/server/default/docker": {
                "key": "demo/1.0/server/default/docker",
                "id": "demo",
                "version": "1.0",
                "role": "server",
                "config": "default",
                "verdict": "ready",
                "tested_at": "2026-12-29T19:33:00Z",
            }
        }
        latest = {
            "schema_version": "1",
            "generated_at": "2026-12-30T13:36:47Z",
            "pq_doctor_version": "0.65.4",
            "results": list(results.values()),
        }
        config = {"stale_days": 30, "pq_doctor_version": "0.65.4", "dataset_doi": "", "software_doi": ""}
        base = "https://postquantumindex.org/"
        now = dt.datetime(2026, 12, 31, tzinfo=dt.timezone.utc)

        def block(page):
            match = re.search(r'<section class="cite-this".*?</section>', page, re.S)
            self.assertIsNotNone(match)
            return match.group(0)

        def code_text(citation_block, suffix):
            match = re.search(rf'<code id="[^"]*-{suffix}"[^>]*>(.*?)</code>', citation_block, re.S)
            self.assertIsNotNone(match)
            return html_lib.unescape(re.sub(r"<[^>]+>", "", match.group(1))).strip()

        def bibtex(citation_block):
            text = code_text(citation_block, "bibtex")
            self.assertTrue(text.startswith("@misc{"), text)
            self.assertEqual(text.count("{"), text.count("}"), text)
            for field in ("author = {Fakiolas, Marios}", "title = {", "year = {2026}", "url = {", "note = {Snapshot 2026-12-30, sha256 c903378a1db6}"):
                self.assertIn(field, text)
            return text

        home = build_index_site.render_overview([p], latest, results, config, now, base)
        home_block = block(home)
        self.assertIn("Cite this", home_block)
        self.assertIn('href="/data/CITATION.cff"', home_block)
        self.assertIn("copy-btn", home_block)
        home_plain = code_text(home_block, "plain")
        self.assertIn("Fakiolas, M. (2026). Post-Quantum Index: measured post-quantum readiness of software versions.", home_plain)
        snapshot_manifest = json.loads((ROOT / "index/results/signed/snapshot.json").read_text(encoding="utf-8"))
        snapshot_hash = str(snapshot_manifest["tree_sha256"])[:12]
        self.assertIn(f"Snapshot 2026-12-30, sha256 {snapshot_hash}. https://postquantumindex.org/", home_plain)
        self.assertNotIn("doi.org", home_block)
        bibtex(home_block)

        product_page = build_index_site.render_product_page(p, [p], results, config, now, base)
        product_block = block(product_page)
        product_plain = code_text(product_block, "plain")
        self.assertIn("Fakiolas, M. (2026). Post-Quantum Index: Demo, all measured versions.", product_plain)
        self.assertIn("Snapshot 2026-12-30, sha256 c903378a1db6. https://postquantumindex.org/demo/", product_plain)
        self.assertIn('href="/data/CITATION.cff"', product_block)
        self.assertNotIn("doi.org", product_block)
        product_bib = code_text(product_block, "bibtex")
        self.assertIn("@misc{pqindex_demo,", product_bib)
        self.assertIn("title = {Post-Quantum Index: Demo, all measured versions}", product_bib)

        report = next(r for r in build_index_site.load_reports() if r["slug"] == "pqc-tls-lab-selfcheck")
        report_page = build_index_site.render_report([], report, {}, base, config)
        report_block = block(report_page)
        report_plain = code_text(report_block, "plain")
        self.assertIn(report["title"], report_plain)
        self.assertIn(f"https://postquantumindex.org/reports/{report['slug']}/", report_plain)
        self.assertIn('href="/data/CITATION.cff"', report_block)
        self.assertNotIn("doi.org", report_block)
        bibtex(report_block)
        self.assertIn(f'<meta name="citation_title" content="{report["title"]}">', report_page)
        self.assertIn('<meta name="citation_author" content="Fakiolas, Marios">', report_page)
        self.assertIn(f'<meta name="citation_publication_date" content="{report["published_at"]}">', report_page)
        self.assertNotIn('name="citation_doi"', report_page)

        doi_config = {**config, "dataset_doi": "10.1234/example.dataset", "software_doi": "10.1234/example.software"}
        doi_report = build_index_site.render_report([], report, {}, base, doi_config)
        doi_block = block(doi_report)
        self.assertIn("Dataset DOI: <a href=\"https://doi.org/10.1234/example.dataset\" target=\"_blank\" rel=\"noopener\">", doi_block)
        self.assertIn("Measured with pq-doctor: <a href=\"https://doi.org/10.1234/example.software\" target=\"_blank\" rel=\"noopener\">", doi_block)
        self.assertNotIn("Software DOI:", doi_block)
        doi_report_bib = code_text(doi_block, "bibtex")
        self.assertNotIn("doi = {", doi_report_bib)
        self.assertNotIn("10.1234/example.software", doi_report_bib)
        self.assertIn(
            "note = {Part of the Post-Quantum Index dataset, doi:10.1234/example.dataset. Snapshot 2026-12-30, sha256 c903378a1db6}",
            doi_report_bib,
        )
        self.assertNotIn('name="citation_doi"', doi_report)

        software_only = {**config, "dataset_doi": "", "software_doi": "10.5281/zenodo.25815052"}
        software_home = build_index_site.render_overview([p], latest, results, software_only, now, base)
        software_home_block = block(software_home)
        self.assertIn(
            "Measured with pq-doctor: <a href=\"https://doi.org/10.5281/zenodo.25815052\" target=\"_blank\" rel=\"noopener\">",
            software_home_block,
        )
        self.assertNotIn("Dataset DOI:", software_home_block)
        software_home_plain = code_text(software_home_block, "plain")
        software_home_bib = code_text(software_home_block, "bibtex")
        self.assertNotIn("25815052", software_home_plain)
        self.assertNotIn("doi = {", software_home_bib)
        self.assertNotIn("25815052", software_home_bib)
        self.assertNotIn("Part of the Post-Quantum Index dataset", software_home_bib)
        software_product = build_index_site.render_product_page(p, [p], results, software_only, now, base)
        software_product_block = block(software_product)
        software_product_bib = code_text(software_product_block, "bibtex")
        self.assertNotIn("doi = {", software_product_bib)
        self.assertNotIn("25815052", software_product_bib)
        self.assertIn(
            "Measured with pq-doctor: <a href=\"https://doi.org/10.5281/zenodo.25815052\" target=\"_blank\" rel=\"noopener\">",
            software_product_block,
        )
        software_version = build_index_site.render_version(p, "1.0", [p], results, [], software_only, now, base)
        software_version_block = block(software_version)
        software_version_plain = code_text(software_version_block, "plain")
        self.assertIn("Fakiolas, M. (2026). Post-Quantum Index: Demo 1.0, server, default.", software_version_plain)
        self.assertIn("Snapshot 2026-12-30, sha256 c903378a1db6. https://postquantumindex.org/demo/1.0/", software_version_plain)
        software_version_bib = code_text(software_version_block, "bibtex")
        self.assertNotIn("doi = {", software_version_bib)
        self.assertNotIn("25815052", software_version_bib)
        self.assertIn(
            "Measured with pq-doctor: <a href=\"https://doi.org/10.5281/zenodo.25815052\" target=\"_blank\" rel=\"noopener\">",
            software_version_block,
        )
        software_report = build_index_site.render_report([], report, {}, base, software_only)
        software_report_block = block(software_report)
        self.assertIn(
            "Measured with pq-doctor: <a href=\"https://doi.org/10.5281/zenodo.25815052\" target=\"_blank\" rel=\"noopener\">",
            software_report_block,
        )
        software_report_bib = code_text(software_report_block, "bibtex")
        self.assertNotIn("doi = {", software_report_bib)
        self.assertNotIn("25815052", software_report_bib)
        self.assertNotIn("Part of the Post-Quantum Index dataset", software_report_bib)
        self.assertNotIn('name="citation_doi"', software_report)

        data_page = build_index_site.render_data([p], base, config, latest)
        data_block = block(data_page)
        data_plain = code_text(data_block, "plain")
        self.assertIn("Fakiolas, M. (2026). Post-Quantum Index: measured post-quantum readiness of software versions.", data_plain)
        self.assertIn("https://postquantumindex.org/data/", data_plain)
        self.assertIn('href="/data/CITATION.cff"', data_block)
        self.assertIn('href="/CITATION.cff"', data_block)
        self.assertNotIn("doi.org", data_block)
        bibtex(data_block)

        doi_data = build_index_site.render_data([p], base, doi_config, latest)
        doi_data_block = block(doi_data)
        self.assertIn("https://doi.org/10.1234/example.dataset", doi_data_block)
        self.assertIn("https://doi.org/10.1234/example.software", doi_data_block)
        doi_data_bib = code_text(doi_data_block, "bibtex")
        self.assertIn("doi = {10.1234/example.dataset}", doi_data_bib)
        self.assertIn("publisher = {Zenodo}", doi_data_bib)
        self.assertNotIn("publisher = {HelloWorld PC}", doi_data_bib)
        self.assertNotIn("10.1234/example.software", doi_data_bib)
        doi_data_plain = code_text(doi_data_block, "plain")
        self.assertIn("https://doi.org/10.1234/example.dataset", doi_data_plain)
        self.assertNotIn("10.1234/example.software", doi_data_plain)
        doi_version = build_index_site.render_version(p, "1.0", [p], results, [], doi_config, now, base)
        doi_version_bib = code_text(block(doi_version), "bibtex")
        self.assertNotIn("doi = {", doi_version_bib)
        self.assertIn(
            "note = {Part of the Post-Quantum Index dataset, doi:10.1234/example.dataset. Snapshot 2026-12-30, sha256 c903378a1db6}",
            doi_version_bib,
        )

        software_data = build_index_site.render_data([p], base, software_only, latest)
        software_data_block = block(software_data)
        software_data_plain = code_text(software_data_block, "plain")
        software_data_bib = code_text(software_data_block, "bibtex")
        self.assertNotIn("25815052", software_data_plain)
        self.assertNotIn("doi = {", software_data_bib)
        self.assertNotIn("25815052", software_data_bib)
        self.assertIn("publisher = {HelloWorld PC}", software_data_bib)

        scripts = re.findall(r'<script type="application/ld\+json">(.*?)</script>', data_page, re.S)
        self.assertTrue(scripts)
        graph = json.loads(scripts[-1])["@graph"]
        dataset = next(item for item in graph if item.get("@type") == "Dataset")
        self.assertEqual(dataset["name"], "Post-Quantum Index: measured post-quantum readiness of software versions")
        self.assertEqual(dataset["url"], "https://postquantumindex.org/data/")
        self.assertEqual(dataset["license"], "https://creativecommons.org/licenses/by/4.0/")
        self.assertEqual(dataset["creator"]["@type"], "Person")
        self.assertEqual(dataset["creator"]["@id"], "https://orcid.org/0009-0007-8176-5388")
        self.assertEqual(dataset["creator"]["name"], "Marios Fakiolas")
        self.assertEqual(dataset["creator"]["affiliation"]["name"], "HelloWorld PC")
        self.assertEqual(dataset["dateModified"], "2026-12-30T13:36:47Z")
        self.assertNotIn("identifier", dataset)
        self.assertGreaterEqual(len(dataset["distribution"]), 2)
        for dist in dataset["distribution"]:
            self.assertTrue(dist["contentUrl"].startswith(base))
            self.assertRegex(dist["sha256"], r"^[0-9a-f]{64}$")
        expected_latest_sha = __import__("hashlib").sha256(
            (json.dumps(latest, indent=2, sort_keys=False) + "\n").encode("utf-8")
        ).hexdigest()
        dist_by_url = {d["contentUrl"]: d["sha256"] for d in dataset["distribution"]}
        self.assertEqual(dist_by_url[f"{base}data/latest.json"], expected_latest_sha)
        doi_scripts = re.findall(r'<script type="application/ld\+json">(.*?)</script>', doi_data, re.S)
        doi_dataset = next(
            item for item in json.loads(doi_scripts[-1])["@graph"] if item.get("@type") == "Dataset"
        )
        self.assertEqual(doi_dataset["identifier"], "https://doi.org/10.1234/example.dataset")
        self.assertEqual(doi_dataset["publisher"]["name"], "Zenodo")
        self.assertEqual(doi_dataset["creator"]["affiliation"]["name"], "HelloWorld PC")
        self.assertNotIn("10.1234/example.software", json.dumps(doi_dataset))
        software_scripts = re.findall(r'<script type="application/ld\+json">(.*?)</script>', software_data, re.S)
        software_dataset = next(
            item for item in json.loads(software_scripts[-1])["@graph"] if item.get("@type") == "Dataset"
        )
        self.assertNotIn("identifier", software_dataset)

        override = (ROOT / "overrides" / "main.html").read_text(encoding="utf-8")
        self.assertIn('"@type": "SoftwareSourceCode"', override)
        self.assertIn("https://orcid.org/0009-0007-8176-5388", override)
        self.assertIn("https://github.com/fakiolinho/pq-doctor", override)
        self.assertIn('"identifier": "https://doi.org/10.5281/zenodo.25815052"', override)

    def test_disagreeing_default_variants_use_mixed_headline(self):
        import html as html_lib
        import re

        site_dir = build_index_site.SITE
        self.assertTrue(site_dir.exists(), "run scripts/build_index_site.py before tests")
        products = [p for p in lib.load_products() if p.get("published", True) is not False]
        results = lib.result_map(lib.load_results().get("results", []))
        mixed_pages: list[str] = []
        for product in products:
            for version in lib.product_versions(product):
                page_path = site_dir / product["id"] / version / "index.html"
                if not page_path.exists():
                    continue
                page = page_path.read_text(encoding="utf-8")
                h1_match = re.search(r"<h1>(.*?)</h1>", page, re.S)
                self.assertIsNotNone(h1_match, page_path)
                h1 = html_lib.unescape(re.sub(r"<[^>]+>", "", h1_match.group(1))).strip()
                answer_match = re.search(r'<p class="answer-sentence">(.*?)</p>', page, re.S)
                self.assertIsNotNone(answer_match, page_path)
                answer = html_lib.unescape(re.sub(r"<[^>]+>", "", answer_match.group(1))).strip()
                if lib.default_variants_disagree(product, version, results):
                    expected = build_index_site.mixed_default_variant_headline(product, version, results)
                    self.assertIsNotNone(expected)
                    # A single-verdict headline on disagreeing default rows must fail this test.
                    self.assertNotIn("post-quantum ready?", h1, page_path)
                    self.assertTrue(
                        expected.startswith(
                            f"{product['name']} {version} post-quantum key exchange depends on the base image."
                        ),
                        expected,
                    )
                    short = build_index_site.mixed_variant_short_headline(product, version, results)
                    self.assertIsNotNone(short)
                    self.assertEqual(h1, short, page_path)
                    self.assertEqual(answer, expected, page_path)
                    self.assertEqual(page.count(expected), 1, page_path)
                    self.assertIn(f"<title>{short} | Post-Quantum Index</title>", page, page_path)
                    mixed_pages.append(f"/{product['id']}/{version}/")
                    sig_match = re.search(r"<dt>Signatures</dt><dd>(.*?)</dd>", page, re.S)
                    self.assertIsNotNone(sig_match, page_path)
                    sig = html_lib.unescape(re.sub(r"<[^>]+>", "", sig_match.group(1))).strip()
                    self.assertEqual(sig, build_index_site.version_signature_summary_text(product, version, results))
                else:
                    self.assertNotIn("depends on the base image", h1, page_path)
        self.assertIn("/php/8.1/", mixed_pages)
        php_page = (site_dir / "php" / "8.1" / "index.html").read_text(encoding="utf-8")
        self.assertIn(
            "<h1>PHP 8.1: post-quantum key exchange depends on the base image</h1>",
            php_page,
        )
        self.assertIn(
            "<title>PHP 8.1: post-quantum key exchange depends on the base image | Post-Quantum Index</title>",
            php_page,
        )
        self.assertIn(
            "<p class=\"answer-sentence\">PHP 8.1 post-quantum key exchange depends on the base image. "
            "Ready on Debian 13 (OpenSSL 3.5.4), not ready on Alpine 3.21 (OpenSSL 3.3.5).</p>",
            php_page,
        )
        self.assertIn(
            "<dt>Signatures</dt><dd>Ready on Debian 13 (OpenSSL 3.5.4), not ready on Alpine 3.21 (OpenSSL 3.3.5)</dd>",
            php_page,
        )
        dotnet_page = (site_dir / "dotnet" / "10" / "index.html").read_text(encoding="utf-8")
        self.assertIn("Ready on Ubuntu 26.04 (OpenSSL 3.5.5), not ready on Ubuntu 24.04 (OpenSSL 3.0.13).", dotnet_page)
        self.assertLess(
            dotnet_page.index("Ready on Ubuntu 26.04 (OpenSSL 3.5.5)"),
            dotnet_page.index("not ready on Ubuntu 24.04 (OpenSSL 3.0.13)"),
        )

    def test_data_v1_depends_on_base_variants_and_human_variant_names(self):
        import html as html_lib
        import re

        v1 = lib.current_data_v1()
        self.assertEqual(v1["schema_version"], "1.3")
        by_id = {item["id"]: item for item in v1["products"]}
        for pid, version in (("php", "8.1"), ("dotnet", "10"), ("mariadb", "12.3"), ("mongodb", "8.3")):
            row = next(item for item in by_id[pid]["versions"] if item["version"] == version)
            self.assertEqual(row["state"], "depends_on_base")
            self.assertGreaterEqual(len(row["variants"]), 2)
            for variant in row["variants"]:
                self.assertIn("base_os", variant)
                self.assertIn("tls_library_version", variant)
                self.assertIn("state", variant)
                self.assertTrue(variant["base_os"])
                self.assertTrue(variant["tls_library_version"])
                self.assertIn(variant["state"], ("ready", "after_config", "partial", "not_ready", "unknown"))
        # An untested version keeps state "unknown".
        p = product([case(version="9.9")], pid="untested")
        dataset = lib.build_data_v1([p], {"generated_at": "2027-01-04T05:00:00Z"}, {}, {})
        self.assertEqual(dataset["products"][0]["versions"][0]["state"], "unknown")
        schema = json.loads((ROOT / "index" / "schema" / "data_v1.schema.json").read_text(encoding="utf-8"))
        version_schema = schema["properties"]["products"]["items"]["properties"]["versions"]["items"]
        self.assertIn("depends_on_base", version_schema["properties"]["state"]["enum"])
        variant_schema = version_schema["properties"]["variants"]["items"]
        self.assertEqual(set(variant_schema["required"]), {"base_os", "tls_library_version", "state"})
        self.assertIn("partial", variant_schema["properties"]["state"]["enum"])
        mariadb_row = next(item for item in by_id["mariadb"]["versions"] if item["version"] == "12.3")
        ubi_variant = next(item for item in mariadb_row["variants"] if item["variant"] == "ubi10")
        self.assertEqual(ubi_variant["state"], "partial")
        self.assertNotEqual(ubi_variant["state"], "unknown")
        docs_guide = (ROOT / "docs" / "guides" / "pq-index.md").read_text(encoding="utf-8")
        self.assertIn("`partial`", docs_guide)

        site_dir = build_index_site.SITE
        self.assertTrue(site_dir.exists(), "run scripts/build_index_site.py before tests")
        mariadb_page = (site_dir / "mariadb" / "12.3" / "index.html").read_text(encoding="utf-8")
        mariadb_sentence = html_lib.unescape(
            re.sub(
                r"<[^>]+>",
                "",
                re.search(r'<p class="answer-sentence">(.*?)</p>', mariadb_page, re.S).group(1),
            )
        )
        self.assertIn("Red Hat UBI 10 (RHEL 10.3)", mariadb_sentence)
        for page_path in (site_dir / "php" / "index.html", site_dir / "embed" / "php" / "index.html"):
            page = page_path.read_text(encoding="utf-8")
            headers = re.findall(r"<th>(.*?)</th>", page, re.S)
            header_text = [html_lib.unescape(re.sub(r"<[^>]+>", "", h)).strip() for h in headers]
            self.assertIn("Debian 13 (OpenSSL 3.5.10)", header_text, page_path)
            self.assertIn("Alpine 3.25 (OpenSSL 3.5.10)", header_text, page_path)
            self.assertNotIn("debian-cli", header_text, page_path)
            self.assertNotIn("alpine", header_text, page_path)
        version_page = (site_dir / "php" / "8.1" / "index.html").read_text(encoding="utf-8")
        labels = [
            html_lib.unescape(re.sub(r"<[^>]+>", "", block)).strip()
            for block in re.findall(r'<div class="test-main">(.*?)</div>', version_page, re.S)
        ]
        self.assertTrue(any("Debian 13 (OpenSSL 3.5.4)" in label for label in labels))
        self.assertTrue(any("Alpine 3.21 (OpenSSL 3.3.5)" in label for label in labels))
        self.assertFalse(any("debian-cli" in label or "alpine" in label.lower().split(" · ")[-1] == "alpine" for label in labels))
        php_81 = version_page
        self.assertIn(
            "Use Debian 13 (OpenSSL 3.5.4), or move to PHP 8.2+. This version is end of life (2025-12-31).",
            php_81,
        )
        dotnet_10 = (site_dir / "dotnet" / "10" / "index.html").read_text(encoding="utf-8")
        self.assertIn("Use Ubuntu 26.04 (OpenSSL 3.5.5).", dotnet_10)
        self.assertNotIn("move to .NET 11+", dotnet_10)
        mariadb_123 = (site_dir / "mariadb" / "12.3" / "index.html").read_text(encoding="utf-8")
        self.assertNotIn("Move to MariaDB 13.0+", mariadb_123)
        self.assertIn("No measured base image is ready yet", mariadb_123)
        mongodb_83 = (site_dir / "mongodb" / "8.3" / "index.html").read_text(encoding="utf-8")
        self.assertIn("Use Ubuntu 26.04 (OpenSSL 3.5.5).", mongodb_83)
        self.assertNotIn("move to MongoDB 9.0+", mongodb_83)
        current_results = lib.result_map(lib.load_results()["results"])
        self.assertTrue(lib.version_confounded_with_base(
            next(p for p in lib.load_products() if p["id"] == "dotnet"), "11", current_results))
        self.assertFalse(lib.version_confounded_with_base(
            next(p for p in lib.load_products() if p["id"] == "php"), "8.2", current_results))

    def test_mixed_variant_cause_only_named_when_tls_versions_differ(self):
        p = product([
            case(version="1.0", role="client", config="default", variant="alpine"),
            case(version="1.0", role="client", config="default", variant="debian-cli"),
        ], pid="mixsame")
        p["name"] = "MixSame"
        results = {
            "mixsame/1.0/client/default/alpine": {
                "key": "mixsame/1.0/client/default/alpine", "id": "mixsame", "version": "1.0",
                "role": "client", "config": "default", "verdict": "not_ready",
                "base_os": "Alpine Linux v3.21", "tls_library": "OpenSSL", "tls_library_version": "3.5.4",
                "signature_verdict": "not_ready", "tested_at": "2026-12-29T19:33:00Z",
            },
            "mixsame/1.0/client/default/debian-cli": {
                "key": "mixsame/1.0/client/default/debian-cli", "id": "mixsame", "version": "1.0",
                "role": "client", "config": "default", "verdict": "ready",
                "base_os": "Debian GNU/Linux 13 (trixie)", "tls_library": "OpenSSL", "tls_library_version": "3.5.4",
                "signature_verdict": "ready", "tested_at": "2026-12-29T19:33:00Z",
            },
        }
        headline = build_index_site.mixed_default_variant_headline(p, "1.0", results)
        self.assertEqual(
            headline,
            "MixSame 1.0 post-quantum key exchange differs between images. "
            "Ready on Debian 13 (OpenSSL 3.5.4), not ready on Alpine 3.21 (OpenSSL 3.5.4).",
        )
        self.assertNotIn("depends on the base image", headline.lower())
        self.assertEqual(
            build_index_site.mixed_variant_short_headline(p, "1.0", results),
            "MixSame 1.0: post-quantum key exchange differs between images",
        )
        self.assertEqual(lib.version_rollup_headline(p, "1.0", results), "Differs between images")
        self.assertEqual(lib.mixed_variant_rollup_message(p, "1.0", results), "Differs between images")

    def test_mixed_variant_rollups(self):
        import datetime as dt
        import html as html_lib
        import re

        site_dir = build_index_site.SITE
        self.assertTrue(site_dir.exists(), "run scripts/build_index_site.py before tests")
        products = [p for p in lib.load_products() if p.get("published", True) is not False]
        results = lib.result_map(lib.load_results().get("results", []))
        mixed = [
            (product, version)
            for product in products
            for version in lib.product_versions(product)
            if lib.default_variants_disagree(product, version, results)
        ]
        self.assertGreaterEqual(len(mixed), 4)
        data_v1 = json.loads((site_dir / "data" / "v1" / "index.json").read_text(encoding="utf-8"))
        v1_by_id = {item["id"]: item for item in data_v1["products"]}
        llms_full = (site_dir / "llms-full.txt").read_text(encoding="utf-8")
        search_index = re.search(
            r'<script type="application/json" id="search-index">(.*?)</script>',
            (site_dir / "index.html").read_text(encoding="utf-8"),
            re.S,
        )
        self.assertIsNotNone(search_index)
        search_rows = json.loads(search_index.group(1))
        # Per-version rollups checked here: badge JSON, embed HTML, data/v1 JSON,
        # llms-full.txt, home search rollup, product page version row, version page
        # headline/answer/JSON-LD/badge markdown, and npm/PyPI dataset snapshots.
        for prod, version in mixed:
            badge = json.loads((site_dir / "badges" / f"{prod['id']}-{version}.json").read_text(encoding="utf-8"))
            self.assertEqual(badge["message"], "Depends on base image")
            self.assertEqual(badge["color"], "lightgrey")
            embed = (site_dir / "embed" / prod["id"] / "index.html").read_text(encoding="utf-8")
            self.assertIn(
                '<span class="rollup s-depends_on_base" title="Depends on base image">Depends on base image</span>',
                embed,
            )
            version_row = next(
                row for row in v1_by_id[prod["id"]]["versions"] if row["version"] == version
            )
            self.assertEqual(version_row["headline"], "Depends on base image")
            self.assertEqual(version_row["state"], "depends_on_base")
            self.assertEqual(version_row["variants"][0]["base_os"], v1_by_id[prod["id"]]["versions"][
                next(i for i, row in enumerate(v1_by_id[prod["id"]]["versions"]) if row["version"] == version)
            ]["variants"][0]["base_os"])
            self.assertTrue(version_row["variants"][0]["base_os"])
            self.assertTrue(version_row["variants"][0]["tls_library_version"])
            self.assertIn(version_row["variants"][0]["state"], ("ready", "after_config", "not_ready", "unknown"))
            version_link = f"- [{version}](https://postquantumindex.org/{prod['id']}/{version}/)"
            matching_line = next(
                (line for line in llms_full.splitlines() if line.startswith(version_link)),
                "",
            )
            self.assertIn(": Depends on base image ·", matching_line)
            search_row = next(
                row for row in search_rows
                if row["product"] == prod["id"] and row["version"] == version
            )
            self.assertEqual(search_row["headline"], "Depends on base image")
            version_page = (site_dir / prod["id"] / version / "index.html").read_text(encoding="utf-8")
            expected_headline = build_index_site.mixed_default_variant_headline(prod, version, results)
            self.assertIn(
                f'<code id="badge-{prod["id"]}-{version}" class="language-markdown">',
                version_page,
            )
            self.assertIn(
                "![<span class=\"nt\">post-quantum: Depends on base image</span>]",
                version_page,
            )
            expected_short = build_index_site.mixed_variant_short_headline(prod, version, results)
            self.assertIn(f'"headline":"{expected_short}"', version_page)
            product_page = (site_dir / prod["id"] / "index.html").read_text(encoding="utf-8")
            self.assertIn("Depends on base image", product_page)
        for package_path in (
            ROOT / "packages" / "npm" / "index.json",
            ROOT / "packages" / "pypi" / "pq_index_data" / "data.json",
        ):
            package = json.loads(package_path.read_text(encoding="utf-8"))
            package_by_id = {item["id"]: item for item in package["products"]}
            for prod, version in mixed:
                row = next(v for v in package_by_id[prod["id"]]["versions"] if v["version"] == version)
                self.assertEqual(row["headline"], "Depends on base image", package_path)
                self.assertEqual(row["state"], "depends_on_base", package_path)

        # Latest-version rollups: home row, product page, llms.txt and llms-full.txt.
        p = product([
            case(version="1.0", role="client", config="default", variant="alpine"),
            case(version="1.0", role="client", config="default", variant="debian-cli"),
        ], pid="mix")
        p["name"] = "Mix"
        mix_results = {
            "mix/1.0/client/default/alpine": {
                "key": "mix/1.0/client/default/alpine", "id": "mix", "version": "1.0",
                "role": "client", "config": "default", "verdict": "not_ready",
                "base_os": "Alpine Linux v3.21", "tls_library": "OpenSSL", "tls_library_version": "3.3.5",
                "signature_verdict": "not_ready", "tested_at": "2026-12-29T19:33:00Z",
            },
            "mix/1.0/client/default/debian-cli": {
                "key": "mix/1.0/client/default/debian-cli", "id": "mix", "version": "1.0",
                "role": "client", "config": "default", "verdict": "ready",
                "base_os": "Debian GNU/Linux 13 (trixie)", "tls_library": "OpenSSL", "tls_library_version": "3.5.4",
                "signature_verdict": "ready", "tested_at": "2026-12-29T19:33:00Z",
            },
        }
        latest = {
            "schema_version": "1", "generated_at": "2026-12-30T13:36:47Z",
            "pq_doctor_version": "0.65.4", "results": list(mix_results.values()),
        }
        config = {"stale_days": 30, "pq_doctor_version": "0.65.4", "dataset_doi": "", "software_doi": ""}
        base = "https://postquantumindex.org/"
        now = dt.datetime(2026, 12, 31, tzinfo=dt.timezone.utc)
        expected_mix = (
            "Mix 1.0 post-quantum key exchange depends on the base image. "
            "Ready on Debian 13 (OpenSSL 3.5.4), not ready on Alpine 3.21 (OpenSSL 3.3.5)."
        )
        self.assertEqual(
            build_index_site.mixed_default_variant_headline(p, "1.0", mix_results),
            expected_mix,
        )
        home = build_index_site.render_overview([p], latest, mix_results, config, now, base)
        home_row = re.search(r'data-product="mix".*?</a>', home, re.S)
        self.assertIsNotNone(home_row)
        self.assertIn("Depends on base image", home_row.group(0))
        self.assertIn("status-unknown", home_row.group(0))
        product_page = build_index_site.render_product_page(p, [p], mix_results, config, now, base)
        self.assertIn(expected_mix, product_page)
        self.assertIn("Depends on base image", product_page)
        llms = build_index_site.render_llms_txt([p], mix_results, [], latest, base)
        self.assertIn("latest 1.0: Depends on base image", llms)
        llms_full_synthetic = build_index_site.render_llms_full([p], mix_results, [], latest, base)
        self.assertIn(": Depends on base image ·", llms_full_synthetic)
        self.assertEqual(
            build_index_site.version_signature_summary_text(p, "1.0", mix_results),
            "Ready on Debian 13 (OpenSSL 3.5.4), not ready on Alpine 3.21 (OpenSSL 3.3.5)",
        )

    def test_version_page_citation_all_variants_and_row_controls(self):
        import datetime as dt
        import html as html_lib
        import re

        p = product([
            case(version="8.1", role="client", config="default", variant="alpine"),
            case(version="8.1", role="client", config="default", variant="debian-cli"),
        ], pid="php")
        p["name"] = "PHP"
        results = {
            "php/8.1/client/default/alpine": {
                "key": "php/8.1/client/default/alpine", "id": "php", "version": "8.1",
                "role": "client", "config": "default", "verdict": "not_ready",
                "base_os": "Alpine Linux v3.21", "tls_library": "OpenSSL", "tls_library_version": "3.3.5",
                "tested_at": "2026-12-29T19:33:00Z",
            },
            "php/8.1/client/default/debian-cli": {
                "key": "php/8.1/client/default/debian-cli", "id": "php", "version": "8.1",
                "role": "client", "config": "default", "verdict": "ready",
                "base_os": "Debian GNU/Linux 13 (trixie)", "tls_library": "OpenSSL", "tls_library_version": "3.5.4",
                "tested_at": "2026-12-29T19:33:00Z",
            },
        }
        config = {"stale_days": 30, "pq_doctor_version": "0.65.4", "dataset_doi": "", "software_doi": ""}
        now = dt.datetime(2026, 12, 31, tzinfo=dt.timezone.utc)
        page = build_index_site.render_version(p, "8.1", [p], results, [], config, now, "https://postquantumindex.org/")
        match = re.search(r'<section class="cite-this".*?</section>', page, re.S)
        self.assertIsNotNone(match)
        block = match.group(0)
        self.assertIn('<summary>Citation text</summary>', block)
        plain_match = re.search(r'<code id="cite-php-8.1-plain"[^>]*>(.*?)</code>', block, re.S)
        self.assertIsNotNone(plain_match)
        plain = html_lib.unescape(re.sub(r"<[^>]+>", "", plain_match.group(1))).strip()
        self.assertIn("Post-Quantum Index: PHP 8.1, all variants.", plain)
        bib_match = re.search(r'<code id="cite-php-8.1-bibtex"[^>]*>(.*?)</code>', block, re.S)
        self.assertIsNotNone(bib_match)
        bib = html_lib.unescape(re.sub(r"<[^>]+>", "", bib_match.group(1))).strip()
        self.assertIn("@misc{pqindex_php_8_1_all_variants,", bib)
        self.assertIn("title = {Post-Quantum Index: PHP 8.1, all variants}", bib)

        # No citation <details> in table cells; each result row uses the actions cell instead.
        self.assertNotIn('<details class="row-cite"', page)
        self.assertIn('<th class="row-actions-head">Actions</th>', page)
        self.assertEqual(len(re.findall(r'<td class="row-actions">', page)), 2)
        self.assertIn('id="case-php-8.1-client-default-alpine" class="case-row"', page)
        self.assertIn('aria-label="Copy link to this row"', page)
        self.assertIn('aria-label="Cite this row"', page)
        self.assertIn('data-tooltip="Copy link to this row"', page)
        self.assertIn('data-tooltip="Cite this row"', page)
        self.assertIn('data-cite-row="case-php-8.1-client-default-alpine"', page)
        self.assertIn('data-cite-default-scope="version"', page)
        self.assertIn("></svg><span>Cite</span></button>", page)
        self.assertIn('id="cite-scope-row-option" hidden', page)
        css_text = (ROOT / "index" / "site" / "styles.css").read_text(encoding="utf-8")
        self.assertIn(".cite-scope-option[hidden] { display: none; }", css_text)
        self.assertIn(".cite-row-action { width: auto;", css_text)
        self.assertIn("<h2 id=\"cite-dialog-title\">Cite this measurement</h2>", page)
        self.assertIn("PHP 8.1, all variants", page)
        self.assertIn("PHP, all versions", page)
        self.assertIn("The whole dataset", page)
        self.assertIn('id="cite-tab-plain"', page)
        self.assertIn('id="cite-tab-bibtex"', page)
        self.assertIn('id="cite-copy"', page)
        snapshot_manifest = json.loads((ROOT / "index/results/signed/snapshot.json").read_text(encoding="utf-8"))
        snapshot_hash = str(snapshot_manifest["tree_sha256"])[:12]
        self.assertIn(f"Pinned to snapshot 2026-12-30, sha256 {snapshot_hash}, so the reference always points at the data you saw.", page)
        self.assertIn("https://fakiolinho.github.io/pq-doctor/how-to-cite/", page)
        data_match = re.search(r'<script type="application/json" id="cite-data">(.*?)</script>', page, re.S)
        self.assertIsNotNone(data_match)
        data = json.loads(data_match.group(1))
        self.assertEqual(data["defaultScope"], "version")
        self.assertEqual(set(data["rows"]), {
            "case-php-8.1-client-default-alpine",
            "case-php-8.1-client-default-debian-cli",
        })
        alpine_row = data["rows"]["case-php-8.1-client-default-alpine"]
        self.assertEqual(alpine_row["plain"], (
            "Fakiolas, M. (2026). Post-Quantum Index: PHP 8.1, client, default, "
            "Alpine 3.21 (OpenSSL 3.3.5). Snapshot 2026-12-30, sha256 c903378a1db6. "
            "https://postquantumindex.org/php/8.1/#case-php-8.1-client-default-alpine"
        ))
        self.assertIn("@misc{pqindex_php_8_1_client_default_alpine,", alpine_row["bibtex"])
        self.assertIn("title = {Post-Quantum Index: PHP 8.1, client, default, Alpine 3.21 (OpenSSL 3.3.5)}", alpine_row["bibtex"])
        self.assertIn("url = {https://postquantumindex.org/php/8.1/#case-php-8.1-client-default-alpine}", alpine_row["bibtex"])
        self.assertEqual(data["scopes"]["version"]["bibtex"], bib)
        self.assertIn('class="nc"', data["scopes"]["version"]["bibtexHtml"])
        self.assertIn('class="na"', data["scopes"]["version"]["bibtexHtml"])
        self.assertIn('class="s"', data["scopes"]["version"]["plainHtml"])
        self.assertIn('class="nc"', alpine_row["bibtexHtml"])
        self.assertIn("pinned", data)
        self.assertIn("rows", data)

        product_page = build_index_site.render_product_page(p, [p], results, config, now, "https://postquantumindex.org/")
        self.assertIn('data-cite-default-scope="product"', product_page)
        product_data = json.loads(re.search(r'<script type="application/json" id="cite-data">(.*?)</script>', product_page, re.S).group(1))
        self.assertEqual(product_data["defaultScope"], "product")
        self.assertIn("Citation text", product_page)
        self.assertNotIn('class="row-cite"', product_page)

        js = (ROOT / "index" / "site" / "app.js").read_text(encoding="utf-8")
        self.assertIn("showModal", js)
        self.assertIn("data-cite-row", js)
        self.assertIn("data-cite-default-scope", js)
        self.assertIn("is-hash-highlight", js)
        self.assertIn("prefers-reduced-motion", js)
        self.assertIn("window.setTimeout(handleCitationHash, 0)", js)
        self.assertIn("citeCopyBtn.textContent = \"Copied\"", js)
        self.assertIn("citeCopyTimer = window.setTimeout(resetCiteCopy, 2000)", js)
        self.assertIn("restoreCiteFocus", js)
        self.assertIn("citeDialog.addEventListener(\"close\", restoreCiteFocus)", js)
        self.assertIn('event.key === "Escape"', js)
        self.assertIn("data-copy-row-link", js)
        self.assertIn('item[citeTab + "Html"]', js)
        self.assertIn('if (pre.closest(".cite-panel")) return;', js)
        self.assertIn("highlightJson", js)
        self.assertIn('code.innerHTML = highlightJson(text)', js)
        css = (ROOT / "index" / "site" / "styles.css").read_text(encoding="utf-8")
        self.assertIn(".cite-panel pre { margin: 0; padding: 0;", css)
        # Hash highlight uses the row id and the 2 s timeout in the browser script.
        self.assertIn("tr.case-row[data-case-row]", js)
        self.assertIn("window.setTimeout(function () {\n      row.classList.remove(\"is-hash-highlight\");\n    }, 2000)", js)

    def test_mobile_header_theme_menu_and_cite_close_are_accessible(self):
        import build_index_site

        page = build_index_site.render_overview(
            [], {"results": []}, {}, {"pq_doctor_version": "0.64.0"}, datetime(2026, 12, 31, tzinfo=timezone.utc),
            "https://postquantumindex.org/",
        )
        self.assertIn('<a class="mobile-brand" href="/" aria-label="Post-Quantum Index home">', page)
        self.assertIn('<img class="mobile-brand-logo" src="/assets/mark.svg"', page)
        self.assertIn('<span class="menu-glyph" aria-hidden="true"><span></span><span></span><span></span></span>', page)
        self.assertNotIn("☰", page)
        self.assertIn('<div class="sidebar-mobile-tools">', page)
        self.assertIn('<div class="sidebar-mobile-label">Appearance</div>', page)
        self.assertEqual(page.count('class="theme-switcher"'), 2)
        self.assertIn('id="menu-btn" type="button" aria-label="Open navigation" aria-expanded="false" aria-controls="sidebar"', page)
        cite_html = build_index_site.render_cite_dialog({
            "defaultScope": "version",
            "versionLabel": "Demo 1.0, all variants",
            "productLabel": "Demo, all versions",
            "pinned": "Pinned",
            "howToCite": "https://postquantumindex.org/how-to-cite/",
            "scopes": {},
            "rows": {},
        })
        self.assertIn('class="cite-dialog-close" id="cite-dialog-close" aria-label="Close citation dialog"><svg', cite_html)
        self.assertNotIn(">×</button>", cite_html)
        css = (ROOT / "index" / "site" / "styles.css").read_text(encoding="utf-8")
        self.assertIn(".mobile-brand { display: none;", css)
        self.assertIn(".sidebar-mobile-tools { display: none;", css)
        self.assertIn("  .sidebar-mobile-tools { display: block; }", css)
        self.assertIn("  .topbar .top-actions { display: none; }", css)
        self.assertIn("  .topbar .menu-btn { margin-left: auto; }", css)
        self.assertIn("  .sidebar { left: auto; right: 0; transform: translateX(100%);", css)
        self.assertIn("  .mobile-brand { display: inline-flex; margin-right: auto; }", css)
        self.assertIn("body.nav-open .menu-glyph span:nth-child(1)", css)
        self.assertIn("html[data-theme=\"dark\"] .cite-dialog-card { background: #0b1120;", css)
        self.assertIn("html[data-theme=\"dark\"] .cite-dialog-close {", css)

    def test_tables_stack_on_mobile(self):
        js = (ROOT / "index" / "site" / "app.js").read_text(encoding="utf-8")
        self.assertIn("function prepareResponsiveTables()", js)
        self.assertIn('table.classList.add("stack-mobile")', js)
        self.assertIn('cell.setAttribute("data-label"', js)
        self.assertIn("prepareResponsiveTables();", js)
        css = (ROOT / "index" / "site" / "styles.css").read_text(encoding="utf-8")
        self.assertIn(".table-wrap table.stack-mobile tbody tr td", css)
        self.assertIn("content: attr(data-label)", css)
        self.assertIn(".table-wrap table.stack-mobile tbody tr td:first-child", css)
        self.assertIn("justify-content: flex-start !important", css)
        lab_js = (ROOT / "lab" / "assets" / "landing.js").read_text(encoding="utf-8")
        self.assertIn("function prepareResponsiveTables()", lab_js)
        lab_css = (ROOT / "lab" / "assets" / "landing.css").read_text(encoding="utf-8")
        self.assertIn(".table-wrap table.stack-mobile tbody tr td", lab_css)

    def test_copy_buttons_are_solid_and_do_not_overlay_code(self):
        css = (ROOT / "index" / "site" / "styles.css").read_text(encoding="utf-8")
        self.assertIn("--code-copy-bg: #ffffff;", css)
        self.assertIn("--code-copy-bg: #1e293b;", css)
        self.assertIn(".copy-btn { display: inline-flex; align-items: center; justify-content: center; position: absolute; top: 0.65rem; right: 0.65rem;", css)
        self.assertIn(".terminal .copy-btn { top: 2.5rem; right: 0.65rem; }", css)

    def test_sidebar_scroll_position_persists_across_navigation(self):
        js = (ROOT / "index" / "site" / "app.js").read_text(encoding="utf-8")
        self.assertIn('var SIDEBAR_SCROLL_KEY = "pq-index-sidebar-scroll";', js)
        self.assertIn("sessionStorage.getItem(SIDEBAR_SCROLL_KEY)", js)
        self.assertIn("sessionStorage.setItem(SIDEBAR_SCROLL_KEY", js)
        self.assertIn("function restoreSidebarScroll()", js)
        self.assertIn("function initSidebarScrollPersistence()", js)
        self.assertIn('sidebar.addEventListener("scroll"', js)
        self.assertIn('target.closest("a.nav-item")', js)
        self.assertIn('window.addEventListener("pagehide", save)', js)
        self.assertIn('window.addEventListener("beforeunload", save)', js)
        self.assertIn("initSidebarScrollPersistence();", js)
        self.assertIn("restoreSidebarScroll();", js)

    def test_profile_and_coverage_are_linked_in_sidebar(self):
        import build_index_site
        import index_profile

        page = build_index_site.render_overview(
            [], {"results": []}, {}, {"pq_doctor_version": "0.65.4"}, datetime(2026, 12, 31, tzinfo=timezone.utc),
            "https://postquantumindex.org/",
        )
        self.assertIn('<a class="nav-item" href="/profile/">Profile</a>', page)
        self.assertIn('<a class="nav-item" href="/coverage/">100 products</a>', page)
        profile = build_index_site.render_profile_page(
            index_profile.load_checks(),
            {"pq_doctor_version": "0.65.4"},
            "https://postquantumindex.org/",
            [],
        )
        self.assertIn('<a class="nav-item" href="/profile/" aria-current="page">Profile</a>', profile)
        client = build_index_site.render_test_your_client_page([], "https://postquantumindex.org/")
        self.assertIn(
            '<a class="button lab-url-link" href="https://lab.postquantumindex.org/" target="_blank" rel="noopener">https://lab.postquantumindex.org/ <span aria-hidden="true">↗</span></a>',
            client,
        )
        methodology = build_index_site.render_methodology([], "https://postquantumindex.org/")
        import re as _re
        from urllib.parse import urlparse as _urlparse
        for tag in _re.findall(r"<a\b[^>]*>", methodology):
            href = _re.search(r'href="([^"]+)"', tag)
            if not href:
                continue
            url = href.group(1)
            parsed = _urlparse(url)
            if parsed.scheme in ("http", "https") and parsed.hostname not in (None, "postquantumindex.org"):
                self.assertIn('target="_blank"', tag, tag)
                self.assertIn('rel="noopener"', tag, tag)
        self.assertIn('target="_blank"', methodology[methodology.index('href="https://github.com'):methodology.index('href="https://github.com') + 250])
        css = (ROOT / "index" / "site" / "styles.css").read_text(encoding="utf-8")
        self.assertIn(".lab-url-link { margin: 0.1rem 0.15rem;", css)

    def test_selfcheck_evidence_is_latest_first_with_date_and_version(self):
        import build_index_site

        report = next(r for r in build_index_site.load_reports() if r["slug"] == "pqc-tls-lab-selfcheck")
        body = report["body"]
        current = body.index("### Current run")
        run2 = body.index("### Run 2")
        run1 = body.index("### Run 1")
        self.assertLess(current, run2)
        self.assertLess(run2, run1)
        self.assertIn("### Current run — 2026-12-29 · pq-doctor 0.64.0", body)
        self.assertIn("### Run 2 — 2026-12-28 · pq-doctor 0.62.1+local.2026-12-28 (131 correct, 13 abstained)", body)
        self.assertIn("### Run 1 — 2026-12-28 · pq-doctor 0.62.1 (88 correct, 56 abstained)", body)

    def test_data_page_history_is_latest_first(self):
        import re
        import build_index_site

        latest = lib.load_results()
        page = build_index_site.render_data([], "https://postquantumindex.org/", lib.load_config(), latest)
        files = re.findall(r'href="/data/history/(\d{4}-\d{2}-\d{2}\.json)"', page)
        self.assertGreater(len(files), 1)
        self.assertEqual(files, sorted(files, reverse=True))

    def test_built_site_bibtex_keys_are_unique_except_dataset(self):
        import html as html_lib
        import re
        from collections import Counter

        site_dir = build_index_site.SITE
        self.assertTrue(site_dir.exists(), "run scripts/build_index_site.py before tests")
        keys: list[str] = []
        for path in site_dir.rglob("*.html"):
            page_text = path.read_text(encoding="utf-8")
            for raw in re.findall(r'<code id="[^"]*-bibtex"[^>]*>(.*?)</code>', page_text, re.S):
                bib = html_lib.unescape(re.sub(r"<[^>]+>", "", raw))
                keys.extend(re.findall(r"@\w+\{([^,]+),", bib))
        counts = Counter(keys)
        self.assertGreater(len(counts), 100)
        duplicates = {key: count for key, count in counts.items() if count > 1 and key != "pqindex_dataset"}
        self.assertEqual(duplicates, {})
        self.assertGreater(counts["pqindex_dataset"], 1)

    def test_dataset_and_software_dois_are_separated(self):
        import datetime as dt
        import html as html_lib
        import re

        config = yaml.safe_load((ROOT / "index" / "config.yaml").read_text(encoding="utf-8"))
        self.assertEqual(config["software_doi"], "10.5281/zenodo.25815052")
        self.assertEqual(config["dataset_doi"], "10.5281/zenodo.25835401")
        self.assertEqual(config["dataset_version_doi"], "10.5281/zenodo.25835402")
        p = product([case()])
        results = {
            "demo/1.0/server/default/docker": {
                "key": "demo/1.0/server/default/docker",
                "id": "demo",
                "version": "1.0",
                "role": "server",
                "config": "default",
                "verdict": "ready",
                "tested_at": "2026-12-29T19:33:00Z",
            }
        }
        latest = {
            "schema_version": "1",
            "generated_at": "2026-12-30T13:36:47Z",
            "pq_doctor_version": "0.65.4",
            "results": list(results.values()),
        }
        base = "https://postquantumindex.org/"
        now = dt.datetime(2026, 12, 31, tzinfo=dt.timezone.utc)
        report = next(r for r in build_index_site.load_reports() if r["slug"] == "pqc-tls-lab-selfcheck")
        pages = [
            build_index_site.render_overview([p], latest, results, config, now, base),
            build_index_site.render_data([p], base, config, latest),
            build_index_site.render_product_page(p, [p], results, config, now, base),
            build_index_site.render_version(p, "1.0", [p], results, [], config, now, base),
            build_index_site.render_report([], report, {}, base, config),
        ]
        for page in pages:
            match = re.search(r'<section class="cite-this".*?</section>', page, re.S)
            self.assertIsNotNone(match)
            block = match.group(0)
            self.assertIn("Measured with pq-doctor: <a href=\"https://doi.org/10.5281/zenodo.25815052\" target=\"_blank\" rel=\"noopener\">", block)
            self.assertIn(
                "Dataset DOI: <a href=\"https://doi.org/10.5281/zenodo.25835401\" target=\"_blank\" rel=\"noopener\">https://doi.org/10.5281/zenodo.25835401</a> (concept DOI, all versions)",
                block,
            )
            self.assertIn(
                "Dataset version DOI (1.1.7): <a href=\"https://doi.org/10.5281/zenodo.25835402\" target=\"_blank\" rel=\"noopener\">https://doi.org/10.5281/zenodo.25835402</a>",
                block,
            )
            bib = re.search(r'<code id="[^"]*-bibtex"[^>]*>(.*?)</code>', block, re.S)
            self.assertIsNotNone(bib)
            bib_text = html_lib.unescape(re.sub(r"<[^>]+>", "", bib.group(1)))
            self.assertIn("25835401", bib_text)
            self.assertIn("25835402", bib_text)
            self.assertNotIn("25815052", bib_text)
            self.assertNotIn("doi = {10.5281/zenodo.25815052}", bib_text)
        self.assertEqual(pages[4].count('name="citation_doi"'), 0)
        how = (ROOT / "docs" / "how-to-cite.md").read_text(encoding="utf-8")
        software_bib = how.split("```bibtex", 1)[1].split("```", 1)[0]
        self.assertIn("doi = {10.5281/zenodo.25815052}", software_bib)
        dataset_section = how.split("## Cite the Post-Quantum Index dataset", 1)[1].split("## Cite one measured row", 1)[0]
        self.assertIn("https://doi.org/10.5281/zenodo.25835401", dataset_section)
        self.assertIn("https://doi.org/10.5281/zenodo.25835402", dataset_section)
        self.assertIn("doi = {10.5281/zenodo.25835401}", dataset_section)
        self.assertNotIn("25815052", dataset_section)

        site_dir = build_index_site.SITE
        if site_dir.exists():
            checked_reports = 0
            for path in site_dir.rglob("*.html"):
                page_text = path.read_text(encoding="utf-8")
                self.assertNotIn('name="citation_doi"', page_text, path)
                for raw in re.findall(r'<code id="[^"]*-bibtex"[^>]*>(.*?)</code>', page_text, re.S):
                    bib_text = html_lib.unescape(re.sub(r"<[^>]+>", "", raw))
                    self.assertNotIn("25815052", bib_text, path)
                if "/reports/" in path.as_posix():
                    checked_reports += 1
            self.assertGreater(checked_reports, 0)

    def test_citation_docs_packages_and_llms_link(self):
        index_cff = (ROOT / "index" / "CITATION.cff").read_text(encoding="utf-8")
        npm = json.loads((ROOT / "packages/npm/package.json").read_text(encoding="utf-8"))
        self.assertIn("CITATION.cff", npm["files"])
        self.assertEqual(npm["citation"], "https://postquantumindex.org/data/CITATION.cff")
        # Published 1.1.7 package files are frozen; the live dataset CFF is served from the site.
        self.assertIn("doi: 10.5281/zenodo.25835401", index_cff)
        npm_cff = (ROOT / "packages/npm/CITATION.cff").read_text(encoding="utf-8")
        self.assertEqual((ROOT / "packages/pypi/CITATION.cff").read_text(encoding="utf-8"), npm_cff)
        self.assertEqual((ROOT / "packages/pypi/pq_index_data/CITATION.cff").read_text(encoding="utf-8"), npm_cff)
        pyproject = (ROOT / "packages/pypi/pyproject.toml").read_text(encoding="utf-8")
        self.assertIn('Citation = "https://postquantumindex.org/data/CITATION.cff"', pyproject)
        self.assertIn('"CITATION.cff"', pyproject)
        readme = (ROOT / "README.md").read_text(encoding="utf-8")
        self.assertIn("## Citing", readme)
        self.assertIn("index/CITATION.cff", readme)
        self.assertIn(
            '<a href="https://github.com/marketplace/actions/pq-doctor"><img alt="GitHub Marketplace" src="https://img.shields.io/badge/GitHub%20Marketplace-pq--doctor-blue?logo=github"></a>\n'
            '  <a href="https://doi.org/10.5281/zenodo.25815052"><img alt="DOI" src="https://zenodo.org/badge/github/1484860669.svg"></a>',
            readme,
        )
        self.assertNotIn("\n[![DOI]", readme)
        self.assertIn("https://doi.org/10.5281/zenodo.25815052", readme)
        how = (ROOT / "docs" / "how-to-cite.md").read_text(encoding="utf-8")
        self.assertIn("Cite one measured row", how)
        self.assertIn("nginx 1.31, server, default", how)
        self.assertIn("Snapshot 2026-12-30, sha256 c903378a1db6", how)
        self.assertIn("https://doi.org/10.5281/zenodo.25815052", how)
        self.assertIn("doi = {10.5281/zenodo.25815052}", how)
        self.assertIn("https://doi.org/10.5281/zenodo.25835401", how)
        self.assertIn("https://doi.org/10.5281/zenodo.25835402", how)
        self.assertIn("doi = {10.5281/zenodo.25835401}", how)
        self.assertNotIn("10.5281/zenodo.25815053", how)
        changelog = (ROOT / "CHANGELOG.md").read_text(encoding="utf-8")
        current_release = changelog.split("## 0.65.4 - 2026-12-31", 1)[1].split("## 0.65.3", 1)[0]
        self.assertIn("10.5281/zenodo.25815053", current_release)
        self.assertNotIn("10.5281/zenodo.25815052", current_release)
        mkdocs = (ROOT / "mkdocs.yml").read_text(encoding="utf-8")
        self.assertIn("How to cite: how-to-cite.md", mkdocs)
        llms = (ROOT / "llms.txt").read_text(encoding="utf-8")
        self.assertIn("- Cite software:", llms)
        self.assertIn("- Cite dataset:", llms)
        self.assertIn("https://doi.org/10.5281/zenodo.25815052", llms)
        self.assertIn("https://doi.org/10.5281/zenodo.25835401", llms)
        dataset_line = next(line for line in llms.splitlines() if line.startswith("- Cite dataset:"))
        self.assertIn("10.5281/zenodo.25835401", dataset_line)
        self.assertIn("10.5281/zenodo.25835402", dataset_line)
        self.assertNotIn("25815052", dataset_line)
        p = product([case()])
        generated_llms = build_index_site.render_llms_txt(
            [p],
            {"demo/1.0/server/default/docker": {"verdict": "ready"}},
            [],
            {"generated_at": "2026-12-30T13:36:47Z", "pq_doctor_version": "0.65.4"},
            "https://postquantumindex.org/",
            {
                "software_doi": "10.5281/zenodo.25815052",
                "dataset_doi": "10.5281/zenodo.25835401",
                "dataset_version_doi": "10.5281/zenodo.25835402",
                "dataset_version": "1.1.7",
            },
        )
        self.assertIn("[Citation]", generated_llms)
        self.assertIn("data/CITATION.cff", generated_llms)
        self.assertIn("https://doi.org/10.5281/zenodo.25815052", generated_llms)
        self.assertIn("dataset concept DOI https://doi.org/10.5281/zenodo.25835401", generated_llms)
        self.assertIn("https://doi.org/10.5281/zenodo.25835402", generated_llms)


def argparse_namespace(**kwargs):
    class Namespace:
        pass

    ns = Namespace()
    for key, value in kwargs.items():
        setattr(ns, key, value)
    return ns


if __name__ == "__main__":
    unittest.main()
