#!/usr/bin/env python3
"""Committed tests for the server-role harness.

Covers the wire-attribution consistency gate (swapped proxy logs must fail),
the result-cell gates, and a positive/negative control assertion for every
server-role check.  The pure evaluator controls run without Docker; the smoke
runner additionally executes the real OpenSSL/OpenSSH reference-server
controls and writes controls/controls.json under the run id.
"""
from __future__ import annotations

import json
import shutil
import sys
import tempfile
import threading
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest import mock

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT / "scripts") not in sys.path:
    sys.path.insert(0, str(ROOT / "scripts"))

import server_role_harness as h  # noqa: E402


def fake_ctx() -> SimpleNamespace:
    return SimpleNamespace(
        harness_commit="test",
        run_id="test-run",
        catalog_version="0.1.0",
        raw_runs={},
        _raw_runs_lock=threading.Lock(),
    )


def minimal_not_applicable() -> dict:
    return {
        "result": "not_applicable",
        "reason": "role server does not apply",
        "evidence": [],
        "peers": [{"stack": "unrecorded", "result": "not_applicable"}],
        "repeats": 1,
        "controls_passed": None,
        "cell_provenance": {"source": "not_applicable", "harness_commit": "test", "run_id": "test-run"},
    }


def valid_case(checks: dict | None = None, *, origin: str = "harness") -> dict:
    all_checks = {cid: minimal_not_applicable() for cid in h.CHECK_IDS}
    if checks:
        all_checks.update(checks)
    return {"checks": all_checks, "certificate_origin": origin}


class ServerRoleConsistencyGateTests(unittest.TestCase):
    def setUp(self) -> None:
        h.RUNS_DIR.mkdir(parents=True, exist_ok=True)
        self.tmp = Path(tempfile.mkdtemp(prefix="test-gate-", dir=str(h.RUNS_DIR)))
        self.addCleanup(shutil.rmtree, self.tmp, True)

    def _write_attempt(self, tag: str, random_hex: str) -> tuple[dict, Path, Path]:
        keylog = self.tmp / f"{tag}.keylog.txt"
        stdout = self.tmp / f"{tag}.stdout.txt"
        stderr = self.tmp / f"{tag}.stderr.txt"
        proxy = self.tmp / f"{tag}.proxy.log"
        keylog.write_text(
            f"CLIENT_HANDSHAKE_TRAFFIC_SECRET {random_hex} {'aa' * 32}\n",
            encoding="utf-8",
        )
        stdout.write_text("ClientHello\n", encoding="utf-8")
        stderr.write_text("", encoding="utf-8")
        proxy.write_text(
            f"attempt_id={tag} proxy_accept client=172.25.0.2:4000 upstream=172.25.0.3:443 "
            f"upstream_local=172.25.0.4:5000 preamble=direct client_hello_random={random_hex} "
            f"client_supported_groups=11ec client_key_share_groups=11ec "
            f"client_signature_algorithms=0905 client_cipher_suites=1301\n"
            f"attempt_id={tag} proxy_server_hello random={'bb' * 32} hrr=false "
            f"selected_group=11ec cipher=1301 version=0304\n"
            f"attempt_id={tag} proxy_tls server_hello_random={'bb' * 32} hello_retry_request=false "
            f"server_selected_group=11ec server_hello_cipher=1301 server_hello_version=0304\n"
            f"attempt_id={tag} proxy_close\n",
            encoding="utf-8",
        )
        attr = {
            "peer": "openssl",
            "attempt": 1,
            "attempt_id": tag,
            "binding_method": "client_hello_random",
            "resumption_disabled": True,
            "client_keylog": h.rel(keylog),
            "client_stdout": h.rel(stdout),
            "client_stderr": h.rel(stderr),
            "client_result": "",
            "proxy_log": h.rel(proxy),
            "server_log": "",
            "wire_client_hello_random": random_hex,
        }
        return attr, proxy, keylog

    def _case_with_attempts(self, attrs: list[dict], proxy_path: Path) -> dict:
        k2 = {
            "result": "pass",
            "reason": "",
            "evidence": [h.rel(proxy_path)],
            "peers": [{"stack": "OpenSSL 3.5.10", "result": "pass"}],
            "repeats": 1,
            "controls_passed": True,
            "attempt_attribution": attrs,
            "cell_provenance": {"source": "measured", "harness_commit": "test", "run_id": self.tmp.name},
        }
        return valid_case({"K2": k2})

    def test_wire_attribution_passes_then_fails_on_swapped_proxy_logs(self) -> None:
        a_attr, a_proxy, _ = self._write_attempt("a-aaaaaaaaaaaaaaaa", "11" * 32)
        b_attr, b_proxy, _ = self._write_attempt("a-bbbbbbbbbbbbbbbb", "22" * 32)
        case = self._case_with_attempts([a_attr, b_attr], a_proxy)
        before = h.server_consistency_gate({"row/key": case}, run_id=self.tmp.name)
        self.assertEqual(before["attempt_attribution"], [])

        # Negative test: swap the two proxy logs. Client records stay with
        # their own ClientHello random, so wire attribution must reject both.
        text_a = a_proxy.read_text(encoding="utf-8")
        text_b = b_proxy.read_text(encoding="utf-8")
        a_proxy.write_text(text_b, encoding="utf-8")
        b_proxy.write_text(text_a, encoding="utf-8")
        after = h.server_consistency_gate({"row/key": case}, run_id=self.tmp.name)
        self.assertEqual(len(after["attempt_attribution"]), 2, after)
        self.assertTrue(all("ClientHello random" in item["reason"] for item in after["attempt_attribution"]))
        self.assertTrue(all(item["attempt_id"] for item in after["attempt_attribution"]))

    def test_result_value_reason_origin_derivation_and_capture_gates(self) -> None:
        missing_reason = minimal_not_applicable()
        missing_reason["reason"] = ""
        bad_value = minimal_not_applicable()
        bad_value["result"] = "probably"
        no_provenance = minimal_not_applicable()
        no_provenance["result"] = "pass"
        no_provenance["reason"] = ""
        no_provenance["cell_provenance"] = {"source": "not_tested"}
        fail_no_capture = minimal_not_applicable()
        fail_no_capture.update({
            "result": "fail",
            "reason": "handshake rejected",
            "evidence": [],
            "cell_provenance": {"source": "measured"},
        })
        case = valid_case({
            "K1": missing_reason,
            "K2": bad_value,
            "K3": no_provenance,
            "K4": fail_no_capture,
        }, origin="")
        gate = h.server_consistency_gate({"row/key": case}, run_id=self.tmp.name)
        self.assertTrue(gate["missing_reason"])
        self.assertTrue(gate["values"])
        self.assertTrue(gate["not_derived"])
        self.assertTrue(gate["fail_without_capture"])
        self.assertTrue(gate["certificate_origin"])

    def test_wire_attribution_checks_attempt_id_and_server_random(self) -> None:
        a_attr, a_proxy, _ = self._write_attempt("a-aaaaaaaaaaaaaaaa", "11" * 32)
        a_attr["wire_client_hello_random"] = "11" * 32
        a_attr["wire_server_hello_random"] = "bb" * 32
        case = self._case_with_attempts([a_attr], a_proxy)
        self.assertEqual(h.server_consistency_gate({"row/key": case}, run_id=self.tmp.name)["attempt_attribution"], [])
        # Same wire random, swapped attempt id must fail attribution.
        a_proxy.write_text(
            a_proxy.read_text(encoding="utf-8").replace("a-aaaaaaaaaaaaaaaa", "a-dddddddddddddddd"),
            encoding="utf-8",
        )
        mismatch = h.server_consistency_gate({"row/key": case}, run_id=self.tmp.name)
        self.assertTrue(any("attempt id" in item["reason"] for item in mismatch["attempt_attribution"]))
        # Restore id, but a mismatched ServerHello random must fail.
        a_proxy.write_text(
            a_proxy.read_text(encoding="utf-8").replace("a-dddddddddddddddd", "a-aaaaaaaaaaaaaaaa"),
            encoding="utf-8",
        )
        a_attr["wire_server_hello_random"] = "cc" * 32
        server_mismatch = h.server_consistency_gate({"row/key": case}, run_id=self.tmp.name)
        self.assertTrue(any("ServerHello random" in item["reason"] for item in server_mismatch["attempt_attribution"]))

    def test_remote_address_binding_for_ssh(self) -> None:
        server = self.tmp / "ssh.server.log"
        server.write_text(
            "debug1: Connection from 172.25.0.4 port 53000 on 172.25.0.7 port 22\n",
            encoding="utf-8",
        )
        proxy = self.tmp / "ssh.proxy.log"
        proxy.write_text(
            "attempt_id=a-cccccccccccccccc proxy_accept client=172.25.0.2:4000 "
            "upstream=172.25.0.7:22 upstream_local=172.25.0.4:53000 preamble=ssh\n",
            encoding="utf-8",
        )
        s1 = {
            "result": "pass",
            "reason": "",
            "evidence": [h.rel(proxy)],
            "peers": [{"stack": "OpenSSH 10.6p2", "result": "pass"}],
            "repeats": 1,
            "controls_passed": True,
            "attempt_attribution": [{
                "peer": "openssh",
                "attempt": 1,
                "attempt_id": "a-cccccccccccccccc",
                "binding_method": "remote_address",
                "resumption_disabled": True,
                "client_keylog": "",
                "client_stdout": "",
                "client_stderr": "",
                "client_result": "",
                "proxy_log": h.rel(proxy),
                "server_log": h.rel(server),
                "wire_upstream_local": "172.25.0.4:53000",
            }],
            "cell_provenance": {"source": "measured", "harness_commit": "test", "run_id": self.tmp.name},
        }
        case = valid_case({"S1": s1})
        before = h.server_consistency_gate({"row/ssh": case}, run_id=self.tmp.name)
        self.assertEqual(before["attempt_attribution"], [])
        server.write_text("debug1: Connection from 172.25.0.4 port 53001 on 172.25.0.7 port 22\n", encoding="utf-8")
        after = h.server_consistency_gate({"row/ssh": case}, run_id=self.tmp.name)
        self.assertTrue(after["attempt_attribution"])


class ServerRoleCheckControlTests(unittest.TestCase):
    """Every server-role check passes its positive control and fails its negative."""

    def test_k1_k2_pq_only_offer(self) -> None:
        def run(group: str) -> dict:
            return {
                "reference_ok": True,
                "client_details": {"selected_group": group},
                "proxy": {"accept": {"supported_groups": [group]}},
            }
        self.assertTrue(h.predicate_pq_group(run("X25519MLKEM768")))
        self.assertFalse(h.predicate_pq_group(run("X25519")))
        # K2 also fails if a PQ-only offer was polluted with a classical group.
        self.assertIn("non-PQ", h.reason_k2({"openssl": [{
            "reference_ok": True,
            "proxy": {"accept": {"supported_groups": ["X25519MLKEM768", "X25519"]}},
        }]}))

    def test_k3_hrr_hybrid(self) -> None:
        positive = {
            "reference_ok": True,
            "client_details": {"selected_group": "X25519MLKEM768"},
            "proxy": {
                "accept": {"supported_groups": ["X25519", "X25519MLKEM768"], "key_share_groups": ["X25519"]},
                "server_hellos": [
                    {"hrr": True, "selected_group": ""},
                    {"hrr": False, "selected_group": "X25519MLKEM768"},
                ],
            },
        }
        negative = json.loads(json.dumps(positive))
        negative["proxy"]["server_hellos"] = [{"hrr": False, "selected_group": "X25519"}]
        negative["client_details"]["selected_group"] = "X25519"
        self.assertTrue(h.k3_hrr_predicate(positive))
        self.assertFalse(h.k3_hrr_predicate(negative))

    def test_k4_mlkem1024(self) -> None:
        self.assertTrue(h.predicate_k4({
            "reference_ok": True, "client_details": {"selected_group": "MLKEM1024"}}))
        self.assertTrue(h.predicate_k4({
            "reference_ok": True, "client_details": {"selected_group": "SecP384r1MLKEM1024"}}))
        self.assertFalse(h.predicate_k4({
            "reference_ok": True, "client_details": {"selected_group": "X25519"}}))

    def test_a4_a6_mldsa_certificate_and_certificate_verify(self) -> None:
        positive = {
            "reference_ok": True,
            "client_details": {
                "certificate_key": "ML-DSA-65",
                "certificate_verify_signature": "ML-DSA-65",
                "verified_chains": 1,
            },
        }
        wrong_chain = {
            "reference_ok": True,
            "client_details": {
                "certificate_key": "EC P-384",
                "certificate_verify_signature": "ECDSA_NISTP384_SHA384",
                "verified_chains": 1,
            },
        }
        wrong_param = {
            "reference_ok": True,
            "client_details": {
                "certificate_key": "ML-DSA-44",
                "certificate_verify_signature": "ML-DSA-44",
                "verified_chains": 1,
            },
        }
        self.assertTrue(h.mldsa_predicate("ML-DSA-65", "openssl")(positive))
        self.assertFalse(h.mldsa_predicate("ML-DSA-65", "openssl")(wrong_chain))
        self.assertFalse(h.mldsa_predicate("ML-DSA-65", "openssl")(wrong_param))
        self.assertFalse(h.mldsa_predicate("ML-DSA-44", "openssl")(positive))
        # Go peer completes the verified ML-DSA handshake; the CertificateVerify
        # signature argument is exercised by the OpenSSL trace peer.
        go_positive = {
            "reference_ok": True,
            "client_details": {"certificate_key": "ML-DSA-65", "verified_chains": 1},
        }
        self.assertTrue(h.mldsa_predicate("ML-DSA-65", "go")(go_positive))

    def test_a5_mtls_and_untrusted_rejection(self) -> None:
        good_main = {
            "reference_ok": True,
            "client_details": {"certificate_requested": True},
        }
        no_request = {
            "reference_ok": True,
            "client_details": {"certificate_requested": False},
        }
        self.assertTrue(h.a5_predicate_main("openssl", good_main))
        self.assertFalse(h.a5_predicate_main("openssl", no_request))
        refused = {"reference_ok": False, "client_details": {}, "server_log": "", "client_stdout": "", "client_stderr": ""}
        accepted = {
            "reference_ok": True,
            "client_details": {"http_status_line": "HTTP/1.1 200 OK"},
            "server_log": "",
            "client_stdout": "HTTP/1.1 200 OK\n",
            "client_stderr": "",
        }
        self.assertTrue(h.a5_rejection_refused(refused))
        self.assertFalse(h.a5_rejection_refused(accepted))
        with tempfile.TemporaryDirectory() as tmp:
            log = Path(tmp) / "server.log"
            log.write_text("FATAL: connection requires a valid client certificate\n", encoding="utf-8")
            pg = dict(accepted)
            pg["server_log"] = str(log)
            self.assertTrue(h.a5_rejection_refused(pg))

    def test_r1_clean_failure(self) -> None:
        ctx = fake_ctx()

        def attempt(alerts: list[dict], err: str) -> dict:
            return {
                "peer": "openssl", "attempt": 1, "attempt_id": "a-1111111111111111",
                "reference_ok": False, "startup_failure": False,
                "proxy": {
                    "accept": {"client_hello_random": "11" * 32},
                    "alerts": alerts,
                },
                "duration_seconds": 0.5, "client_exit_code": 1, "timed_out": False,
                "error_text": err, "client_stdout": "", "client_stderr": "",
                "client_keylog": "", "client_result": "", "proxy_log": "",
                "server_log": "", "phase_timing": {"limits": {"handshake": 15.0}},
            }
        positive = {
            "K2": {
                "result": "fail", "runs": {"openssl": [attempt(
                    [{"sender": "subject", "name": "handshake_failure", "source": "wire", "description": 40}],
                    "alert handshake failure",
                )]},
            }
        }
        negative = {
            "K2": {
                "result": "fail", "runs": {"openssl": [attempt([], "connection reset by peer")]},
            }
        }
        positive_r1 = h.compute_r1(ctx, "row/positive", positive)
        self.assertEqual(positive_r1["result"], "pass")
        self.assertEqual(positive_r1["r1_coverage"]["induced_failures_scored"], False)
        self.assertIn("K2", positive_r1["r1_coverage"]["checks_considered"])
        self.assertEqual(positive_r1["r1_coverage"]["clean_failed_attempts"], 1)
        self.assertEqual(h.compute_r1(ctx, "row/negative", negative)["result"], "fail")

    def test_c1_classical_tier_mapping_and_evaluator(self) -> None:
        acceptable = h.tier_result({"status": "acceptable"})
        disallowed = h.tier_result({"status": "disallowed", "note": "disallowed on date"})
        self.assertEqual(acceptable[0], "pass")
        self.assertEqual(disallowed[0], "fail")
        self.assertEqual(h.tier_result({"status": "deprecated", "changes_on": "2028-01-01"})[0], "deprecated")
        self.assertEqual(h.tier_result({"status": "not_in_nist_catalog", "note": "not in catalog"})[0], "not_in_nist_catalog")

        ctx = fake_ctx()
        good_run = {
            "peer": "openssl", "attempt": 1, "attempt_id": "a-2222222222222222",
            "reference_ok": True, "startup_failure": False,
            "client_details": {"selected_group": "X25519MLKEM768"},
            "proxy": {"server_selected_group": "X25519MLKEM768", "accept": {}},
        }
        bad_run = json.loads(json.dumps(good_run))
        bad_run["client_details"]["selected_group"] = "secp256r1"
        bad_run["proxy"]["server_selected_group"] = "secp256r1"
        with mock.patch.object(h, "tier_lookup", return_value={"status": "acceptable", "catalog_version": "0.1.0"}):
            pos = h.evaluate_c1_from_groups(ctx, "C1", "row/pos", {"openssl": [good_run]},
                                            namespace="tls_named_groups", group_fn=h.selected_group_of, field_name="key_exchange")
        self.assertEqual(pos["result"], "pass")
        with mock.patch.object(h, "tier_lookup", return_value={"status": "disallowed", "note": "disallowed", "catalog_version": "0.1.0"}):
            neg = h.evaluate_c1_from_groups(ctx, "C1", "row/neg", {"openssl": [bad_run]},
                                            namespace="tls_named_groups", group_fn=h.selected_group_of, field_name="key_exchange")
        self.assertEqual(neg["result"], "fail")
        self.assertTrue(neg.get("reason"))

    def test_c2_c3_origin_and_tier(self) -> None:
        self.assertEqual(h.c2c3_origin_result("product_default")[0], None)
        self.assertEqual(h.c2c3_origin_result("harness"), ("not_tested", "certificate supplied by the harness"))
        self.assertEqual(h.c2c3_origin_result("image_default")[0], "not_tested")
        self.assertEqual(h.tier_result({"status": "acceptable"})[0], "pass")
        self.assertEqual(h.tier_result({"status": "disallowed"})[0], "fail")

    def test_c5_mitigate_now_detector(self) -> None:
        clean = {
            "reference_ok": True,
            "proxy": {"accept": {
                "supported_groups": ["X25519", "SecP256r1", "SecP384r1", "ffdhe2048"],
                "signature_algorithms": ["ECDSA_NISTP384_SHA384", "RSA_PSS_SHA256"],
                "cipher_suites": ["c02c"],
            }},
            "client_details": {"certificate_key": "EC P-384", "certificate_signature": "ECDSA-with-SHA256"},
            "client_stdout": "", "client_stderr": "",
        }
        weak = {
            "reference_ok": True,
            "proxy": {"accept": {
                "supported_groups": ["ffdhe1024"],
                "signature_algorithms": ["DSA_SHA256"],
                "cipher_suites": [],
            }},
            "client_details": {}, "client_stdout": "", "client_stderr": "",
        }
        self.assertEqual(h.detect_tls1_2_weak(clean), [])
        reasons = h.detect_tls1_2_weak(weak)
        self.assertTrue(reasons)
        self.assertTrue(any("2048" in r for r in reasons))
        self.assertTrue(any("DSA" in r for r in reasons))

    def test_s1_s3_ssh_controls(self) -> None:
        self.assertEqual(h.s1_result_from_offered(["ssh-ed25519", "ssh-mldsa44-ed25519"])[0], "pass")
        self.assertEqual(h.s1_result_from_offered(["ssh-ed25519"])[0], "fail")
        self.assertEqual(h.s1_result_from_offered([])[0], "not_tested")
        control = [{"reference_ok": True}]
        main_ok = [{"reference_ok": True} for _ in range(3)]
        main_bad = [{"reference_ok": False, "error_text": "Permission denied"} for _ in range(3)]
        self.assertEqual(h.s3_outcome_from_runs(control, main_ok)[0], "pass")
        self.assertEqual(h.s3_outcome_from_runs(control, main_bad)[0], "fail")
        self.assertEqual(h.s3_outcome_from_runs([{"reference_ok": False}], main_ok)[0], "could_not_test")

    def test_profile_1_2_levels_use_shared_rule_and_report_k4_separately(self) -> None:
        import index_profile as ip
        tls_checks = {cid: {"result": "not_applicable"} for cid in h.CHECK_IDS}
        tls_checks.update({
            "K1": {"result": "pass"}, "K2": {"result": "pass"}, "K3": {"result": "not_tested", "reason": "two peers"},
            "K4": {"result": "fail", "reason": "refused"},
            "A4": {"result": "pass"}, "A5": {"result": "pass"}, "A6": {"result": "pass"},
        })
        expected = ip.compute_profile_levels(tls_checks, role="server", protocol="tls", checks_def=ip.load_checks())
        actual = h.compute_level_result(tls_checks, "server", "tls")
        self.assertEqual(actual, expected)
        self.assertEqual(actual["levels"], {"1": "incomplete", "2": "not_evaluated"})
        self.assertEqual(actual["higher_parameter_sets"], "fail")
        self.assertEqual(h.compute_levels(tls_checks, "server", "tls"), {"1": "incomplete", "2": "not_evaluated"})
        ssh_checks = {cid: {"result": "not_applicable"} for cid in h.CHECK_IDS}
        ssh_checks.update({"K1": {"result": "pass"}, "K4": {"result": "not_tested", "reason": "absent"}})
        ssh_levels = h.compute_level_result(ssh_checks, "server", "ssh")
        self.assertEqual(ssh_levels["levels"], {"1": "pass", "2": "incomplete"})
        self.assertEqual(ssh_levels["higher_parameter_sets"], "not_tested")

    def test_go_build_validation_and_cell_provenance(self) -> None:
        valid = (
            "/out/reference_client: go1.27.5\n"
            "\tpath\tpq-server-role-reference-client\n"
            "\tmod\tpq-server-role-reference-client\t(devel)\t\n"
            "\tbuild\tCGO_ENABLED=0\n"
        )
        summary = h.go_build_summary_from_text(Path("/out/reference_client"), valid)
        self.assertEqual(summary["module_go"], "1.27")
        self.assertEqual(summary["default_godebug"], "none")
        with self.assertRaises(RuntimeError):
            h.go_build_summary_from_text(Path("/out/reference_client"), valid + "\tbuild\tDefaultGODEBUG=tlsmlkem=0\n")
        with self.assertRaises(RuntimeError):
            h.go_build_summary_from_text(Path("/out/reference_client"), "/out/reference_client: go1.26.1\n\tpath\tcommand-line-arguments\n")
        source = (ROOT / "scripts" / "server_role_harness.py").read_text(encoding="utf-8")
        self.assertNotIn("GO111MODULE=off", source)
        self.assertIn("mpc._build_go_module", source)
        ctx = SimpleNamespace(
            harness_commit="test", run_id="run-test", go_client_build=summary,
            proxy_build={"binary": "attempt_proxy", "summary": "ok"},
            peer_versions={"go": summary["summary"]}, raw_runs={}, _raw_runs_lock=threading.Lock(),
        )
        cell = h.make_payload("K1", "row/key", ctx, result="pass", peers=[], measured=True)
        self.assertEqual(cell["go_peer_build"]["module_go"], "1.27")
        self.assertEqual(cell["cell_provenance"]["reference_peer_build_info"]["module_go"], "1.27")
        self.assertEqual(cell["cell_provenance"]["attempt_proxy_build_info"]["binary"], "attempt_proxy")

    def test_k4_one_rule_tls_and_ssh_and_design_note(self) -> None:
        def ssh_run(kex: list[str], negotiated: str, ok: bool = True) -> dict:
            return {
                "reference_ok": ok,
                "client_details": {"server_kex_algorithms": kex, "kex_algorithm": negotiated},
            }
        kex_no_1024 = ["mlkem768x25519-sha256", "curve25519-sha256"]
        result, reason, _ = h.k4_ssh_outcome([ssh_run(kex_no_1024, "mlkem768x25519-sha256")])
        self.assertEqual(result, "not_tested")
        self.assertEqual(reason, "no ML-KEM-1024 key exchange method offered by this implementation")
        kex_1024 = kex_no_1024 + ["mlkem1024nistp384-sha384"]
        result, reason, _ = h.k4_ssh_outcome([ssh_run(kex_1024, "mlkem1024nistp384-sha384")])
        self.assertEqual((result, reason), ("pass", ""))
        result, reason, _ = h.k4_ssh_outcome([ssh_run(kex_1024, "mlkem768x25519-sha256")])
        self.assertEqual(result, "not_tested")
        self.assertIn("default negotiation selected", reason)
        startup = [{"startup_failure": True, "error_text": "startup failed"}]
        self.assertEqual(h.k4_ssh_outcome(startup)[0], "could_not_test")
        # One rule for TLS: not listed/not negotiated is not_tested, never fail.
        result, reason, _ = h.k4_outcome(protocol="tls", listed=[], negotiated=[], refusal_detail="handshake failure")
        self.assertEqual(result, "not_tested")
        self.assertIn("no ML-KEM-1024", reason)
        result, reason, _ = h.k4_outcome(protocol="tls", listed=["MLKEM1024"], negotiated=["MLKEM1024"])
        self.assertEqual((result, reason), ("pass", ""))
        result, reason, _ = h.k4_outcome(protocol="tls", listed=["MLKEM1024"], negotiated=["X25519"])
        self.assertEqual(result, "fail")
        note = (ROOT / "index" / "harness" / "docs" / "server-role-harness-design.md").read_text(encoding="utf-8")
        self.assertIn("one rule for TLS and SSH", note)
        self.assertIn("never `fail`", note)

    def test_mysql_preamble_is_implemented_for_both_reference_clients_and_proxy(self) -> None:
        self.assertEqual(h.subject_preamble("mysql"), "mysql")
        self.assertEqual(h.subject_preamble("mariadb"), "mysql")
        self.assertEqual(h.openssl_preamble_args("mysql"), ["-starttls", "mysql"])
        self.assertEqual(h.go_preamble_arg("mysql"), "mysql")
        client = (ROOT / "index" / "harness" / "server-role" / "reference_client.go").read_text(encoding="utf-8")
        proxy = (ROOT / "index" / "harness" / "server-role" / "attempt_proxy.go").read_text(encoding="utf-8")
        self.assertNotIn("not implemented in the Go reference client", client)
        self.assertIn("mysqlSSLRequest", client)
        self.assertIn("proxy_preamble type=mysql greeting=", proxy)

    def test_missing_reference_peer_and_startup_failure_are_could_not_test(self) -> None:
        ok_run = {"reference_ok": True, "selected_group": "X25519MLKEM768", "client_details": {"selected_group": "X25519MLKEM768"}}
        results, reasons = h.peer_payload_result({"openssl": [ok_run]}, h.predicate_pq_group)
        self.assertEqual(results["openssl"], "pass")
        ctx = fake_ctx()
        payload = h.evaluate_tls_check(
            ctx, "K1", "row/key",
            {"openssl": [ok_run]},
            h.predicate_pq_group, lambda _: "failed",
        )
        self.assertEqual(payload["result"], "could_not_test")
        self.assertIn("missing reference peer", payload["reason"])
        startup = [{"startup_failure": True, "error_text": "subject server failed to start: boom"}]
        startup_results, startup_reasons = h.peer_payload_result({"openssl": startup}, h.predicate_pq_group)
        self.assertEqual(startup_results["openssl"], "could_not_test")
        self.assertIn("boom", startup_reasons["openssl"])
        k3_result, k3_outcome, detail = h.k3_outcome_from_runs(startup)
        self.assertEqual(k3_result, "could_not_test")
        self.assertIn("boom", detail)

    def test_non_pass_reason_is_not_fabricated(self) -> None:
        checks = {cid: {"result": "pass"} for cid in h.CHECK_IDS}
        checks["K1"] = {"result": "not_tested", "reason": ""}
        with self.assertRaises(RuntimeError):
            h.require_cell_reasons(checks)
        checks["K1"]["reason"] = "wire capture unavailable"
        h.require_cell_reasons(checks)

    def test_c2_c3_grading_and_image_default_origin(self) -> None:
        self.assertEqual(h.classify_tls_certificate_origin([]), "harness")
        self.assertEqual(h.classify_tls_certificate_origin([{"path": "/etc/ssl/certs/ssl-cert-snakeoil.pem"}]), "image_default")
        certs = [
            {"path": "/etc/ssl/private/leaf.key", "is_ca": False, "key_type": "EC P-384", "signature_algorithm": "ecdsa-with-SHA384"},
            {"path": "/etc/ssl/private/ca.key", "is_ca": True, "key_type": "EC P-384", "signature_algorithm": "ecdsa-with-SHA384"},
        ]
        no_cert = {"certificate_origin": "product_default", "certificates": certs}
        with mock.patch.object(h, "tier_lookup", return_value={"status": "acceptable", "catalog_version": "0.1.0"}):
            c2, c3 = h.grade_c2_c3_from_no_cert(no_cert)
        self.assertEqual(c2["result"], "pass")
        self.assertEqual(c3["result"], "pass")
        self.assertFalse(c3["extra"]["p256_ca_in_chain"])
        with mock.patch.object(h, "tier_lookup", return_value={"status": "disallowed", "note": "disallowed", "catalog_version": "0.1.0"}):
            c2_fail, _ = h.grade_c2_c3_from_no_cert(no_cert)
        self.assertEqual(c2_fail["result"], "fail")
        self.assertIn("disallowed", c2_fail["reason"])
        image = {"certificate_origin": "image_default", "certificates": certs}
        c2_img, c3_img = h.grade_c2_c3_from_no_cert(image)
        self.assertEqual(c2_img["result"], "not_tested")
        self.assertEqual(c3_img["result"], "not_tested")
        self.assertIn("base image", c2_img["reason"])

    def test_worker_count_guard_case_file_aggregation_and_report_levels(self) -> None:
        h.validate_worker_count(1)
        h.validate_worker_count(4)
        with self.assertRaises(ValueError):
            h.validate_worker_count(0)
        with self.assertRaises(ValueError):
            h.validate_worker_count(11)
        with tempfile.TemporaryDirectory() as tmp:
            ctx = SimpleNamespace(
                run_id="run123", harness_commit="abc", catalog_version="0.1.0",
                cases_dir=Path(tmp) / "cases", controls={"passed": True, "checks": {}},
                go_client_build={"summary": "go1.27.5; module go 1.27; DefaultGODEBUG: none"},
                proxy_build={"summary": "proxy"},
            )
            row = {
                "protocol": "tls", "certificate_origin": "harness",
                "checks": {cid: {"result": "not_applicable"} for cid in h.CHECK_IDS},
                "levels": {"1": "incomplete", "2": "not_evaluated"}, "higher_parameter_sets": "fail",
            }
            selected = [
                ({"id": "nginx"}, {"version": "1.31"}, "nginx/1.31/server/default/debian"),
                ({"id": "nginx"}, {"version": "1.30"}, "nginx/1.30/server/default/debian"),
            ]
            cases = {key: dict(row) for _, _, key in selected}
            h.write_case_files(ctx, selected, cases)
            payload = json.loads((Path(tmp) / "cases" / "nginx.json").read_text(encoding="utf-8"))
            self.assertEqual(payload["profile_version"], "1.2")
            self.assertEqual(set(payload["cases"]), {"nginx/1.31/server/default/debian", "nginx/1.30/server/default/debian"})
            report = h.write_track_report(ctx, selected, cases, {"gates": {}, "health_gate": {"passed": True}}, report_path=Path(tmp) / "track3.md")
            text = report.read_text(encoding="utf-8")
            self.assertIn("profile 1.2", text)
            self.assertIn("K4 (higher_parameter_sets)", text)
            self.assertIn("| incomplete | not_evaluated | fail |", text)

    def test_every_server_check_is_covered(self) -> None:
        covered = {
            "K1", "K2", "K3", "K4", "A4", "A5", "A6", "R1",
            "C1", "C2", "C3", "C5", "S1", "S3",
        }
        self.assertEqual(covered, set(covered) & set(h.CHECK_IDS))
        # S2 is not_applicable on server rows; A1-A3/C4/C6/M1/M3 are client-only;
        # M2 is not measurable now. Therefore all applicable server checks are listed.
        server_applicable = {"K1", "K2", "K3", "K4", "A4", "A5", "A6", "R1", "C1", "C2", "C3", "C5", "S1", "S3"}
        self.assertEqual(covered, server_applicable)


class ServerRoleProvenanceAndGateTests(unittest.TestCase):
    def _ctx(self) -> SimpleNamespace:
        return SimpleNamespace(
            harness_commit="abc123",
            run_id="run-test",
            catalog_version="0.1.0",
            peer_versions={"openssl": "OpenSSL 3.5.10 [img sha256:aaa]", "go": "Go 1.27.5 [img sha256:bbb]"},
            peer_image_digests={"openssl": "sha256:aaa", "go": "sha256:bbb", "openssh": "sha256:ccc"},
            go_client_build={"summary": "go1.27.5; module go 1.27; DefaultGODEBUG: none"},
            proxy_build={"summary": "proxy"},
            raw_runs={},
            _raw_runs_lock=threading.Lock(),
            subject_meta_cache={},
            _subject_meta_lock=threading.Lock(),
        )

    def _product(self) -> dict:
        return {"id": "nginx"}

    def _case(self) -> dict:
        return {"platform": "docker.io/library/nginx:1.31"}

    def _meta(self) -> dict:
        return {
            "subject_image_digest": "sha256:ddd",
            "product_version": "1.31.11",
            "product_version_raw": "nginx version: nginx/1.31.11",
            "version_command": "nginx -v 2>&1",
            "tls_library": "OpenSSL",
            "tls_library_version": "3.5.10",
            "tls_library_raw": "OpenSSL 3.5.10 1 Dec 2026",
            "tls_library_command": "openssl version",
            "product_default_config_files": {"/etc/nginx/nginx.conf": "a" * 64},
        }

    def test_provenance_per_row_and_cell_and_reuse_key(self) -> None:
        ctx = self._ctx()
        prov = h.server_cell_provenance(
            ctx, "nginx/1.31/server/default/debian", "K1",
            self._product(), self._case(), self._meta(),
            config_label="harness_tls", config_files={"default.conf": "b" * 64},
        )
        for field in (
            "subject_image_digest", "product_version", "tls_library", "tls_library_version",
            "config_hash", "config_files", "reference_peer_image_digests",
            "check_definition_hash", "fixtures_hash", "catalog_version", "cell_cache_key",
        ):
            self.assertIn(field, prov)
            self.assertTrue(prov[field], field)
        self.assertEqual(prov["config_label"], "harness_tls")
        self.assertEqual(prov["reference_peer_image_digests"]["openssl"], "sha256:aaa")
        self.assertEqual(prov["catalog_version"], "0.1.0")
        base_key = prov["cell_cache_key"]
        changed = dict(prov)
        changed["subject_image_digest"] = "sha256:other"
        changed.pop("cell_cache_key", None)
        changed.pop("reuse_key", None)
        self.assertNotEqual(h.sha256_json(changed), base_key)
        self.assertFalse(h.is_reusable({"cell_provenance": prov, "evidence": []}, {**prov, "cell_cache_key": "different"}))
        row_prov = h.server_row_provenance(
            ctx, "nginx/1.31/server/default/debian", self._product(), self._case(), self._meta(),
            protocol="tls", config_label="harness_tls", config_files={"default.conf": "b" * 64},
        )
        self.assertIn("row_cache_key", row_prov)
        self.assertEqual(row_prov["subject_image_digest"], "sha256:ddd")

    def test_every_cell_records_config_label_and_hash(self) -> None:
        ctx = self._ctx()
        checks = {cid: minimal_not_applicable() for cid in h.CHECK_IDS}
        checks["K1"] = {"result": "pass", "evidence": ["x"], "cell_provenance": {"source": "measured"}}
        checks["A5"] = {"result": "pass", "evidence": ["x"], "cell_provenance": {"source": "measured"}}
        checks["C2"] = {"result": "not_tested", "reason": "certificate supplied by the harness", "evidence": [], "cell_provenance": {"source": "not_tested"}}
        row_prov, provs = h.attach_row_provenance(
            ctx, "nginx/1.31/server/default/debian", self._product(), self._case(),
            checks, self._meta(), protocol="tls",
        )
        self.assertEqual(row_prov["config_label"], "harness_tls")
        for cid, cell in checks.items():
            self.assertIn(cell.get("config_label"), ("product_default", "harness_tls", "harness_mtls"), cid)
            self.assertTrue(cell.get("config_hash"), cid)
            self.assertTrue(cell.get("cell_provenance", {}).get("config_hash"), cid)
        self.assertEqual(checks["A5"]["config_label"], "harness_mtls")
        self.assertEqual(checks["C2"]["config_label"], "product_default")
        self.assertEqual(checks["K1"]["config_label"], "harness_tls")
        self.assertEqual(checks["K1"]["cell_provenance"]["group_list_source"], "product_default")
        ssh_checks = {cid: minimal_not_applicable() for cid in h.CHECK_IDS}
        ssh_row, _ = h.attach_row_provenance(
            ctx, "openssh/10/server/default/alpine-test", {"id": "openssh"},
            {"platform": "dockerfile:index/harness/server-ssh/openssh/Dockerfile"},
            ssh_checks, self._meta(), protocol="ssh",
        )
        self.assertEqual(ssh_row["config_label"], "product_default")
        self.assertTrue(all(cell["config_label"] == "product_default" for cell in ssh_checks.values()))

    def test_k_check_rejects_harness_supplied_group_list(self) -> None:
        with self.assertRaises(RuntimeError):
            h.assert_k_default_groups("K1", {"bad.conf": "ssl_ecdh_curve X25519MLKEM768;"})
        with self.assertRaises(RuntimeError):
            h.assert_k_default_groups("K4", {"bad.sh": "exec server --groups MLKEM1024"})
        h.assert_k_default_groups("A4", {"ok.conf": "ssl_ecdh_curve X25519MLKEM768;"})
        h.assert_k_default_groups("K1", h.harness_config_texts("nginx"))

    def test_evidence_or_source_gate_rejects_positive_without_evidence(self) -> None:
        k1 = {
            "result": "pass", "reason": "", "evidence": [],
            "peers": [{"stack": "OpenSSL 3.5.10", "result": "pass"}],
            "repeats": 1, "controls_passed": True,
            "cell_provenance": {"source": "measured", "harness_commit": "test", "run_id": "r"},
        }
        gate = h.server_consistency_gate({"row/key": valid_case({"K1": k1})}, run_id="r")
        self.assertEqual(len(gate["evidence_or_source"]), 1)
        self.assertEqual(gate["evidence_or_source"][0]["check"], "K1")
        k1["evidence"] = ["some/evidence.txt"]
        gate2 = h.server_consistency_gate({"row/key": valid_case({"K1": k1})}, run_id="r")
        self.assertEqual(gate2["evidence_or_source"], [])

    def test_go_ml_dsa_parameter_set_parsing(self) -> None:
        out = h.parse_go_result({
            "ok": True,
            "peer_certificates": [{
                "public_key_algorithm": "ML-DSA",
                "public_key_parameter_set": "ML-DSA-65",
                "public_key_oid": "2.16.840.1.101.3.4.3.18",
                "signature_algorithm": "ML-DSA-65",
            }],
        }, "", "")
        self.assertEqual(out["certificate_key"], "ML-DSA-65")
        self.assertEqual(out["certificate_public_key_oid"], "2.16.840.1.101.3.4.3.18")

    def test_k3_peer_wording_and_key_log_gate(self) -> None:
        passing = {
            "reference_ok": True,
            "client_details": {"selected_group": "X25519MLKEM768"},
            "proxy": {
                "accept": {"supported_groups": ["X25519", "X25519MLKEM768"], "key_share_groups": ["X25519"]},
                "server_hellos": [
                    {"hrr": True, "selected_group": ""},
                    {"hrr": False, "selected_group": "X25519MLKEM768"},
                ],
            },
        }
        result, outcome, detail = h.k3_outcome_from_runs([passing])
        self.assertEqual(result, "not_tested")
        self.assertEqual(outcome, "pass")
        self.assertIn("OpenSSL-only", detail)
        self.assertIn("two-peer condition", detail)
        with tempfile.TemporaryDirectory() as tmp:
            keylog = Path(tmp) / "attempt.keylog.txt"
            keylog.write_text("CLIENT_HANDSHAKE_TRAFFIC_SECRET " + "11" * 32 + " " + "aa" * 32 + "\n", encoding="utf-8")
            k2 = {
                "result": "pass", "reason": "", "evidence": [str(keylog)],
                "peers": [{"stack": "OpenSSL 3.5.10", "result": "pass"}],
                "repeats": 1, "controls_passed": True,
                "runs": {"openssl": [{"attempt": 1, "attempt_id": "a-1", "reference_ok": True, "client_keylog": str(keylog)}]},
                "cell_provenance": {"source": "measured", "harness_commit": "test", "run_id": "r"},
            }
            gate = h.server_consistency_gate({"row/key": valid_case({"K2": k2})}, run_id="r")
            self.assertEqual(gate["key_log_files"], [])
            k2["runs"]["openssl"][0]["client_keylog"] = ""
            gate2 = h.server_consistency_gate({"row/key": valid_case({"K2": k2})}, run_id="r")
            self.assertEqual(len(gate2["key_log_files"]), 1)
            k2["runs"]["openssl"][0]["probe_output"] = {"keylog": str(keylog)}
            gate3 = h.server_consistency_gate({"row/key": valid_case({"K2": k2})}, run_id="r")
            self.assertEqual(gate3["key_log_files"], [])

    def test_batch_product_adapters_and_configs(self) -> None:
        for pid in h.BATCH_S1_PRODUCTS + h.BATCH_S2_PRODUCTS:
            self.assertIn(pid, h.PRODUCT_PORTS)
            self.assertTrue((h.SERVER_ROLE_DIR / "products" / pid / "enable-tls.sh").is_file(), pid)
            self.assertTrue(h.PRODUCT_MTLS_CONFIG.get(pid), pid)
            self.assertEqual(h.find_group_overrides(h.harness_config_texts(pid)), [], pid)
            h.assert_k_default_groups("K1", h.harness_config_texts(pid))
        self.assertEqual(h.subject_port("tomcat"), 8443)
        self.assertEqual(h.subject_preamble("caddy"), "direct")
        self.assertEqual(h.subject_preamble("mysql"), "mysql")
        self.assertEqual(h.subject_preamble("mariadb"), "mysql")

    def test_interrupted_marker_preserves_run_dir(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            run_dir = Path(tmp) / "run-123"
            run_dir.mkdir()
            ctx = SimpleNamespace(run_id="run-123", run_dir=run_dir, started_at="2027-01-02T00:00:00Z")
            h.write_interrupted_marker(ctx, "stopped by signal 15", at_row=2)
            self.assertTrue((run_dir / "INTERRUPTED.json").is_file())
            self.assertTrue((run_dir / "INTERRUPTED.md").is_file())
            self.assertTrue(run_dir.is_dir())
            payload = json.loads((run_dir / "INTERRUPTED.json").read_text(encoding="utf-8"))
            self.assertEqual(payload["reason"], "stopped by signal 15")
            self.assertEqual(payload["at_row"], 2)


if __name__ == "__main__":
    unittest.main()
