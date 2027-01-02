#!/usr/bin/env python3
"""Unit tests for the K1/A1/A2/C1/C5 fast-pass evaluators and controls."""
from __future__ import annotations

import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT / "scripts") not in sys.path:
    sys.path.insert(0, str(ROOT / "scripts"))

import measure_profile_checks as mpc  # noqa: E402


def peer(peer_name: str, *, group: str = "X25519MLKEM768", sigs: list[str] | None = None,
         groups: list[str] | None = None, response_ok: bool = True, outcome: str = "pass",
         reason: str = "") -> dict:
    run = {
        "attempt": 1,
        "passed": outcome == "pass",
        "outcome": outcome,
        "reason": reason,
        "response_ok": response_ok,
        "negotiated_group": group,
        "group": group,
        "supported_groups": groups if groups is not None else [group] if group else [],
        "wire_signature_algorithms": sigs or [],
        "probe_output": {"stdout": "", "stderr": "", "server_log": ""},
        "attempt_id": "a-test",
        "resumption_disabled": True,
    }
    return {
        "peer": peer_name,
        "mode": "plain",
        "result": outcome,
        "repeats": 1,
        "runs": [run],
        "evidence": [f"{peer_name}.log"],
    }


class FiveCheckTests(unittest.TestCase):
    def test_k1_positive_and_negative(self) -> None:
        positive = mpc.evaluate_k1_peers([
            peer("openssl", group="X25519MLKEM768"),
            peer("go", group="X25519MLKEM768"),
        ])
        self.assertEqual(positive["result"], "pass")
        self.assertIn("openssl", positive["server_groups"])
        self.assertIn("X25519", positive["server_groups"]["openssl"])
        negative = mpc.evaluate_k1_peers([
            peer("openssl", group="X25519"),
            peer("go", group="X25519"),
        ])
        self.assertEqual(negative["result"], "fail")

    def test_a1_reads_proxy_wire_signature_algorithms(self) -> None:
        positive = mpc.evaluate_a1_peers([
            peer("openssl", sigs=["0403", "0904", "0905", "0906"]),
            peer("go", sigs=["0905", "0403"]),
        ])
        self.assertEqual(positive["result"], "pass")
        self.assertIn("ML-DSA-65", positive["mldsa_signature_algorithms"])
        self.assertEqual(positive["signature_algorithms_source"], "proxy_wire_clienthello")
        negative = mpc.evaluate_a1_peers([
            peer("openssl", sigs=["0403", "0503"]),
            peer("go", sigs=["0403"]),
        ])
        self.assertEqual(negative["result"], "fail")

    def test_c1_uses_default_group_and_marks_interop_gap(self) -> None:
        hybrid = mpc.evaluate_c1_from_k1([
            peer("openssl", group="X25519MLKEM768"),
            peer("go", group="X25519MLKEM768"),
        ])
        self.assertEqual(hybrid["result"], "pass")
        self.assertEqual(hybrid["derived_from"], "K1")
        self.assertIn("server_groups", hybrid)
        self.assertIn("X25519", hybrid["server_groups"]["openssl"])
        x25519 = mpc.evaluate_c1_from_k1([
            peer("openssl", group="X25519"),
            peer("go", group="X25519"),
        ])
        self.assertEqual(x25519["result"], "not_in_nist_catalog")
        disagree = mpc.evaluate_c1_from_k1([
            peer("openssl", group="X25519MLKEM768"),
            peer("go", group="secp384r1"),
        ])
        self.assertEqual(disagree["result"], "interop_gap")

    def test_a2_positive_negative_and_interop_gap(self) -> None:
        positive = mpc.evaluate_a2_peers([
            peer("openssl", group="X25519MLKEM768"),
            peer("go", group="X25519MLKEM768"),
        ])
        self.assertEqual(positive["result"], "pass")
        negative = mpc.evaluate_a2_peers([
            peer("openssl", response_ok=False, outcome="fail", group="", reason="handshake failed"),
            peer("go", response_ok=False, outcome="fail", group="", reason="handshake failed"),
        ])
        self.assertEqual(negative["result"], "fail")
        disagree = mpc.evaluate_a2_peers([
            peer("openssl", response_ok=True, outcome="pass", group="X25519MLKEM768"),
            peer("go", response_ok=False, outcome="fail", group="", reason="handshake failed"),
        ])
        self.assertEqual(disagree["result"], "interop_gap")
        self.assertTrue(disagree["peers_disagree"])

    def test_c5_measures_dsa_from_clienthello_and_leaves_tls12_not_tested(self) -> None:
        clean = mpc.evaluate_c5_peers([
            peer("openssl", sigs=["0403", "0503"]),
            peer("go", sigs=["0403"]),
        ])
        self.assertEqual(clean["result"], "not_tested")
        self.assertIn("TLS 1.2", clean["reason"])
        dsa = mpc.evaluate_c5_peers([
            peer("openssl", sigs=["0402", "0403"]),
            peer("go", sigs=["0403"]),
        ])
        self.assertEqual(dsa["result"], "fail")
        self.assertEqual(dsa["reason"], "DSA offered or accepted")

    def test_proxy_signature_algorithm_parser(self) -> None:
        marker = (
            "attempt_id=a-1 proxy_accept client=1 upstream=2 upstream_local=3 "
            "client_hello_random=00 client_supported_groups=11ec,001d "
            "client_key_share_groups=11ec client_signature_algorithms=0403,0905\n"
        )
        self.assertEqual(mpc.parse_proxy_signature_algorithms(marker), ["0403", "0905"])

    def test_classical_ca_control_distinguishes_broken_mount(self) -> None:
        def failed_payload() -> dict:
            return {
                "result": "fail",
                "reason": "client error before TLS handshake: CA load failed",
                "runs": {
                    "openssl": [{
                        "failure_classification": "client_trust_anchor_error",
                        "outcome": "fail",
                    }]
                },
            }

        control_pass = {"result": "pass", "reason": ""}
        kept_fail = mpc.apply_classical_ca_control(failed_payload(), control_pass)
        self.assertEqual(kept_fail["result"], "fail")
        self.assertEqual(kept_fail["classical_ca_control"], control_pass)

        control_fail = {"result": "fail", "reason": "CA load failed"}
        converted = mpc.apply_classical_ca_control(failed_payload(), control_fail)
        self.assertEqual(converted["result"], "could_not_test")
        self.assertIn("classical CA control also failed", converted["reason"])

        unrelated = {"result": "fail", "reason": "handshake_failure", "runs": {"openssl": [{"failure_classification": "captured_tls_failure"}]}}
        unchanged = mpc.apply_classical_ca_control(unrelated, control_fail)
        self.assertEqual(unchanged["result"], "fail")

    def test_health_gate_explanations_have_no_unscoped_entries(self) -> None:
        import json
        data = json.loads((ROOT / "index/results/overlays/profile-1.1/health-gate-explanations.json").read_text(encoding="utf-8"))
        self.assertNotIn("C4", data)
        for cid, entry in data.items():
            self.assertIsInstance(entry, dict, cid)
            self.assertTrue(entry.get("baseline"), cid)
            self.assertTrue(entry.get("run_id"), cid)
            self.assertIn("expected_count", entry, cid)

    def test_go_peer_build_summary_records_default_godebug_none(self) -> None:
        summary = mpc.go_peer_build_summary()
        self.assertEqual(summary.get("module_go"), "1.27")
        self.assertEqual(summary.get("default_godebug"), "none")
        self.assertIn("DefaultGODEBUG: none", summary.get("summary") or "")
        self.assertTrue(str(summary.get("go_version") or "").startswith("go1.27"))

    def test_go_reference_server_default_mode_leaves_curve_preferences_nil(self) -> None:
        source = (ROOT / "index/harness/v2/reference_server.go").read_text(encoding="utf-8")
        self.assertNotIn("if len(cfg.CurvePreferences) == 0", source)
        self.assertNotIn("X25519MLKEM768, SecP256r1MLKEM768, SecP384r1MLKEM1024, MLKEM1024", source)
        self.assertNotIn("default:", source)
        for line in source.splitlines():
            stripped = line.lstrip("\t ")
            if stripped.startswith("cfg.CurvePreferences") and "=" in stripped:
                indent = len(line) - len(line.lstrip("\t"))
                self.assertGreaterEqual(indent, 2, f"CurvePreferences set outside an explicit non-default mode: {line}")

    def test_go_module_build_validation_rejects_bad_build_info(self) -> None:
        valid = (
            "/out/reference_server: go1.27.5\n"
            "\tpath\tpq-reference-server\n"
            "\tmod\tpq-reference-server\t(devel)\t\n"
            "\tbuild\tCGO_ENABLED=0\n"
        )
        info = mpc.validate_go_module_build(Path("/out/reference_server"), valid, module_go="1.27")
        self.assertEqual(info["module_go"], "1.27")
        with self.assertRaises(RuntimeError):
            mpc.validate_go_module_build(
                Path("/out/reference_server"),
                valid + "\tbuild\tDefaultGODEBUG=tlsmlkem=0\n",
                module_go="1.27",
            )
        with self.assertRaises(RuntimeError):
            mpc.validate_go_module_build(Path("/out/reference_server"), valid, module_go="1.26")
        no_module = "/out/reference_server: go1.27.5\n\tpath\tcommand-line-arguments\n"
        with self.assertRaises(RuntimeError):
            mpc.validate_go_module_build(Path("/out/reference_server"), no_module, module_go="1.27")

    def test_built_go_reference_server_and_proxy_are_go127_modules_without_default_godebug(self) -> None:
        for builder in (mpc._cached_go_server, mpc._cached_attempt_proxy):
            binary = builder()
            meta = mpc.go_build_info(binary)
            self.assertEqual(meta.get("module_go"), "1.27", binary)
            self.assertEqual(meta.get("default_godebug"), "none", binary)
            self.assertTrue(str(meta.get("go_version") or "").startswith("go1.27"), binary)
            live = mpc.go_version_m_text(binary)
            self.assertIn("go1.27.", live)
            self.assertNotIn("DefaultGODEBUG=", live)
            self.assertIn("mod\t", live)

    def test_no_go111module_off_in_harness_builds(self) -> None:
        for path in (ROOT / "scripts").glob("*.py"):
            if path.name.startswith("test_"):
                continue
            self.assertNotIn("GO111MODULE=off", path.read_text(encoding="utf-8"), path)
        for path in (ROOT / "index/harness").rglob("*.go"):
            self.assertNotIn("GO111MODULE=off", path.read_text(encoding="utf-8"), path)

    def test_c1_health_gate_explanation_is_scoped_to_baseline_and_run(self) -> None:
        from types import SimpleNamespace
        from unittest import mock
        import profile_fast as fast

        rows = [f"row/{i}" for i in range(33)]
        accepted = {key: {"checks": {"C1": {"result": "pass"}}} for key in rows}
        explanation = {
            "C1": {
                "baseline": "base123",
                "run_id": "run123",
                "from": "pass",
                "to": "not_in_nist_catalog",
                "expected_count": 33,
            }
        }

        def fake_values(prep, key):
            return {"C1": "not_in_nist_catalog"}, {}, True

        with mock.patch.object(fast, "current_row_values", side_effect=fake_values):
            same = fast.evaluate_health_gate(
                SimpleNamespace(run_id="run123", baseline_commit="base123"),
                rows, accepted, {}, explanation,
            )
            self.assertFalse(any(v.get("gate") == "pass_drop" and v.get("check") == "C1" for v in same["violations"]))
            later_run = fast.evaluate_health_gate(
                SimpleNamespace(run_id="run-later", baseline_commit="base123"),
                rows, accepted, {}, explanation,
            )
            self.assertTrue(any(v.get("gate") == "pass_drop" and v.get("check") == "C1" for v in later_run["violations"]))
            other_baseline = fast.evaluate_health_gate(
                SimpleNamespace(run_id="run123", baseline_commit="other"),
                rows, accepted, {}, explanation,
            )
            self.assertTrue(any(v.get("gate") == "pass_drop" and v.get("check") == "C1" for v in other_baseline["violations"]))
            wrong_count = {
                "C1": {**explanation["C1"], "expected_count": 32}
            }
            count_mismatch = fast.evaluate_health_gate(
                SimpleNamespace(run_id="run123", baseline_commit="base123"),
                rows, accepted, {}, wrong_count,
            )
            self.assertTrue(any(v.get("gate") == "pass_drop" and v.get("check") == "C1" for v in count_mismatch["violations"]))


if __name__ == "__main__":
    unittest.main()
