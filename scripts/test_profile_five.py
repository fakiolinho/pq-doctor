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


if __name__ == "__main__":
    unittest.main()
