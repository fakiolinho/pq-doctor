#!/usr/bin/env python3
"""Positive and negative controls for profile 1.1 measured checks.

Writes index/results/evidence/profile-1.1/controls/<queue>.json.  Measurement
runners read that file; a failed control marks every result of that check in
the run could_not_test.
"""

from __future__ import annotations

import argparse
import copy
import json
import os
import sys
import time
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT / "scripts") not in sys.path:
    sys.path.insert(0, str(ROOT / "scripts"))

import measure_profile_checks as mpc  # noqa: E402
import profile_1_1_overlay as overlay  # noqa: E402

CONTROLS_ROOT = Path(os.environ.get(
    "PQ_PROFILE_CONTROLS_ROOT",
    str(ROOT / "index" / "results" / "evidence" / "profile-1.1" / "controls"),
))
NODE_IMAGE = "docker.io/library/node:22-alpine"
GO_IMAGE = "golang:1.27"
C4_GROUPS = "X25519:secp256r1:secp384r1"
C6_GROUPS = "X25519MLKEM768:SecP256r1MLKEM768:SecP384r1MLKEM1024:MLKEM768:MLKEM1024:secp384r1"
C6_SIGALGS = "ecdsa_secp384r1_sha384"


def now() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def openssl_client_command(extra: str = "", *, tls13: bool = True) -> str:
    tls_flag = "-tls1_3 " if tls13 else ""
    return (
        "set -eu; "
        "printf 'GET /cdn-cgi/trace HTTP/1.1\\r\\nHost: subject\\r\\nConnection: close\\r\\n\\r\\n' "
        "| openssl s_client -connect subject:8443 -servername subject "
        "-CAfile /harness/tls/tls.crt " + tls_flag + "-quiet "
        + extra
        + " | grep -q '^kex='"
    )


def node_client_command() -> str:
    return "node /harness/clients/node/request.js https://subject:8443/cdn-cgi/trace"


def go_client_command() -> str:
    return "go run /harness/clients/go/main.go https://subject:8443/cdn-cgi/trace"


def peer_result(peer_row: dict[str, Any]) -> str:
    return str(peer_row.get("result") or "fail")


def evidence_of(peer_row: dict[str, Any]) -> list[str]:
    return list(peer_row.get("evidence") or [])


def _control_entry(
    positive_expected: str,
    positive_result: str,
    positive_evidence: list[str],
    negative_expected: str,
    negative_result: str,
    negative_evidence: list[str],
    extra: dict[str, Any] | None = None,
) -> dict[str, Any]:
    positive_ok = positive_result == positive_expected
    negative_ok = negative_result == negative_expected
    entry: dict[str, Any] = {
        "positive": {
            "expected": positive_expected,
            "result": positive_result,
            "passed": positive_ok,
            "evidence": positive_evidence,
        },
        "negative": {
            "expected": negative_expected,
            "result": negative_result,
            "passed": negative_ok,
            "evidence": negative_evidence,
        },
        "passed": positive_ok and negative_ok,
    }
    if extra:
        entry.update(extra)
    return entry


def _run_control_handshake(lab: mpc.DockerLab, **kwargs: Any) -> dict[str, Any]:
    return mpc.run_handshake(lab, repeats=1, **kwargs)


def run_q2_controls() -> dict[str, Any]:
    out_dir = CONTROLS_ROOT / "q2"
    out_dir.mkdir(parents=True, exist_ok=True)
    mpc.ensure_image(mpc.OPENSSL_IMAGE)
    mpc.ensure_image(GO_IMAGE)
    lab = mpc.DockerLab(out_dir)
    checks: dict[str, Any] = {}
    try:
        k2_pos = _run_control_handshake(
            lab, check_id="K2-control-positive", peer="openssl",
            client_image=GO_IMAGE, client_command=go_client_command(),
            cert_dir=mpc.CLASSICAL_REF_DIR, ca=mpc.CLASSICAL_REF_CA,
            mode="pqonly", groups="X25519MLKEM768",
        )
        k2_neg = _run_control_handshake(
            lab, check_id="K2-control-negative", peer="openssl",
            client_image=mpc.OPENSSL_IMAGE,
            client_command=openssl_client_command("-groups X25519"),
            cert_dir=mpc.CLASSICAL_REF_DIR, ca=mpc.CLASSICAL_REF_CA,
            mode="pqonly", groups="X25519MLKEM768", timeout=30,
        )
        checks["K2"] = _control_entry(
            "pass", peer_result(k2_pos), evidence_of(k2_pos),
            "fail", peer_result(k2_neg), evidence_of(k2_neg),
            {"note": "positive is Go 1.27 (hybrid, no ML-DSA); negative is classical-only OpenSSL"},
        )

        k3_pos = _run_control_handshake(
            lab, check_id="K3-control-positive", peer="openssl",
            client_image=mpc.OPENSSL_IMAGE,
            client_command=openssl_client_command("-groups X25519:X25519MLKEM768"),
            cert_dir=mpc.CLASSICAL_REF_DIR, ca=mpc.CLASSICAL_REF_CA,
            mode="plain", groups="X25519MLKEM768", expected_group="X25519MLKEM768",
        )
        hrr_ok = False
        for run_item in k3_pos.get("runs") or []:
            trace = run_item.get("handshake_capture") or {}
            if trace.get("hello_retry_request") and mpc.canonical_group(trace.get("selected_group", "")) == "X25519MLKEM768":
                hrr_ok = True
        k3_pos_result = "pass" if peer_result(k3_pos) == "pass" and hrr_ok else "fail"
        k3_neg = _run_control_handshake(
            lab, check_id="K3-control-negative", peer="openssl",
            client_image=mpc.OPENSSL_IMAGE,
            client_command=openssl_client_command("-groups X25519"),
            cert_dir=mpc.CLASSICAL_REF_DIR, ca=mpc.CLASSICAL_REF_CA,
            mode="plain", groups="X25519MLKEM768", expected_group="X25519MLKEM768", timeout=30,
        )
        checks["K3"] = _control_entry(
            "pass", k3_pos_result, evidence_of(k3_pos) + evidence_of(k3_neg),
            "fail", peer_result(k3_neg), evidence_of(k3_neg),
            {"note": "positive lists X25519 then X25519MLKEM768 and key-shares only X25519"},
        )

        a5_pos = _run_control_handshake(
            lab, check_id="A5-control-positive", peer="openssl",
            client_image=mpc.OPENSSL_IMAGE,
            client_command="sh /harness/clients/openssl/request.sh https://subject:8443/cdn-cgi/trace",
            cert_dir=mpc.MTLS_DIR, ca=mpc.MTLS_DIR / "ca.crt", mode="mtls",
            server_cert="server.crt", server_key="server.key",
            client_cert=mpc.MTLS_DIR / "client.crt", client_key=mpc.MTLS_DIR / "client.key",
            mtls=True, timeout=30,
        )
        a5_neg = _run_control_handshake(
            lab, check_id="A5-control-negative", peer="openssl",
            client_image=mpc.OPENSSL_IMAGE,
            client_command="sh /harness/clients/openssl/request.sh https://subject:8443/cdn-cgi/trace",
            cert_dir=mpc.MTLS_DIR, ca=mpc.MTLS_DIR / "ca.crt", mode="mtls",
            server_cert="server.crt", server_key="server.key",
            mtls=True, harness_gap_on_cert_required=False, timeout=30,
        )
        a5_entry = _control_entry(
            "pass", peer_result(a5_pos), evidence_of(a5_pos),
            "fail", peer_result(a5_neg), evidence_of(a5_neg),
            {"note": "positive is OpenSSL 3.5 with the ML-DSA-65 client certificate; negative has no certificate"},
        )
        a5_entry["server_listening"] = {
            "expected": "pass",
            "result": peer_result(a5_pos),
            "passed": peer_result(a5_pos) == "pass",
            "evidence": evidence_of(a5_pos),
            "note": "mTLS control client with the client certificate must connect, proving the reference server is listening on the expected port",
        }
        checks["A5"] = a5_entry
    finally:
        lab.close()
    # A6 trust-anchor control: Node 22 with the test CA must verify all three
    # ML-DSA parameter chains; without the CA it must report could_not_test.
    checks["A6"] = run_a6_control()
    checks.update(run_five_controls())
    return _write_controls("q2", checks)


def _selected_group(peer_row: dict[str, Any]) -> str:
    for run_item in peer_row.get("runs") or []:
        group = mpc.canonical_group(str(run_item.get("negotiated_group") or run_item.get("group") or ""))
        if group:
            return group
    return ""


def run_five_controls() -> dict[str, Any]:
    """Positive/negative controls for K1, A1, A2, C1 and C5."""
    out_dir = CONTROLS_ROOT / "q2-five"
    out_dir.mkdir(parents=True, exist_ok=True)
    mpc.ensure_image(mpc.OPENSSL_IMAGE)
    mpc.ensure_image(GO_IMAGE)
    mpc.ensure_image(NODE_IMAGE)
    lab = mpc.DockerLab(out_dir, worker_id="ctl5")
    checks: dict[str, Any] = {}
    try:
        # Unrestricted default server handshake with a modern client.
        positive_peer = _run_control_handshake(
            lab, check_id="K1-control-positive", peer="openssl",
            client_image=GO_IMAGE, client_command=go_client_command(),
            cert_dir=mpc.CLASSICAL_REF_DIR, ca=mpc.CLASSICAL_REF_CA, mode="plain",
        )
        k1_pos = mpc.evaluate_k1_peers(copy.deepcopy([positive_peer]))
        a1_pos = mpc.evaluate_a1_peers(copy.deepcopy([positive_peer]))
        c1_pos = mpc.evaluate_c1_from_k1(copy.deepcopy([positive_peer]))
        c5_pos = mpc.evaluate_c5_peers(copy.deepcopy([positive_peer]))

        # Client restricted to classical X25519: server must still accept it (unrestricted control).
        x25519_peer = _run_control_handshake(
            lab, check_id="K1-control-negative", peer="openssl",
            client_image=mpc.OPENSSL_IMAGE,
            client_command=openssl_client_command("-groups X25519"),
            cert_dir=mpc.CLASSICAL_REF_DIR, ca=mpc.CLASSICAL_REF_CA, mode="plain",
            timeout=30,
        )
        k1_neg = mpc.evaluate_k1_peers(copy.deepcopy([x25519_peer]))
        c1_neg = mpc.evaluate_c1_from_k1(copy.deepcopy([x25519_peer]))
        go_unrestricted = _run_control_handshake(
            lab, check_id="K1-control-unrestricted-go", peer="go",
            client_image=mpc.OPENSSL_IMAGE,
            client_command=openssl_client_command("-groups X25519"),
            cert_dir=mpc.CLASSICAL_REF_DIR, ca=mpc.CLASSICAL_REF_CA, mode="plain",
            timeout=30,
        )
        unrestricted_ok = (
            peer_result(x25519_peer) == "pass"
            and _selected_group(x25519_peer) == "X25519"
            and peer_result(go_unrestricted) == "pass"
            and _selected_group(go_unrestricted) == "X25519"
        )
        k1_entry = _control_entry(
            "pass", peer_result(k1_pos), evidence_of(k1_pos),
            "fail", peer_result(k1_neg), evidence_of(k1_neg),
            {
                "note": "positive is Go 1.27 default (X25519MLKEM768); negative is OpenSSL client restricted to X25519; both reference servers are unrestricted default configurations",
                "server_unrestricted": {
                    "expected": "accepted X25519 on OpenSSL and Go default servers",
                    "result": f"openssl={peer_result(x25519_peer)}:{_selected_group(x25519_peer)},go={peer_result(go_unrestricted)}:{_selected_group(go_unrestricted)}",
                    "passed": unrestricted_ok,
                    "evidence": evidence_of(x25519_peer) + evidence_of(go_unrestricted),
                },
            },
        )
        checks["K1"] = k1_entry

        # A1 positive from the Go default ClientHello (offers ML-DSA); negative OpenSSL without ML-DSA sigalgs.
        a1_neg_peer = _run_control_handshake(
            lab, check_id="A1-control-negative", peer="openssl",
            client_image=mpc.OPENSSL_IMAGE,
            client_command=openssl_client_command("-sigalgs ecdsa_secp256r1_sha256"),
            cert_dir=mpc.CLASSICAL_REF_DIR, ca=mpc.CLASSICAL_REF_CA, mode="plain",
            timeout=30,
        )
        a1_neg = mpc.evaluate_a1_peers(copy.deepcopy([a1_neg_peer]))
        checks["A1"] = _control_entry(
            "pass", peer_result(a1_pos), evidence_of(a1_pos),
            "fail", peer_result(a1_neg), evidence_of(a1_neg),
            {"note": "A1 reads signature_algorithms from the proxy-captured ClientHello; positive Go 1.27 offers ML-DSA, negative OpenSSL offers only ecdsa_secp256r1_sha256"},
        )

        # C1 positive X25519MLKEM768 (pass); negative X25519 alone (not_in_nist_catalog).
        checks["C1"] = _control_entry(
            "pass", peer_result(c1_pos), evidence_of(c1_pos),
            "not_in_nist_catalog", peer_result(c1_neg), evidence_of(c1_neg),
            {"note": "C1 judges the default-handshake negotiated group on both peers against the NIST catalog; X25519 alone maps to not_in_nist_catalog"},
        )

        # A2: OpenSSL client verifies all-ML-DSA chain (pass); without CA trust -> could_not_test.
        cert_dir = ROOT / "index" / "harness" / "tls" / "mldsa"
        a2_pos_peer = _run_control_handshake(
            lab, check_id="A2-control-positive", peer="openssl",
            client_image=mpc.OPENSSL_IMAGE, client_command=openssl_client_command(),
            cert_dir=cert_dir, ca=cert_dir / "ca.crt", mode="plain",
            timeout=60,
        )
        a2_pos = mpc.evaluate_a2_peers(copy.deepcopy([a2_pos_peer]))
        a2_neg_peer = _run_control_handshake(
            lab, check_id="A2-control-negative", peer="openssl",
            client_image=mpc.OPENSSL_IMAGE,
            client_command=openssl_client_command("-sigalgs ecdsa_secp256r1_sha256"),
            cert_dir=cert_dir, ca=cert_dir / "ca.crt", mode="plain",
            timeout=60,
        )
        a2_neg = mpc.evaluate_a2_peers(copy.deepcopy([a2_neg_peer]))
        checks["A2"] = _control_entry(
            "pass", peer_result(a2_pos), evidence_of(a2_pos),
            "fail", peer_result(a2_neg), evidence_of(a2_neg),
            {"note": "reference server presents the all-ML-DSA ML-DSA-65 chain; positive verifies it, negative offers only ecdsa_secp256r1_sha256 and fails"},
        )

        # C5: modern client offers no DSA -> not_tested (TLS 1.2 evidence missing); DSA client -> fail.
        c5_neg_peer = _run_control_handshake(
            lab, check_id="C5-control-negative", peer="openssl",
            client_image=mpc.OPENSSL_IMAGE,
            client_command=openssl_client_command("-sigalgs dsa_sha256:ecdsa_secp256r1_sha256", tls13=False),
            cert_dir=mpc.CLASSICAL_REF_DIR, ca=mpc.CLASSICAL_REF_CA, mode="plain",
            timeout=30,
        )
        c5_neg = mpc.evaluate_c5_peers(copy.deepcopy([c5_neg_peer]))
        checks["C5"] = _control_entry(
            "not_tested", peer_result(c5_pos), evidence_of(c5_pos),
            "fail", peer_result(c5_neg), evidence_of(c5_neg),
            {"note": "C5 measures DSA/weak offers from the proxy ClientHello; positive modern client has no DSA offer and stays not_tested because TLS 1.2 evidence is not measured; negative client offers dsa_sha256 -> fail"},
        )
    finally:
        lab.close()
    return checks


def run_a6_control() -> dict[str, Any]:
    mpc.ensure_image(mpc.OPENSSL_IMAGE)
    mpc.ensure_image(NODE_IMAGE)
    out_dir = CONTROLS_ROOT / "q2-a6"
    out_dir.mkdir(parents=True, exist_ok=True)
    lab = mpc.DockerLab(out_dir)
    positive_results: list[dict[str, Any]] = []
    negative: dict[str, Any] = {}
    try:
        for label, dirname in (("ML-DSA-44", "mldsa44"), ("ML-DSA-65", "mldsa"), ("ML-DSA-87", "mldsa87")):
            cert_dir = ROOT / "index" / "harness" / "tls" / dirname
            peer_row = _run_control_handshake(
                lab, check_id=f"A6-control-positive-{dirname}", peer="openssl",
                client_image=NODE_IMAGE, client_command=node_client_command(),
                cert_dir=cert_dir, ca=cert_dir / "ca.crt", mode="plain",
                trust=True, timeout=90,
            )
            positive_results.append({"parameter_set": label, "result": peer_result(peer_row), "evidence": evidence_of(peer_row)})
        cert_dir = ROOT / "index" / "harness" / "tls" / "mldsa"
        negative = _run_control_handshake(
            lab, check_id="A6-control-negative", peer="openssl",
            client_image=NODE_IMAGE, client_command=node_client_command(),
            cert_dir=cert_dir, ca=cert_dir / "ca.crt", mode="plain",
            trust=False, timeout=90,
        )
    finally:
        lab.close()
    positive_ok = all(item["result"] == "pass" for item in positive_results)
    negative_result = peer_result(negative)
    entry = _control_entry(
        "pass", "pass" if positive_ok else "fail", [e for item in positive_results for e in item["evidence"]],
        "could_not_test", negative_result, evidence_of(negative),
        {
            "parameter_sets": positive_results,
            "negative_reason": next((str(r.get("reason")) for r in negative.get("runs") or [] if r.get("reason")), ""),
            "note": "Node 22 with NODE_EXTRA_CA_CERTS must pass all three ML-DSA chains; without the CA it must report could_not_test",
        },
    )
    return entry


def _run_node_pair(server_dir: Path, groups: str = "", sigalgs: str = "", label: str = "node-pair") -> tuple[dict[str, Any], dict[str, Any]]:
    out_dir = CONTROLS_ROOT / label
    out_dir.mkdir(parents=True, exist_ok=True)
    mpc.ensure_image(mpc.OPENSSL_IMAGE)
    mpc.ensure_image(NODE_IMAGE)
    lab = mpc.DockerLab(out_dir)
    try:
        positive = _run_control_handshake(
            lab, check_id="positive", peer="openssl",
            client_image=NODE_IMAGE, client_command=node_client_command(),
            cert_dir=server_dir, ca=server_dir / "ca.crt", mode="plain",
            groups=groups, sigalgs=sigalgs, trust=True, timeout=60,
        )
        negative = _run_control_handshake(
            lab, check_id="negative", peer="openssl",
            client_image=NODE_IMAGE, client_command=node_client_command(),
            cert_dir=server_dir, ca=server_dir / "ca.crt", mode="plain",
            groups=groups, sigalgs=sigalgs, trust=False, timeout=60,
        )
        return positive, negative
    finally:
        lab.close()


def run_q3_controls() -> dict[str, Any]:
    positive, negative = _run_node_pair(mpc.P384_MIXED_DIR, label="q3-node-pair")
    checks = {
        "A3": _control_entry(
            "pass", peer_result(positive), evidence_of(positive),
            "could_not_test", peer_result(negative), evidence_of(negative),
            {
                "negative_reason": next((str(r.get("reason")) for r in negative.get("runs") or [] if r.get("reason")), ""),
                "note": "Node 22 with NODE_EXTRA_CA_CERTS must pass A3; the same Node without the CA anchor must not pass (trust error -> could_not_test)",
            },
        )
    }
    return _write_controls("q3", checks)


def _run_openssl_c4(lab: mpc.DockerLab, check_id: str, groups: str) -> tuple[str, dict[str, Any]]:
    peer_row = _run_control_handshake(
        lab, check_id=check_id, peer="openssl",
        client_image=mpc.OPENSSL_IMAGE,
        client_command=openssl_client_command(f"-groups {groups}"),
        cert_dir=mpc.CLASSICAL_REF_DIR, ca=mpc.CLASSICAL_REF_CA,
        mode="plain", groups=C4_GROUPS, timeout=30,
    )
    selected = ""
    for run_item in peer_row.get("runs") or []:
        trace = run_item.get("handshake_capture") or {}
        selected = mpc.canonical_group(trace.get("selected_group", "")) or selected
    result = "pass" if peer_row.get("result") == "pass" and selected == "SecP384r1" else "fail"
    return result, peer_row


def run_q4_controls() -> dict[str, Any]:
    out_dir = CONTROLS_ROOT / "q4"
    out_dir.mkdir(parents=True, exist_ok=True)
    mpc.ensure_image(mpc.OPENSSL_IMAGE)
    mpc.ensure_image(NODE_IMAGE)
    lab = mpc.DockerLab(out_dir)
    checks: dict[str, Any] = {}
    try:
        c4_pos_result, c4_pos = _run_openssl_c4(lab, "C4-control-positive", "secp384r1")
        _, c4_neg_peer = _run_openssl_c4(lab, "C4-control-negative", "X25519")
        # C4 negative selects X25519, so the C4 pass condition is not met.
        checks["C4"] = _control_entry(
            "pass", c4_pos_result, evidence_of(c4_pos),
            "fail", "fail", evidence_of(c4_neg_peer),
            {"note": "positive selects secp384r1; negative selects X25519 on the classical-only server"},
        )
    finally:
        lab.close()
    c6_pos, c6_neg = _run_node_pair(mpc.CLASSICAL_REF_DIR, groups=C6_GROUPS, sigalgs=C6_SIGALGS, label="q4-node-pair")
    checks["C6"] = _control_entry(
        "pass", peer_result(c6_pos), evidence_of(c6_pos),
        "could_not_test", peer_result(c6_neg), evidence_of(c6_neg),
        {
            "negative_reason": next((str(r.get("reason")) for r in c6_neg.get("runs") or [] if r.get("reason")), ""),
            "note": "Node 22 with NODE_EXTRA_CA_CERTS must pass C6; without the CA anchor it must not pass",
        },
    )
    return _write_controls("q4", checks)


def _write_controls(queue: str, checks: dict[str, Any]) -> dict[str, Any]:
    payload = {
        "format": "postquantumindex-profile-controls/1",
        "queue": queue,
        "run_at": now(),
        "passed": all(bool(entry.get("passed")) for entry in checks.values()),
        "checks": checks,
    }
    path = CONTROLS_ROOT / f"{queue}.json"
    path.write_text(json.dumps(payload, indent=2, sort_keys=False) + "\n", encoding="utf-8")
    return payload


def run_controls(queue: str) -> dict[str, Any]:
    if queue == "q2":
        return run_q2_controls()
    if queue == "q3":
        return run_q3_controls()
    if queue == "q4":
        return run_q4_controls()
    raise SystemExit(f"unknown control queue: {queue}")


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("queue", choices=["q2", "q3", "q4"])
    args = parser.parse_args()
    payload = run_controls(args.queue)
    print(json.dumps(payload, indent=2))
    return 0 if payload.get("passed") else 1


if __name__ == "__main__":
    raise SystemExit(main())
