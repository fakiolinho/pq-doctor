#!/usr/bin/env python3
"""Measure profile 1.1 client checks A3 (P-384 CA), C4 and C6.

Writes raw evidence under index/results/evidence/profile-1.1/<slug>/ and a
measurements.json consumed by scripts/profile_1_1_overlay.py.  It never edits
the frozen snapshot or latest.json.
"""

from __future__ import annotations

import argparse
import json
import os
import sys
import time
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT / "scripts") not in sys.path:
    sys.path.insert(0, str(ROOT / "scripts"))

import index_lib as lib  # noqa: E402
import measure_profile_checks as mpc  # noqa: E402
from profile_1_1_overlay import c4_rule_a3, rel, update_measurement  # noqa: E402

P384_MIXED_DIR = ROOT / "index" / "harness" / "tls" / "mldsa-mixed-p384"
CLASSICAL_REF_DIR = ROOT / "index" / "harness" / "tls" / "reference-classical-p384"
C4_GROUPS = "X25519:secp256r1:secp384r1"
C6_GROUPS = "X25519MLKEM768:SecP256r1MLKEM768:SecP384r1MLKEM1024:MLKEM768:MLKEM1024:secp384r1"
C6_SIGALGS = "ecdsa_secp384r1_sha384"
EVIDENCE_ROOT = ROOT / "index" / "results" / "evidence" / "profile-1.1"


def _ensure_image(image: str) -> str:
    return mpc.ensure_image(image)


def _controls(out_dir: Path) -> dict[str, Any]:
    controls = mpc._cached_controls(out_dir)
    if not controls.get("passed"):
        raise SystemExit(f"B7 controls failed: {controls}")
    return controls


def _client_hello(trace: dict[str, Any]) -> dict[str, Any]:
    hellos = trace.get("client_hellos") or []
    return hellos[0] if hellos and isinstance(hellos[0], dict) else {}


def _recompute_single_peer(peer_row: dict[str, Any], predicate) -> dict[str, Any]:
    passed_flags = []
    outcomes = []
    for run_item in peer_row.get("runs") or []:
        prior_outcome = str(run_item.get("outcome") or "")
        if prior_outcome == "could_not_test":
            ok = False
            outcomes.append("could_not_test")
        else:
            ok = bool(predicate(run_item))
            outcomes.append("pass" if ok else "fail")
        run_item["passed"] = ok
        if prior_outcome != "could_not_test":
            run_item["outcome"] = outcomes[-1]
        passed_flags.append(ok)
    if "could_not_test" in outcomes:
        peer_row["result"] = "could_not_test"
    elif len(set(outcomes)) > 1:
        peer_row["result"] = "unstable"
    else:
        peer_row["result"] = "pass" if all(passed_flags) else "fail"
    return peer_row


def _evidence_commit() -> str:
    try:
        return mpc.evidence_commit()
    except Exception:  # noqa: BLE001
        return "unknown"


def _control_path(check_id: str) -> Path:
    queue = "q3" if check_id == "A3" else "q4"
    root = os.environ.get("PQ_PROFILE_CONTROLS_ROOT")
    if root:
        return Path(root) / f"{queue}.json"
    return mpc.PROFILE_EVIDENCE_ROOT / "controls" / f"{queue}.json"


def _control_failure(check_id: str) -> str:
    return mpc.profile_control_failure(check_id, _control_path(check_id))


def _with_controls(payload: dict[str, Any], out_dir: Path) -> dict[str, Any]:
    control_path = rel(out_dir / "controls" / "controls.json")
    if control_path not in payload.setdefault("evidence", []):
        payload["evidence"].append(control_path)
    payload["controls_passed"] = True
    return payload


def measure_a3_p384(case_key: str, out_root: Path = EVIDENCE_ROOT, *, lab: mpc.DockerLab | None = None) -> dict[str, Any]:
    product, case = lib.find_case(lib.load_products(), case_key)
    if case.get("harness") != "client-tls" or case.get("role") != "client":
        raise SystemExit("A3 measurement currently supports client-tls client rows")
    override = _control_failure("A3")
    if override:
        payload = mpc.control_failure_payload(override, {"raw_report": ""}, path=_control_path("A3"))
        payload["evidence_commit"] = _evidence_commit()
        update_measurement(case_key, {
            "a3_p384_chain": payload,
            "test_chain": {"ca_key": "P-384"},
            "measured_at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
        }, root_dir=out_root)
        return payload
    image = _ensure_image(str(case["platform"]))
    slug = case_key.replace("/", "-")
    out_dir = out_root / slug / "a3"
    out_dir.mkdir(parents=True, exist_ok=True)
    _controls(out_dir)
    client_command = mpc.client_command_for(product, case, case_key)
    owns_lab = lab is None
    if lab is None:
        lab = mpc.DockerLab(out_dir)
    else:
        lab.out_dir = out_dir
        lab.current_cell = case_key
    try:
        go_dir = lab.tmp_path / "a3-go"
        mpc.convert_go_key(P384_MIXED_DIR / "leaf.key", go_dir / "leaf.key")
        for name in ("leaf.crt", "ca.crt", "ca.key"):
            mpc.shutil.copy2(P384_MIXED_DIR / name, go_dir / name)
        peers = [
            mpc.run_handshake(
                lab, check_id="A3", peer="openssl", client_image=image,
                client_command=client_command, cert_dir=P384_MIXED_DIR,
                ca=P384_MIXED_DIR / "ca.crt", mode="plain",
            ),
            mpc.run_handshake(
                lab, check_id="A3", peer="go", client_image=image,
                client_command=client_command, cert_dir=go_dir,
                ca=go_dir / "ca.crt", mode="plain",
            ),
        ]
    finally:
        if owns_lab:
            lab.close()
    test_chain = {
        "ca_key": "P-384",
        "ca_curve": "secp384r1",
        "leaf": "ML-DSA-65",
        "certificate": mpc.certificate_record(P384_MIXED_DIR / "leaf.crt", P384_MIXED_DIR / "ca.crt", "ML-DSA-65 leaf under P-384 CA"),
    }
    payload = mpc.check_payload(peers, {"test_chain": test_chain})
    payload = _with_controls(payload, out_dir)
    payload["evidence_commit"] = _evidence_commit()
    update_measurement(case_key, {
        "a3_p384_chain": payload,
        "test_chain": test_chain,
        "measured_at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
    }, root_dir=out_root)
    return payload


def first_key_share_evidence(shares: list[str], server_groups: list[str], negotiated_group: str, hello_retry_request: bool) -> dict[str, Any]:
    """C4 evidence: which offered key share the reference server accepted first."""
    server_keys = {item.lower() for item in server_groups}
    first_key_share = shares[0] if shares else ""
    first_supported = next((item for item in shares if item.lower() in server_keys), "")
    accepted_first = bool(
        (not hello_retry_request)
        and first_supported
        and negotiated_group.lower() == first_supported.lower()
    )
    return {
        "first_key_share": first_key_share,
        "first_supported_key_share": first_supported,
        "reference_server_accepted_first_key_share": accepted_first,
        "selection_basis": "first key share",
    }


def measure_c4(case_key: str, out_root: Path = EVIDENCE_ROOT, *, lab: mpc.DockerLab | None = None) -> dict[str, Any]:
    product, case = lib.find_case(lib.load_products(), case_key)
    if case.get("harness") != "client-tls" or case.get("role") != "client":
        raise SystemExit("C4 measurement currently supports client-tls client rows")
    override = _control_failure("C4")
    if override:
        payload = mpc.control_failure_payload(override, {"raw_report": ""}, path=_control_path("C4"))
        payload["evidence_commit"] = _evidence_commit()
        update_measurement(case_key, {
            "c4_classical_fallback": payload,
            "measured_at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
        }, root_dir=out_root)
        return payload
    image = _ensure_image(str(case["platform"]))
    slug = case_key.replace("/", "-")
    out_dir = out_root / slug / "c4"
    out_dir.mkdir(parents=True, exist_ok=True)
    _controls(out_dir)
    client_command = mpc.client_command_for(product, case, case_key)
    owns_lab = lab is None
    if lab is None:
        lab = mpc.DockerLab(out_dir)
    else:
        lab.out_dir = out_dir
        lab.current_cell = case_key
    try:
        peers = [
            mpc.run_handshake(
                lab, check_id="C4", peer="openssl", client_image=image,
                client_command=client_command, cert_dir=CLASSICAL_REF_DIR,
                ca=CLASSICAL_REF_DIR / "ca.crt", mode="plain", groups=C4_GROUPS,
                timeout=40,
            ),
            mpc.run_handshake(
                lab, check_id="C4", peer="go", client_image=image,
                client_command=client_command, cert_dir=CLASSICAL_REF_DIR,
                ca=CLASSICAL_REF_DIR / "ca.crt", mode="classical-only",
                timeout=40,
            ),
        ]
    finally:
        if owns_lab:
            lab.close()

    selected_groups: list[str] = []
    supported: list[str] = []
    per_peer: dict[str, Any] = {}
    key_shares_by_peer: dict[str, list[list[str]]] = {}
    attempts_by_peer: dict[str, list[dict[str, Any]]] = {}
    server_groups = [mpc.canonical_group(item) for item in C4_GROUPS.split(":")]
    for peer_row in peers:
        selected_for_peer: list[str] = []
        shares_for_peer: list[list[str]] = []
        attempts_for_peer: list[dict[str, Any]] = []
        for run_item in peer_row.get("runs") or []:
            trace = run_item.get("handshake_capture") or {}
            group = mpc.canonical_group(
                str(run_item.get("group") or run_item.get("negotiated_group") or trace.get("selected_group") or "")
            )
            selected_for_peer.append(group)
            selected_groups.append(group)
            hello = _client_hello(trace)
            offered = [str(x) for x in (run_item.get("supported_groups") or hello.get("supported_groups") or [])]
            offered = [mpc.canonical_group(x) for x in offered]
            shares = [mpc.canonical_group(x) for x in (run_item.get("key_share_groups") or hello.get("key_share_groups") or [])]
            hrr = run_item.get("hello_retry_request")
            if hrr is None:
                hrr = bool(trace.get("hello_retry_request"))
            if offered and not supported:
                supported = offered
            evidence = first_key_share_evidence(shares, server_groups, group, bool(hrr))
            run_item["selected_group"] = group
            run_item["negotiated_group"] = group
            run_item["supported_groups"] = offered
            run_item["key_share_groups"] = shares
            run_item["hello_retry_request"] = bool(hrr)
            run_item["first_key_share"] = evidence["first_key_share"]
            run_item["first_supported_key_share"] = evidence["first_supported_key_share"]
            run_item["reference_server_groups"] = server_groups
            run_item["reference_server_accepted_first_key_share"] = evidence["reference_server_accepted_first_key_share"]
            run_item["selection_basis"] = evidence["selection_basis"]
            shares_for_peer.append(shares)
            attempts_for_peer.append({
                "attempt": run_item.get("attempt"),
                "supported_groups": offered,
                "key_share_groups": shares,
                "hello_retry_request": bool(hrr),
                "negotiated_group": group,
                **evidence,
            })
        per_peer[peer_row["peer"]] = selected_for_peer
        key_shares_by_peer[peer_row["peer"]] = shares_for_peer
        attempts_by_peer[peer_row["peer"]] = attempts_for_peer
        peer_row["selected_groups"] = selected_for_peer
        peer_row["supported_groups"] = supported
        peer_row["key_share_groups"] = shares_for_peer
        peer_row["first_key_share_accepted"] = all(
            bool(item.get("reference_server_accepted_first_key_share")) for item in peer_row.get("runs") or []
        )

    def acceptable(run_item: dict[str, Any]) -> bool:
        group = str(run_item.get("selected_group") or "").lower()
        return (
            bool(run_item.get("response_ok"))
            and group in ("secp384r1", "secp521r1")
            and bool(run_item.get("reference_server_accepted_first_key_share"))
        )

    for peer_row in peers:
        _recompute_single_peer(peer_row, acceptable)
    payload = mpc.check_payload(peers, {
        "selected_group": selected_groups[0] if selected_groups else "",
        "selected_groups": selected_groups,
        "peer_selected_groups": per_peer,
        "supported_groups": supported,
        "key_share_groups": next((v[0] for v in key_shares_by_peer.values() if v and v[0]), []),
        "selection_basis": "first key share",
        "server_groups": server_groups,
        "reference_server_acceptance": {
            peer: bool(all(bool(run_item.get("reference_server_accepted_first_key_share")) for run_item in (peer_row.get("runs") or [])))
            for peer_row in peers
            for peer in [peer_row.get("peer")]
        },
        "peer_attempts": attempts_by_peer,
        "reference_server": {
            "groups": C4_GROUPS,
            "certificate": "EC P-384",
            "mode": "classical-only",
            "peers": ["openssl", "go"],
            "first_key_share_acceptance": "both reference servers must accept the client's first key share without HelloRetryRequest",
        },
        "preference_only": True,
    })
    payload = _with_controls(payload, out_dir)
    payload = c4_rule_a3(payload)
    payload["evidence_commit"] = _evidence_commit()
    update_measurement(case_key, {
        "c4_classical_fallback": payload,
        "measured_at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
    }, root_dir=out_root)
    return payload


def measure_c6(case_key: str, out_root: Path = EVIDENCE_ROOT, *, lab: mpc.DockerLab | None = None) -> dict[str, Any]:
    product, case = lib.find_case(lib.load_products(), case_key)
    if case.get("harness") != "client-tls" or case.get("role") != "client":
        raise SystemExit("C6 measurement currently supports client-tls client rows")
    override = _control_failure("C6")
    if override:
        payload = mpc.control_failure_payload(override, {"raw_report": ""}, path=_control_path("C6"))
        payload["evidence_commit"] = _evidence_commit()
        update_measurement(case_key, {
            "c6_interim_path": payload,
            "measured_at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
        }, root_dir=out_root)
        return payload
    image = _ensure_image(str(case["platform"]))
    slug = case_key.replace("/", "-")
    out_dir = out_root / slug / "c6"
    out_dir.mkdir(parents=True, exist_ok=True)
    _controls(out_dir)
    client_command = mpc.client_command_for(product, case, case_key)
    owns_lab = lab is None
    if lab is None:
        lab = mpc.DockerLab(out_dir)
    else:
        lab.out_dir = out_dir
        lab.current_cell = case_key
    try:
        peers = [
            mpc.run_handshake(
                lab, check_id="C6", peer="openssl", client_image=image,
                client_command=client_command, cert_dir=CLASSICAL_REF_DIR,
                ca=CLASSICAL_REF_DIR / "ca.crt", mode="plain",
                groups=C6_GROUPS, sigalgs=C6_SIGALGS, timeout=40,
            ),
            mpc.run_handshake(
                lab, check_id="C6", peer="go", client_image=image,
                client_command=client_command, cert_dir=CLASSICAL_REF_DIR,
                ca=CLASSICAL_REF_DIR / "ca.crt", mode="interim", timeout=40,
            ),
        ]
    finally:
        if owns_lab:
            lab.close()

    allowed = {
        "x25519mlkem768", "secp256r1mlkem768", "secp384r1mlkem1024",
        "mlkem768", "mlkem1024", "secp384r1", "secp521r1",
    }
    selected_groups: list[str] = []
    classical_flags: list[bool] = []
    supported: list[str] = []
    signature_algorithm = C6_SIGALGS
    per_peer: dict[str, Any] = {}
    for peer_row in peers:
        selected_for_peer: list[str] = []
        classical_for_peer: list[bool] = []
        for run_item in peer_row.get("runs") or []:
            trace = run_item.get("handshake_capture") or {}
            group = mpc.canonical_group(
                str(run_item.get("group") or trace.get("selected_group") or "")
            )
            selected_for_peer.append(group)
            selected_groups.append(group)
            hello = _client_hello(trace)
            offered = [str(x) for x in (hello.get("supported_groups") or [])]
            if offered and not supported:
                supported = offered
            classical = group.lower() in ("secp384r1", "secp521r1")
            classical_for_peer.append(classical)
            classical_flags.append(classical)
            run_item["selected_group"] = group
            run_item["supported_groups"] = offered
            run_item["classical_path_exercised"] = classical
            server_log = run_item.get("probe_output", {}).get("server_log")
            if server_log and (ROOT / str(server_log)).is_file():
                text = (ROOT / str(server_log)).read_text(encoding="utf-8", errors="replace")
                if "ecdsa_secp384r1_sha384" in text:
                    signature_algorithm = "ecdsa_secp384r1_sha384"
        per_peer[peer_row["peer"]] = {
            "selected_groups": selected_for_peer,
            "classical_path_exercised": bool(classical_for_peer) and all(classical_for_peer),
        }
        peer_row["selected_groups"] = selected_for_peer
        peer_row["classical_path_exercised"] = bool(classical_for_peer) and all(classical_for_peer)
        peer_row["supported_groups"] = supported

    def acceptable(run_item: dict[str, Any]) -> bool:
        group = str(run_item.get("selected_group") or "").lower()
        return bool(run_item.get("response_ok")) and group in allowed

    for peer_row in peers:
        _recompute_single_peer(peer_row, acceptable)
    classical_exercised = bool(classical_flags) and all(classical_flags) and all(
        peer_row.get("result") == "pass" for peer_row in peers
    )
    payload = mpc.check_payload(peers, {
        "selected_group": selected_groups[0] if selected_groups else "",
        "selected_groups": selected_groups,
        "peer_selected_groups": per_peer,
        "supported_groups": supported,
        "server_signature_algorithm": signature_algorithm,
        "classical_path_exercised": classical_exercised,
        "interim_path_handshake": {
            "reference_server": {
                "groups": C6_GROUPS,
                "signature_schemes": C6_SIGALGS,
                "certificate": "EC P-384",
                "peers": ["openssl", "go"],
            },
        },
    })
    payload = _with_controls(payload, out_dir)
    payload["evidence_commit"] = _evidence_commit()
    update_measurement(case_key, {
        "c6_interim_path": payload,
        "measured_at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
    }, root_dir=out_root)
    return payload


def measure_case(
    case_key: str,
    checks: list[str],
    out_root: Path = EVIDENCE_ROOT,
    *,
    lab: mpc.DockerLab | None = None,
) -> dict[str, Any]:
    out: dict[str, Any] = {}
    if "a3" in checks:
        out["a3"] = measure_a3_p384(case_key, out_root, lab=lab)["result"]
    if "c4" in checks:
        out["c4"] = measure_c4(case_key, out_root, lab=lab)["result"]
    if "c6" in checks:
        out["c6"] = measure_c6(case_key, out_root, lab=lab)["result"]
    return out


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--case-key", required=True)
    parser.add_argument("--checks", default="a3,c4,c6", help="comma-separated: a3,c4,c6")
    parser.add_argument("--out-root", type=Path, default=EVIDENCE_ROOT)
    args = parser.parse_args()
    checks = [item.strip().lower() for item in args.checks.split(",") if item.strip()]
    result = measure_case(args.case_key, checks, args.out_root)
    mpc.dump_timing(args.out_root / args.case_key.replace("/", "-") / "timing.json", {
        "case_key": args.case_key,
        "checks": checks,
    })
    print(json.dumps({"case_key": args.case_key, **result}, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
