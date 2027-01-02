#!/usr/bin/env python3
"""Compute provisional profile 1.1 checks for existing rows into an overlay.

The frozen snapshot 1.1.7 and index/results/latest.json are never edited.  This
script computes all 23 profile 1.1 cells from existing row/raw evidence and
staged measurements, then writes date-versioned deterministic per-product
files under index/results/overlays/profile-1.1/.  Rows remain profile 1.0 in
the published snapshot; the overlay is provisional.
"""

from __future__ import annotations

import argparse
import json
import os
import re
import subprocess
import sys
from collections import Counter, defaultdict
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT / "scripts") not in sys.path:
    sys.path.insert(0, str(ROOT / "scripts"))

import index_lib as lib  # noqa: E402
import index_profile  # noqa: E402
from classical_tier_overlay import (  # noqa: E402
    cert_key_type,
    leaf_key_parameters,
    p256_ca_in_chain as _p256_ca_text,
)
from nist_tier import tier_batch  # noqa: E402

PROFILE_VERSION = "1.1"
OVERLAY_DIR = ROOT / "index" / "results" / "overlays" / "profile-1.1"
CASES_DIR = OVERLAY_DIR / "cases"
ENDPOINTS_PATH = OVERLAY_DIR / "endpoints.json"
STAGED_V2_DIR = ROOT / "index" / "results" / "evidence" / "profile-checks-v2"
STAGED_11_DIR = ROOT / "index" / "results" / "evidence" / "profile-1.1"
DEFAULT_AS_OF = os.environ.get("PQ_PROFILE_AS_OF", datetime.now(timezone.utc).strftime("%Y-%m-%d"))
ALL_CHECKS = (
    "K1", "K2", "K3", "K4", "A1", "A2", "A3", "A4", "A5", "A6", "R1",
    "C1", "C2", "C3", "C4", "C5", "C6",
    "S1", "S2", "S3",
    "M1", "M2", "M3",
)
NIST_NAMESPACE_TLS = "tls_named_groups"
NIST_NAMESPACE_SSH = "ssh_kex_methods"
NIST_NAMESPACE_IKE = "ike_groups"


def rel(path: Path) -> str:
    try:
        return str(path.resolve().relative_to(ROOT))
    except ValueError:
        return str(path)


def now_utc() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def read_json(path: Path) -> dict[str, Any] | None:
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError):
        return None
    return data if isinstance(data, dict) else None


def fast_pass_evidence_roots() -> list[Path]:
    """Run-id evidence roots in chronological order (base evidence, retries)."""
    base = OVERLAY_DIR / "fast-pass"
    roots: list[Path] = []
    if not base.is_dir():
        return roots
    for run_dir in sorted(p for p in base.iterdir() if p.is_dir()):
        summary = read_json(run_dir / "summary.json") or {}
        if summary.get("void"):
            continue
        for candidate in sorted(p for p in run_dir.iterdir() if p.is_dir()):
            if candidate.name == "evidence" or (candidate.name.startswith("retry-") and candidate.name.endswith("-evidence")):
                roots.append(candidate)
    return roots


def _merge_evidence_root(out: dict[str, dict[str, Any]], root: Path) -> None:
    for path in sorted((root / "profile-checks-v2").glob("*/profile-checks.json")):
        data = read_json(path)
        if not data:
            continue
        key = str(data.get("case_key") or "")
        if key:
            out.setdefault(key, {}).update(data)
    for path in sorted((root / "profile-1.1").glob("*/measurements.json")):
        data = read_json(path)
        if not data:
            continue
        key = str(data.get("case_key") or "")
        if key:
            out.setdefault(key, {}).update(data)


def load_measurements() -> dict[str, dict[str, Any]]:
    """Load baseline staged evidence and run-id fast-pass evidence keyed by case key."""
    out: dict[str, dict[str, Any]] = {}
    _merge_evidence_root(out, ROOT / "index/results/evidence")
    for root in fast_pass_evidence_roots():
        _merge_evidence_root(out, root)
    return out


def update_measurement(case_key: str, fields: dict[str, Any], *, root_dir: Path | None = None) -> Path:
    slug = case_key.replace("/", "-")
    base = Path(root_dir) if root_dir is not None else STAGED_11_DIR
    out_dir = base / slug
    out_dir.mkdir(parents=True, exist_ok=True)
    path = out_dir / "measurements.json"
    current = read_json(path) or {}
    current.update(fields)
    current.update({
        "profile_checks_version": "1.1",
        "case_key": case_key,
        "measured_at": fields.get("measured_at") or current.get("measured_at") or now_utc(),
    })
    path.write_text(json.dumps(current, indent=2, sort_keys=False) + "\n", encoding="utf-8")
    return path


def build_case_map() -> dict[str, tuple[dict[str, Any], dict[str, Any]]]:
    out: dict[str, tuple[dict[str, Any], dict[str, Any]]] = {}
    for product in lib.load_products():
        for case in product.get("cases") or []:
            if isinstance(case, dict):
                out[lib.case_key(product, case)] = (product, case)
    return out


def selected_finding(raw: dict[str, Any] | None, row: dict[str, Any]) -> dict[str, Any]:
    findings = [f for f in ((raw or {}).get("findings") or []) if isinstance(f, dict)]
    fid = str(row.get("finding_id") or "")
    for finding in findings:
        if finding.get("id") == fid:
            return finding
    return findings[0] if findings else {}


def tls_evidence(raw: dict[str, Any] | None, row: dict[str, Any]) -> dict[str, Any]:
    finding = selected_finding(raw, row)
    ev = finding.get("evidence") if isinstance(finding.get("evidence"), dict) else {}
    if ev.get("protocol") == "tls":
        return ev
    for item in (raw or {}).get("findings") or []:
        if not isinstance(item, dict):
            continue
        candidate = item.get("evidence") if isinstance(item.get("evidence"), dict) else {}
        if candidate.get("protocol") == "tls":
            return candidate
    return ev if isinstance(ev, dict) else {}


def detect_protocol(
    row: dict[str, Any],
    product: dict[str, Any] | None,
    case: dict[str, Any] | None,
    raw: dict[str, Any] | None,
) -> str:
    if product is not None and lib.measurement_kind(product) == "transaction-signatures":
        return "blockchain"
    finding = selected_finding(raw, row)
    ev = finding.get("evidence") if isinstance(finding.get("evidence"), dict) else {}
    protocol = str(ev.get("protocol") or "")
    if protocol in ("tls", "ssh", "ike"):
        return protocol
    if protocol == "blockchain":
        return "blockchain"
    fid = str(row.get("finding_id") or "")
    check = str((case or {}).get("check") or finding.get("check") or "")
    harness = str((case or {}).get("harness") or "")
    pid = str(row.get("id") or "")
    if fid.startswith("ssh") or harness == "server-ssh" or pid in ("openssh", "dropbear"):
        return "ssh"
    if fid.startswith("ike") or pid == "strongswan" or check == "ike":
        return "ike"
    if fid.startswith("wireguard") or pid == "wireguard" or check == "wireguard":
        return "wireguard"
    if protocol == "system-openssl" or fid.startswith(("system-openssl", "crypto-policy")):
        return "tls"
    if harness in ("client-tls", "server-tls") or check in ("tls", "outbound-tls"):
        return "tls"
    if pid in ("bitcoin-core", "ethereum-geth", "solana"):
        return "blockchain"
    return "tls" if str(row.get("key_exchange") or "") else "other"


def applies(check: dict[str, Any], role: str, protocol: str) -> bool:
    if protocol not in (check.get("protocols") or []):
        return False
    target = str(check.get("applies_to") or "both")
    return target == "both" or target == role


def clean_result(value: Any, allowed: tuple[str, ...]) -> str:
    text = str(value or "not_tested")
    return text if text in allowed else "not_tested"


def empty_payload(
    result: str,
    row: dict[str, Any],
    *,
    reason: str | None = None,
    evidence: list[str] | None = None,
    peers: list[dict[str, Any]] | None = None,
    repeats: int = 1,
    controls_passed: bool | None = None,
    **extra: Any,
) -> dict[str, Any]:
    raw = row.get("raw_report")
    paths = list(evidence or [])
    if raw and "2026-12-30" not in str(raw) and raw not in paths:
        paths.append(str(raw))
    payload: dict[str, Any] = {
        "result": result,
        "evidence": paths,
        "peers": peers if peers is not None else [{"stack": "unrecorded", "result": result}],
        "repeats": repeats,
        "controls_passed": controls_passed,
    }
    if reason:
        payload["reason"] = reason
    payload.update(extra)
    return payload


def snapshot_peers(row: dict[str, Any], cid: str, result: str) -> list[dict[str, Any]]:
    """Reference server peers the snapshot actually used, when recorded."""
    checks = row.get("checks") if isinstance(row.get("checks"), dict) else {}
    existing = checks.get(cid) if isinstance(checks.get(cid), dict) else {}
    peers = existing.get("peers")
    subject_stack = " ".join(
        part for part in (str(row.get("tls_library") or ""), str(row.get("tls_library_version") or "")) if part
    ).strip()
    kept: list[dict[str, Any]] = []
    if isinstance(peers, list):
        for peer in peers:
            if not isinstance(peer, dict):
                continue
            stack = str(peer.get("stack") or "").strip()
            if not stack or stack == "unrecorded" or (subject_stack and stack == subject_stack):
                continue
            kept.append(dict(peer))
    if kept:
        return kept
    return [{"stack": "peer not recorded in snapshot", "result": result}]


def label_snapshot_cell(payload: dict[str, Any], row: dict[str, Any], cid: str) -> dict[str, Any]:
    """Mark a cell derived from index/results/latest.json snapshot data."""
    raw = row.get("raw_report")
    version = str(row.get("pq_doctor_version") or "").strip()
    payload["source"] = "snapshot"
    payload["measured_at"] = str(row.get("tested_at") or "")
    payload["tool"] = f"pq-doctor {version}" if version else "pq-doctor unknown"
    if raw:
        payload["evidence"] = [str(raw)]
    payload["peers"] = snapshot_peers(row, cid, str(payload.get("result") or ""))
    return payload


class TierResolver:
    def __init__(self, as_of: str) -> None:
        self.as_of = as_of
        self.queries: list[dict[str, Any]] = []
        self.index: dict[tuple[str, str, str, str, str], int] = {}

    def add(
        self,
        namespace: str,
        identifier: str,
        *,
        use: str = "sign",
        parameters: dict[str, Any] | None = None,
        not_before: str | None = None,
    ) -> int:
        if not identifier:
            return -1
        key = (
            namespace,
            identifier,
            use,
            json.dumps(parameters or {}, sort_keys=True),
            not_before or "",
        )
        if key in self.index:
            return self.index[key]
        query: dict[str, Any] = {"namespace": namespace, "identifier": identifier, "use": use}
        if parameters:
            query["parameters"] = parameters
        if not_before:
            query["not_before"] = not_before
        self.index[key] = len(self.queries)
        self.queries.append(query)
        return self.index[key]

    def run(self) -> tuple[list[dict[str, Any]], str]:
        if not self.queries:
            return [], "0.1.0"
        results = tier_batch(self.queries, as_of=self.as_of)
        version = str(results[0].get("catalog_version") or "0.1.0") if results else "0.1.0"
        return results, version


def tier_result(tier: dict[str, Any] | None) -> tuple[str, dict[str, Any]]:
    status = str((tier or {}).get("status") or "")
    extra: dict[str, Any] = {}
    if status == "acceptable":
        return "pass", extra
    if status == "deprecated":
        extra["changes_on"] = (tier or {}).get("changes_on")
        return "deprecated", extra
    if status == "disallowed":
        return "fail", extra
    if status == "legacy_use":
        extra["note"] = (tier or {}).get("note") or "NIST status legacy_use"
        return "pass", extra
    if status == "not_in_nist_catalog":
        extra["reason"] = (tier or {}).get("note") or "group is not in the NIST catalog"
        extra["mapping_note"] = extra["reason"]
        return "not_in_nist_catalog", extra
    if status == "unknown_identifier":
        extra["reason"] = f"unknown_identifier: {((tier or {}).get('identifier') or 'identifier not in NIST catalog')}"
        return "not_tested", extra
    if status == "not_determined":
        missing = (tier or {}).get("missing") or []
        detail = (tier or {}).get("note") or "required parameter missing"
        extra["reason"] = "not_determined: " + detail + (f" ({', '.join(str(m) for m in missing)})" if missing else "")
        return "not_tested", extra
    if not tier:
        extra["reason"] = "no NIST tier result"
        return "not_tested", extra
    extra["reason"] = f"unmapped NIST status: {status or 'missing'}"
    return "not_tested", extra


def raw_chain_from_evidence(ev: dict[str, Any]) -> list[dict[str, Any]] | None:
    chain = ev.get("chain")
    if isinstance(chain, list) and chain:
        return [item for item in chain if isinstance(item, dict)]
    return None


def p256_ca_boolean(chain: list[dict[str, Any]] | None) -> bool | None:
    text = _p256_ca_text(chain)
    if text == "true":
        return True
    if text == "false":
        return False
    return None


DSA_EXACT_ALGORITHMS = {
    "dsa_sha1", "dsa_sha224", "dsa_sha256", "dsa_sha384", "dsa_sha512",
    "dsa", "ssh-dss",
}


def is_dsa_algorithm(value: str) -> bool:
    """Match only whole known DSA algorithm names from the mapping table."""
    return str(value or "").strip().lower() in DSA_EXACT_ALGORITHMS


def contrast_dsa(text: str) -> bool:
    return is_dsa_algorithm(text)


def weak_c5_observation(row: dict[str, Any], raw: dict[str, Any] | None, protocol: str, ev: dict[str, Any]) -> tuple[bool, list[str], bool]:
    """Return (failed, reasons, evidence_sufficient)."""
    reasons: list[str] = []
    fields: list[str] = []
    for name in (
        "certificate_key", "certificate_signature", "signature", "signature_default",
        "key_exchange", "signature_algorithms", "mldsa_signature_algorithms",
        "ssh_host_keys", "ssh_kex", "ike_groups",
    ):
        value = row.get(name)
        if isinstance(value, list):
            fields.extend(str(item) for item in value)
        elif value:
            fields.append(str(value))
    for finding in (raw or {}).get("findings") or []:
        if not isinstance(finding, dict):
            continue
        evidence = finding.get("evidence") if isinstance(finding.get("evidence"), dict) else {}
        for name in ("signature", "key_exchange", "tls12_key_exchange", "certificate_key"):
            if evidence.get(name):
                fields.append(str(evidence[name]))
        cert = evidence.get("cert") if isinstance(evidence.get("cert"), dict) else {}
        for name in ("key_algorithm", "signature_algorithm"):
            if cert.get(name):
                fields.append(str(cert[name]))
        for name in ("ssh_host_keys", "ssh_kex", "ike_groups"):
            values = evidence.get(name)
            if isinstance(values, list):
                fields.extend(str(item) for item in values)
    blob = " ".join(fields)
    if any(is_dsa_algorithm(value) for value in fields):
        reasons.append("DSA offered or accepted")
    lowered = blob.lower()
    for token in ("diffie-hellman-group1-sha1", "modp1024", "modp1536", "ffdhe1024", "ffdhe1536"):
        if token in lowered:
            reasons.append(f"weak group or method offered or accepted: {token}")
    if re.search(r"\b(?:ike[ _-]?)?group[ _-]?(22|23|24)\b", lowered):
        reasons.append("IKE group 22 to 24 offered or accepted")
    weak_ff = re.search(r"\b(?:ffdhe|modp|dh)(\d{3,4})\b", lowered)
    if weak_ff and int(weak_ff.group(1)) < 2048:
        reasons.append(f"finite-field group under 2048 bits: {weak_ff.group(0)}")
    min_bits = ev.get("ssh_group_exchange_min_bits")
    if min_bits is None and isinstance(row.get("ssh_group_exchange_min_bits"), int):
        min_bits = row.get("ssh_group_exchange_min_bits")
    if isinstance(min_bits, int) and min_bits < 2048:
        reasons.append(f"SSH group-exchange minimum under 2048 bits: {min_bits}")
    sufficient = False
    if protocol == "tls":
        sufficient = bool(ev.get("tls12_key_exchange") is not None or ev.get("tls12_refused") is not None)
    elif protocol == "ssh":
        sufficient = bool(ev.get("ssh_kex") or row.get("ssh_kex"))
    elif protocol == "ike":
        sufficient = bool(ev.get("key_exchange") or row.get("key_exchange"))
    return bool(reasons), reasons, sufficient


CLASSICAL_GROUPS = {"X25519", "SecP256r1", "SecP384r1", "SecP521r1", "X448"}
C4_STRONG_GROUPS = {"SecP384r1", "SecP521r1"}


def c4_rule_a3(payload: dict[str, Any] | None) -> dict[str, Any]:
    """C4: decided by the negotiated group on both reference peers (owner rule)."""
    if not isinstance(payload, dict):
        return {"result": "not_tested", "reason": "no classical-only reference-server handshake stored"}
    peer_attempts = payload.get("peer_attempts") if isinstance(payload.get("peer_attempts"), dict) else {}
    supported_groups: list[str] = []
    classical_shares: list[str] = []
    negotiated_by_peer: dict[str, list[str]] = {}
    hrr = False
    recorded_attempts: dict[str, list[dict[str, Any]]] = {}
    for peer, attempts in peer_attempts.items():
        groups_for_peer: list[str] = []
        recorded_for_peer: list[dict[str, Any]] = []
        for attempt in attempts or []:
            if not isinstance(attempt, dict):
                continue
            attempt_groups = [str(g) for g in (attempt.get("supported_groups") or [])]
            if not supported_groups:
                supported_groups = attempt_groups
            shares = [str(g) for g in (attempt.get("key_share_groups") or [])]
            if not classical_shares:
                classical_shares = [g for g in shares if g in CLASSICAL_GROUPS]
            if attempt.get("hello_retry_request"):
                hrr = True
            group = str(attempt.get("negotiated_group") or attempt.get("selected_group") or "")
            if group:
                groups_for_peer.append(group)
            copy = dict(attempt)
            copy["classical_preference_first"] = next((g for g in attempt_groups if g in CLASSICAL_GROUPS), None)
            recorded_for_peer.append(copy)
        negotiated_by_peer[str(peer)] = groups_for_peer
        recorded_attempts[str(peer)] = recorded_for_peer
    if not supported_groups:
        supported_groups = [str(g) for g in (payload.get("supported_groups") or [])]
    if not classical_shares:
        classical_shares = [g for g in (payload.get("key_share_groups") or []) if g in CLASSICAL_GROUPS]
    classical_preference_first = next((g for g in supported_groups if g in CLASSICAL_GROUPS), None)
    all_negotiated = [g for groups in negotiated_by_peer.values() for g in groups if g]
    tiers = {g in C4_STRONG_GROUPS for g in all_negotiated}
    peers_with_groups = [peer for peer, groups in negotiated_by_peer.items() if any(groups)]
    if not all_negotiated:
        result = "fail"
        reason = "no negotiated group captured on the classical-only reference peers"
    elif len(peers_with_groups) < max(1, len(negotiated_by_peer)):
        result = "interop_gap"
        reason = "one reference peer produced no negotiated group"
    elif len(tiers) > 1:
        result = "interop_gap"
        reason = f"peers negotiated different tiers: {', '.join(sorted(set(all_negotiated)))}"
    elif True in tiers:
        result = "pass"
        reason = ""
    else:
        result = "fail"
        reason = f"both peers negotiated a curve below secp384r1: {', '.join(sorted(set(all_negotiated)))}"
    out = dict(payload)
    out.update({
        "result": result,
        "peers": payload.get("peers") or [],
        "evidence": payload.get("evidence") or [],
        "repeats": payload.get("repeats") or 0,
        "controls_passed": payload.get("controls_passed"),
        "classical_key_shares": classical_shares,
        "classical_preference_first": classical_preference_first,
        "hrr": hrr,
        "highest_preference_classical_group": classical_preference_first or "",
        "negotiated_by_peer": negotiated_by_peer,
        "peer_attempts": recorded_attempts,
        "selection_basis": "negotiated group on both reference peers",
        "c4_rule": "negotiated_group",
    })
    if reason:
        out["reason"] = reason
    else:
        out.pop("reason", None)
    return out


def structured_result_from(payload: dict[str, Any] | None, check_id: str) -> dict[str, Any] | None:
    if not isinstance(payload, dict):
        return None
    result = clean_result(
        "could_not_test" if payload.get("result") == "unstable" else payload.get("result"),
        ("pass", "fail", "could_not_test", "interop_gap", "not_tested", "not_applicable", "deprecated", "not_in_nist_catalog"),
    )
    out: dict[str, Any] = {
        "result": result,
        "evidence": [str(item) for item in (payload.get("evidence") or [])],
        "peers": payload.get("peers") if isinstance(payload.get("peers"), list) else [],
        "repeats": int(payload.get("repeats") or 0),
        "controls_passed": payload.get("controls_passed"),
    }
    for extra in (
        "reason", "method", "pq_only_offer", "test_chain", "certificate_origin",
        "classical_path_exercised", "selected_group", "server_signature_algorithm",
        "p256_ca_in_chain", "chrome_date", "public_web_endpoint", "changes_on",
        "as_of", "catalog_version", "mapping_note", "note",
        "selected_groups", "peer_selected_groups", "supported_groups", "preference_only", "reference_server",
        "key_share_groups", "selection_basis", "server_groups", "reference_server_acceptance", "peer_attempts",
        "hello_retry_request", "first_key_share",
        "classical_control", "classical_key_shares", "classical_preference_first", "hrr",
        "highest_preference_classical_group", "highest_preference_qualifies",
        "negotiated_by_peer", "peer_attempts_recomputed",
        "interim_path_handshake", "ssh_host_keys", "ssh_negotiated_host_key",
        "ssh_host_key_tiers", "chosen_group", "evidence_commit", "parameter_sets",
        "cell_provenance", "controls_provenance", "attempt_attribution",
        "source", "measured_at", "tool", "derived_from", "source_check",
        "negotiated_group", "group_restriction", "wire_source",
        "signature_algorithms", "mldsa_signature_algorithms", "signature_algorithms_source",
        "clienthello_measured", "unmeasured_part", "peers_disagree", "go_peer_build",
        "classical_ca_control",
    ):
        if extra in payload:
            out[extra] = payload[extra]
    return out


def evaluate_structured(check_id: str, data: dict[str, Any], row: dict[str, Any]) -> dict[str, Any] | None:
    field = {
        "K1": "default_handshake",
        "K2": "pq_only_handshake",
        "K3": "retry_handshake",
        "A5": "mtls_handshake",
        "A1": "client_signature_algorithms",
        "A2": "mldsa_chain_handshake",
        "C1": "classical_tier",
        "C5": "mitigate_now",
    }.get(check_id)
    if field and isinstance(data.get(field), dict):
        raw_payload = data[field]
        result = clean_result(
            "could_not_test" if raw_payload.get("result") == "unstable" else raw_payload.get("result"),
            ("pass", "fail", "could_not_test", "not_tested", "interop_gap", "deprecated", "not_in_nist_catalog"),
        )
        payload = structured_result_from(raw_payload, check_id) or empty_payload(result, row)
        payload["result"] = result
        if check_id == "A2" and isinstance(raw_payload.get("certificate"), dict):
            payload["certificate"] = raw_payload["certificate"]
        if check_id == "K2" and row.get("role") == "client":
            offer = data.get("pq_only_offer", raw_payload.get("pq_only_offer"))
            if isinstance(offer, bool):
                payload["pq_only_offer"] = offer
            elif result == "pass":
                payload["result"] = "not_tested"
                payload["reason"] = "pq_only_offer was not recorded"
        return payload
    if check_id == "A6" and isinstance(data.get("signature_cases"), dict):
        cases = data["signature_cases"]
        entries = [cases.get(name) for name in ("all_mldsa_44", "all_mldsa_65", "all_mldsa_87")]
        present = [entry for entry in entries if isinstance(entry, dict)]
        if not present:
            return None
        commits = {str(entry.get("evidence_commit") or "") for entry in entries if isinstance(entry, dict)}
        measured_flags = all(isinstance(entry, dict) and entry.get("a6_measured") is True for entry in entries)
        if not measured_flags or len(commits) != 1 or not evidence_commit_is_current(next(iter(commits)) if commits else ""):
            return empty_payload(
                "not_tested", row,
                reason="A6 evidence from before the corrected harness commit is not used; rerun required",
            )
        statuses = [str(entry.get("result") or "") for entry in present]
        if len(present) != 3:
            result = "could_not_test"
        elif "unstable" in statuses:
            result = "could_not_test"
        elif any(status == "fail" for status in statuses):
            result = "fail"
        elif all(status == "pass" for status in statuses):
            result = "pass"
        else:
            result = "could_not_test"
        peers: list[dict[str, Any]] = []
        evidence: list[str] = []
        for entry in present:
            evidence.extend(str(item) for item in (entry.get("evidence") or []))
            for peer in entry.get("peers") or []:
                if isinstance(peer, dict) and peer.get("stack") not in [p.get("stack") for p in peers]:
                    peers.append({"stack": peer.get("stack") or "unknown", "result": peer.get("result") or "unknown"})
        payload = empty_payload(
            result,
            row,
            evidence=evidence or None,
            peers=peers or None,
            repeats=min(int(entry.get("repeats") or 0) for entry in present),
            controls_passed=all(entry.get("controls_passed") is True for entry in present),
        )
        payload["parameter_sets"] = {
            name: str((cases.get(name) or {}).get("result") or "not_tested")
            for name in ("all_mldsa_44", "all_mldsa_65", "all_mldsa_87")
        }
        commits = {str((cases.get(name) or {}).get("evidence_commit") or "") for name in ("all_mldsa_44", "all_mldsa_65", "all_mldsa_87")}
        if len(commits) == 1 and "" not in commits:
            payload["evidence_commit"] = next(iter(commits))
        for entry in present:
            if isinstance(entry.get("cell_provenance"), dict):
                payload["cell_provenance"] = entry["cell_provenance"]
                break
        for entry in present:
            if isinstance(entry.get("controls_provenance"), dict):
                payload["controls_provenance"] = entry["controls_provenance"]
                break
        for entry in present:
            if isinstance(entry.get("go_peer_build"), dict):
                payload["go_peer_build"] = entry["go_peer_build"]
                break
        merged_attribution = []
        for entry in present:
            for item in (entry.get("attempt_attribution") or []):
                if isinstance(item, dict):
                    merged_attribution.append(item)
        if merged_attribution:
            payload["attempt_attribution"] = merged_attribution
        if result in ("could_not_test", "fail"):
            reasons = [
                str((cases.get(name) or {}).get("reason") or "")
                for name in ("all_mldsa_44", "all_mldsa_65", "all_mldsa_87")
            ]
            reason = next((r for r in reasons if r), "")
            if reason:
                payload["reason"] = reason
        return payload
    return None


def build_plan(
    row: dict[str, Any],
    product: dict[str, Any] | None,
    case: dict[str, Any] | None,
    measurement: dict[str, Any],
    resolver: TierResolver,
) -> dict[str, Any]:
    raw = read_json(ROOT / str(row["raw_report"])) if row.get("raw_report") and (ROOT / str(row["raw_report"])).is_file() else None
    protocol = detect_protocol(row, product, case, raw)
    role = str(row.get("role") or "")
    ev = tls_evidence(raw, row)
    if protocol == "ssh":
        finding = selected_finding(raw, row)
        ev = finding.get("evidence") if isinstance(finding.get("evidence"), dict) else {}
    elif protocol == "ike":
        finding = selected_finding(raw, row)
        ev = finding.get("evidence") if isinstance(finding.get("evidence"), dict) else {}
    plan: dict[str, Any] = {
        "row": row, "product": product, "case": case, "measurement": measurement,
        "raw": raw, "protocol": protocol, "role": role, "evidence": ev,
    }
    # C1 key-exchange query
    key_exchange = str(measurement.get("key_exchange") or row.get("key_exchange") or "")
    if protocol in ("tls", "ssh", "ike") and key_exchange:
        ns = {"tls": NIST_NAMESPACE_TLS, "ssh": NIST_NAMESPACE_SSH, "ike": NIST_NAMESPACE_IKE}[protocol]
        plan["c1_query"] = resolver.add(ns, key_exchange, use="ke-initiate")
    plan["key_exchange"] = key_exchange
    # Certificate origin: product_default for SSH host keys and host rows with own cert;
    # harness for server-tls and mobile harness certificates; public for endpoints.
    origin = measurement.get("certificate_origin")
    if not origin:
        # Harness/server rows (including OS base-image rows that run the
        # harness's own local TLS server) carry the harness certificate unless
        # a no-certificate product_default run actually captured a product cert.
        if protocol == "ssh":
            origin = None
        elif row.get("test_certificate") is True:
            origin = "harness"
        elif protocol == "tls" and role == "server":
            origin = "harness"
    plan["certificate_origin"] = origin
    # SSH host keys and negotiated host key
    ssh_host_keys = list(measurement.get("ssh_host_keys") or row.get("ssh_host_keys") or ev.get("ssh_host_keys") or [])
    plan["ssh_host_keys"] = [str(x) for x in ssh_host_keys]
    detail = str(row.get("detail") or selected_finding(raw, row).get("detail") or "")
    negotiated = str(measurement.get("ssh_negotiated_host_key") or "")
    if not negotiated:
        m = re.search(r"host key\s+([A-Za-z0-9_.@+-]+)", detail)
        if m:
            negotiated = m.group(1)
    plan["ssh_negotiated_host_key"] = negotiated
    plan["ssh_host_queries"] = {
        host: resolver.add("ssh_host_key_types", host, use="sign")
        for host in dict.fromkeys(plan["ssh_host_keys"] + ([negotiated] if negotiated else []))
    }
    # C2 TLS leaf key and handshake signature
    cert = ev.get("cert") if isinstance(ev.get("cert"), dict) else {}
    leaf_key = str(measurement.get("leaf_key") or cert_key_type(cert) if cert else "")
    if leaf_key in ("", "unknown"):
        leaf_key = ""
    if not leaf_key and origin == "product_default":
        leaf_key = str(row.get("certificate_key") or "")
    signature = str(measurement.get("handshake_signature") or ev.get("signature") or "")
    if not signature and origin == "product_default":
        signature = str(row.get("signature") or "")
    plan["leaf_key"] = leaf_key
    plan["handshake_signature"] = signature
    params = leaf_key_parameters(leaf_key)
    plan["leaf_query"] = resolver.add("certificate_key_types", leaf_key, use="sign") if leaf_key else -1
    plan["handshake_query"] = resolver.add(
        "handshake_signature_algorithms", signature, use="sign", parameters=params or None
    ) if signature else -1
    # C3 chain
    chain = measurement.get("chain") if isinstance(measurement.get("chain"), list) else raw_chain_from_evidence(ev)
    if chain is None and raw is not None and role == "server" and protocol == "tls":
        chain = raw_chain_from_evidence(tls_evidence(raw, row))
    plan["chain"] = chain
    plan["chain_queries"] = []
    if isinstance(chain, list):
        for cert_item in chain:
            if not isinstance(cert_item, dict):
                continue
            is_ca = cert_item.get("is_ca", cert_item.get("ca"))
            # C3 judges CA keys in the served chain; skip a non-CA leaf when
            # the chain also contains CA certificates (self-signed lone leaves
            # still count as their own CA for chain tier purposes).
            if is_ca is False and len(chain) > 1:
                continue
            kt = cert_key_type(cert_item)
            plan["chain_queries"].append({
                "key_type": kt,
                "is_ca": is_ca,
                "subject": cert_item.get("subject"),
                "query": resolver.add("certificate_key_types", kt, use="sign") if kt and kt != "unknown" else -1,
            })
    plan["p256_ca_in_chain"] = p256_ca_boolean(chain)
    return plan


CONSISTENCY_THRESHOLD = "b6c88a5e"
GATED_CHECKS = ("K2", "K3", "A3", "A5", "A6", "C4", "C6")
MEASURED_GATED_CHECKS = ("K1", "K2", "K3", "A3", "A5", "A6", "A1", "A2", "C4", "C6", "C1", "C5")
R1_HANDSHAKE_CHECKS = ("K2", "K3", "A3", "A5", "A6", "C6")
_ANCESTOR_CACHE: dict[str, bool] = {}


def evidence_commit_is_current(commit: str | None) -> bool:
    value = str(commit or "").strip()
    if not value:
        return False
    if value in _ANCESTOR_CACHE:
        return _ANCESTOR_CACHE[value]
    try:
        proc = subprocess.run(
            ["git", "merge-base", "--is-ancestor", CONSISTENCY_THRESHOLD, value],
            cwd=str(ROOT), text=True, capture_output=True, timeout=30,
        )
        ok = proc.returncode == 0
    except Exception:  # noqa: BLE001
        ok = False
    _ANCESTOR_CACHE[value] = ok
    return ok


def _read_new_evidence(evidence_paths: list[str]) -> list[tuple[str, str]]:
    texts: list[tuple[str, str]] = []
    for raw_path in evidence_paths:
        path_text = str(raw_path)
        if "2026-12-30" in path_text or "2026-12-29" in path_text:
            continue
        path = ROOT / path_text
        if not path.is_file():
            continue
        try:
            if path.stat().st_size > 2_000_000:
                continue
            texts.append((path_text, path.read_text(encoding="utf-8", errors="replace")))
        except OSError:
            continue
    return texts


def extract_tls_alert_and_hello(evidence_paths: list[str]) -> tuple[str, bool, bool, str]:
    text = "\n".join(body for _, body in _read_new_evidence(evidence_paths))
    alert = ""
    m = re.search(r"(?:fatal|TLS 1\.3|TLS 1\.2|TLSv1\.[0-9])?\s*Alert(?:\s*\[length\s*[0-9a-fA-F]+\])?(?:,\s*(?:fatal\s+)?([a-z_]+))?", text, re.I)
    if m:
        alert = m.group(1) or "alert"
    for name in (
        "certificate_required", "handshake_failure", "insufficient_security", "protocol_version",
        "unexpected_message", "decode_error", "internal_error", "unrecognized_name",
        "bad_certificate", "unknown_ca", "no suitable signature algorithm",
        "no shared cipher", "no shared signature algorithms",
    ):
        if name.lower() in text.lower():
            alert = name if not alert or alert == "alert" else alert
            break
    hello = bool(re.search(r"ClientHello|ServerHello|HelloRetryRequest|request kex=|TLS handshake error", text))
    has_close = bool(re.search(r"\b(clos(?:e|ed)|reset|timed out|timeout|refused|non-tls|unexpected eof|broken pipe)\b", text, re.I))
    return alert, hello, has_close, text


def extract_client_error_capture(evidence_paths: list[str]) -> str:
    for _, body in _read_new_evidence(evidence_paths):
        for line in body.splitlines():
            line = line.strip()
            if not line or line.startswith(("attempt_id=", "Bun v", "Node.js v")):
                continue
            return line[:400]
    return ""


PROXY_ACCEPT_RE = re.compile(
    r"attempt_id=([^\s]+) proxy_accept client=(\S+) upstream=(\S+) "
    r"upstream_local=(\S+) client_hello_random=([0-9a-fA-F]*)"
)
HEX_LINE_RE = re.compile(r"^\s+(?:[0-9a-fA-F]{2}(?:\s+|$))+$")


def _raw_server_log(text: str, attempt_id: str) -> str | None:
    match = re.search(
        rf"attempt_id={re.escape(attempt_id)} raw_server_log_begin\n(.*?)\nattempt_id={re.escape(attempt_id)} raw_server_log_end",
        text, re.S,
    )
    return match.group(1) if match else None


def _openssl_client_hello_randoms(text: str) -> set[str]:
    lines = text.splitlines()
    randoms: set[str] = set()
    i = 0
    while i < len(lines):
        if "Handshake" in lines[i] and "ClientHello" in lines[i]:
            values: list[int] = []
            j = i + 1
            while j < len(lines) and HEX_LINE_RE.match(lines[j]):
                values.extend(int(tok, 16) for tok in lines[j].split())
                j += 1
            if len(values) >= 38 and values[0] == 1:
                randoms.add("".join(f"{b:02x}" for b in values[6:38]))
            i = j
        else:
            i += 1
    return randoms


def _go_remote_addresses(text: str) -> set[str]:
    return set(re.findall(r"tcp_accept remote=(\S+)", text))


def consistency_gate_violations(cases: dict[str, dict[str, Any]], rows: list[dict[str, Any]]) -> dict[str, list[dict[str, str]]]:
    by_key = {str(row.get("key")): row for row in rows}
    violations: dict[str, list[dict[str, str]]] = {
        "a2_a6": [], "evidence_commit": [], "fail_without_capture": [], "attempt_attribution": [],
        "missing_reason": [], "evidence_or_source": [],
    }
    param_field = {"ML-DSA-44": "all_mldsa_44", "ML-DSA-65": "all_mldsa_65", "ML-DSA-87": "all_mldsa_87"}
    for key, item in sorted(cases.items()):
        checks = item.get("checks") or {}
        row = by_key.get(key) or {}
        # Gate a: A2 pass and A6 fail at the parameter set A2 used.
        a2 = checks.get("A2") or {}
        a6 = checks.get("A6") or {}
        if a2.get("result") == "pass":
            chain = row.get("signature_mldsa_chain") if isinstance(row.get("signature_mldsa_chain"), dict) else {}
            used = str(chain.get("certificate_key") or row.get("certificate_key") or "ML-DSA-65")
            field_name = param_field.get(used, "all_mldsa_65")
            param_results = a6.get("parameter_sets") or {}
            if str(param_results.get(field_name) or "") == "fail":
                violations["a2_a6"].append({"row": key, "parameter_set": used, "a6_field": field_name})
        # Gate b: gated measured cells must carry evidence commit >= b6c88a5e.
        for cid in MEASURED_GATED_CHECKS:
            payload = checks.get(cid) or {}
            if str(payload.get("source") or "") == "snapshot" and not payload.get("cell_provenance"):
                continue
            result = str(payload.get("result") or "")
            if result in ("not_applicable",):
                continue
            if result in ("pass", "fail", "could_not_test") or payload.get("evidence_commit"):
                commit = str(payload.get("evidence_commit") or "")
                if not evidence_commit_is_current(commit):
                    violations["evidence_commit"].append({"row": key, "check": cid, "result": result, "evidence_commit": commit or "missing"})
        # Gate c: a fail needs a captured TLS alert or a hello.
        for cid in MEASURED_GATED_CHECKS:
            payload = checks.get(cid) or {}
            if str(payload.get("source") or "") == "snapshot" and not payload.get("cell_provenance"):
                continue
            if str(payload.get("result") or "") != "fail":
                continue
            if cid == "A6" and isinstance(payload.get("parameter_sets"), dict):
                # inspect aggregate evidence; parameter-level entries share it
                pass
            alert, hello, _, _ = extract_tls_alert_and_hello(list(payload.get("evidence") or []))
            client_error = extract_client_error_capture(list(payload.get("evidence") or []))
            if not alert and not hello and not client_error:
                violations["fail_without_capture"].append({"row": key, "check": cid, "evidence": ", ".join(payload.get("evidence") or []) or "none"})
        # Gate e: every fail/could_not_test cell carries a one-line reason.
        for cid, payload in checks.items():
            if not isinstance(payload, dict):
                continue
            result = str(payload.get("result") or "")
            if result in ("fail", "could_not_test") and not str(payload.get("reason") or "").strip():
                violations["missing_reason"].append({"row": key, "check": cid, "result": result})
        # Gate f: every positive/negative cell has evidence provenance or an explicit snapshot source.
        for cid, payload in checks.items():
            if not isinstance(payload, dict):
                continue
            result = str(payload.get("result") or "")
            if result not in ("pass", "fail", "deprecated", "interop_gap", "not_in_nist_catalog"):
                continue
            evidence = [str(item) for item in (payload.get("evidence") or []) if str(item).strip()]
            snapshot_source = str(payload.get("source") or "") == "snapshot"
            measured_at = str(payload.get("measured_at") or "").strip()
            if not evidence and not (snapshot_source and measured_at):
                violations["evidence_or_source"].append({
                    "row": key, "check": cid, "result": result,
                    "evidence": "none", "source": str(payload.get("source") or ""),
                    "measured_at": measured_at,
                })
        # Gate d: each measured attempt carries an attempt id in both client and server captures.
        for cid in MEASURED_GATED_CHECKS:
            payload = checks.get(cid) or {}
            if str(payload.get("source") or "") == "snapshot" and not payload.get("cell_provenance"):
                continue
            result = str(payload.get("result") or "")
            if result not in ("pass", "fail", "could_not_test"):
                continue
            attributions = payload.get("attempt_attribution")
            if not isinstance(attributions, list) or not attributions:
                violations["attempt_attribution"].append({
                    "row": key, "check": cid, "attempt_id": "",
                    "reason": "no attempt attribution recorded",
                })
                continue
            for item in attributions:
                if not isinstance(item, dict):
                    continue
                attempt_id = str(item.get("attempt_id") or "")
                peer = str(item.get("peer") or "")
                reason = ""
                if not attempt_id:
                    reason = "attempt id missing"
                elif not item.get("resumption_disabled"):
                    reason = "TLS tickets/session resumption not disabled"
                else:
                    client_paths = [str(item.get("client_stdout") or ""), str(item.get("client_stderr") or "")]
                    client_ok = False
                    for pth in client_paths:
                        if pth and (ROOT / pth).is_file():
                            try:
                                if attempt_id in (ROOT / pth).read_text(encoding="utf-8", errors="replace"):
                                    client_ok = True
                                    break
                            except OSError:
                                pass
                    if not client_ok:
                        reason = "client capture lacks attempt id"
                    else:
                        server_path = str(item.get("server_log") or "")
                        server_file = ROOT / server_path if server_path else None
                        if not server_file or not server_file.is_file():
                            reason = "server log missing"
                        else:
                            text = server_file.read_text(encoding="utf-8", errors="replace")
                            found = set(re.findall(r"attempt_id=([A-Za-z0-9._-]+)", text))
                            if attempt_id not in text:
                                reason = "server log lacks attempt id"
                            elif found and found != {attempt_id}:
                                reason = f"server log mixes attempt ids: {sorted(found)}"
                            else:
                                raw = _raw_server_log(text, attempt_id)
                                accepts = PROXY_ACCEPT_RE.findall(text)
                                raw_has_tls = bool(re.search(
                                    r"ClientHello|tcp_accept remote=|request kex=|TLS handshake error|<<< TLS|>>> TLS",
                                    raw,
                                ))
                                if raw is None:
                                    reason = "raw server log section missing"
                                elif not accepts and raw_has_tls:
                                    reason = "server log lacks proxy connection marker"
                                elif accepts:
                                    if peer == "openssl":
                                        randoms = _openssl_client_hello_randoms(raw)
                                        for acc in accepts:
                                            proxy_random = acc[4].lower()
                                            if not re.fullmatch(r"[0-9a-f]{64}", proxy_random):
                                                reason = "proxy did not log a ClientHello random"
                                                break
                                            if proxy_random not in randoms:
                                                reason = "server ClientHello random does not match proxy wire random"
                                                break
                                    elif peer == "go":
                                        remotes = _go_remote_addresses(raw)
                                        for acc in accepts:
                                            local = acc[3]
                                            if local not in remotes:
                                                reason = f"Go remote address {local} not found in server log"
                                                break
                                    else:
                                        reason = f"unknown peer {peer!r}"
                if reason:
                    violations["attempt_attribution"].append({
                        "row": key, "check": cid, "attempt_id": attempt_id, "reason": reason,
                    })
    return violations


def compute_row(plan: dict[str, Any], results: list[dict[str, Any]], checks_def: list[dict[str, Any]], as_of: str, catalog_version: str) -> dict[str, Any]:
    row = plan["row"]
    role = plan["role"]
    protocol = plan["protocol"]
    measurement = plan["measurement"]
    ev = plan["evidence"]
    raw = plan["raw"]
    by_id = {c["id"]: c for c in checks_def}

    def tier_at(index: int) -> dict[str, Any] | None:
        if index is None or index < 0 or index >= len(results):
            return None
        result = dict(results[index])
        result.setdefault("namespace", "")
        result.setdefault("identifier", "")
        return result

    def dated_payload(check_id: str, result: str, extra: dict[str, Any], reason: str | None = None) -> dict[str, Any]:
        values = dict(extra)
        reason_value = reason if reason is not None else values.pop("reason", None)
        values.pop("reason", None)
        payload = empty_payload(result, row, reason=reason_value, **values)
        payload["as_of"] = as_of
        payload["catalog_version"] = catalog_version
        return payload

    transport = protocol in ("tls", "ssh", "ike")
    checks: dict[str, dict[str, Any]] = {}
    for check in checks_def:
        cid = str(check["id"])
        if not transport:
            checks[cid] = empty_payload("not_applicable", row, reason=f"protocol {protocol} is not in this check's protocols")
            continue
        if not applies(check, role, protocol):
            reason = f"role {role} does not apply" if protocol in (check.get("protocols") or []) else f"protocol {protocol} does not apply"
            checks[cid] = empty_payload("not_applicable", row, reason=reason)
            continue
        if cid == "K1":
            measured = evaluate_structured("K1", measurement, row)
            if measured is not None:
                checks[cid] = measured
            else:
                verdict = str(row.get("verdict") or "unknown")
                result = "pass" if verdict == "ready" and plan["key_exchange"] else "fail" if verdict in ("not_ready", "partial") else "could_not_test" if verdict == "unknown" else "not_tested"
                extra = {"method": plan["key_exchange"]} if protocol == "ssh" and plan["key_exchange"] else {}
                checks[cid] = empty_payload(result, row, **extra)
        elif cid in ("K2", "K3", "A5", "A6"):
            payload = evaluate_structured(cid, measurement, row)
            if payload is None:
                payload = empty_payload("not_tested", row, reason="no structured measurement stored")
            checks[cid] = payload
        elif cid == "K4":
            if protocol == "ssh":
                kex = [str(x) for x in (row.get("ssh_kex") or ev.get("ssh_kex") or [])]
                has_mlkem1024 = any("mlkem1024" in item.lower().replace("-", "").replace("_", "") for item in kex)
                negotiated = plan["key_exchange"].lower().replace("-", "").replace("_", "")
                if has_mlkem1024 and "mlkem1024" in negotiated:
                    checks[cid] = empty_payload("pass", row)
                else:
                    checks[cid] = empty_payload(
                        "not_tested",
                        row,
                        reason="no ML-KEM-1024 key exchange method offered by this implementation",
                    )
            else:
                cnsa = row.get("cnsa2_verdict")
                cnsa_kex = str(row.get("cnsa2_key_exchange") or "").upper().replace("-", "").replace("_", "")
                if cnsa == "ready" and "MLKEM1024" in cnsa_kex:
                    checks[cid] = empty_payload("pass", row)
                elif "pure ml-kem-1024-only handshake was rejected" in str(row.get("cnsa2_detail") or "").lower():
                    checks[cid] = empty_payload("fail", row)
                else:
                    checks[cid] = empty_payload("not_tested", row, reason="no handshake at ML-KEM-1024 recorded")
        elif cid == "A1":
            measured = evaluate_structured("A1", measurement, row) if role == "client" else None
            if role != "client":
                checks[cid] = empty_payload("not_applicable", row, reason="role server does not apply")
            elif measured is not None:
                checks[cid] = measured
            elif "signature_algorithms" not in row and "mldsa_signature_algorithms" not in row:
                checks[cid] = empty_payload("not_tested", row, reason="ClientHello signature_algorithms not captured")
            else:
                algorithms = [str(a) for a in (row.get("signature_algorithms") or [])]
                mldsa = [str(a) for a in (row.get("mldsa_signature_algorithms") or [])]
                offered = mldsa or [a for a in algorithms if "ML-DSA" in a.upper()]
                result = "pass" if offered else "fail" if (algorithms or "signature_algorithms" in row) else "not_tested"
                checks[cid] = empty_payload(result, row, reason=None if offered else "no ML-DSA signature algorithm listed")
        elif cid == "A2":
            measured = evaluate_structured("A2", measurement, row) if role == "client" else None
            if role != "client":
                checks[cid] = empty_payload("not_applicable", row, reason="role server does not apply")
            elif measured is not None:
                checks[cid] = measured
            elif row.get("signature_verdict") == "interop_gap" and isinstance(row.get("interop_gap_evidence"), dict):
                checks[cid] = empty_payload("interop_gap", row)
            else:
                chain = row.get("signature_mldsa_chain")
                if not isinstance(chain, dict):
                    result = "could_not_test" if row.get("signature_verdict") in ("unknown", "interop_gap") else "not_tested"
                    checks[cid] = empty_payload(result, row, reason="all-ML-DSA chain result not stored")
                else:
                    value = str(chain.get("signature_verdict") or "")
                    result = "pass" if value == "ready" else "fail" if value == "not_ready" else "could_not_test" if value == "unknown" else "not_tested"
                    checks[cid] = empty_payload(result, row)
        elif cid == "A3":
            if role != "client":
                checks[cid] = empty_payload("not_applicable", row, reason="role server does not apply")
            else:
                measured = structured_result_from(measurement.get("a3_p384_chain"), "A3")
                if measured is not None:
                    test_chain = measured.get("test_chain") or measurement.get("test_chain")
                    ca_key = str((test_chain or {}).get("ca_key") if isinstance(test_chain, dict) else "")
                    if measured["result"] == "pass" and not re.search(r"(P-384|RSA[- ]?(3072|[4-9][0-9]{3}|[1-9][0-9]{4,}))", ca_key, re.I):
                        measured["result"] = "could_not_test"
                        measured["reason"] = "test_chain.ca_key is not P-384 or RSA 3072 bits or larger"
                    if test_chain:
                        measured["test_chain"] = test_chain
                    checks[cid] = measured
                else:
                    old = row.get("signature_mixed_chain")
                    if isinstance(old, dict) and old.get("signature_verdict") == "ready":
                        checks[cid] = empty_payload(
                            "not_tested", row,
                            reason="mixed chain CA key is not recorded as P-384 or RSA 3072 bits or larger (old P-256 test chain)",
                        )
                    elif isinstance(old, dict) and old.get("signature_verdict") == "not_ready":
                        checks[cid] = empty_payload("fail", row)
                    else:
                        checks[cid] = empty_payload("not_tested", row, reason="no P-384 or RSA 3072+ mixed-chain measurement stored")
        elif cid == "A4":
            if role != "server":
                checks[cid] = empty_payload("not_applicable", row, reason="role client does not apply")
            else:
                sig = str(row.get("signature_verdict") or "")
                has_mldsa_cert = bool(row.get("signature_mldsa") or row.get("certificate_key"))
                if sig in ("ready", "partial") and has_mldsa_cert:
                    checks[cid] = empty_payload("pass", row)
                elif sig in ("not_ready", "partial"):
                    checks[cid] = empty_payload("fail", row)
                elif sig in ("unknown", "not_measured"):
                    checks[cid] = empty_payload("could_not_test", row)
                else:
                    checks[cid] = empty_payload("not_tested", row, reason="no signature measurement stored")
        elif cid == "R1":
            checks[cid] = empty_payload("not_applicable", row)
        elif cid == "C1":
            measured = evaluate_structured("C1", measurement, row)
            if measured is not None:
                checks[cid] = measured
            else:
                tier = tier_at(plan.get("c1_query", -1))
                if not plan["key_exchange"]:
                    checks[cid] = dated_payload(cid, "not_tested", {}, reason="no key exchange recorded")
                elif tier is None:
                    checks[cid] = dated_payload(cid, "not_tested", {}, reason="no NIST tier result")
                else:
                    result, extra = tier_result(tier)
                    if result == "not_in_nist_catalog":
                        extra["mapping_note"] = extra.get("reason")
                    checks[cid] = dated_payload(cid, result, extra, reason=extra.get("reason"))
        elif cid == "C2":
            if role != "server":
                checks[cid] = empty_payload("not_applicable", row, reason="role client does not apply")
            else:
                origin = plan.get("certificate_origin")
                if origin == "harness":
                    checks[cid] = dated_payload(
                        cid, "not_tested", {"certificate_origin": origin},
                        reason="certificate supplied by the harness",
                    )
                elif protocol == "ssh":
                    host_tiers = []
                    for host, idx in plan.get("ssh_host_queries", {}).items():
                        tier = tier_at(idx)
                        r, extra = tier_result(tier)
                        entry = {"identifier": host, "result": r, "status": (tier or {}).get("status")}
                        if extra:
                            entry.update(extra)
                        host_tiers.append(entry)
                    negotiated = plan.get("ssh_negotiated_host_key") or ""
                    idx = plan.get("ssh_host_queries", {}).get(negotiated, -1)
                    tier = tier_at(idx)
                    if not negotiated:
                        extra = {"ssh_host_key_tiers": host_tiers}
                        if origin is not None:
                            extra["certificate_origin"] = origin
                        checks[cid] = dated_payload(
                            cid, "not_tested", extra,
                            reason="negotiated SSH host-key type not recorded",
                        )
                    elif tier is None:
                        extra = {"ssh_host_key_tiers": host_tiers}
                        if origin is not None:
                            extra["certificate_origin"] = origin
                        checks[cid] = dated_payload(
                            cid, "not_tested", extra,
                            reason="no NIST tier result for negotiated SSH host key",
                        )
                    else:
                        r, extra = tier_result(tier)
                        extra.update({
                            "ssh_negotiated_host_key": negotiated,
                            "ssh_host_key_tiers": host_tiers,
                        })
                        if origin is not None:
                            extra["certificate_origin"] = origin
                        checks[cid] = dated_payload(cid, r, extra, reason=extra.get("reason"))
                else:
                    leaf_tier = tier_at(plan.get("leaf_query", -1))
                    sig_tier = tier_at(plan.get("handshake_query", -1))
                    if leaf_tier is None or sig_tier is None:
                        checks[cid] = dated_payload(
                            cid, "not_tested", {"certificate_origin": origin},
                            reason="leaf key or handshake signature algorithm not recorded",
                        )
                    else:
                        r1, e1 = tier_result(leaf_tier)
                        r2, e2 = tier_result(sig_tier)
                        statuses = [r1, r2]
                        if "fail" in statuses:
                            result = "fail"
                        elif "not_in_nist_catalog" in statuses:
                            result = "not_in_nist_catalog"
                        elif "deprecated" in statuses:
                            result = "deprecated"
                        elif "not_tested" in statuses:
                            result = "not_tested"
                        else:
                            result = "pass"
                        extra: dict[str, Any] = {"certificate_origin": origin}
                        if r1 == "deprecated" and e1.get("changes_on"):
                            extra["changes_on"] = e1["changes_on"]
                        if r2 == "deprecated" and e2.get("changes_on") and not extra.get("changes_on"):
                            extra["changes_on"] = e2["changes_on"]
                        reason = None
                        if result == "not_in_nist_catalog":
                            reason = e1.get("reason") if r1 == "not_in_nist_catalog" else e2.get("reason")
                            extra["mapping_note"] = reason
                        elif result == "not_tested":
                            reason = e1.get("reason") if r1 == "not_tested" else e2.get("reason")
                        checks[cid] = dated_payload(cid, result, extra, reason=reason)
        elif cid == "C3":
            if role != "server":
                checks[cid] = empty_payload("not_applicable", row, reason="role client does not apply")
            else:
                origin = plan.get("certificate_origin")
                extra = {
                    "certificate_origin": origin,
                    "p256_ca_in_chain": plan.get("p256_ca_in_chain"),
                    "public_web_endpoint": bool(measurement.get("public_web_endpoint")),
                }
                if origin == "harness":
                    checks[cid] = dated_payload(cid, "not_tested", extra, reason="certificate supplied by the harness")
                elif not plan.get("chain"):
                    checks[cid] = dated_payload(cid, "not_tested", extra, reason="chain not stored")
                else:
                    statuses: list[tuple[str, dict[str, Any], str]] = []
                    for item in plan.get("chain_queries") or []:
                        tier = tier_at(item.get("query", -1))
                        r, e = tier_result(tier)
                        statuses.append((r, e, str(item.get("key_type") or "unknown")))
                    if not statuses:
                        checks[cid] = dated_payload(cid, "not_tested", extra, reason="no CA key in served chain")
                    else:
                        labels = [s[0] for s in statuses]
                        if "fail" in labels:
                            result = "fail"
                        elif "not_in_nist_catalog" in labels:
                            result = "not_in_nist_catalog"
                        elif "deprecated" in labels:
                            result = "deprecated"
                        elif "not_tested" in labels:
                            result = "not_tested"
                        else:
                            result = "pass"
                        reason = None
                        if result == "deprecated":
                            for label, e, _ in statuses:
                                if label == "deprecated" and e.get("changes_on"):
                                    extra["changes_on"] = e["changes_on"]
                                    break
                        elif result == "not_in_nist_catalog":
                            for label, e, _ in statuses:
                                if label == "not_in_nist_catalog":
                                    reason = e.get("reason")
                                    extra["mapping_note"] = reason
                                    break
                        elif result == "not_tested":
                            for label, e, _ in statuses:
                                if label == "not_tested":
                                    reason = e.get("reason")
                                    break
                        if extra.get("public_web_endpoint") and extra.get("p256_ca_in_chain") is True:
                            extra["chrome_date"] = "2027-03-15"
                        checks[cid] = dated_payload(cid, result, extra, reason=reason)
        elif cid == "C4":
            raw_c4 = measurement.get("c4_classical_fallback")
            if isinstance(raw_c4, dict):
                recomputed = c4_rule_a3(raw_c4)
                checks[cid] = structured_result_from(recomputed, "C4") or empty_payload("fail", row, reason="C4 recomputation failed")
            else:
                checks[cid] = empty_payload("not_tested", row, reason="no classical-only reference-server handshake stored")
        elif cid == "C5":
            measured = evaluate_structured("C5", measurement, row)
            if measured is not None:
                checks[cid] = measured
            else:
                failed, reasons, sufficient = weak_c5_observation(row, raw, protocol, ev)
                if failed:
                    checks[cid] = empty_payload("fail", row, reason="; ".join(reasons))
                elif protocol == "ssh":
                    kex = [str(x) for x in (row.get("ssh_kex") or ev.get("ssh_kex") or [])]
                    if any("group-exchange" in item.lower() for item in kex) and not (
                        isinstance(ev.get("ssh_group_exchange_min_bits"), int)
                        or isinstance(row.get("ssh_group_exchange_min_bits"), int)
                        or isinstance(measurement.get("ssh_group_exchange_min_bits"), int)
                    ) and isinstance(measurement.get("ssh_group_exchange_min_bits"), int) is False:
                        checks[cid] = empty_payload("not_tested", row, reason="SSH group-exchange minimum not recorded")
                    elif not (measurement.get("ssh_user_keys") or row.get("ssh_user_keys")):
                        checks[cid] = empty_payload("not_tested", row, reason="SSH user keys not recorded")
                    else:
                        checks[cid] = empty_payload("pass", row)
                elif sufficient:
                    checks[cid] = empty_payload("pass", row)
                else:
                    checks[cid] = empty_payload("not_tested", row, reason="TLS 1.2 or IKE evidence not recorded")
        elif cid == "C6":
            measured = structured_result_from(measurement.get("c6_interim_path"), "C6")
            checks[cid] = measured or empty_payload("not_tested", row, reason="no interim-path reference-server handshake stored")
        elif cid == "S1":
            if protocol != "ssh":
                checks[cid] = empty_payload("not_applicable", row, reason="SSH-only check")
            else:
                measured = structured_result_from(measurement.get("s1_host_key"), "S1")
                if measured is not None:
                    checks[cid] = measured
                else:
                    hosts = plan.get("ssh_host_keys") or []
                    composite = [h for h in hosts if "mldsa" in h.lower()]
                    if composite:
                        checks[cid] = empty_payload("pass", row, reason=None, ssh_host_keys=hosts)
                    elif hosts:
                        checks[cid] = empty_payload("fail", row, reason="no composite ML-DSA host key type offered", ssh_host_keys=hosts)
                    else:
                        checks[cid] = empty_payload("not_tested", row, reason="no SSH host-key list captured")
        elif cid == "S2":
            measured = structured_result_from(measurement.get("s2_host_key_verify"), "S2")
            checks[cid] = measured or empty_payload("not_tested", row, reason="no SSH client host-key verification measurement stored")
        elif cid == "S3":
            measured = structured_result_from(measurement.get("s3_user_auth"), "S3")
            checks[cid] = measured or empty_payload("not_tested", row, reason="no composite ML-DSA SSH user-authentication transcript stored")
        elif cid in ("M1", "M2", "M3"):
            checks[cid] = empty_payload("not_tested", row, reason="not measurable now: no public Merkle Tree Certificate issuance")
        else:
            checks[cid] = empty_payload("not_tested", row, reason="check mapping not implemented")
    # Every dated result, including not_applicable/not_tested, carries as_of and catalog_version.
    for dated_id in ("C1", "C2", "C3"):
        if dated_id in checks:
            checks[dated_id]["as_of"] = as_of
            checks[dated_id]["catalog_version"] = catalog_version
    # These cells are derived from the latest.json snapshot, not measured by the fast pass.
    for snapshot_id in ("K1", "A1", "A2", "C1", "C5"):
        payload = checks.get(snapshot_id)
        if not isinstance(payload, dict):
            continue
        if isinstance(payload.get("cell_provenance"), dict) or payload.get("evidence_commit"):
            continue
        label_snapshot_cell(payload, row, snapshot_id)
    if role == "client" and isinstance(checks.get("K4"), dict):
        label_snapshot_cell(checks["K4"], row, "K4")
    # R1 under owner rule A1: both halves must be captured for the failed
    # handshake: the refusing side sent a named TLS alert, and the other side
    # reported an error and exited within the handshake limit.
    def _check_runs_for_r1(cid: str) -> list[tuple[str, dict[str, Any]]]:
        raw_payloads: list[dict[str, Any]] = []
        if cid in ("K2", "K3", "A5"):
            field = {"K2": "pq_only_handshake", "K3": "retry_handshake", "A5": "mtls_handshake"}[cid]
            payload = measurement.get(field)
            if isinstance(payload, dict):
                raw_payloads.append(payload)
        elif cid in ("A3", "C6"):
            field = {"A3": "a3_p384_chain", "C6": "c6_interim_path"}[cid]
            payload = measurement.get(field)
            if isinstance(payload, dict):
                raw_payloads.append(payload)
        elif cid == "A6":
            for name in ("all_mldsa_44", "all_mldsa_65", "all_mldsa_87"):
                payload = (measurement.get("signature_cases") or {}).get(name)
                if isinstance(payload, dict):
                    raw_payloads.append(payload)
        out: list[tuple[str, dict[str, Any]]] = []
        for payload in raw_payloads:
            runs_obj = payload.get("runs") if isinstance(payload.get("runs"), dict) else {}
            for peer, items in runs_obj.items():
                if not isinstance(items, list):
                    continue
                for run_item in items:
                    if isinstance(run_item, dict):
                        out.append((str(peer), run_item))
        return out

    def _attempt_error_text(run_item: dict[str, Any]) -> str:
        probe = run_item.get("probe_output") if isinstance(run_item.get("probe_output"), dict) else {}
        paths = [str(probe.get("stderr") or ""), str(probe.get("stdout") or "")]
        readable = [p for p in paths if p]
        text = extract_client_error_capture(readable)
        if text:
            return text
        return str(run_item.get("error_text") or run_item.get("runtime_error") or "").strip()[:400]

    def _attempt_server_error_text(run_item: dict[str, Any]) -> str:
        probe = run_item.get("probe_output") if isinstance(run_item.get("probe_output"), dict) else {}
        server_path = str(probe.get("server_log") or "")
        if not server_path or not (ROOT / server_path).is_file():
            return ""
        return extract_client_error_capture([server_path])

    def _exit_facts(run_item: dict[str, Any]) -> dict[str, Any]:
        phase = run_item.get("phase_timing") if isinstance(run_item.get("phase_timing"), dict) else {}
        limits = phase.get("limits") if isinstance(phase.get("limits"), dict) else {}
        handshake_limit = float(limits.get("handshake") or 15.0)
        seconds = phase.get("tls_handshake_seconds")
        if seconds is None:
            seconds = phase.get("total_seconds")
        timeout = (
            run_item.get("client_exit_code") == 124
            or str(phase.get("failure_phase") or "") in ("client_start", "tcp_connect", "tls_handshake")
            or "timed out" in str(run_item.get("reason") or "").lower()
        )
        within = (not timeout) and (seconds is None or float(seconds) <= handshake_limit + 1.0)
        return {
            "client_exit_code": run_item.get("client_exit_code"),
            "seconds_to_exit": seconds,
            "handshake_limit_seconds": handshake_limit,
            "exited_within_handshake_limit": within,
        }

    def _attempt_client_hello_on_wire(run_item: dict[str, Any]) -> bool:
        probe = run_item.get("probe_output") if isinstance(run_item.get("probe_output"), dict) else {}
        server_path = str(probe.get("server_log") or "")
        if not server_path or not (ROOT / server_path).is_file():
            return False
        text = (ROOT / server_path).read_text(encoding="utf-8", errors="replace")
        attempt_id = str(run_item.get("attempt_id") or "")
        if attempt_id:
            pattern = rf"attempt_id={re.escape(attempt_id)} proxy_accept .*client_hello_random=[0-9a-fA-F]{{64}}"
        else:
            pattern = r"proxy_accept .*client_hello_random=[0-9a-fA-F]{64}"
        return bool(re.search(pattern, text))

    failed_check_ids: list[str] = []
    failed_attempts: list[tuple[str, str, dict[str, Any]]] = []
    excluded_pre_hello: list[dict[str, Any]] = []
    for cid in R1_HANDSHAKE_CHECKS:
        payload = checks.get(cid)
        if not isinstance(payload, dict) or payload.get("result") != "fail":
            continue
        if not evidence_commit_is_current(payload.get("evidence_commit")):
            continue
        runs_for_check = _check_runs_for_r1(cid)
        failed_runs = [(peer, run_item) for peer, run_item in runs_for_check if run_item.get("response_ok") is False]
        if not failed_runs:
            continue
        kept = []
        for peer, run_item in failed_runs:
            if not _attempt_client_hello_on_wire(run_item):
                excluded_pre_hello.append({
                    "check": cid,
                    "peer": peer,
                    "attempt": run_item.get("attempt"),
                    "attempt_id": run_item.get("attempt_id"),
                    "reason": "ended before any ClientHello on the wire",
                })
                continue
            kept.append((peer, run_item))
        if not kept:
            continue
        failed_check_ids.append(cid)
        for peer, run_item in kept:
            failed_attempts.append((cid, peer, run_item))
    if not failed_attempts:
        suffix = f"; {len(excluded_pre_hello)} pre-ClientHello attempts excluded and listed under failing checks" if excluded_pre_hello else ""
        checks["R1"] = empty_payload(
            "not_applicable", row,
            reason="no failed handshake attempt with a ClientHello on the wire remains" + suffix,
            excluded_pre_client_hello=excluded_pre_hello,
        )
    else:
        subject_sent: list[dict[str, Any]] = []
        received_clean: list[dict[str, Any]] = []
        failed: list[dict[str, Any]] = []
        unobservable: list[dict[str, Any]] = []
        failed_evidence: list[str] = []
        for cid in failed_check_ids:
            payload = checks.get(cid) or {}
            failed_evidence.extend(str(p) for p in (payload.get("evidence") or []))
        for cid, peer, run_item in failed_attempts:
            sender = run_item.get("alert_sender")
            name = run_item.get("alert_name")
            named = bool(name and str(name).lower() not in ("close_notify", "none", "alert"))
            exit_facts = _exit_facts(run_item)
            client_error = _attempt_error_text(run_item)
            record = {
                "check": cid,
                "peer": peer,
                "attempt": run_item.get("attempt"),
                "attempt_id": run_item.get("attempt_id"),
                "alert_sender": sender,
                "alert_name": name,
                "alert_source": run_item.get("alert_source"),
                "alert_level": run_item.get("alert_level"),
                "alert_description": run_item.get("alert_description"),
                "alert_direction": run_item.get("alert_direction"),
                "retry_on_weaker_settings": False,
                **exit_facts,
                "error_text": client_error,
            }
            if not named or sender not in ("subject", "reference"):
                source = str(run_item.get("alert_source") or "")
                classification = str(run_item.get("failure_classification") or "")
                if source == "none" and classification in ("captured_tls_failure",):
                    record["status"] = "could_not_test"
                    record["missing_half"] = "named alert not observable"
                    unobservable.append(record)
                elif not source and not classification:
                    record["status"] = "could_not_test"
                    record["missing_half"] = "alert capture not recorded"
                    unobservable.append(record)
                else:
                    record["status"] = "fail"
                    record["missing_half"] = "refusing side sent no named TLS alert"
                    failed.append(record)
                continue
            if sender == "subject":
                server_error = _attempt_server_error_text(run_item)
                record["other_side"] = "reference"
                record["other_side_error_text"] = server_error
                record["other_side_exit_code"] = None
                if server_error:
                    record["status"] = "pass"
                    subject_sent.append(record)
                else:
                    record["status"] = "could_not_test"
                    record["missing_half"] = "reference-side exit/error not observable"
                    unobservable.append(record)
                continue
            # Reference sent the named alert; the client subject is the other side.
            other_error = bool(client_error)
            if (exit_facts["exited_within_handshake_limit"]
                    and ((run_item.get("client_exit_code") not in (None, 0)) or other_error)):
                record["status"] = "pass"
                record["other_side"] = "subject"
                received_clean.append(record)
            else:
                record["status"] = "fail"
                record["other_side"] = "subject"
                record["missing_half"] = "other side did not exit with an error within the handshake limit"
                failed.append(record)
        statuses = [str(item.get("status")) for item in subject_sent + received_clean + failed + unobservable]
        if "fail" in statuses:
            result = "fail"
        elif "could_not_test" in statuses:
            result = "could_not_test"
        else:
            result = "pass"
        sent_names = sorted({str(item.get("alert_name")) for item in subject_sent})
        recv_names = sorted({str(item.get("alert_name")) for item in received_clean})
        reason = (
            f"{'/'.join(failed_check_ids)} failed; subject sent named alert "
            f"{', '.join(sent_names) or 'none'} ({len(subject_sent)} attempts); "
            f"subject received named alert {', '.join(recv_names) or 'none'} and exited with error within limit "
            f"({len(received_clean)} attempts)"
        )
        if failed:
            reason += f"; failed attempts: {len(failed)}"
        if unobservable:
            reason += f"; not observable: {len(unobservable)}"
        case_payload = {
            "alert_cases": {
                "subject_sent_named_alert": subject_sent,
                "subject_received_named_alert_clean_exit": received_clean,
                "failed": failed,
                "not_observable": unobservable,
            },
            "subject_sent_named_alert_count": len(subject_sent),
            "subject_received_named_alert_clean_exit_count": len(received_clean),
            "failed_attempt_count": len(failed),
            "not_observable_attempt_count": len(unobservable),
            "excluded_pre_client_hello": excluded_pre_hello,
        }
        checks["R1"] = empty_payload(
            result, row,
            evidence=failed_evidence,
            reason=reason,
            **case_payload,
        )
    # Refine PHP A5 "unexpected response" reasons from the recorded stdout warning.
    for cid, payload in checks.items():
        if not isinstance(payload, dict):
            continue
        reason_text = str(payload.get("reason") or "").strip()
        if not reason_text.endswith("unexpected response"):
            continue
        for evidence_path in payload.get("evidence") or []:
            path = ROOT / str(evidence_path)
            if not path.is_file():
                continue
            for line in path.read_text(encoding="utf-8", errors="replace").splitlines():
                line = re.sub(r"\x1b\[[0-9;]*m", "", line).strip()
                if "Warning:" in line or "Error:" in line or "Exception" in line:
                    line = re.sub(r"\s+in\s+/harness/\S+\s+on line \d+$", "", line)
                    payload["reason"] = line[:400]
                    break
            if not str(payload.get("reason") or "").strip().endswith("unexpected response"):
                break
    # Every fail/could_not_test cell carries a one-line reason.
    for cid, payload in checks.items():
        if not isinstance(payload, dict):
            continue
        if str(payload.get("result") or "") not in ("fail", "could_not_test"):
            continue
        if str(payload.get("reason") or "").strip():
            continue
        detail = str(row.get("signature_detail") or row.get("cnsa2_detail") or row.get("detail") or "").strip()
        if cid in ("A1", "A2", "A4"):
            detail = str(row.get("signature_detail") or detail)
        elif cid == "K1":
            detail = f"profile verdict {row.get('verdict') or 'unknown'}: {detail or 'no ready ML-KEM key exchange'}"
        elif cid == "K4":
            detail = str(row.get("cnsa2_detail") or "no ML-KEM-1024 key exchange handshake recorded")
        elif cid == "S1":
            detail = f"no composite ML-DSA SSH host key offered: {', '.join(str(x) for x in (row.get('ssh_host_keys') or [])) or 'no host keys captured'}"
        payload["reason"] = (detail.splitlines()[0] if detail else "profile evidence recorded failure without captured detail")[:400]
    # note: R1 result also records alert_sender/alert_name per attempt in measurement runs.
    # Levels unchanged: level 1 K1-K4, level 2 A1-A6; groups C/S/M sit beside.
    levels: dict[str, str] = {}
    for level in ("1", "2"):
        applicable_ids = []
        for item in checks_def:
            if str(item.get("level")) != level:
                continue
            if not applies(item, role, protocol) or not transport:
                continue
            if item["id"] in ("A1", "A2", "A3") and role != "client":
                continue
            if item["id"] == "A4" and role != "server":
                continue
            applicable_ids.append(str(item["id"]))
        values = [checks.get(cid, {}).get("result") for cid in applicable_ids]
        if not values:
            levels[level] = "incomplete"
        elif any(v == "fail" for v in values):
            levels[level] = "fail"
        elif all(v == "pass" for v in values):
            levels[level] = "pass"
        else:
            levels[level] = "incomplete"
    out = {
        "key": row["key"],
        "profile_version": PROFILE_VERSION,
        "checks": checks,
        "levels": levels,
        "protocol": protocol,
        "role": role,
    }
    if plan.get("certificate_origin") is not None:
        out["certificate_origin"] = plan.get("certificate_origin")
    return out


def build_overlay(as_of: str = DEFAULT_AS_OF, *, write: bool = True) -> dict[str, Any]:
    latest = lib.load_results()
    rows = [r for r in latest.get("results", []) if isinstance(r, dict)]
    case_map = build_case_map()
    measurements = load_measurements()
    checks_def = index_profile.load_checks()
    resolver = TierResolver(as_of)
    plans = []
    for row in rows:
        product, case = case_map.get(str(row.get("key")), (None, None))
        measurement = measurements.get(str(row.get("key")), {})
        plans.append(build_plan(row, product, case, measurement, resolver))
    results, catalog_version = resolver.run()
    computed: dict[str, dict[str, Any]] = {}
    for plan in plans:
        computed[plan["row"]["key"]] = compute_row(plan, results, checks_def, as_of, catalog_version)
    by_product: dict[str, dict[str, Any]] = defaultdict(dict)
    for key, item in computed.items():
        pid = str(item.get("key", "")).split("/", 1)[0]
        by_product[pid][key] = item
    if write:
        CASES_DIR.mkdir(parents=True, exist_ok=True)
        # Remove stale files so the overlay mirrors the current row set.
        for path in CASES_DIR.glob("*.json"):
            if path.stem not in by_product:
                path.unlink()
        for pid, cases in sorted(by_product.items()):
            payload = {
                "format": "postquantumindex-profile-1.1-overlay-cases/1",
                "profile_version": PROFILE_VERSION,
                "product_id": pid,
                "as_of": as_of,
                "catalog_version": catalog_version,
                "cases": cases,
            }
            (CASES_DIR / f"{pid}.json").write_text(
                json.dumps(payload, indent=2, sort_keys=True) + "\n", encoding="utf-8"
            )
        result_counts = Counter()
        for item in computed.values():
            for payload in item["checks"].values():
                result_counts[str(payload.get("result"))] += 1
        index = {
            "format": "postquantumindex-profile-1.1-overlay-index/1",
            "profile_version": PROFILE_VERSION,
            "provisional": True,
            "as_of": as_of,
            "catalog_version": catalog_version,
            "generated_at": now_utc(),
            "rows": len(computed),
            "rows_at_profile_1_1": 0,
            "frozen_snapshot": "1.1.7",
            "note": "Provisional overlay only; published rows remain profile 1.0 until a data release.",
            "files": {pid: f"cases/{pid}.json" for pid in sorted(by_product)},
            "result_counts": dict(sorted(result_counts.items())),
            "catalog_version_by_check": {"C1": catalog_version, "C2": catalog_version, "C3": catalog_version},
        }
        void_runs: list[dict[str, str]] = []
        fast_base = OVERLAY_DIR / "fast-pass"
        if fast_base.is_dir():
            for run_dir in sorted(p for p in fast_base.iterdir() if p.is_dir()):
                summary = read_json(run_dir / "summary.json") or {}
                if summary.get("void"):
                    void_runs.append({
                        "run_id": run_dir.name,
                        "status": str(summary.get("void")),
                        "path": f"fast-pass/{run_dir.name}",
                    })
        if void_runs:
            index["void_runs"] = void_runs
        OVERLAY_DIR.mkdir(parents=True, exist_ok=True)
        (OVERLAY_DIR / "index.json").write_text(
            json.dumps(index, indent=2, sort_keys=True) + "\n", encoding="utf-8"
        )
    return {
        "as_of": as_of,
        "catalog_version": catalog_version,
        "cases": computed,
        "index": index if write else {},
    }


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--as-of", default=DEFAULT_AS_OF)
    parser.add_argument("--no-write", action="store_true")
    parser.add_argument("--check", action="store_true", help="fail if consistency gates are violated")
    args = parser.parse_args()
    if args.check:
        cases = {}
        for path in sorted(CASES_DIR.glob("*.json")):
            data = read_json(path) or {}
            cases.update(data.get("cases") or {})
        violations = consistency_gate_violations(cases, lib.load_results().get("results") or [])
        print(json.dumps({name: len(items) for name, items in violations.items()}, indent=2))
        if any(violations.values()):
            print(json.dumps(violations, indent=2))
            return 1
        return 0
    result = build_overlay(args.as_of, write=not args.no_write)
    counts = Counter()
    for item in result["cases"].values():
        for payload in item["checks"].values():
            counts[str(payload["result"])] += 1
    print(json.dumps({
        "as_of": result["as_of"],
        "catalog_version": result["catalog_version"],
        "rows": len(result["cases"]),
        "result_counts": dict(sorted(counts.items())),
        "rows_at_profile_1_1": 0,
    }, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
