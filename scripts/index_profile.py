#!/usr/bin/env python3
"""Map the fixed measurement profile checks onto existing result rows."""

from __future__ import annotations

import json
import re
from pathlib import Path
from typing import Any

import yaml

ROOT = Path(__file__).resolve().parents[1]
PROFILE_DIR = ROOT / "index" / "profile"
CHECKS_PATH = PROFILE_DIR / "checks.yaml"
PROFILE_VERSION = "1.0"
PROFILE_DEFINITIONS_VERSION = "1.2"
LEGACY_CHECK_IDS = ("K1", "K2", "K3", "K4", "A1", "A2", "A3", "A4", "A5", "A6", "R1")
MEASUREMENT_FIELDS = (
    "method",
    "pass_condition",
    "fail_condition",
    "peers",
    "repeats",
    "protocols",
    "applies_to",
    "required_evidence",
    "source_fields",
    "dated",
    "measurable_now",
)


def load_profile_version(path: Path = CHECKS_PATH) -> str:
    data = yaml.safe_load(path.read_text(encoding="utf-8")) or {}
    return str(data.get("profile_version") or PROFILE_VERSION) if isinstance(data, dict) else PROFILE_VERSION


def load_checks_document(path: Path = CHECKS_PATH) -> dict[str, Any]:
    data = yaml.safe_load(path.read_text(encoding="utf-8")) or {}
    return data if isinstance(data, dict) else {}


def measurement_hash_for_definition(definition: dict[str, Any]) -> str:
    """Hash only the fields that decide how a cell is measured and judged."""
    import hashlib

    measured = {key: definition[key] for key in MEASUREMENT_FIELDS if key in definition}
    payload = json.dumps(measured, sort_keys=True, separators=(",", ":"))
    return hashlib.sha256(payload.encode("utf-8")).hexdigest()


def measurement_hash(
    check_id: str,
    *,
    path: Path = CHECKS_PATH,
    checks_def: list[dict[str, Any]] | None = None,
) -> str:
    checks = checks_def if checks_def is not None else load_checks(path)
    definition = next((item for item in checks if str(item.get("id")) == check_id), None)
    if definition is None:
        import hashlib

        return hashlib.sha256(f"missing:{check_id}".encode("utf-8")).hexdigest()
    return measurement_hash_for_definition(definition)


def check_applies(definition: dict[str, Any], role: str, protocol: str | None = None) -> bool:
    target = str(definition.get("applies_to") or "both")
    if role and target not in ("both", role):
        return False
    protocols = [str(item) for item in (definition.get("protocols") or [])]
    if protocol is not None and protocols and protocol not in protocols:
        return False
    return True


def compute_profile_levels(
    checks: dict[str, Any],
    *,
    role: str,
    protocol: str | None = None,
    checks_def: list[dict[str, Any]] | None = None,
    path: Path = CHECKS_PATH,
    levels_config: dict[str, Any] | None = None,
    reported_separately: list[str] | None = None,
) -> dict[str, Any]:
    """Compute levels from the levels block in checks.yaml and separate checks."""
    document = load_checks_document(path)
    if checks_def is None:
        checks_def = list(document.get("checks") or [])
    if levels_config is None:
        levels_config = document.get("levels") if isinstance(document.get("levels"), dict) else {}
    if reported_separately is None:
        reported_separately = [str(item) for item in (document.get("reported_separately") or [])]
    by_id = {str(item.get("id")): item for item in checks_def if isinstance(item, dict)}

    def cell_result(check_id: str) -> str:
        payload = checks.get(check_id)
        if isinstance(payload, dict):
            return str(payload.get("result") or "not_tested")
        if payload is None:
            return "not_tested"
        return str(payload)

    levels: dict[str, str] = {}
    for level in sorted((str(key) for key in levels_config), key=lambda value: int(value) if value.isdigit() else value):
        config = levels_config.get(level) or {}
        requires = str(config.get("requires") or "")
        if requires and levels.get(requires) != "pass":
            levels[level] = "not_evaluated"
            continue
        applicable: list[str] = []
        for check_id in [str(item) for item in (config.get("checks") or [])]:
            definition = by_id.get(check_id)
            if definition is None or not check_applies(definition, role, protocol):
                continue
            result = cell_result(check_id)
            if result == "not_applicable":
                continue
            applicable.append(result)
        if not applicable:
            levels[level] = "incomplete"
        elif any(value == "fail" for value in applicable):
            levels[level] = "fail"
        elif all(value == "pass" for value in applicable):
            levels[level] = "pass"
        else:
            levels[level] = "incomplete"

    higher_parameter_sets: str | None = None
    for check_id in reported_separately:
        if check_id in checks:
            higher_parameter_sets = cell_result(check_id)
            break
    return {"levels": levels, "higher_parameter_sets": higher_parameter_sets}


def compute_levels(
    checks: dict[str, Any],
    *,
    role: str,
    protocol: str | None = None,
    checks_def: list[dict[str, Any]] | None = None,
    path: Path = CHECKS_PATH,
    levels_config: dict[str, Any] | None = None,
) -> dict[str, str]:
    return compute_profile_levels(
        checks,
        role=role,
        protocol=protocol,
        checks_def=checks_def,
        path=path,
        levels_config=levels_config,
    )["levels"]


def load_checks(path: Path = CHECKS_PATH, *, include_draft: bool = False) -> list[dict[str, Any]]:
    data = yaml.safe_load(path.read_text(encoding="utf-8")) or {}
    checks = data.get("checks") if isinstance(data, dict) else data
    checks = list(checks or [])
    if include_draft:
        return checks
    return [check for check in checks if not check.get("draft")]


def _evidence_keys(row: dict[str, Any]) -> list[str]:
    keys: list[str] = []
    raw = row.get("raw_report")
    if raw:
        keys.append(str(raw))
    interop = row.get("interop_gap_evidence")
    if isinstance(interop, dict):
        for direction in ("completed", "failed"):
            item = interop.get(direction)
            if isinstance(item, dict) and item.get("evidence"):
                path = str(item["evidence"])
                if path not in keys:
                    keys.append(path)
    files = row.get("evidence_files")
    if isinstance(files, list):
        for item in files:
            if isinstance(item, dict) and item.get("path"):
                path = str(item["path"])
                if path not in keys:
                    keys.append(path)
    return keys


def _peers(row: dict[str, Any], check_id: str, result: str) -> list[dict[str, str]]:
    if check_id == "A2" and result == "interop_gap" and isinstance(row.get("interop_gap_evidence"), dict):
        interop = row["interop_gap_evidence"]
        completed = interop.get("completed") if isinstance(interop.get("completed"), dict) else {}
        failed = interop.get("failed") if isinstance(interop.get("failed"), dict) else {}
        return [
            {"stack": str(completed.get("server") or "completed peer"), "result": "pass"},
            {"stack": str(failed.get("server") or "failed peer"), "result": "fail"},
        ]
    stack = " ".join(
        part for part in (str(row.get("tls_library") or ""), str(row.get("tls_library_version") or "")) if part
    ).strip() or "unknown"
    return [{"stack": stack, "result": result}]


def _alert_text(row: dict[str, Any]) -> str:
    return " ".join(
        str(row.get(field) or "")
        for field in ("detail", "signature_detail", "cnsa2_detail", "error")
    )


def _has_named_tls_alert(text: str) -> bool:
    lower = text.lower()
    if re.search(r"(?:fatal alert|tls alert)\s*[:\-]?\s*[a-z_][a-z0-9_ -]+", lower):
        return True
    return any(name in lower for name in (
        "handshakefailure", "handshake failure", "unexpectedmessage",
        "insufficientsecurity", "insufficient security", "protocolversion",
        "decoder_error", "decode error", "internal_error", "unrecognized_name",
    ))


STRUCTURED_FIELD_BY_CHECK = {
    "K2": "pq_only_handshake",
    "K3": "retry_handshake",
    "A5": "mtls_handshake",
}
ALL_MLDSA_CASES = ("all_mldsa_44", "all_mldsa_65", "all_mldsa_87")
STAGED_FIELDS = (
    "pq_only_handshake",
    "retry_handshake",
    "mtls_handshake",
    "signature_cases",
    "controls",
    "reference_peers",
    "repetitions",
    "repetitions_stable",
    "evidence_files",
)
STAGED_EVIDENCE_DIR = ROOT / "index" / "results" / "evidence" / "profile-checks-v2"


def _structured_valid(payload: dict[str, Any]) -> bool:
    peers = payload.get("peers") if isinstance(payload.get("peers"), list) else []
    evidence = payload.get("evidence") if isinstance(payload.get("evidence"), list) else []
    return (
        payload.get("controls_passed") is True
        and int(payload.get("repeats") or 0) >= 3
        and len(peers) >= 2
        and bool(evidence)
    )


def _structured_check_result(check_id: str, row: dict[str, Any]) -> str:
    if check_id in STRUCTURED_FIELD_BY_CHECK:
        payload = row.get(STRUCTURED_FIELD_BY_CHECK[check_id])
        if not isinstance(payload, dict):
            return "not_tested"
        status = str(payload.get("result") or "")
        if status == "pass":
            return "pass" if _structured_valid(payload) else "could_not_test"
        if status == "fail":
            return "fail" if payload.get("evidence") else "could_not_test"
        if status == "unstable":
            return "could_not_test"
        return "not_tested"
    if check_id == "A6":
        cases = row.get("signature_cases")
        if not isinstance(cases, dict):
            return "not_tested"
        entries = [cases.get(name) for name in ALL_MLDSA_CASES]
        present = [entry for entry in entries if isinstance(entry, dict)]
        if not present:
            return "not_tested"
        if len(present) != len(ALL_MLDSA_CASES):
            return "could_not_test"
        statuses = [str(entry.get("result") or "") for entry in present]
        if "unstable" in statuses:
            return "could_not_test"
        if any(status == "fail" for status in statuses):
            return "fail"
        if all(status == "pass" for status in statuses):
            return "pass" if all(_structured_valid(entry) for entry in present) else "could_not_test"
        return "could_not_test"
    return "not_tested"


def _structured_peers(payload: dict[str, Any]) -> list[dict[str, Any]]:
    peers = payload.get("peers") if isinstance(payload.get("peers"), list) else []
    out: list[dict[str, Any]] = []
    for peer in peers:
        if not isinstance(peer, dict):
            continue
        item: dict[str, Any] = {
            "stack": str(peer.get("stack") or "unknown"),
            "result": str(peer.get("result") or ""),
        }
        if isinstance(peer.get("evidence"), list):
            item["evidence"] = peer["evidence"]
        out.append(item)
    return out


def _a6_payload(row: dict[str, Any]) -> dict[str, Any] | None:
    cases = row.get("signature_cases")
    if not isinstance(cases, dict):
        return None
    entries = [cases.get(name) for name in ALL_MLDSA_CASES]
    if not all(isinstance(entry, dict) for entry in entries):
        return None
    stacks: list[str] = []
    for entry in entries:
        for peer in entry.get("peers") or []:
            if isinstance(peer, dict):
                stack = str(peer.get("stack") or "unknown")
                if stack not in stacks:
                    stacks.append(stack)
    peers: list[dict[str, Any]] = []
    for stack in stacks:
        statuses: list[str] = []
        evidence: list[str] = []
        for entry in entries:
            match = next(
                (peer for peer in entry.get("peers") or [] if isinstance(peer, dict) and str(peer.get("stack") or "") == stack),
                None,
            )
            statuses.append(str(match.get("result") or "") if match else "not_tested")
            if match and isinstance(match.get("evidence"), list):
                evidence.extend(str(item) for item in match["evidence"])
        if "unstable" in statuses:
            result = "unstable"
        elif any(status == "fail" for status in statuses):
            result = "fail"
        elif all(status == "pass" for status in statuses):
            result = "pass"
        else:
            result = "could_not_test"
        peers.append({"stack": stack, "result": result, "evidence": evidence})
    evidence = [str(item) for entry in entries for item in (entry.get("evidence") or [])]
    repeats = min(int(entry.get("repeats") or 0) for entry in entries)
    controls = all(entry.get("controls_passed") is True for entry in entries)
    return {
        "result": _structured_check_result("A6", row),
        "evidence": evidence,
        "peers": peers,
        "repeats": repeats,
        "controls_passed": controls,
        "signature_cases": {name: cases.get(name) for name in ALL_MLDSA_CASES},
    }


def _structured_payload(check_id: str, row: dict[str, Any]) -> dict[str, Any] | None:
    if check_id in STRUCTURED_FIELD_BY_CHECK:
        payload = row.get(STRUCTURED_FIELD_BY_CHECK[check_id])
        if not isinstance(payload, dict):
            return None
        return {
            "result": _structured_check_result(check_id, row),
            "evidence": [str(item) for item in (payload.get("evidence") or [])],
            "peers": _structured_peers(payload),
            "repeats": int(payload.get("repeats") or 0),
            "controls_passed": payload.get("controls_passed"),
        }
    if check_id == "A6":
        return _a6_payload(row)
    return None


def load_staged_evidence(directory: Path = STAGED_EVIDENCE_DIR) -> dict[str, dict[str, Any]]:
    """Load structured v2 profile-check evidence stored outside the frozen snapshot."""
    out: dict[str, dict[str, Any]] = {}
    paths: list[Path] = []
    if directory.exists():
        paths.extend(sorted(directory.glob("*/profile-checks.json")))
    fast_base = ROOT / "index/results/overlays/profile-1.1/fast-pass"
    if fast_base.is_dir():
        for run_dir in sorted(p for p in fast_base.iterdir() if p.is_dir()):
            try:
                summary = json.loads((run_dir / "summary.json").read_text(encoding="utf-8"))
            except (OSError, json.JSONDecodeError):
                summary = {}
            if isinstance(summary, dict) and summary.get("void"):
                continue
            for candidate in sorted(p for p in run_dir.iterdir() if p.is_dir()):
                if candidate.name == "evidence" or (candidate.name.startswith("retry-") and candidate.name.endswith("-evidence")):
                    paths.extend(sorted((candidate / "profile-checks-v2").glob("*/profile-checks.json")))
    for path in paths:
        try:
            data = json.loads(path.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError):
            continue
        if not isinstance(data, dict):
            continue
        key = str(data.get("case_key") or "")
        fields = {field: data[field] for field in STAGED_FIELDS if field in data}
        if key and fields:
            out[key] = fields
    return out


def check_result(check_id: str, row: dict[str, Any], *, transport: bool) -> str:
    if not transport:
        return "not_applicable"
    role = str(row.get("role") or "")
    verdict = str(row.get("verdict") or "unknown")
    if check_id == "K1":
        if verdict == "ready" and str(row.get("key_exchange") or "").strip():
            return "pass"
        if verdict in ("not_ready", "partial"):
            return "fail"
        if verdict == "unknown":
            return "could_not_test"
        return "not_tested"
    if check_id in ("K2", "K3"):
        return _structured_check_result(check_id, row)
    if check_id == "K4":
        if row.get("cnsa2_verdict") == "ready" and "MLKEM1024" in str(row.get("cnsa2_key_exchange") or "").upper().replace("-", "").replace("_", ""):
            return "pass"
        if "pure ml-kem-1024-only handshake was rejected" in str(row.get("cnsa2_detail") or "").lower():
            return "fail"
        return "not_tested"
    if check_id == "A1":
        if role != "client":
            return "not_applicable"
        if "signature_algorithms" not in row and "mldsa_signature_algorithms" not in row:
            return "not_tested"
        algorithms = [str(a) for a in (row.get("signature_algorithms") or [])]
        mldsa = [str(a) for a in (row.get("mldsa_signature_algorithms") or [])]
        offered = mldsa or [a for a in algorithms if "ML-DSA" in a.upper()]
        if offered:
            return "pass"
        if algorithms or "signature_algorithms" in row:
            return "fail"
        return "not_tested"
    if check_id == "A2":
        if role != "client":
            return "not_applicable"
        if row.get("signature_verdict") == "interop_gap" and isinstance(row.get("interop_gap_evidence"), dict):
            return "interop_gap"
        chain = row.get("signature_mldsa_chain")
        if not isinstance(chain, dict):
            return "could_not_test" if row.get("signature_verdict") in ("unknown", "interop_gap") else "not_tested"
        value = str(chain.get("signature_verdict") or "")
        if value == "ready":
            return "pass"
        if value == "not_ready":
            return "fail"
        return "could_not_test" if value == "unknown" else "not_tested"
    if check_id == "A3":
        if role != "client":
            return "not_applicable"
        chain = row.get("signature_mixed_chain")
        if not isinstance(chain, dict):
            return "could_not_test" if row.get("signature_verdict") in ("unknown", "interop_gap") else "not_tested"
        value = str(chain.get("signature_verdict") or "")
        if value == "ready":
            return "pass"
        if value == "not_ready":
            return "fail"
        return "could_not_test" if value == "unknown" else "not_tested"
    if check_id == "A4":
        if role != "server":
            return "not_applicable"
        sig = str(row.get("signature_verdict") or "")
        has_mldsa_cert = bool(row.get("signature_mldsa") or row.get("certificate_key"))
        if sig in ("ready", "partial") and has_mldsa_cert:
            return "pass"
        if sig in ("not_ready", "partial"):
            return "fail"
        if sig in ("unknown", "not_measured"):
            return "could_not_test"
        return "not_tested"
    if check_id in ("A5", "A6"):
        return _structured_check_result(check_id, row)
    if check_id == "R1":
        return "not_applicable"  # filled after the other checks are computed
    return "not_tested"


def map_row(row: dict[str, Any], product: dict[str, Any] | None, checks_def: list[dict[str, Any]] | None = None) -> dict[str, Any]:
    checks_def = checks_def or load_checks()
    import index_lib as lib

    profile_version = str(row.get("profile_version") or PROFILE_VERSION)
    if profile_version == "1.0":
        checks_def = [item for item in checks_def if str(item.get("id")) in LEGACY_CHECK_IDS]
    transport = True
    if product is not None:
        transport = lib.measurement_kind(product) != "transaction-signatures"
    results: dict[str, dict[str, Any]] = {}
    for item in checks_def:
        check_id = str(item["id"])
        result = check_result(check_id, row, transport=transport)
        results[check_id] = result
    # R1 applies only when at least one other check failed.
    if not transport:
        results["R1"] = "not_applicable"
    elif not any(value == "fail" for cid, value in results.items() if cid != "R1"):
        results["R1"] = "not_applicable"
    else:
        text = _alert_text(row)
        if _has_named_tls_alert(text):
            results["R1"] = "pass"
        elif re.search(r"\b(clos(?:e|ed)|reset|timed out|timeout|refused|non-tls|unexpected eof)\b", text.lower()):
            results["R1"] = "fail"
        else:
            results["R1"] = "not_tested"
    checks_payload: dict[str, dict[str, Any]] = {}
    for item in checks_def:
        check_id = str(item["id"])
        value = results[check_id]
        structured = _structured_payload(check_id, row)
        if structured is not None:
            checks_payload[check_id] = structured
        else:
            checks_payload[check_id] = {
                "result": value,
                "evidence": _evidence_keys(row) if value in ("pass", "fail", "interop_gap") else ([row.get("raw_report")] if row.get("raw_report") else []),
                "peers": _peers(row, check_id, value),
                "repeats": 1,
                "controls_passed": None,
            }
    role = str(row.get("role") or "")
    level_result = compute_profile_levels(checks_payload, role=role, checks_def=checks_def)
    row["profile_version"] = profile_version
    row["checks"] = checks_payload
    row["levels"] = level_result["levels"]
    if profile_version == PROFILE_DEFINITIONS_VERSION:
        row["higher_parameter_sets"] = level_result["higher_parameter_sets"]
    return row


def apply_profile_to_results(latest: dict[str, Any], products: list[dict[str, Any]]) -> dict[str, Any]:
    checks_def = load_checks()
    by_id = {str(p.get("id")): p for p in products}
    for row in latest.get("results", []):
        map_row(row, by_id.get(str(row.get("id"))), checks_def)
    return latest


def main() -> int:
    import argparse
    import sys

    if str(ROOT / "scripts") not in sys.path:
        sys.path.insert(0, str(ROOT / "scripts"))
    import index_lib as lib

    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--results", type=Path, default=lib.LATEST_PATH)
    args = parser.parse_args()
    latest = json.loads(args.results.read_text(encoding="utf-8"))
    products = lib.load_products()
    apply_profile_to_results(latest, products)
    args.results.write_text(json.dumps(latest, indent=2, sort_keys=False) + "\n", encoding="utf-8")
    print(f"applied profile {PROFILE_VERSION} to {len(latest.get('results', []))} rows")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
