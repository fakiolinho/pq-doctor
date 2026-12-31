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


def load_checks(path: Path = CHECKS_PATH) -> list[dict[str, Any]]:
    data = yaml.safe_load(path.read_text(encoding="utf-8")) or {}
    checks = data.get("checks") if isinstance(data, dict) else data
    return list(checks or [])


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
        return "not_tested"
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
    if check_id == "A5":
        return "not_tested"
    if check_id == "A6":
        return "not_tested"
    if check_id == "R1":
        return "not_applicable"  # filled after the other checks are computed
    return "not_tested"


def _compute_levels(checks: dict[str, dict[str, Any]], checks_def: list[dict[str, Any]], role: str) -> dict[str, str]:
    levels: dict[str, str] = {}
    for level in ("1", "2"):
        applicable = [
            item["id"] for item in checks_def
            if str(item.get("level")) == level and item.get("applies_to") in ("both", role)
        ]
        results = [str(checks.get(cid, {}).get("result") or "not_tested") for cid in applicable]
        if not results:
            levels[level] = "incomplete"
        elif any(value == "fail" for value in results):
            levels[level] = "fail"
        elif all(value == "pass" for value in results):
            levels[level] = "pass"
        else:
            levels[level] = "incomplete"
    return levels


def map_row(row: dict[str, Any], product: dict[str, Any] | None, checks_def: list[dict[str, Any]] | None = None) -> dict[str, Any]:
    checks_def = checks_def or load_checks()
    import index_lib as lib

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
        checks_payload[check_id] = {
            "result": value,
            "evidence": _evidence_keys(row) if value in ("pass", "fail", "interop_gap") else ([row.get("raw_report")] if row.get("raw_report") else []),
            "peers": _peers(row, check_id, value),
            "repeats": 1,
            "controls_passed": None,
        }
    role = str(row.get("role") or "")
    row["profile_version"] = PROFILE_VERSION
    row["checks"] = checks_payload
    row["levels"] = _compute_levels(checks_payload, checks_def, role)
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
