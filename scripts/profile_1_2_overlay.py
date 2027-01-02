#!/usr/bin/env python3
"""Compute provisional profile 1.2 levels and cells from profile 1.1.

Profile 1.1 is left untouched. This reads the same stored cells, applies
owner decision D4 to client K3 cells whose wire capture cannot trigger a
retry, and recomputes levels with the shared checks.yaml rule.
"""

from __future__ import annotations

import argparse
import copy
import json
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
import measure_profile_checks as mpc  # noqa: E402

PROFILE_VERSION = "1.2"
SOURCE_DIR = ROOT / "index" / "results" / "overlays" / "profile-1.1"
OVERLAY_DIR = ROOT / "index" / "results" / "overlays" / "profile-1.2"
CASES_DIR = OVERLAY_DIR / "cases"
K3_NO_RETRY_REASON = "client offers no hybrid without a key share, retry cannot be triggered"
ALL_CHECKS = (
    "K1", "K2", "K3", "K4", "A1", "A2", "A3", "A4", "A5", "A6", "R1",
    "C1", "C2", "C3", "C4", "C5", "C6",
    "S1", "S2", "S3",
    "M1", "M2", "M3",
)


def now_utc() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def read_json(path: Path) -> dict[str, Any] | None:
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError):
        return None
    return data if isinstance(data, dict) else None


def is_post_quantum_group(group: str) -> bool:
    upper = str(group).upper().replace("-", "").replace("_", "")
    return "MLKEM" in upper or "KYBER" in upper


def k1_wire_capture(k1_cell: dict[str, Any]) -> tuple[list[str], list[str], list[str]]:
    """Read the client's offered groups/key shares from K1's stored wire capture."""
    groups: list[str] = []
    shares: list[str] = []
    wire_evidence: list[str] = []
    for evidence_path in k1_cell.get("evidence") or []:
        path_text = str(evidence_path)
        if not path_text.endswith(".server.log"):
            continue
        path = ROOT / path_text
        if not path.is_file():
            continue
        text = path.read_text(encoding="utf-8", errors="replace")
        if "client_supported_groups=" not in text:
            continue
        parsed_groups, parsed_shares = mpc.parse_proxy_client_hello(text)
        if not parsed_groups and not parsed_shares:
            continue
        if not groups:
            groups, shares = parsed_groups, parsed_shares
        wire_evidence.append(path_text)
    return groups, shares, wire_evidence


def can_trigger_retry(supported_groups: list[str], key_share_groups: list[str]) -> bool:
    shares = set(key_share_groups)
    return any(is_post_quantum_group(group) and group not in shares for group in supported_groups)


def apply_k3_client_rule(
    key: str,
    item: dict[str, Any],
) -> dict[str, Any]:
    """Apply D4 to one profile 1.1 case. Measured (pass) K3 cells are untouched."""
    if item.get("role") != "client":
        return item
    checks = item.get("checks") or {}
    k3 = checks.get("K3")
    k1 = checks.get("K1")
    if not isinstance(k3, dict) or not isinstance(k1, dict):
        return item
    groups, shares, wire_evidence = k1_wire_capture(k1)
    triggerable = can_trigger_retry(groups, shares)
    if k3.get("result") == "pass":
        if not triggerable:
            raise RuntimeError(f"{key}: K3 pass but K1 wire capture cannot trigger a retry")
        return item
    if k3.get("result") != "not_tested":
        return item
    if triggerable:
        raise RuntimeError(f"{key}: K3 not_tested but K1 wire capture can trigger a retry")
    old_evidence = [str(path) for path in (k3.get("evidence") or [])]
    evidence = list(dict.fromkeys(wire_evidence + old_evidence))
    k3["result"] = "not_applicable"
    k3["reason"] = str(k3.get("reason") or K3_NO_RETRY_REASON)
    k3["evidence"] = evidence
    k3["supported_groups"] = groups
    k3["key_share_groups"] = shares
    k3["derived_from"] = "K1"
    k3["source_check"] = "K1"
    k3["retry_evidence"] = {
        "supported_groups": groups,
        "key_share_groups": shares,
        "hello_retry_request": False,
        "expected_group": "",
    }
    return item


def build_overlay(
    *,
    write: bool = True,
    source_dir: Path = SOURCE_DIR,
    dest_dir: Path = OVERLAY_DIR,
) -> dict[str, Any]:
    source_index = read_json(source_dir / "index.json") or {}
    as_of = str(source_index.get("as_of") or "2027-01-02")
    catalog_version = str(source_index.get("catalog_version") or "0.1.0")
    checks_def = index_profile.load_checks()
    cases_dir = dest_dir / "cases"
    by_product: dict[str, dict[str, Any]] = defaultdict(dict)
    source_files = sorted((source_dir / "cases").glob("*.json"))
    for path in source_files:
        payload = read_json(path)
        if not payload:
            continue
        for key, source_item in (payload.get("cases") or {}).items():
            item = apply_k3_client_rule(str(key), copy.deepcopy(source_item))
            checks = item.get("checks") or {}
            full = all(check_id in checks for check_id in ALL_CHECKS)
            level_result = index_profile.compute_profile_levels(
                checks,
                role=str(item.get("role") or ""),
                protocol=str(item.get("protocol") or ""),
                checks_def=checks_def,
            )
            item["profile_version"] = PROFILE_VERSION if full else str(item.get("profile_version") or "1.1")
            item["levels"] = level_result["levels"]
            item["higher_parameter_sets"] = level_result["higher_parameter_sets"]
            pid = str(item.get("key", "")).split("/", 1)[0]
            by_product[pid][str(key)] = item
    if write:
        cases_dir.mkdir(parents=True, exist_ok=True)
        for path in cases_dir.glob("*.json"):
            if path.stem not in by_product:
                path.unlink()
        for pid, cases in sorted(by_product.items()):
            payload = {
                "format": "postquantumindex-profile-1.2-overlay-cases/1",
                "profile_version": PROFILE_VERSION,
                "product_id": pid,
                "as_of": as_of,
                "catalog_version": catalog_version,
                "cases": cases,
            }
            (cases_dir / f"{pid}.json").write_text(
                json.dumps(payload, indent=2, sort_keys=True) + "\n", encoding="utf-8"
            )
        result_counts = Counter()
        for cases in by_product.values():
            for item in cases.values():
                for payload in (item.get("checks") or {}).values():
                    if isinstance(payload, dict):
                        result_counts[str(payload.get("result"))] += 1
        rows = sum(len(cases) for cases in by_product.values())
        index = {
            "format": "postquantumindex-profile-1.2-overlay-index/1",
            "profile_version": PROFILE_VERSION,
            "provisional": True,
            "as_of": as_of,
            "catalog_version": catalog_version,
            "generated_at": now_utc(),
            "rows": rows,
            "rows_at_profile_1_2": 0,
            "frozen_snapshot": str(source_index.get("frozen_snapshot") or "1.1.7"),
            "note": "Provisional overlay only; published rows remain profile 1.0 until a data release.",
            "files": {pid: f"cases/{pid}.json" for pid in sorted(by_product)},
            "result_counts": dict(sorted(result_counts.items())),
            "catalog_version_by_check": {"C1": catalog_version, "C2": catalog_version, "C3": catalog_version},
        }
        dest_dir.mkdir(parents=True, exist_ok=True)
        (dest_dir / "index.json").write_text(
            json.dumps(index, indent=2, sort_keys=True) + "\n", encoding="utf-8"
        )
    else:
        index = {}
    flattened: dict[str, dict[str, Any]] = {}
    for cases in by_product.values():
        flattened.update(cases)
    return {
        "as_of": as_of,
        "catalog_version": catalog_version,
        "cases": flattened,
        "index": index,
    }


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--no-write", action="store_true")
    args = parser.parse_args()
    result = build_overlay(write=not args.no_write)
    counts = Counter()
    for item in result["cases"].values():
        for payload in (item.get("checks") or {}).values():
            if isinstance(payload, dict):
                counts[str(payload.get("result"))] += 1
    print(json.dumps({
        "profile_version": PROFILE_VERSION,
        "rows": len(result["cases"]),
        "result_counts": dict(sorted(counts.items())),
    }, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
