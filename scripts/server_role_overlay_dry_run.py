#!/usr/bin/env python3
"""Dry-run merge of a server-role run into the profile 1.2 overlay.

Reads the run's case files and the existing profile 1.2 overlay cases, merges
them in memory, validates every row/cell, and writes only a dry-run report
under the run directory. It never writes to index/results/overlays/profile-1.2.
"""
from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT / "scripts") not in sys.path:
    sys.path.insert(0, str(ROOT / "scripts"))

import index_profile  # noqa: E402
import server_role_harness as h  # noqa: E402

RUNS_DIR = ROOT / "index" / "results" / "overlays" / "profile-1.1" / "server-role"
OVERLAY_12_CASES = ROOT / "index" / "results" / "overlays" / "profile-1.2" / "cases"


def read_json(path: Path) -> dict[str, Any]:
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError):
        return {}
    return data if isinstance(data, dict) else {}


def latest_run_id() -> str:
    runs = sorted(p.name for p in RUNS_DIR.iterdir() if p.is_dir() and (p / "summary.json").is_file())
    if not runs:
        raise SystemExit("no server-role runs found")
    return runs[-1]


def validate_cases(cases: dict[str, dict[str, Any]], run_id: str) -> list[dict[str, Any]]:
    problems: list[dict[str, Any]] = []
    gate = h.server_consistency_gate(cases, run_id=run_id)
    for name, items in gate.items():
        for item in items:
            problems.append({"gate": name, **item})
    for key, item in sorted(cases.items()):
        if str(item.get("profile_version") or "") != "1.2":
            problems.append({"row": key, "problem": "row profile_version is not 1.2"})
        checks = item.get("checks") if isinstance(item.get("checks"), dict) else {}
        expected = index_profile.compute_profile_levels(
            checks, role="server", protocol=str(item.get("protocol") or ""),
            checks_def=index_profile.load_checks(),
        )
        if item.get("levels") != expected["levels"]:
            problems.append({"row": key, "problem": "levels do not match shared profile 1.2 function"})
        if item.get("higher_parameter_sets") != expected["higher_parameter_sets"]:
            problems.append({"row": key, "problem": "higher_parameter_sets does not match shared function"})
        row_prov = item.get("row_provenance")
        if not isinstance(row_prov, dict) or not row_prov.get("row_cache_key"):
            problems.append({"row": key, "problem": "row provenance/reuse key missing"})
        for cid, cell in checks.items():
            if not isinstance(cell, dict):
                continue
            if cell.get("config_label") not in ("product_default", "harness_tls", "harness_mtls"):
                problems.append({"row": key, "check": cid, "problem": "config_label missing or invalid"})
            if not str(cell.get("config_hash") or ""):
                problems.append({"row": key, "check": cid, "problem": "config_hash missing"})
            prov = cell.get("cell_provenance") if isinstance(cell.get("cell_provenance"), dict) else {}
            for field in (
                "subject_image_digest", "product_version", "tls_library", "tls_library_version",
                "config_hash", "reference_peer_image_digests", "check_definition_hash",
                "fixtures_hash", "catalog_version", "cell_cache_key",
            ):
                if not prov.get(field):
                    problems.append({"row": key, "check": cid, "problem": f"cell provenance missing {field}"})
    return problems


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--run-id", default="")
    args = parser.parse_args()
    run_id = args.run_id or latest_run_id()
    run_dir = RUNS_DIR / run_id
    if not run_dir.is_dir():
        raise SystemExit(f"run not found: {run_dir}")
    incoming: dict[str, dict[str, Any]] = {}
    per_product: dict[str, dict[str, Any]] = {}
    for path in sorted((run_dir / "cases").glob("*.json")):
        data = read_json(path)
        product_id = str(data.get("product_id") or path.stem)
        product_cases = data.get("cases") if isinstance(data.get("cases"), dict) else {}
        incoming.update(product_cases)
        per_product[product_id] = product_cases
    problems = validate_cases(incoming, run_id)
    existing_overlay: dict[str, dict[str, Any]] = {}
    for path in sorted(OVERLAY_12_CASES.glob("*.json")):
        data = read_json(path)
        existing_overlay.update(data.get("cases") or {})
    merged = dict(existing_overlay)
    merged.update(incoming)
    changed = sorted(k for k in incoming if existing_overlay.get(k) != incoming[k])
    report = {
        "format": "postquantumindex-server-role-overlay-dry-run/1",
        "run_id": run_id,
        "dry_run": True,
        "wrote_overlay": False,
        "incoming_rows": sorted(incoming),
        "incoming_products": sorted(per_product),
        "existing_overlay_rows": len(existing_overlay),
        "merged_rows": len(merged),
        "would_add_or_change": changed,
        "problems": problems,
        "passed": not problems,
    }
    out = run_dir / "overlay-merge-dry-run.json"
    out.write_text(json.dumps(report, indent=2, sort_keys=False) + "\n", encoding="utf-8")
    print(json.dumps(report, indent=2, sort_keys=False))
    return 0 if not problems else 2


if __name__ == "__main__":
    raise SystemExit(main())
