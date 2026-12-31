#!/usr/bin/env python3
"""Validate the 100-product coverage manifest and write its report."""

from __future__ import annotations

import argparse
import sys
from pathlib import Path
from typing import Any

import yaml

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT / "scripts") not in sys.path:
    sys.path.insert(0, str(ROOT / "scripts"))

import index_lib as lib  # noqa: E402

MANIFEST = ROOT / "index" / "coverage" / "100-products.yaml"
REPORT = ROOT / "index" / "coverage" / "100-report.md"
PROFILE_CHECKS = ["K1", "K2", "K3", "K4", "A1", "A2", "A3", "A4", "A5", "A6", "R1"]


def load_manifest(path: Path = MANIFEST) -> dict[str, Any]:
    return yaml.safe_load(path.read_text(encoding="utf-8")) or {}


def validate(path: Path = MANIFEST) -> dict[str, Any]:
    manifest = load_manifest(path)
    errors: list[str] = []
    products = manifest.get("products") or []
    if len(products) != 100:
        errors.append(f"expected 100 products, got {len(products)}")
    ranks = [item.get("rank") for item in products]
    if sorted(ranks) != list(range(1, 101)):
        errors.append("ranks must be exactly 1..100 once each")
    names = [str(item.get("name")) for item in products]
    if len(set(names)) != 100:
        errors.append("product names must be unique")
    ids = [str(item.get("product_id")) for item in products]
    if len(set(ids)) != 100:
        errors.append("product ids must be unique across the 100")

    catalogue = {p["id"]: p for p in lib.load_products()}
    results = lib.result_map(lib.load_results().get("results", []))
    by_product: dict[str, int] = {}
    for result in results.values():
        pid = str(result.get("id") or "")
        by_product[pid] = by_product.get(pid, 0) + 1

    counts = {"measured": 0, "defined_not_measured": 0, "new": 0}
    for item in products:
        rank = item.get("rank")
        name = item.get("name")
        status = item.get("status")
        pid = str(item.get("product_id") or "")
        counts[status] = counts.get(status, 0) + 1
        if status == "measured":
            product = catalogue.get(pid)
            if product is None:
                errors.append(f"{rank} {name}: measured row has no product definition ({pid})")
                continue
            if product.get("published", True) is False:
                errors.append(f"{rank} {name}: measured row maps to unpublished product {pid}")
            if by_product.get(pid, 0) <= 0:
                errors.append(f"{rank} {name}: measured row has no result rows in latest.json")
        elif status == "defined_not_measured":
            product = catalogue.get(pid)
            if product is None:
                errors.append(f"{rank} {name}: defined row has no product definition ({pid})")
                continue
            if product.get("published", True) is not False:
                errors.append(f"{rank} {name}: defined-not-measured mobile row must stay unpublished")
            if by_product.get(pid, 0) > 0:
                errors.append(f"{rank} {name}: defined-not-measured row has result rows ({by_product[pid]})")
        elif status == "new":
            if pid in catalogue:
                product = catalogue[pid]
                if product.get("published", True) is not False:
                    errors.append(f"{rank} {name}: defined new product {pid} must stay unpublished until measured")
                if by_product.get(pid, 0) > 0:
                    errors.append(f"{rank} {name}: new row has results; cannot invent a verdict")
                if item.get("definition_status") != "defined":
                    errors.append(f"{rank} {name}: product file exists but definition_status is not defined")
                if not (ROOT / str(item.get("definition_file") or "")).exists():
                    errors.append(f"{rank} {name}: definition_file is missing")
            elif item.get("definition_status") == "defined":
                errors.append(f"{rank} {name}: definition_status is defined but product {pid} is absent")
            if by_product.get(pid, 0) > 0:
                errors.append(f"{rank} {name}: new row has results; cannot invent a verdict")
            if item.get("measurement_status") != "not_tested":
                errors.append(f"{rank} {name}: new row must be not_tested")
            if list(item.get("required_profile_checks") or []) != PROFILE_CHECKS:
                errors.append(f"{rank} {name}: required_profile_checks must list all eleven checks")
            if not item.get("planned_harness") or not item.get("measurement_plan"):
                errors.append(f"{rank} {name}: new row needs a harness plan")
        else:
            errors.append(f"{rank} {name}: unknown status {status!r}")
    if counts != {"measured": 54, "defined_not_measured": 8, "new": 38}:
        errors.append(f"unexpected status counts: {counts}")
    measured_ids = {str(item.get("product_id")) for item in products if item.get("status") == "measured"}
    blockchain_outside = {"bitcoin-core", "ethereum-geth", "solana"}
    missing_existing = sorted(
        pid for pid, product in catalogue.items()
        if product.get("published", True) is not False and pid not in measured_ids and pid not in blockchain_outside
    )
    if missing_existing:
        errors.append(f"catalogue products missing from the 100 list: {', '.join(missing_existing)}")
    # Do not claim the list is frozen until To verify rows are checked.
    unverified = [item for item in products if item.get("verification_required") is True]
    if manifest.get("list_frozen") is True and unverified:
        errors.append(f"list_frozen is true but {len(unverified)} rows still need source verification")
    if manifest.get("list_status") == "frozen" and unverified:
        errors.append("list_status is frozen but verification_required rows remain")
    if errors:
        raise SystemExit("100-product coverage validation failed:\n  - " + "\n  - ".join(errors))
    new_defined = sum(1 for item in products if item.get("status") == "new" and item.get("definition_status") == "defined")
    return {
        "products": products,
        "counts": counts,
        "new_defined": new_defined,
        "unverified": unverified,
        "by_product": by_product,
        "manifest": manifest,
    }


def render_report(data: dict[str, Any] | None = None) -> str:
    data = data or validate()
    manifest = data["manifest"]
    products = data["products"]
    by_product = data["by_product"]
    lines = [
        "# Coverage of the 100 products",
        "",
        f"Source workbook: `{manifest.get('source_workbook')}` (sheet `{manifest.get('source_sheet')}`).",
        f"List status: **{manifest.get('list_status', 'working')}**; not frozen while source verification is open.",
        "",
        "Counts: "
        + ", ".join(f"{key.replace('_', ' ')} **{value}**" for key, value in data["counts"].items())
        + f". New-product definitions started: **{data.get('new_defined', 0)}** of **38** (unpublished, no results yet).",
        "",
        "Evidence rule: measured rows are the existing 30 Dec 2026 snapshot rows (methodology v1, mapped to profile checks); "
        "defined mobile rows have no published result yet; new products have **no verdict** and are marked `not_tested` until measured "
        "with the v2 B1-B12 evidence and all eleven profile checks.",
        "",
        f"Rows whose workbook popularity evidence is marked `To verify`: **{len(data['unverified'])}**.",
        "",
        "| # | Product | Category | List status | Product id | Definition | Expected / measured TLS stack | Measured cases | Source check |",
        "|---:|---|---|---|---|---|---|---:|---|",
    ]
    for item in products:
        pid = str(item.get("product_id"))
        cases = by_product.get(pid, 0)
        source_check = "open" if item.get("verification_required") else "checked"
        lines.append(
            f"| {item['rank']} | {item['name']} | {item['category']} | {item['status']} | "
            f"`{pid}` | {item.get('definition_status', '')} | {item.get('tls_stack_expected', '')} | {cases} | {source_check} |"
        )
    lines.append("")
    return "\n".join(lines)


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--check", action="store_true", help="fail if the committed report differs")
    parser.add_argument("--write", action="store_true", help="write the report")
    args = parser.parse_args()
    data = validate()
    report = render_report(data)
    if args.write:
        REPORT.write_text(report, encoding="utf-8")
        print(f"wrote {REPORT}")
        return 0
    if args.check:
        if not REPORT.exists() or REPORT.read_text(encoding="utf-8") != report:
            raise SystemExit(f"{REPORT} is out of date; run scripts/check_coverage_100.py --write")
        print("100-product coverage report matches the manifest")
        return 0
    print(f"100-product coverage valid: {data['counts']}, {len(data['unverified'])} source checks open")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
