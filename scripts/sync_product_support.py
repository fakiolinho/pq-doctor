#!/usr/bin/env python3
"""Add product-file support dates (rules A1) from index/eol.json.

The lifecycle data is kept in the reviewed product YAML together with its
source URL. Existing product files are not re-dumped: a single support_dates
block is appended when it is missing.
"""

from __future__ import annotations

import argparse
import json
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PRODUCTS = ROOT / "index" / "products"
EOL = ROOT / "index" / "eol.json"


def q(value) -> str:
    if value is None:
        return "null"
    if value is True:
        return "true"
    if value is False:
        return "false"
    return json.dumps(str(value))


def block_for(product_id: str, source: str, cycles: dict, eol: dict) -> str:
    lines = ["support_dates:", f"  source: {q(source)}", "  checked: '2026-12-31'", "  versions:"]
    if not cycles:
        lines.append("    {}")
        return "\n".join(lines) + "\n"
    entry_cycles = (eol.get(product_id) or {}).get("cycles") or {}
    for version in cycles:
        info = entry_cycles.get(str(version)) or {}
        lines.append(f"    {q(str(version))}:")
        lines.append(f"      eol: {q(info.get('eol'))}")
        lines.append(f"      support: {q(info.get('support'))}")
        lines.append(f"      lts: {q(info.get('lts'))}")
    return "\n".join(lines) + "\n"


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--check", action="store_true")
    args = parser.parse_args()
    import sys

    if str(ROOT / "scripts") not in sys.path:
        sys.path.insert(0, str(ROOT / "scripts"))
    import index_lib as lib

    eol = json.loads(EOL.read_text(encoding="utf-8")).get("products", {})
    changed = 0
    for product in lib.load_products():
        path = PRODUCTS / f"{product['id']}.yaml"
        text = path.read_text(encoding="utf-8")
        if "support_dates:" in text:
            continue
        if args.check:
            raise SystemExit(f"missing support_dates in {path}")
        source = str(product.get("versions_source") or product.get("homepage") or "")
        cycles = lib.product_versions(product)
        block = block_for(product["id"], source, {v: True for v in cycles}, eol)
        if not text.endswith("\n"):
            text += "\n"
        path.write_text(text + block, encoding="utf-8")
        changed += 1
    if not args.check:
        print(f"added support_dates to {changed} product file(s)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
