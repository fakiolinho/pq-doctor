#!/usr/bin/env python3
"""Collect end-of-life/support status from endoflife.date for measured version lines."""

from __future__ import annotations

import json
import sys
import urllib.request
from datetime import datetime, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "scripts"))
import index_lib as lib  # noqa: E402

OUT = ROOT / "index" / "eol.json"


def fetch(url: str) -> list[dict]:
    req = urllib.request.Request(url, headers={"User-Agent": "pq-index-eol/1.0"})
    with urllib.request.urlopen(req, timeout=30) as r:
        data = json.load(r)
    return data if isinstance(data, list) else []


def main() -> int:
    products = lib.load_products()
    payload: dict = {
        "format": "postquantumindex-eol/1",
        "captured_at": datetime.now(timezone.utc).strftime("%Y-%m-%d"),
        "products": {},
    }
    for product in products:
        source = str(product.get("versions_source") or "")
        if "endoflife.date/api/" not in source:
            continue
        try:
            rows = fetch(source)
        except Exception as exc:  # noqa: BLE001
            print(f"{product['id']}: fetch failed: {exc}", file=sys.stderr)
            continue
        cycles = {}
        for version in lib.product_versions(product):
            match = None
            for row in rows:
                cycle = str(row.get("cycle", ""))
                if cycle == str(version):
                    match = row
                    break
            if match is None:
                for row in rows:
                    cycle = str(row.get("cycle", ""))
                    if cycle.startswith(str(version) + ".") or str(version).startswith(cycle + "."):
                        match = row
                        break
            if match:
                cycles[str(version)] = {
                    "cycle": match.get("cycle"),
                    "eol": match.get("eol"),
                    "support": match.get("support"),
                    "lts": match.get("lts"),
                    "latest": match.get("latest"),
                }
        if cycles:
            payload["products"][product["id"]] = {"source": source, "cycles": cycles}
    OUT.write_text(json.dumps(payload, indent=2, sort_keys=False) + "\n", encoding="utf-8")
    print(f"wrote {OUT}: {len(payload['products'])} products")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
