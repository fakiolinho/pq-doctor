#!/usr/bin/env python3
"""Collect per-version usage weights for the Post-Quantum Index.

Each product declares its source in index/products/<id>.yaml (Docker Hub
repositories for images, PyPI registry statistics for Python). The collector
stores the fetched numbers with source, URL and capture date under
index/usage/weights.json. When a source does not expose per-version counts,
the entry is recorded as unavailable and the site labels equal-weight fallback
explicitly.
"""

from __future__ import annotations

import argparse
import json
import sys
import urllib.request
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT / "scripts") not in sys.path:
    sys.path.insert(0, str(ROOT / "scripts"))

import index_lib as lib  # noqa: E402

DEFAULT_OUT = ROOT / "index" / "usage" / "weights.json"


def fetch_json(url: str) -> Any:
    request = urllib.request.Request(url, headers={"User-Agent": "pq-index-usage/1.0"})
    with urllib.request.urlopen(request, timeout=30) as response:
        return json.loads(response.read().decode("utf-8"))


def collect_pypi(product: dict[str, Any], usage: dict[str, Any]) -> dict[str, Any]:
    package = usage.get("package") or "pip"
    url = f"https://pypistats.org/api/packages/{package}/python_minor"
    data = fetch_json(url).get("data", [])
    totals: dict[str, int] = {}
    for row in data:
        category = str(row.get("category"))
        if category == "null":
            continue
        totals[category] = totals.get(category, 0) + int(row.get("downloads") or 0)
    versions = set(lib.product_versions(product))
    weights = {v: totals[v] for v in versions if totals.get(v, 0) > 0}
    if not weights:
        return {"source": "pypi", "basis": "unweighted", "repository": package, "url": url, "weights": {}}
    return {
        "source": "pypi",
        "basis": f"pypi-python-minor:{package}",
        "repository": package,
        "url": url,
        "weights": weights,
    }


def collect_dockerhub(product: dict[str, Any], usage: dict[str, Any]) -> dict[str, Any]:
    repo = usage.get("repository", "")
    if not repo:
        return {"source": "dockerhub", "basis": "unweighted", "weights": {}}
    cases = [c for c in product.get("cases", []) if c.get("config") == "default"]
    tags_by_version: dict[str, list[str]] = {}
    for case in cases:
        platform = str(case.get("platform") or "")
        if not platform.startswith("docker.io/"):
            continue
        tag = platform.split(":", 1)[1] if ":" in platform else "latest"
        tags_by_version.setdefault(str(case["version"]), []).append(tag)
    if not tags_by_version:
        return {"source": "dockerhub", "basis": "unweighted", "repository": repo, "weights": {}}
    first_tag = next(iter(tags_by_version.values()))[0]
    probe_url = f"https://hub.docker.com/v2/repositories/{repo}/tags/{first_tag}"
    try:
        sample = fetch_json(probe_url)
    except Exception:
        return {"source": "dockerhub", "basis": "unweighted-fetch-failed", "repository": repo, "url": probe_url, "weights": {}}
    if not isinstance(sample.get("pull_count"), int):
        return {
            "source": "dockerhub",
            "basis": "unweighted-tag-pull-counts-unavailable",
            "repository": repo,
            "url": probe_url,
            "weights": {},
            "note": "Docker Hub's public tag API did not expose per-tag pull_count at capture time; equal weights are used for measured versions.",
        }
    weights: dict[str, int] = {}
    for version, tags in tags_by_version.items():
        total = 0
        for tag in tags:
            url = f"https://hub.docker.com/v2/repositories/{repo}/tags/{tag}"
            try:
                payload = fetch_json(url)
                total += int(payload.get("pull_count") or 0)
            except Exception:
                continue
        if total > 0:
            weights[version] = total
    return {
        "source": "dockerhub",
        "basis": "dockerhub-tag-pulls",
        "repository": repo,
        "url": f"https://hub.docker.com/r/{repo}/tags",
        "weights": weights,
    }


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--out", type=Path, default=DEFAULT_OUT)
    parser.add_argument("--captured-at", default=datetime.now(timezone.utc).strftime("%Y-%m-%d"))
    parser.add_argument("--products", default="")
    args = parser.parse_args()
    wanted = {p.strip() for p in args.products.split(",") if p.strip()}
    products = lib.load_products()
    entries: dict[str, Any] = {}
    for product in products:
        if wanted and product["id"] not in wanted:
            continue
        usage = product.get("usage") or {"source": "none"}
        source = usage.get("source", "none")
        if source == "pypi" and product["id"] == "python":
            entry = {
                "source": "none",
                "basis": "unweighted-pypi-downloads-not-image-specific",
                "weights": {},
                "note": "PyPI download counts cover all Python installs, not the measured official Docker images; equal weights are used for measured versions.",
            }
        elif source == "pypi":
            entry = collect_pypi(product, usage)
        elif source == "dockerhub":
            entry = collect_dockerhub(product, usage)
        else:
            entry = {"source": "none", "basis": "unweighted", "weights": {}}
        entry["versions"] = [str(v) for v in lib.product_versions(product)]
        entries[product["id"]] = entry
    payload = {
        "format": "postquantumindex-usage/1",
        "captured_at": args.captured_at,
        "products": entries,
    }
    args.out.parent.mkdir(parents=True, exist_ok=True)
    args.out.write_text(json.dumps(payload, indent=2, sort_keys=False) + "\n", encoding="utf-8")
    print(f"wrote {args.out}: {len(entries)} products, captured {args.captured_at}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
