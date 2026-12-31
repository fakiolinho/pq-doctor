#!/usr/bin/env python3
"""Cross-check Post-Quantum Index verdicts against the public pqstatus database.

Reads the latest measured results, fetches the pqstatus API for overlapping
products, matches artifacts by image tag or version line, and reports where
the two independent test suites agree or differ. Writes a report JSON and,
optionally, a markdown report page.
"""

from __future__ import annotations

import argparse
import json
import sys
import urllib.request
from datetime import datetime, timezone
from functools import cmp_to_key
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT / "scripts") not in sys.path:
    sys.path.insert(0, str(ROOT / "scripts"))

import index_lib as lib  # noqa: E402

PQSTATUS_API = "https://getpqstatus.github.io/pqstatus/api/v1"
PRODUCT_ALIASES = {
    "amazon-linux": "amazonlinux",
    "centos-stream": "centos",
    "node": "nodejs",
    "rust": "rustls",
    "apache-httpd": "apache-httpd",
    "rocky-linux": "rockylinux",
    "openssh": "openssh",
}


def fetch_json(url: str, cache_dir: Path | None = None) -> Any:
    if cache_dir is not None:
        key = url.replace("https://", "").replace("/", "_")
        cached = cache_dir / key
        if cached.exists():
            return json.loads(cached.read_text(encoding="utf-8"))
    request = urllib.request.Request(url, headers={"User-Agent": "Post-Quantum-Index-Crosscheck/1.0"})
    with urllib.request.urlopen(request, timeout=30) as response:
        data = json.load(response)
    if cache_dir is not None:
        cache_dir.mkdir(parents=True, exist_ok=True)
        (cache_dir / url.replace("https://", "").replace("/", "_")).write_text(
            json.dumps(data), encoding="utf-8"
        )
    return data


def image_tag(platform: str) -> str:
    ref = str(platform or "").split("@", 1)[0]
    if ref.startswith("dockerfile:"):
        return ""
    if ":" not in ref.rsplit("/", 1)[-1]:
        return ""
    return ref.rsplit(":", 1)[1].lower()


def image_repo(platform: str) -> str:
    ref = str(platform or "").split("@", 1)[0]
    if ref.startswith("dockerfile:"):
        return ""
    repo = ref
    if ":" in repo.rsplit("/", 1)[-1]:
        repo = repo.rsplit(":", 1)[0]
    return repo.rsplit("/", 1)[-1].lower()


def pqstatus_capability(product_id: str, case: dict[str, Any]) -> str:
    if product_id == "openssh" or case.get("harness") == "server-ssh":
        return "ssh-hybrid-kex"
    return "tls-hybrid-kex"


def row_text(row: dict[str, Any], capability: str) -> str:
    details = ((row.get("capabilities") or {}).get(capability) or {}).get("details") or {}
    return " ".join(str(v) for v in details.values()).lower()


def find_row(
    pq_product: dict[str, Any],
    case: dict[str, Any],
    result: dict[str, Any],
    capability: str,
) -> tuple[dict[str, Any] | None, str]:
    rows = pq_product.get("version_list") or []
    rows = [row for row in rows if row.get("capabilities", {}).get(capability)]
    tag = image_tag(str(case.get("platform") or ""))
    repo = image_repo(str(case.get("platform") or ""))
    if tag:
        for row in rows:
            details = ((row.get("capabilities") or {}).get(capability) or {}).get("details") or {}
            image = str(details.get("image") or "").lower()
            if image and (image.endswith(":" + tag) or image.endswith("/" + tag)) and (not repo or repo in image or repo in ("nginx", "httpd", "alpine", "amazonlinux", "centos", "node", "python", "java", "postgres")):
                # Avoid matching postgres:19 for postgresql etc through short names.
                if image.rsplit("/", 1)[-1].split(":", 1)[0] in (repo, "nginx", "httpd", "alpine", "amazonlinux", "centos", "node", "python", "eclipse-temurin", "postgres", "redis", "caddy", "traefik", "envoy", "haproxy", "go", "golang", "ruby", "php", "openssl"):
                    return row, f"image tag {tag}"
    exact = str(result.get("version_exact") or "").lower().lstrip("v")
    line = str(case.get("version") or "").lower().lstrip("v")
    variant = str(case.get("variant") or "").lower()
    candidates = []
    for row in rows:
        version = str(row.get("version") or "").lower().lstrip("v")
        if exact and (version == exact or version.startswith(exact + "-")):
            candidates.append(row)
    if not candidates and line:
        candidates = [
            row for row in rows
            if str(row.get("version") or "").lower().lstrip("v").startswith(line + ".")
            or str(row.get("version") or "").lower().lstrip("v").startswith(line + "-")
            or str(row.get("version") or "").lower().lstrip("v") == line
        ]
    if candidates:
        # Prefer matching alpine/non-alpine image variants.
        if variant == "alpine":
            for row in candidates:
                if "-alpine" in str(row.get("version") or "").lower():
                    return row, "version line alpine"
        else:
            non_alpine = [row for row in candidates if "-alpine" not in str(row.get("version") or "").lower()]
            if non_alpine:
                return max(non_alpine, key=lambda r: str(r.get("version") or "")), "version line"
            return max(candidates, key=lambda r: str(r.get("version") or "")), "version line any variant"
    return None, "not found"


def classify_ours(result: dict[str, Any]) -> str:
    verdict = str(result.get("verdict") or "")
    if verdict == "ready":
        return "ready"
    if verdict == "not_ready":
        return "not_ready"
    if verdict == "partial":
        return "partial"
    return "unknown"


def classify_pqstatus(row: dict[str, Any], capability: str) -> tuple[str, str]:
    cap = (row.get("capabilities") or {}).get(capability) or {}
    status = str(cap.get("status") or "")
    if status == "supported":
        if cap.get("default") is True:
            return "ready", "supported_by_default"
        return "not_ready", "supported_not_default"
    if status == "unsupported":
        return "not_ready", "unsupported"
    return "unknown", status or "unknown"


def sort_cases(cases: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """Sort by product group, newest version first, then by full case key."""
    def compare(left: dict[str, Any], right: dict[str, Any]) -> int:
        left_key = str(left.get("key") or "")
        right_key = str(right.get("key") or "")
        left_parts = left_key.split("/")
        right_parts = right_key.split("/")
        left_product = left_parts[0] if left_parts else ""
        right_product = right_parts[0] if right_parts else ""
        if left_product != right_product:
            return -1 if left_product < right_product else 1
        left_version = lib.version_sort_key(left_parts[1] if len(left_parts) > 1 else "")
        right_version = lib.version_sort_key(right_parts[1] if len(right_parts) > 1 else "")
        if left_version != right_version:
            return -1 if left_version > right_version else 1
        if left_key != right_key:
            return -1 if left_key < right_key else 1
        return 0
    return sorted(cases, key=cmp_to_key(compare))


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--out", type=Path, default=ROOT / "index" / "results" / "crosscheck" / "pqstatus.json")
    parser.add_argument("--markdown", type=Path, default=ROOT / "index" / "reports" / "pqstatus-cross-check.md")
    parser.add_argument("--cache-dir", type=Path, default=None)
    parser.add_argument("--api", default=PQSTATUS_API)
    args = parser.parse_args()

    index_data = fetch_json(args.api + "/index.json", args.cache_dir)
    pq_products = {p["id"]: p for p in index_data.get("products", [])}
    latest = lib.load_results()
    products = {p["id"]: p for p in lib.load_products()}
    cases_by_key = {lib.case_key(p, c): (p, c) for p in products.values() for c in p.get("cases") or []}

    product_cache: dict[str, dict[str, Any]] = {}
    compared: list[dict[str, Any]] = []
    skipped: list[dict[str, Any]] = []

    for result in latest.get("results", []):
        key = str(result.get("key") or "")
        if key not in cases_by_key:
            continue
        product, case = cases_by_key[key]
        pid = product["id"]
        pq_id = PRODUCT_ALIASES.get(pid, pid)
        if pq_id not in pq_products:
            skipped.append({"key": key, "reason": "product not in pqstatus"})
            continue
        if case.get("config") != "default":
            skipped.append({"key": key, "reason": "configured case; pqstatus compares stock behavior"})
            continue
        if pq_id not in product_cache:
            product_cache[pq_id] = fetch_json(f"{args.api}/products/{pq_id}.json", args.cache_dir)
        pq_product = product_cache[pq_id]
        capability = pqstatus_capability(pid, case)
        row, how = find_row(pq_product, case, result, capability)
        if row is None:
            skipped.append({"key": key, "reason": f"artifact not found in pqstatus ({how})"})
            continue
        ours = classify_ours(result)
        theirs, pq_state = classify_pqstatus(row, capability)
        cap = (row.get("capabilities") or {}).get(capability) or {}
        details = cap.get("details") or {}
        agree = (
            (ours == "ready" and theirs == "ready")
            or (ours == "not_ready" and theirs == "not_ready")
            or (ours == "unknown" and theirs == "unknown")
        )
        compared.append({
            "key": key,
            "product": pid,
            "pqstatus_product": pq_id,
            "pqstatus_version": row.get("version"),
            "match": how,
            "ours": ours,
            "pqstatus": theirs,
            "pqstatus_state": pq_state,
            "pqstatus_default": cap.get("default"),
            "agree": agree,
            "our_verdict": result.get("verdict"),
            "our_key_exchange": result.get("key_exchange"),
            "pqstatus_negotiated": details.get("negotiated"),
            "pqstatus_method": cap.get("method"),
            "pqstatus_checked_at": cap.get("checked_at"),
            "our_tested_at": result.get("tested_at"),
            "our_platform": case.get("platform"),
            "pqstatus_image": details.get("image"),
        })

    compared = sort_cases(compared)
    disagreements = [c for c in compared if not c["agree"]]
    input_times = [
        dt for dt in (
            lib.parse_datetime(str(index_data.get("generated") or "")),
            lib.parse_datetime(str(latest.get("generated_at") or "")),
        )
        if dt is not None
    ]
    generated_at = lib.iso_utc(max(input_times)) if input_times else lib.iso_utc(datetime.now(timezone.utc))
    summary = {
        "format": "postquantumindex-pqstatus-crosscheck/1",
        "generated_at": generated_at,
        "our_results_generated": latest.get("generated_at"),
        "pqstatus_api": args.api,
        "pqstatus_generated": index_data.get("generated"),
        "pqstatus_generator": index_data.get("generator"),
        "compared": len(compared),
        "agree": len(compared) - len(disagreements),
        "disagree": len(disagreements),
        "skipped": len(skipped),
        "products_compared": sorted({c["product"] for c in compared}),
        "disagreements": disagreements,
        "cases": compared,
        "skipped_cases": skipped,
    }
    args.out.parent.mkdir(parents=True, exist_ok=True)
    args.out.write_text(json.dumps(summary, indent=2, sort_keys=False) + "\n", encoding="utf-8")

    lines = [
        "---",
        'title: "pqstatus cross-check: independent measurements compared"',
        'description: "Where the Post-Quantum Index and pqstatus agree on overlapping artifacts, and where build variants differ."',
        f'published_at: "{summary["generated_at"][:10]}"',
        "status: verified",
        "products: [" + ", ".join(summary["products_compared"]) + "]",
        "cases: []",
        'verification: "Automated comparison against the public pqstatus API and each project\'s tested artifact list"',
        "---",
        "",
        f"**Claim:** The Post-Quantum Index and the independent [pqstatus](https://getpqstatus.github.io/pqstatus/) "
        f"project agree on {summary['agree']} of {summary['compared']} overlapping default-configuration cases "
        f"({summary['disagree']} disagreement(s), {summary['skipped']} cases skipped).",
        "",
        "## Method",
        "",
        "The comparison matches each measured case to the pqstatus artifact with the same image tag or release line. "
        "It compares default TLS/SSH hybrid key-exchange behavior only; configured cases are skipped. "
        f"pqstatus data was generated `{summary['pqstatus_generated']}` by `{summary['pqstatus_generator']}`. "
        "The full machine-readable comparison is at [data/crosscheck/pqstatus.json](https://postquantumindex.org/data/crosscheck/pqstatus.json).",
        "",
        "## Compared products",
        "",
        ", ".join(f"`{p}`" for p in summary["products_compared"]),
        "",
        "## Disagreements",
        "",
    ]
    if disagreements:
        lines.append("| Case | Index | pqstatus | pqstatus version | Match |")
        lines.append("|---|---|---|---|---|")
        for row in disagreements:
            lines.append(
                f"| `{row['key']}` | {row['ours']} | {row['pqstatus']} ({row['pqstatus_state']}) | `{row['pqstatus_version']}` | {row['match']} |"
            )
    else:
        lines.append("None on overlapping artifacts.")
    lines.extend(["", "## Agreement details", "", "| Case | Index | pqstatus | pqstatus version | Key exchange |", "|---|---|---|---|---|"])
    for row in compared:
        lines.append(
            f"| `{row['key']}` | {row['ours']} | {row['pqstatus']} ({row['pqstatus_state']}) | `{row['pqstatus_version']}` | "
            f"{row['our_key_exchange'] or 'n/a'} / {row['pqstatus_negotiated'] or 'n/a'} |"
        )
    lines.extend([
        "",
        "**Scope:** overlapping artifacts only. Differences in image digests, configuration harnesses or tested patch levels can explain disagreements; each row names the matched pqstatus version.",
        "",
    ])
    if args.markdown:
        args.markdown.write_text("\n".join(lines) + "\n", encoding="utf-8")
    print(
        f"pqstatus cross-check: {summary['agree']}/{summary['compared']} agree, "
        f"{summary['disagree']} disagree, {summary['skipped']} skipped"
    )
    for row in disagreements:
        print(f"  DIFF {row['key']}: ours={row['ours']} pqstatus={row['pqstatus']} ({row['pqstatus_version']})")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
