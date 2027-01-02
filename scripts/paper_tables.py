#!/usr/bin/env python3
"""Generate the paper tables from the mapped 30 December 2026 snapshot."""

from __future__ import annotations

import argparse
import json
import sys
from collections import Counter
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT / "scripts") not in sys.path:
    sys.path.insert(0, str(ROOT / "scripts"))

import index_lib as lib  # noqa: E402
import index_profile  # noqa: E402

SNAPSHOT_LABEL = "30 December 2026 snapshot (package 1.1.3)"
SNAPSHOT_DATE = "2026-12-30"
SNAPSHOT_SHA256 = "39c0c9e76c828e30eeca87633c7683ba7d2c61c9f7589abf35412c5880a3b3d0"
OUT_DIR = ROOT / "index" / "paper"


def _snapshot_meta() -> dict[str, str]:
    return {
        "label": SNAPSHOT_LABEL,
        "date": SNAPSHOT_DATE,
        "sha256": SNAPSHOT_SHA256,
        "source": "index/results/latest.json (mapped with index/profile/checks.yaml)",
    }


def _table(rows: list[dict[str, Any]], columns: list[str]) -> dict[str, Any]:
    return {**_snapshot_meta(), "columns": columns, "rows": rows}


def build_tables(latest: dict[str, Any] | None = None) -> dict[str, Any]:
    latest = latest or lib.load_results()
    products = lib.load_products()
    by_id = {str(p["id"]): p for p in products}
    rows = [row for row in latest.get("results", []) if isinstance(row, dict)]
    # Read levels through the one shared rule in checks.yaml; presentation-only
    # table columns stay derived from the mapped row payload.
    row_levels = {
        str(row.get("key")): index_profile.compute_levels(
            row.get("checks") or {}, role=str(row.get("role") or ""),
        )
        for row in rows
    }
    transport = [
        row for row in rows
        if lib.measurement_kind(by_id.get(str(row.get("id")), {})) != "transaction-signatures"
    ]
    results = lib.result_map(rows)

    # a. cases, products, product versions; transport cases
    baseline = _table(
        [
            {"metric": "cases", "value": len(rows)},
            {"metric": "products", "value": len({str(r.get("id")) for r in rows})},
            {"metric": "product_versions", "value": len({(str(r.get("id")), str(r.get("version"))) for r in rows})},
            {"metric": "transport_cases", "value": len(transport)},
        ],
        ["metric", "value"],
    )

    # b. K1 by role: pass, fail, partial (using the existing row verdict)
    k1_rows = []
    for role in ("client", "server"):
        role_rows = [r for r in transport if str(r.get("role")) == role]
        k1_rows.append({
            "role": role,
            "pass": sum(1 for r in role_rows if r.get("verdict") == "ready"),
            "fail": sum(1 for r in role_rows if r.get("verdict") == "not_ready"),
            "partial": sum(1 for r in role_rows if r.get("verdict") == "partial"),
        })
    k1_by_role = _table(k1_rows, ["role", "pass", "fail", "partial"])

    # c. negotiated groups, with counts
    group_counts = Counter(str(r.get("key_exchange") or "") for r in rows)
    group_rows = [
        {"group": group or "(none)", "count": count}
        for group, count in sorted(group_counts.items(), key=lambda item: (-item[1], item[0]))
    ]
    negotiated_groups = _table(group_rows, ["group", "count"])

    # d. clients that pass K1 split by A1/A2; and all clients
    def client_split(scope_rows: list[dict[str, Any]]) -> dict[str, int]:
        out = {"complete": 0, "offer_no_mldsa": 0, "interop_gap": 0, "other": 0}
        for r in scope_rows:
            checks = r.get("checks") or {}
            a1 = (checks.get("A1") or {}).get("result")
            a2 = (checks.get("A2") or {}).get("result")
            if a1 == "pass" and a2 == "pass":
                out["complete"] += 1
            elif a1 == "fail":
                out["offer_no_mldsa"] += 1
            elif a2 == "interop_gap":
                out["interop_gap"] += 1
            else:
                out["other"] += 1
        return out

    all_clients = [r for r in transport if str(r.get("role")) == "client"]
    k1_pass_clients = [r for r in all_clients if (r.get("checks") or {}).get("K1", {}).get("result") == "pass"]
    split_rows = []
    for label, subset in (("clients that pass K1", k1_pass_clients), ("all clients", all_clients)):
        split = client_split(subset)
        split_rows.append({"scope": label, "clients": len(subset), **split})
    clients_a1_a2 = _table(split_rows, ["scope", "clients", "complete", "offer_no_mldsa", "interop_gap", "other"])

    # e. A4 for servers (source signature verdict distribution)
    servers = [r for r in transport if str(r.get("role")) == "server"]
    sig_counts = Counter(str(r.get("signature_verdict") or "missing") for r in servers)
    a4_servers = _table(
        [
            {"result": "pass", "count": sig_counts.get("ready", 0)},
            {"result": "fail", "count": sig_counts.get("not_ready", 0)},
            {"result": "partly", "count": sig_counts.get("partial", 0)},
            {"result": "not measured", "count": sig_counts.get("not_measured", 0)},
            {"result": "other", "count": sig_counts.get("unknown", 0) + sig_counts.get("missing", 0)},
        ],
        ["result", "count"],
    )

    # f. TLS library counts
    lib_counts = Counter(str(r.get("tls_library") or "") for r in rows)
    library_rows = [
        {"library": library or "(not recorded)", "count": count}
        for library, count in sorted(lib_counts.items(), key=lambda item: (-item[1], item[0]))
    ]
    tls_libraries = _table(library_rows, ["library", "count"])

    # g. per check: applicable, pass, fail, not_tested (plus extra result counts in JSON)
    check_defs = [
        item for item in index_profile.load_checks()
        if any(isinstance((row.get("checks") or {}).get(str(item["id"])), dict) for row in rows)
    ]
    check_rows = []
    for item in check_defs:
        cid = str(item["id"])
        counts = Counter()
        for row in rows:
            payload = (row.get("checks") or {}).get(cid)
            if isinstance(payload, dict):
                counts[str(payload.get("result") or "not_tested")] += 1
        applicable = sum(v for k, v in counts.items() if k != "not_applicable")
        check_rows.append({
            "check": cid,
            "applicable": applicable,
            "pass": counts.get("pass", 0),
            "fail": counts.get("fail", 0),
            "not_tested": counts.get("not_tested", 0),
            "could_not_test": counts.get("could_not_test", 0),
            "interop_gap": counts.get("interop_gap", 0),
        })
    per_check = _table(
        check_rows,
        ["check", "applicable", "pass", "fail", "not_tested", "could_not_test", "interop_gap"],
    )

    # h. product versions whose default rows disagree across base images
    mixed_rows = []
    for product in products:
        for version in lib.product_versions(product):
            if not lib.default_variants_disagree(product, version, results):
                continue
            for variant, result in lib.default_variant_results(product, version, results):
                mixed_rows.append({
                    "product": product["id"],
                    "version": version,
                    "variant": variant,
                    "base_os": str(result.get("base_os") or ""),
                    "tls_library_version": str(result.get("tls_library_version") or ""),
                    "verdict": str(result.get("verdict") or ""),
                })
    mixed_rows.sort(key=lambda r: (r["product"], lib.version_sort_key(r["version"]), r["variant"]))
    mixed_defaults = _table(
        mixed_rows,
        ["product", "version", "variant", "base_os", "tls_library_version", "verdict"],
    )

    # i. product lines where a newer version fails and an older one passes
    nonmonotonic_rows = []
    for product in products:
        versions = lib.product_versions(product)
        for older_index, older in enumerate(versions):
            older_headline = lib.headline_for_version(product, older, results)["headline"]
            if older_headline != lib.HEADLINE_READY_DEFAULT:
                continue
            for newer in versions[older_index + 1 :]:
                newer_headline = lib.headline_for_version(product, newer, results)["headline"]
                if newer_headline == lib.HEADLINE_NOT_READY:
                    nonmonotonic_rows.append({
                        "product": product["id"],
                        "older_ready": older,
                        "newer_not_ready": newer,
                    })
    nonmonotonic_rows.sort(key=lambda r: (r["product"], lib.version_sort_key(r["older_ready"]), lib.version_sort_key(r["newer_not_ready"])))
    nonmonotonic = _table(nonmonotonic_rows, ["product", "older_ready", "newer_not_ready"])

    # j. products where version and base image change together
    base_change_rows = []
    for product in products:
        measured_versions = [
            version for version in lib.product_versions(product)
            if any(lib.case_key(product, case) in results for case in lib.cases_for_version(product, version))
        ]
        if len(measured_versions) < 2:
            continue
        maps = []
        for version in measured_versions:
            base_os_values = frozenset(
                str(result.get("base_os") or "")
                for _, result in lib.default_variant_results(product, version, results)
            )
            maps.append((version, base_os_values))
        disjoint = all(
            not (maps[i][1] & maps[j][1])
            for i in range(len(maps))
            for j in range(i + 1, len(maps))
        )
        if disjoint:
            for version, bases in maps:
                base_change_rows.append({
                    "product": product["id"],
                    "version": version,
                    "base_os": " / ".join(sorted(bases)),
                    "version_confounded_with_base": lib.version_confounded_with_base(
                        product, str(version), results
                    ),
                })
    base_change_rows.sort(key=lambda r: (r["product"], lib.version_sort_key(r["version"])))
    base_change_together = _table(base_change_rows, ["product", "version", "base_os"])

    return {
        "profile_version": index_profile.PROFILE_VERSION,
        "snapshot": _snapshot_meta(),
        "tables": {
            "cases_products_versions": baseline,
            "k1_by_role": k1_by_role,
            "negotiated_groups": negotiated_groups,
            "clients_a1_a2": clients_a1_a2,
            "a4_servers": a4_servers,
            "tls_libraries": tls_libraries,
            "per_check": per_check,
            "mixed_defaults_by_base_image": mixed_defaults,
            "nonmonotonic_lines": nonmonotonic,
            "version_and_base_image_change_together": base_change_together,
        },
    }


def _markdown_table(rows: list[dict[str, Any]], columns: list[str]) -> str:
    labels = {
        "metric": "Metric", "value": "Value", "role": "Role",
        "pass": "Pass", "fail": "Fail", "partial": "Partly", "group": "Negotiated group",
        "count": "Count", "scope": "Scope", "clients": "Clients", "complete": "Complete",
        "offer_no_mldsa": "Offer no ML-DSA", "interop_gap": "Interop gap", "other": "Other",
        "result": "Result", "library": "TLS library", "check": "Check",
        "applicable": "Applicable", "not_tested": "Not tested", "could_not_test": "Could not test",
        "product": "Product", "version": "Version", "variant": "Image", "base_os": "Base OS",
        "tls_library_version": "TLS library version", "verdict": "Verdict",
        "older_ready": "Older ready", "newer_not_ready": "Newer not ready",
    }
    lines = ["| " + " | ".join(labels.get(c, c) for c in columns) + " |",
             "|" + "|".join("---" for _ in columns) + "|"]
    for row in rows:
        lines.append("| " + " | ".join(str(row.get(c, "")) for c in columns) + " |")
    return "\n".join(lines)


def render_markdown(payload: dict[str, Any]) -> str:
    meta = payload["snapshot"]
    header = (
        f"_Snapshot: {meta['date']} · sha256 `{meta['sha256']}` · {meta['label']}_"
    )
    sections = [
        ("a. Cases, products and product versions", "cases_products_versions"),
        ("b. K1 by role (pass, fail, partly)", "k1_by_role"),
        ("c. Negotiated key-exchange groups", "negotiated_groups"),
        ("d. Clients passing K1 split by A1 and A2", "clients_a1_a2"),
        ("e. A4 for servers", "a4_servers"),
        ("f. TLS library counts", "tls_libraries"),
        ("g. Per check: applicable, pass, fail, not tested", "per_check"),
        ("h. Product versions whose default rows disagree across base images", "mixed_defaults_by_base_image"),
        ("i. Product lines where a newer version fails and an older one passes", "nonmonotonic_lines"),
        ("j. Products where version and base image change together", "version_and_base_image_change_together"),
    ]
    lines = ["# Post-Quantum Index paper tables", "", header, ""]
    for title, key in sections:
        table = payload["tables"][key]
        lines += [f"## {title}", "", header, "", _markdown_table(table["rows"], table["columns"]), ""]
        if key == "per_check" and any(row.get("interop_gap") for row in table["rows"]):
            gaps = ", ".join(f"{row['check']}={row['interop_gap']}" for row in table["rows"] if row.get("interop_gap"))
            lines.append(f"Interop gaps are not counted as pass or fail: {gaps}.")
            lines.append("")
        if key == "clients_a1_a2":
            lines.append("`complete` means A1 and A2 pass; `offer no ML-DSA` means A1 fails; `interop gap` means A2 is interop_gap.")
            lines.append("")
        if key == "a4_servers":
            lines.append("A4 table keeps the source server signature verdict breakdown (ready/pass, not_ready/fail, partial/partly, not_measured/not measured).")
            lines.append("")
    return "\n".join(lines).rstrip() + "\n"


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--out-dir", type=Path, default=OUT_DIR)
    parser.add_argument("--check", action="store_true", help="fail if committed files differ")
    args = parser.parse_args()
    payload = build_tables()
    markdown = render_markdown(payload)
    json_text = json.dumps(payload, indent=2, sort_keys=False) + "\n"
    out_dir: Path = args.out_dir
    if args.check:
        md_path = out_dir / "tables.md"
        json_path = out_dir / "tables.json"
        if not md_path.exists() or md_path.read_text(encoding="utf-8") != markdown:
            raise SystemExit(f"{md_path} is out of date; run scripts/paper_tables.py")
        if not json_path.exists() or json_path.read_text(encoding="utf-8") != json_text:
            raise SystemExit(f"{json_path} is out of date; run scripts/paper_tables.py")
        print("paper tables match the committed files")
        return 0
    out_dir.mkdir(parents=True, exist_ok=True)
    (out_dir / "tables.md").write_text(markdown, encoding="utf-8")
    (out_dir / "tables.json").write_text(json_text, encoding="utf-8")
    print(f"wrote {out_dir / 'tables.md'} and {out_dir / 'tables.json'}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
