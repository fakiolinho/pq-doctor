#!/usr/bin/env python3
"""Build the classical-tier overlay for snapshot 1.1.7 and the endpoint run.

All status calculations come from pq-doctor's single NIST tier implementation
(`src/nist.rs`) through `scripts/nist_tier.py`; this script only extracts
identifiers, batches the queries, writes the overlay under
index/results/overlays/classical-tier/ and writes index/paper/classical-tier.md.
It never edits frozen snapshot 1.1.7 files.
"""

from __future__ import annotations

import argparse
import json
import sys
from collections import Counter, defaultdict
from datetime import date
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT / "scripts") not in sys.path:
    sys.path.insert(0, str(ROOT / "scripts"))

from nist_tier import tier_batch  # noqa: E402

OVERLAY_DIR = ROOT / "index" / "results" / "overlays" / "classical-tier"
REPORT = ROOT / "index" / "paper" / "classical-tier.md"

EXPECTED_KEY_EXCHANGE = {
    "post-quantum": 201,
    "classical P-384": 33,
    "classical 256-bit curve": 46,
    "nothing recorded": 12,
}
EXPECTED_CLIENTS = {
    "ML-DSA with classical": 75,
    "no ML-DSA but P-384, P-521 or RSA": 47,
    "only P-256 or only Ed25519": 2,
    "not captured": 2,
}
EXPECTED_ENDPOINT_KE = {"hybrid": 35, "classical X25519": 5}
EXPECTED_ENDPOINT_LEAF = {"RSA-2048": 22, "EC P-256": 14, "EC P-384": 3, "RSA-4096": 1}


def load_json(rel: str) -> dict[str, Any]:
    return json.loads((ROOT / rel).read_text(encoding="utf-8"))


def key_exchange_namespace(row: dict[str, Any]) -> str:
    finding = str(row.get("finding_id") or "")
    if finding.startswith("ssh:") or row.get("ssh_host_keys"):
        return "ssh_kex_methods"
    if finding.startswith("ike:"):
        return "ike_groups"
    return "tls_named_groups"


class QuerySet:
    def __init__(self) -> None:
        self.queries: list[dict[str, Any]] = []
        self._index: dict[tuple[str, str, str | None, str], int] = {}

    def add(
        self,
        namespace: str,
        identifier: str,
        *,
        use: str,
        parameters: dict[str, Any] | None = None,
    ) -> int:
        key = (
            namespace,
            identifier,
            use,
            json.dumps(parameters or {}, sort_keys=True),
        )
        if key in self._index:
            return self._index[key]
        query: dict[str, Any] = {
            "namespace": namespace,
            "identifier": identifier,
            "use": use,
        }
        if parameters:
            query["parameters"] = parameters
        self._index[key] = len(self.queries)
        self.queries.append(query)
        return self._index[key]


def tier_object(
    namespace: str,
    identifier: str,
    result: dict[str, Any],
) -> dict[str, Any]:
    merged = {"identifier": identifier, "namespace": namespace}
    merged.update(result)
    return merged


def classify_key_exchange(identifier: str | None) -> str:
    if not identifier:
        return "nothing recorded"
    lower = identifier.lower()
    if "mlkem" in lower or "sntrup" in lower or "kyber" in lower:
        return "post-quantum"
    if any(token in lower for token in ("secp384", "nistp384", "p384", "ecp384")):
        return "classical P-384"
    if any(
        token in lower
        for token in ("x25519", "secp256r1", "nistp256", "p256", "ecp256", "curve25519")
    ):
        return "classical 256-bit curve"
    return f"other: {identifier}"


def classify_client_schemes(identifiers: list[str], captured: bool) -> str:
    if not captured:
        return "not captured"
    lowered = [value.lower() for value in identifiers]
    mldsa = any("ml-dsa" in value or "mldsa" in value for value in lowered)
    classical = [value for value in lowered if not ("ml-dsa" in value or "mldsa" in value)]
    if mldsa and classical:
        return "ML-DSA with classical"
    if mldsa:
        return "ML-DSA only"
    if any(
        any(token in value for token in ("secp384", "nistp384", "secp521", "nistp521", "rsa"))
        for value in lowered
    ):
        return "no ML-DSA but P-384, P-521 or RSA"
    if any("secp256" in value or "ed25519" in value for value in lowered):
        return "only P-256 or only Ed25519"
    return "other"


def endpoint_key_exchange_category(identifier: str) -> str:
    if identifier == "X25519MLKEM768" or "mlkem" in identifier.lower():
        return "hybrid"
    if identifier == "X25519":
        return "classical X25519"
    return identifier


def leaf_key_parameters(identifier: str) -> dict[str, Any]:
    if identifier.startswith("RSA-") and identifier[4:].isdigit():
        return {"modulus_bits": int(identifier[4:])}
    if identifier.startswith("EC P-") and identifier[5:].isdigit():
        return {"curve": "P-" + identifier[5:]}
    return {}


def endpoint_issuer_parameters(endpoint: dict[str, Any]) -> dict[str, Any]:
    raw = endpoint.get("raw_report")
    if not raw:
        return {}
    path = ROOT / "index" / str(raw)
    if not path.is_file():
        return {}
    try:
        report = json.loads(path.read_text(encoding="utf-8"))
    except Exception:
        return {}
    for finding in report.get("findings") or []:
        evidence = finding.get("evidence") or {}
        chain = evidence.get("chain")
        if not isinstance(chain, list) or not chain:
            continue
        issuer = chain[1] if len(chain) > 1 else chain[0]
        if not isinstance(issuer, dict):
            return {}
        if issuer.get("key_algorithm") == "EC" and issuer.get("curve"):
            return {"curve": str(issuer["curve"])}
        if issuer.get("key_algorithm") == "RSA" and issuer.get("key_size"):
            return {"modulus_bits": int(issuer["key_size"])}
        return {}
    return {}


def compare_table(
    actual: dict[str, int],
    expected: dict[str, int],
    row_ids: dict[str, list[str]] | None = None,
) -> tuple[list[tuple[str, int, int, int, str]], bool]:
    lines = []
    any_diff = False
    for key, want in expected.items():
        got = actual.get(key, 0)
        diff = got - want
        explanation = ""
        if diff != 0:
            any_diff = True
            ids = (row_ids or {}).get(key, [])
            explanation = ", ".join(f"`{row_id}`" for row_id in ids) or "no row ids available"
        lines.append((key, got, want, diff, explanation))
    for key, got in actual.items():
        if key in expected:
            continue
        any_diff = True
        ids = (row_ids or {}).get(key, [])
        lines.append((key, got, 0, got, ", ".join(f"`{row_id}`" for row_id in ids)))
    return lines, any_diff


def markdown_table(headers: list[str], rows: list[list[Any]]) -> str:
    out = ["| " + " | ".join(headers) + " |", "|" + "|".join(["---"] * len(headers)) + "|"]
    for row in rows:
        out.append("| " + " | ".join(str(cell) for cell in row) + " |")
    return "\n".join(out)


def build(as_of: str, binary: str | None = None) -> dict[str, Any]:
    cases_source = load_json("index/results/latest.json")
    endpoints_source = load_json("index/endpoints/latest.json")
    queries = QuerySet()

    cases = cases_source.get("results") or []
    endpoints = endpoints_source.get("results") or []

    case_plan: list[dict[str, Any]] = []
    for row in cases:
        plan: dict[str, Any] = {"row": row}
        key_exchange = str(row.get("key_exchange") or "")
        if key_exchange:
            ns = key_exchange_namespace(row)
            plan["key_exchange_query"] = queries.add(ns, key_exchange, use="ke-initiate")
            plan["key_exchange_namespace"] = ns
        signature = str(row.get("signature") or "")
        if signature:
            plan["handshake_query"] = queries.add(
                "handshake_signature_algorithms", signature, use="sign"
            )
        leaf_key = str(row.get("certificate_key") or "")
        if leaf_key:
            plan["leaf_query"] = queries.add("certificate_key_types", leaf_key, use="sign")
        schemes = list(row.get("signature_algorithms") or [])
        plan["scheme_queries"] = [
            queries.add("tls_signature_schemes", scheme, use="sign") for scheme in schemes
        ]
        plan["scheme_identifiers"] = schemes
        hosts = list(row.get("ssh_host_keys") or [])
        plan["ssh_host_queries"] = [
            queries.add("ssh_host_key_types", host, use="sign") for host in hosts
        ]
        plan["ssh_host_identifiers"] = hosts
        case_plan.append(plan)

    endpoint_plan: list[dict[str, Any]] = []
    for endpoint in endpoints:
        plan = {"row": endpoint}
        key_exchange = str(endpoint.get("key_exchange") or "")
        if key_exchange:
            plan["key_exchange_query"] = queries.add(
                "tls_named_groups", key_exchange, use="ke-initiate"
            )
        leaf_key = str(endpoint.get("certificate_key") or "")
        if leaf_key:
            plan["leaf_query"] = queries.add(
                "certificate_key_types", leaf_key, use="sign"
            )
        signature = str(endpoint.get("signature") or "")
        if signature:
            plan["handshake_query"] = queries.add(
                "handshake_signature_algorithms",
                signature,
                use="sign",
                parameters=leaf_key_parameters(leaf_key),
            )
        cert_signature = str(endpoint.get("certificate_signature") or "")
        if cert_signature:
            plan["certificate_signature_query"] = queries.add(
                "certificate_signature_algorithms",
                cert_signature,
                use="sign",
                parameters=endpoint_issuer_parameters(endpoint),
            )
        endpoint_plan.append(plan)

    results = tier_batch(queries.queries, as_of=as_of, binary=binary)
    catalog_version = results[0].get("catalog_version") if results else "0.1.0"

    overlay_cases: dict[str, Any] = {}
    for plan in case_plan:
        row = plan["row"]
        entry: dict[str, Any] = {
            "case_key": row["key"],
            "role": row.get("role"),
            "transport": row.get("evidence_level") != "protocol-defined",
            "evidence_level": row.get("evidence_level"),
            "key_exchange": None,
            "handshake_signature": None,
            "leaf_key": None,
        }
        if "key_exchange_query" in plan:
            entry["key_exchange"] = tier_object(
                plan["key_exchange_namespace"],
                str(row["key_exchange"]),
                results[plan["key_exchange_query"]],
            )
        if "handshake_query" in plan:
            entry["handshake_signature"] = tier_object(
                "handshake_signature_algorithms",
                str(row["signature"]),
                results[plan["handshake_query"]],
            )
        if "leaf_query" in plan:
            entry["leaf_key"] = tier_object(
                "certificate_key_types",
                str(row["certificate_key"]),
                results[plan["leaf_query"]],
            )
        if row.get("role") == "client":
            entry["offered_signature_schemes"] = [
                tier_object("tls_signature_schemes", identifier, results[index])
                for identifier, index in zip(
                    plan["scheme_identifiers"], plan["scheme_queries"]
                )
            ]
            entry["offered_signature_schemes_captured"] = bool(plan["scheme_identifiers"])
        if plan["ssh_host_identifiers"]:
            entry["ssh_host_key_types"] = [
                tier_object("ssh_host_key_types", identifier, results[index])
                for identifier, index in zip(
                    plan["ssh_host_identifiers"], plan["ssh_host_queries"]
                )
            ]
        overlay_cases[row["key"]] = entry

    overlay_endpoints: dict[str, Any] = {}
    for plan in endpoint_plan:
        row = plan["row"]
        entry = {
            "id": row["id"],
            "name": row.get("name"),
            "target": row.get("target"),
            "key_exchange": None,
            "handshake_signature": None,
            "leaf_key": None,
            "certificate_signature": None,
        }
        if "key_exchange_query" in plan:
            entry["key_exchange"] = tier_object(
                "tls_named_groups",
                str(row["key_exchange"]),
                results[plan["key_exchange_query"]],
            )
        if "handshake_query" in plan:
            entry["handshake_signature"] = tier_object(
                "handshake_signature_algorithms",
                str(row["signature"]),
                results[plan["handshake_query"]],
            )
        if "leaf_query" in plan:
            entry["leaf_key"] = tier_object(
                "certificate_key_types",
                str(row["certificate_key"]),
                results[plan["leaf_query"]],
            )
        if "certificate_signature_query" in plan:
            entry["certificate_signature"] = tier_object(
                "certificate_signature_algorithms",
                str(row["certificate_signature"]),
                results[plan["certificate_signature_query"]],
            )
        overlay_endpoints[str(row["id"])] = entry

    cases_doc = {
        "format": "postquantumindex-classical-tier-overlay/1",
        "catalog_version": catalog_version,
        "as_of": as_of,
        "source": "index/results/latest.json",
        "cases": overlay_cases,
    }
    endpoints_doc = {
        "format": "postquantumindex-classical-tier-overlay/1",
        "catalog_version": catalog_version,
        "as_of": as_of,
        "source": "index/endpoints/latest.json",
        "endpoints": overlay_endpoints,
    }
    return {
        "cases_doc": cases_doc,
        "endpoints_doc": endpoints_doc,
        "cases_source": cases_source,
        "endpoints_source": endpoints_source,
        "results": results,
        "queries": queries,
        "case_plan": case_plan,
        "endpoint_plan": endpoint_plan,
        "catalog_version": catalog_version,
    }


def render_report(data: dict[str, Any], as_of: str) -> str:
    cases_doc = data["cases_doc"]
    endpoints_doc = data["endpoints_doc"]
    case_rows = cases_doc["cases"]
    endpoint_rows = endpoints_doc["endpoints"]
    transport_rows = [
        row for row in data["cases_source"]["results"] if row.get("evidence_level") != "protocol-defined"
    ]
    protocol_rows = [
        row for row in data["cases_source"]["results"] if row.get("evidence_level") == "protocol-defined"
    ]

    # --- key exchange over 292 transport rows ---
    ke_counts: Counter[str] = Counter()
    ke_rows: dict[str, list[str]] = defaultdict(list)
    for row in transport_rows:
        overlay = case_rows[row["key"]]
        identifier = row.get("key_exchange") or None
        category = classify_key_exchange(identifier)
        ke_counts[category] += 1
        ke_rows[category].append(row["key"])
    ke_lines, ke_diff = compare_table(ke_counts, EXPECTED_KEY_EXCHANGE, ke_rows)

    # --- clients by offered signature schemes ---
    client_counts: Counter[str] = Counter()
    client_rows: dict[str, list[str]] = defaultdict(list)
    for row in data["cases_source"]["results"]:
        if row.get("role") != "client":
            continue
        overlay = case_rows[row["key"]]
        identifiers = [
            item["identifier"] for item in overlay.get("offered_signature_schemes") or []
        ]
        category = classify_client_schemes(
            identifiers, bool(overlay.get("offered_signature_schemes_captured"))
        )
        client_counts[category] += 1
        client_rows[category].append(row["key"])
    client_lines, client_diff = compare_table(client_counts, EXPECTED_CLIENTS, client_rows)

    # --- endpoints ---
    ep_ke_counts: Counter[str] = Counter()
    ep_ke_rows: dict[str, list[str]] = defaultdict(list)
    ep_leaf_counts: Counter[str] = Counter()
    ep_leaf_rows: dict[str, list[str]] = defaultdict(list)
    for endpoint in data["endpoints_source"]["results"]:
        overlay = endpoint_rows[str(endpoint["id"])]
        ep_identifier = str(endpoint.get("key_exchange") or "")
        ep_category = endpoint_key_exchange_category(ep_identifier)
        ep_ke_counts[ep_category] += 1
        ep_ke_rows[ep_category].append(str(endpoint["id"]))
        leaf = str(endpoint.get("certificate_key") or "")
        ep_leaf_counts[leaf] += 1
        ep_leaf_rows[leaf].append(str(endpoint["id"]))
    ep_ke_lines, ep_ke_diff = compare_table(ep_ke_counts, EXPECTED_ENDPOINT_KE, ep_ke_rows)
    ep_leaf_lines, ep_leaf_diff = compare_table(ep_leaf_counts, EXPECTED_ENDPOINT_LEAF, ep_leaf_rows)

    # --- tier summary tables ---
    def tier_rows_summary(field: str, source_rows: list[dict[str, Any]]) -> list[list[Any]]:
        counter: Counter[tuple[str, str]] = Counter()
        for row in source_rows:
            overlay = case_rows[row["key"]]
            tier = overlay.get(field)
            if tier:
                counter[(str(tier.get("status")), str(tier.get("changes_on") or "—"))] += 1
        return [
            [status, changes_on, count]
            for (status, changes_on), count in sorted(counter.items())
        ]

    ke_tier_table = tier_rows_summary("key_exchange", transport_rows)
    hs_tier_table = tier_rows_summary("handshake_signature", transport_rows)
    leaf_tier_table = tier_rows_summary("leaf_key", transport_rows)

    offered_counter: Counter[tuple[str, str, str, str]] = Counter()
    for row in data["cases_source"]["results"]:
        if row.get("role") != "client":
            continue
        for item in case_rows[row["key"]].get("offered_signature_schemes") or []:
            offered_counter[
                (
                    str(item.get("identifier")),
                    str(item.get("status")),
                    str(item.get("missing") or ""),
                    str(item.get("changes_on") or "—"),
                )
            ] += 1
    offered_table = [
        [identifier, status, missing or "—", changes_on, count]
        for (identifier, status, missing, changes_on), count in sorted(offered_counter.items())
    ]

    ssh_counter: Counter[tuple[str, str, str]] = Counter()
    for row in data["cases_source"]["results"]:
        overlay = case_rows[row["key"]]
        for item in overlay.get("ssh_host_key_types") or []:
            ssh_counter[
                (
                    str(item.get("identifier")),
                    str(item.get("status")),
                    str(item.get("changes_on") or "—"),
                )
            ] += 1
    ssh_table = [
        [identifier, status, changes_on, count]
        for (identifier, status, changes_on), count in sorted(ssh_counter.items())
    ]

    def endpoint_summary(field: str) -> list[list[Any]]:
        counter: Counter[tuple[str, str, str]] = Counter()
        for endpoint in data["endpoints_source"]["results"]:
            tier = endpoint_rows[str(endpoint["id"])].get(field)
            if tier:
                counter[
                    (
                        str(tier.get("identifier")),
                        str(tier.get("status")),
                        str(tier.get("changes_on") or "—"),
                    )
                ] += 1
        return [
            [identifier, status, changes_on, count]
            for (identifier, status, changes_on), count in sorted(counter.items())
        ]

    lines: list[str] = []
    lines.append("# Classical tier overlay for snapshot 1.1.7 and the endpoint run")
    lines.append("")
    lines.append(
        f"_Generated from `index/results/latest.json` and `index/endpoints/latest.json` "
        f"with NIST catalog `{data['catalog_version']}` as of `{as_of}`. "
        f"Frozen snapshot 1.1.7 files were not modified._"
    )
    lines.append("")
    lines.append(
        f"Rows: **{len(data['cases_source']['results'])}** total, "
        f"**{len(transport_rows)}** transport rows, "
        f"**{len(protocol_rows)}** protocol-defined rows excluded from transport totals, "
        f"**{len(data['endpoints_source']['results'])}** endpoints."
    )
    lines.append("")
    lines.append(
        "All tiers come from pq-doctor's single tier implementation (`src/nist.rs`, "
        "`pq-doctor __nist_tier`). The overlay is written to "
        "`index/results/overlays/classical-tier/cases.json` (keyed by case id) and "
        "`index/results/overlays/classical-tier/endpoints.json` (keyed by endpoint id)."
    )
    lines.append("")
    lines.append("## Expected-count comparison")
    lines.append("")

    def comparison_table(lines_data: list[tuple[str, int, int, int, str]]) -> str:
        return markdown_table(
            ["Category", "Actual", "Expected", "Difference", "Row ids explaining difference"],
            [[key, got, want, diff, explanation or "—"] for key, got, want, diff, explanation in lines_data],
        )

    lines.append("### Key exchange over 292 transport rows")
    lines.append("")
    lines.append(comparison_table(ke_lines))
    lines.append("")
    lines.append(
        "Differences: "
        + ("none." if not ke_diff else "see the row ids above.")
    )
    lines.append("")
    lines.append("### 126 client rows by offered signature schemes")
    lines.append("")
    lines.append(comparison_table(client_lines))
    lines.append("")
    lines.append(
        "Differences: "
        + ("none." if not client_diff else "see the row ids above.")
    )
    lines.append("")
    lines.append("### 40 endpoints: key exchange")
    lines.append("")
    lines.append(comparison_table(ep_ke_lines))
    lines.append("")
    lines.append(
        "Differences: "
        + ("none." if not ep_ke_diff else "see the row ids above.")
    )
    lines.append("")
    lines.append("### 40 endpoints: leaf keys")
    lines.append("")
    lines.append(comparison_table(ep_leaf_lines))
    lines.append("")
    lines.append(
        "Differences: "
        + ("none." if not ep_leaf_diff else "see the row ids above.")
    )
    lines.append("")
    lines.append("## Tier tables")
    lines.append("")
    lines.append("### Transport rows: key exchange tier")
    lines.append("")
    lines.append(markdown_table(["Status", "Changes on", "Rows"], ke_tier_table))
    lines.append("")
    lines.append("### Transport rows: handshake signature tier (where recorded)")
    lines.append("")
    lines.append(markdown_table(["Status", "Changes on", "Rows"], hs_tier_table))
    lines.append("")
    lines.append("### Transport rows: leaf key tier (where recorded)")
    lines.append("")
    lines.append(markdown_table(["Status", "Changes on", "Rows"], leaf_tier_table))
    lines.append("")
    lines.append("### Client rows: offered signature scheme tiers")
    lines.append("")
    lines.append(
        markdown_table(
            ["Identifier", "Status", "Missing", "Changes on", "Offered by rows"],
            offered_table,
        )
    )
    lines.append("")
    lines.append("### SSH rows: host key type tiers")
    lines.append("")
    lines.append(
        markdown_table(
            ["Identifier", "Status", "Changes on", "Rows"], ssh_table
        )
    )
    lines.append("")
    lines.append("### Endpoints: key exchange tiers")
    lines.append("")
    lines.append(
        markdown_table(
            ["Identifier", "Status", "Changes on", "Endpoints"],
            endpoint_summary("key_exchange"),
        )
    )
    lines.append("")
    lines.append("### Endpoints: handshake signature tiers")
    lines.append("")
    lines.append(
        markdown_table(
            ["Identifier", "Status", "Changes on", "Endpoints"],
            endpoint_summary("handshake_signature"),
        )
    )
    lines.append("")
    lines.append("### Endpoints: leaf key tiers")
    lines.append("")
    lines.append(
        markdown_table(
            ["Identifier", "Status", "Changes on", "Endpoints"],
            endpoint_summary("leaf_key"),
        )
    )
    lines.append("")
    lines.append("### Endpoints: certificate signature tiers")
    lines.append("")
    lines.append(
        markdown_table(
            ["Identifier", "Status", "Changes on", "Endpoints"],
            endpoint_summary("certificate_signature"),
        )
    )
    lines.append("")
    return "\n".join(lines)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--as-of", default=date.today().isoformat())
    parser.add_argument("--binary", default=None)
    args = parser.parse_args(argv)

    data = build(args.as_of, args.binary)
    OVERLAY_DIR.mkdir(parents=True, exist_ok=True)
    (OVERLAY_DIR / "cases.json").write_text(
        json.dumps(data["cases_doc"], indent=2, sort_keys=False) + "\n",
        encoding="utf-8",
    )
    (OVERLAY_DIR / "endpoints.json").write_text(
        json.dumps(data["endpoints_doc"], indent=2, sort_keys=False) + "\n",
        encoding="utf-8",
    )
    REPORT.write_text(render_report(data, args.as_of), encoding="utf-8")
    print(f"wrote {OVERLAY_DIR / 'cases.json'}")
    print(f"wrote {OVERLAY_DIR / 'endpoints.json'}")
    print(f"wrote {REPORT}")
    print(f"catalog_version={data['catalog_version']} as_of={args.as_of}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
