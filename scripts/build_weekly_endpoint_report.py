#!/usr/bin/env python3
"""Build the dated weekly public endpoints report from published index data.

The report is regenerated from index/endpoints/latest.json and
index/results/latest.json. It is intended to run every Tuesday after the
nightly endpoint probe and the weekly product index run.
"""

from __future__ import annotations

import argparse
import json
import re
from datetime import date, datetime, timezone
from pathlib import Path
from typing import Any
from urllib.parse import urlparse

ROOT = Path(__file__).resolve().parents[1]
DEFAULT_ENDPOINTS = ROOT / "index" / "endpoints" / "latest.json"
DEFAULT_RESULTS = ROOT / "index" / "results" / "latest.json"
DEFAULT_EVIDENCE_DIR = ROOT / "index" / "results" / "evidence"
DEFAULT_REPORT = ROOT / "index" / "reports" / "public-endpoints-readiness.md"

MONTHS = (
    "January", "February", "March", "April", "May", "June",
    "July", "August", "September", "October", "November", "December",
)
VERDICT_LABELS = {
    "ready": "PQ ready",
    "not_ready": "Not PQ ready",
    "partial": "Partly PQ ready",
    "unknown": "Could not test",
}


def load_json(path: Path) -> dict[str, Any]:
    data = json.loads(path.read_text(encoding="utf-8"))
    if not isinstance(data, dict):
        raise SystemExit(f"{path}: expected a JSON object")
    return data


def human_date(iso_date: str) -> str:
    parsed = date.fromisoformat(iso_date[:10])
    return f"{parsed.day} {MONTHS[parsed.month - 1]}"


def join_names(names: list[str]) -> str:
    names = [name for name in names if name]
    if not names:
        return "none"
    if len(names) == 1:
        return names[0]
    if len(names) == 2:
        return f"{names[0]} and {names[1]}"
    return ", ".join(names[:-1]) + " and " + names[-1]


def code_list(values: list[str]) -> str:
    values = [value for value in values if value]
    if not values:
        return "no measured group"
    return ", ".join(f"`{value}`" for value in values)


def unique_values(rows: list[dict[str, Any]], field: str) -> list[str]:
    seen: list[str] = []
    for row in rows:
        value = str(row.get(field) or "").strip()
        if value and value not in seen:
            seen.append(value)
    return seen


def transport_counts(results: list[dict[str, Any]]) -> dict[str, int]:
    protocol_defined = [row for row in results if row.get("evidence_level") == "protocol-defined"]
    transport = [row for row in results if row.get("evidence_level") != "protocol-defined"]
    counts = {
        "all": len(results),
        "protocol_defined": len(protocol_defined),
        "transport": len(transport),
        "ready": 0,
        "partial": 0,
        "not_ready": 0,
        "unknown": 0,
    }
    for row in transport:
        verdict = str(row.get("verdict") or "unknown")
        counts[verdict if verdict in counts else "unknown"] += 1
    return counts


def host_for_endpoint(row: dict[str, Any]) -> str:
    target = str(row.get("target") or "")
    parsed = urlparse(target if "://" in target else f"https://{target}")
    return parsed.hostname or target


def second_tool_checks(evidence_dir: Path, not_ready_rows: list[dict[str, Any]]) -> tuple[list[str], str]:
    path = evidence_dir / "endpoints-second-tool.json"
    if not path.exists():
        return [], ""
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError):
        return [], ""
    not_ready_hosts = {host_for_endpoint(row): row for row in not_ready_rows}
    names: list[str] = []
    for check in data.get("checks") or []:
        if not isinstance(check, dict) or not check.get("confirmed_classical_x25519"):
            continue
        host = str(check.get("host") or "")
        row = not_ready_hosts.get(host)
        if row:
            names.append(str(row.get("name") or row.get("id") or host))
    return names, str(data.get("openssl_version") or "OpenSSL")


def build_report(
    endpoints_latest: dict[str, Any],
    results_latest: dict[str, Any],
    published_at: str,
    evidence_dir: Path | None = None,
) -> str:
    evidence_dir = evidence_dir or DEFAULT_EVIDENCE_DIR
    endpoints = [row for row in (endpoints_latest.get("results") or []) if isinstance(row, dict)]
    results = [row for row in (results_latest.get("results") or []) if isinstance(row, dict)]
    if not endpoints:
        raise SystemExit("endpoint results are empty")

    generated_at = str(endpoints_latest.get("generated_at") or "")
    if not generated_at:
        tested = [str(row.get("tested_at") or "") for row in endpoints if row.get("tested_at")]
        generated_at = max(tested) if tested else f"{published_at}T00:00:00Z"
    run_date = generated_at[:10]
    ready_rows = [row for row in endpoints if row.get("verdict") == "ready"]
    not_ready_rows = [row for row in endpoints if row.get("verdict") == "not_ready"]
    other_rows = [row for row in endpoints if row.get("verdict") not in ("ready", "not_ready")]
    ready_count = len(ready_rows)
    total = len(endpoints)
    not_ready_count = len(not_ready_rows)
    ready_groups = unique_values(ready_rows, "key_exchange")
    not_ready_groups = unique_values(not_ready_rows, "key_exchange")
    counts = transport_counts(results)
    pq_version = str(endpoints_latest.get("pq_doctor_version") or "unknown")
    vantage = str(endpoints_latest.get("vantage") or "GitHub Actions hosted runner (linux x64)")
    not_ready_names = [str(row.get("name") or row.get("id") or "") for row in not_ready_rows]

    day = human_date(run_date)
    title = (
        f"On {day}, {ready_count} of {total} public TLS services are PQ ready; "
        f"{counts['not_ready']} of {counts['transport']} measured cases are not"
    )
    ready_group_text = ready_groups[0] if len(ready_groups) == 1 else "hybrid groups"
    if len(ready_groups) <= 1:
        ready_summary = f"{ready_count} public services negotiated {ready_group_text}"
    else:
        ready_summary = f"{ready_count} public services negotiated hybrid groups ({', '.join(ready_groups)})"
    if not_ready_rows:
        if len(not_ready_groups) == 1:
            classical_text = f"still negotiated {not_ready_groups[0]}"
        else:
            classical_text = "still used classical key exchange"
        description = (
            f"Dated snapshot of the {run_date} nightly run: {ready_summary}, while "
            f"{join_names(not_ready_names)} {classical_text}."
        )
    else:
        description = f"Dated snapshot of the {run_date} nightly run: {ready_summary} and no endpoint was not ready."
    description = description.replace("`", "")

    checked_names, openssl_version = second_tool_checks(evidence_dir, not_ready_rows)
    version_match = re.search(r"OpenSSL\s+\d+\.\d+\.\d+", openssl_version)
    if version_match:
        openssl_version = version_match.group(0)
    verification_parts = [
        f"pq-doctor {pq_version} nightly probes of {total} public TLS endpoints on {run_date}"
    ]
    if checked_names:
        verification_parts.append(
            f"plus {openssl_version} restricted-group checks for {len(checked_names)} not-ready endpoints"
        )
    verification = ", ".join(verification_parts)

    claim_not_ready = (
        f"{not_ready_count} negotiated classical {code_list(not_ready_groups)}"
        if not_ready_rows and len(not_ready_groups) <= 1
        else f"{not_ready_count} did not negotiate a PQ group ({code_list(not_ready_groups)})"
    )
    if not not_ready_rows:
        claim_not_ready = "none were not ready"
    claim_ready = (
        f"negotiated {code_list(ready_groups)} by default"
        if len(ready_groups) == 1
        else f"were PQ ready by default"
    )
    lines: list[str] = [
        "---",
        f"title: {json.dumps(title, ensure_ascii=False)}",
        f"description: {json.dumps(description, ensure_ascii=False)}",
        f'published_at: "{published_at}"',
        "status: verified",
        "featured: true",
        "products: []",
        "cases: []",
        f"verification: {json.dumps(verification, ensure_ascii=False)}",
        "---",
        "",
        (
            f"**Claim:** In the {run_date} nightly run, {ready_count} of {total} public TLS endpoints "
            f"{claim_ready} and {claim_not_ready}. Across the Post-Quantum Index, "
            f"{counts['not_ready']} of {counts['transport']} measured transport cases are not PQ ready, "
            f"with {counts['ready']} ready and {counts['partial']} partial. The {counts['protocol_defined']} "
            "separate protocol-defined blockchain signing rows are excluded."
        ),
        "",
        (
            f"This report is a dated snapshot of the {run_date} run. The [live public endpoints table](/endpoints/) "
            "shows the latest nightly run."
        ),
    ]
    infra_path = evidence_dir / "endpoints-infura-second-tool.json"
    if any(str(row.get("id")) == "infura" for row in endpoints) and infra_path.exists():
        try:
            infra = json.loads(infra_path.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError):
            infra = {}
        if infra.get("outcome") == "classical_confirmed":
            lines.append(
                "The live table also includes Infura, whose mainnet RPC row remains Not PQ ready after region checks: "
                "completed TLS 1.3 handshakes in CI, us-west-2 and us-east-1 negotiated classical X25519, and TLS "
                "1.3-only probes from Athens closed before ServerHello while Athens curl completed TLS 1.2 with "
                "classical prime256v1 ([transcript](/data/evidence/endpoints-infura-second-tool.json))."
            )
    lines += ["", "## Result", ""]
    if not_ready_rows:
        result_line = (
            f"The nightly probe contacted {total} public services from {vantage} with pq-doctor {pq_version} "
            f"on {run_date}. Of those, {ready_count} are PQ ready by default with {code_list(ready_groups)}; "
            f"{join_names(not_ready_names)} used {code_list(not_ready_groups)}."
        )
    else:
        result_line = (
            f"The nightly probe contacted {total} public services from {vantage} with pq-doctor {pq_version} "
            f"on {run_date}. All {ready_count} are PQ ready by default with {code_list(ready_groups)}."
        )
    lines.append(result_line)
    if other_rows:
        other_names = join_names([str(row.get("name") or row.get("id") or "") for row in other_rows])
        lines.append("")
        lines.append(f"{other_names} could not be classified in this run and are listed on the live endpoints page.")
    if not_ready_rows:
        lines += [
            "",
            "| Endpoint | Target | Verdict | Key exchange |",
            "|---|---|---|---|",
        ]
        for row in not_ready_rows:
            lines.append(
                f"| {row.get('name') or row.get('id')} | `{row.get('target') or ''}` | "
                f"{VERDICT_LABELS['not_ready']} | {row.get('key_exchange') or 'n/a'} |"
            )
    if ready_rows:
        lines += [
            "",
            f"The {ready_count} ready endpoints are "
            f"{join_names([str(row.get('name') or row.get('id') or '') for row in ready_rows])}. "
            f"They negotiated {code_list(ready_groups)}.",
        ]
    if checked_names:
        lines += [
            "",
            f"For {join_names(checked_names)}, an independent {openssl_version} `s_client` check confirmed "
            f"classical `X25519` on the default handshake and rejected a client offering only `X25519MLKEM768` "
            "with TLS alert 40.",
        ]
    lines += [
        "",
        "## Index totals",
        "",
        (
            f"The published index dataset has {counts['all']} measured product cases: {counts['ready']} PQ ready, "
            f"{counts['partial']} partly PQ ready and {counts['not_ready']} not PQ ready."
        ),
    ]
    if counts["unknown"]:
        lines.append(f"{counts['unknown']} case(s) could not be tested and are counted separately.")
    lines += [
        (
            f"That total includes {counts['protocol_defined']} protocol-defined blockchain signing rows; excluding them, "
            f"the transport total used in the claim above is {counts['not_ready']} not ready out of "
            f"{counts['transport']} cases. "
            + ("The one partial case is counted separately." if counts["partial"] == 1 else "Partial cases are counted separately.")
        ),
        "",
        "## Scope",
        "",
        (
            "These public endpoint results are live third-party services, not pinned artifacts, so an operator change "
            "can change a result. A different network path, edge, load balancer or region can negotiate a different "
            "group. The verdict grades transport key exchange only; certificates and signatures are reported separately "
            "on the endpoints page and are not part of the key-exchange verdict."
        ),
        "",
        "## Evidence",
        "",
        "- [Public endpoints results](/endpoints/)",
        "- [Machine-readable endpoints JSON](/data/endpoints.json)",
    ]
    if checked_names:
        lines.append("- [OpenSSL restricted-group transcript for the negative endpoints](/data/evidence/endpoints-second-tool.json)")
    if any(str(row.get("id")) == "infura" for row in endpoints) and infra_path.exists():
        lines.append("- [Infura region check transcript](/data/evidence/endpoints-infura-second-tool.json)")
    lines.append("- [Index dataset](/data/v1/index.json)")
    lines.append("")
    return "\n".join(lines)


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--endpoints", type=Path, default=DEFAULT_ENDPOINTS)
    parser.add_argument("--results", type=Path, default=DEFAULT_RESULTS)
    parser.add_argument("--evidence-dir", type=Path, default=DEFAULT_EVIDENCE_DIR)
    parser.add_argument("--report", type=Path, default=DEFAULT_REPORT)
    parser.add_argument("--published-at", default=datetime.now(timezone.utc).date().isoformat())
    parser.add_argument("--stdout", action="store_true", help="Print the report instead of writing it")
    args = parser.parse_args()

    if not re.fullmatch(r"\d{4}-\d{2}-\d{2}", str(args.published_at)):
        raise SystemExit("--published-at must be YYYY-MM-DD")
    text = build_report(
        load_json(args.endpoints),
        load_json(args.results),
        str(args.published_at),
        args.evidence_dir,
    )
    if args.stdout:
        print(text, end="")
        return 0
    args.report.parent.mkdir(parents=True, exist_ok=True)
    previous = args.report.read_text(encoding="utf-8") if args.report.exists() else ""
    if text == previous:
        print(f"weekly endpoint report unchanged: {args.report}")
        return 0
    args.report.write_text(text, encoding="utf-8")
    print(f"wrote weekly endpoint report: {args.report}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
