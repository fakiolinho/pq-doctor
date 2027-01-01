#!/usr/bin/env python3
"""Parse review_diff raw client outputs into the review table and JSON."""
from __future__ import annotations

import argparse
import json
import re
import sys
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parents[2]
HOST_ORDER = [
    "base", "hello", "pq-only", "classical", "p384-only",
    "mldsa44", "mldsa65", "mldsa87", "mixed",
]
CLIENT_ORDER = ["openssl", "pq-doctor", "go", "java"]


def host_checks() -> dict[str, list[str]]:
    shared = json.loads((ROOT / "lab" / "hostnames.json").read_text(encoding="utf-8"))
    return {h["id"]: list(h["checks"]) for h in shared["hostnames"]}


def extract_json(text: str) -> dict[str, Any] | None:
    text = text.strip()
    if not text:
        return None
    try:
        value = json.loads(text)
        if isinstance(value, dict):
            return value
    except json.JSONDecodeError:
        pass
    decoder = json.JSONDecoder()
    lines = text.splitlines()
    for line in reversed(lines):
        line = line.strip()
        if not line.startswith("{"):
            continue
        try:
            value, _ = decoder.raw_decode(line)
            if isinstance(value, dict):
                return value
        except json.JSONDecodeError:
            continue
    start = text.find("{")
    while start >= 0:
        try:
            value, _ = decoder.raw_decode(text[start:])
            if isinstance(value, dict):
                return value
        except json.JSONDecodeError:
            pass
        start = text.find("{", start + 1)
    return None


def failure_result(text: str) -> str:
    low = text.lower()
    if "handshake_failure" in low or "handshake failure" in low or "alert handshake" in low:
        return "handshake_failure"
    if "certificate" in low and ("verify" in low or "unknown" in low):
        return "certificate_error"
    if "error" in low or "exception" in low or "failed" in low:
        return "error"
    return "no_json"


def parse_output(client: str, text: str, checks: list[str]) -> dict[str, str]:
    data = extract_json(text)
    if client == "pq-doctor":
        if data is None:
            return {"probe": failure_result(text)}
        findings = data.get("findings") or []
        if findings and isinstance(findings[0], dict):
            return {"probe": str(findings[0].get("status") or "unknown")}
        return {"probe": "no_finding"}
    if data is not None:
        got = data.get("checks") if isinstance(data.get("checks"), dict) else {}
        return {check: str(got.get(check, "not_reported")) for check in checks}
    failed = failure_result(text)
    return {check: failed for check in checks}


def read_side(raw_root: Path) -> dict[tuple[str, str, str], str]:
    checks_by_host = host_checks()
    out: dict[tuple[str, str, str], str] = {}
    for host in HOST_ORDER:
        checks = checks_by_host.get(host, ["probe"])
        for client in CLIENT_ORDER:
            path = raw_root / client / f"{host}.txt"
            text = path.read_text(encoding="utf-8", errors="replace") if path.exists() else ""
            if not text and client != "pq-doctor":
                values = {check: "missing" for check in checks}
            elif not text and client == "pq-doctor":
                values = {"probe": "missing"}
            else:
                values = parse_output(client, text, checks)
            for check, result in values.items():
                out[(host, client, check)] = result
    return out


def esc(value: str) -> str:
    return str(value).replace("|", "\\|").replace("\n", " ")


def ordered_keys(values: dict[tuple[str, str, str], str]) -> list[tuple[str, str, str]]:
    order = {host: i for i, host in enumerate(HOST_ORDER)}
    corder = {client: i for i, client in enumerate(CLIENT_ORDER)}
    return sorted(
        values,
        key=lambda k: (order.get(k[0], 999), corder.get(k[1], 999), k[2]),
    )


def write_local(args: argparse.Namespace) -> int:
    main_rows = read_side(Path(args.raw_main))
    branch_rows = read_side(Path(args.raw_branch))
    rows: list[dict[str, Any]] = []
    keys = ordered_keys({**main_rows, **branch_rows})
    for key in keys:
        host, client, check = key
        main = main_rows.get(key, "missing")
        branch = branch_rows.get(key, "missing")
        rows.append({
            "host": host,
            "client": client,
            "check": check,
            "main": main,
            "branch": branch,
            "same": main == branch,
        })
    out_dir = Path(args.out)
    out_dir.mkdir(parents=True, exist_ok=True)
    lines = [
        "# Lab behaviour diff",
        "",
        f"- main: `{args.main_ref}`",
        f"- branch: `{args.branch_ref}`",
        "- posted: nothing",
        "",
        "| host | client | check | main result | branch result | same or different |",
        "|---|---|---|---|---|---|",
    ]
    for row in rows:
        lines.append(
            "| {host} | {client} | {check} | {main} | {branch} | {same} |".format(
                host=esc(row["host"]), client=esc(row["client"]), check=esc(row["check"]),
                main=esc(row["main"]), branch=esc(row["branch"]),
                same="same" if row["same"] else "different",
            )
        )
    differences = [row for row in rows if not row["same"]]
    lines += ["", f"Rows: {len(rows)}; different: {len(differences)}", ""]
    (out_dir / "review-diff.md").write_text("\n".join(lines), encoding="utf-8")
    payload = {
        "mode": "local",
        "main_ref": args.main_ref,
        "branch_ref": args.branch_ref,
        "rows": rows,
        "differences": len(differences),
    }
    (out_dir / "review-diff.json").write_text(json.dumps(payload, indent=2) + "\n", encoding="utf-8")
    print(f"wrote {out_dir / 'review-diff.md'} ({len(rows)} rows, {len(differences)} different)")
    return 0


def write_compare(args: argparse.Namespace) -> int:
    expected = json.loads(Path(args.expected).read_text(encoding="utf-8"))
    exp_rows = expected.get("rows") or []
    live = read_side(Path(args.raw_live))
    expected_keys = {(r["host"], r["client"], r["check"]): str(r.get("branch", "missing")) for r in exp_rows}
    all_values: dict[tuple[str, str, str], str] = {key: value for key, value in live.items()}
    rows: list[dict[str, Any]] = []
    for key in ordered_keys(all_values):
        host, client, check = key
        reviewed = expected_keys.get(key, "missing")
        live_result = live.get(key, "missing")
        rows.append({
            "host": host,
            "client": client,
            "check": check,
            "reviewed_branch": reviewed,
            "live": live_result,
            "same": reviewed == live_result,
        })
    for key, reviewed in expected_keys.items():
        if key not in live:
            host, client, check = key
            rows.append({
                "host": host, "client": client, "check": check,
                "reviewed_branch": reviewed, "live": "missing", "same": False,
            })
    rows.sort(key=lambda r: (
        HOST_ORDER.index(r["host"]) if r["host"] in HOST_ORDER else 999,
        CLIENT_ORDER.index(r["client"]) if r["client"] in CLIENT_ORDER else 999,
        r["check"],
    ))
    out_dir = Path(args.out)
    out_dir.mkdir(parents=True, exist_ok=True)
    lines = [
        "# Lab live post-deploy diff",
        "",
        "| host | client | check | reviewed branch | live result | same or different |",
        "|---|---|---|---|---|---|",
    ]
    for row in rows:
        lines.append(
            "| {host} | {client} | {check} | {reviewed} | {live} | {same} |".format(
                host=esc(row["host"]), client=esc(row["client"]), check=esc(row["check"]),
                reviewed=esc(row["reviewed_branch"]), live=esc(row["live"]),
                same="same" if row["same"] else "different",
            )
        )
    differences = [row for row in rows if not row["same"]]
    lines += ["", f"Rows: {len(rows)}; different: {len(differences)}", ""]
    (out_dir / "live-diff.md").write_text("\n".join(lines), encoding="utf-8")
    payload = {
        "mode": "live",
        "expected": str(args.expected),
        "rows": rows,
        "differences": len(differences),
    }
    (out_dir / "live-diff.json").write_text(json.dumps(payload, indent=2) + "\n", encoding="utf-8")
    print(f"wrote {out_dir / 'live-diff.md'} ({len(rows)} rows, {len(differences)} different)")
    if differences:
        for row in differences[:20]:
            print(
                f"DIFF {row['host']} {row['client']} {row['check']}: "
                f"reviewed={row['reviewed_branch']} live={row['live']}",
                file=sys.stderr,
            )
        if len(differences) > 20:
            print(f"... and {len(differences) - 20} more differences", file=sys.stderr)
        return 1
    return 0


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    sub = parser.add_subparsers(dest="cmd", required=True)
    local = sub.add_parser("local")
    local.add_argument("--raw-main", required=True)
    local.add_argument("--raw-branch", required=True)
    local.add_argument("--out", required=True)
    local.add_argument("--main-ref", default="main")
    local.add_argument("--branch-ref", default="branch")
    local.set_defaults(func=write_local)
    compare = sub.add_parser("compare")
    compare.add_argument("--raw-live", required=True)
    compare.add_argument("--expected", required=True)
    compare.add_argument("--out", required=True)
    compare.set_defaults(func=write_compare)
    args = parser.parse_args()
    return int(args.func(args))


if __name__ == "__main__":
    raise SystemExit(main())
