#!/usr/bin/env python3
"""Probe the public TLS endpoints listed in index/endpoints.yaml.

Runs the released pq-doctor binary against each live endpoint, stores the raw
report and a compact result, and keeps one dated history file per run.
"""

from __future__ import annotations

import argparse
import json
import subprocess
import sys
from collections import Counter
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

import yaml

import index_lib as lib

ROOT = Path(__file__).resolve().parents[1]
DEFAULT_CONFIG = ROOT / "index" / "endpoints.yaml"
DEFAULT_OUT = ROOT / "index" / "endpoints"

VERDICT_FOR_STATUS = {
    "pq": "ready",
    "not_pq": "not_ready",
    "partial": "partial",
    "unknown": "unknown",
}


def load_endpoints(path: Path) -> list[dict[str, Any]]:
    data = yaml.safe_load(path.read_text(encoding="utf-8")) or {}
    endpoints = data.get("endpoints") or []
    if not isinstance(endpoints, list) or not endpoints:
        raise SystemExit(f"{path}: no endpoints configured")
    seen: set[str] = set()
    out: list[dict[str, Any]] = []
    for item in endpoints:
        if not isinstance(item, dict):
            raise SystemExit(f"{path}: endpoint entries must be mappings")
        endpoint_id = str(item.get("id") or "").strip()
        target = str(item.get("target") or "").strip()
        if not endpoint_id or not target:
            raise SystemExit(f"{path}: each endpoint needs id and target")
        kind = str(item.get("kind") or "").strip()
        if kind not in {"website", "api", "registry", "rpc"}:
            raise SystemExit(f"{path}: endpoint {endpoint_id!r} needs kind website, api, registry or rpc")
        if endpoint_id in seen:
            raise SystemExit(f"{path}: duplicate endpoint id {endpoint_id!r}")
        seen.add(endpoint_id)
        out.append({
            "id": endpoint_id,
            "name": str(item.get("name") or endpoint_id),
            "category": str(item.get("category") or ""),
            "kind": kind,
            "target": target,
            "note": str(item.get("note") or ""),
            "region_verdict": str(item.get("region_verdict") or ""),
        })
    return out


def probe_one(binary: Path, endpoint: dict[str, Any], timeout: int) -> tuple[dict[str, Any], dict[str, Any]]:
    cmd = [str(binary), "probe", endpoint["target"], "--json", "--timeout", str(timeout)]
    try:
        proc = subprocess.run(cmd, capture_output=True, text=True, timeout=max(timeout + 20, 30))
    except subprocess.TimeoutExpired:
        raw = {"error": f"probe timed out after {timeout}s"}
        return raw, {
            "verdict": "unknown",
            "status": "unknown",
            "key_exchange": "",
            "detail": raw["error"],
            "error": raw["error"],
        }
    raw: dict[str, Any]
    try:
        parsed = json.loads(proc.stdout)
        raw = parsed if isinstance(parsed, dict) else {"error": "probe JSON was not an object"}
    except json.JSONDecodeError:
        raw = {
            "error": f"probe did not return JSON (exit {proc.returncode})",
            "stderr": proc.stderr[-2000:],
        }
    findings = raw.get("findings") if isinstance(raw.get("findings"), list) else []
    finding = next(
        (
            f
            for f in findings
            if isinstance(f, dict)
            and (str(f.get("check") or "").startswith("tls") or str(f.get("layer") or "").startswith("tls"))
        ),
        findings[0] if findings else {},
    )
    if not isinstance(finding, dict):
        finding = {}
    status = str(finding.get("status") or raw.get("status") or "unknown")
    evidence = finding.get("evidence") if isinstance(finding.get("evidence"), dict) else {}
    verdict = VERDICT_FOR_STATUS.get(status, "unknown")
    if raw.get("error"):
        verdict = "unknown"
    signature = lib.signature_measurement(
        finding if isinstance(finding, dict) else {},
        raw,
        {"harness": "endpoint"},
        False,
    )
    result = {
        "verdict": verdict,
        "status": status,
        "key_exchange": str(evidence.get("key_exchange") or ""),
        "signature": str(evidence.get("signature") or ""),
        "signature_verdict": signature["signature_verdict"],
        "signature_detail": signature["signature_detail"],
        "certificate_key": signature["certificate_key"],
        "certificate_signature": signature["certificate_signature"],
        "protocol": str(evidence.get("protocol") or ""),
        "tls_version": str(evidence.get("version") or ""),
        "detail": str(finding.get("detail") or raw.get("error") or "").split("; cert ")[0],
    }
    if raw.get("error"):
        result["error"] = str(raw["error"])
    if proc.returncode != 0 and not raw.get("error"):
        result["exit_code"] = proc.returncode
    return raw, result


def write_json(path: Path, data: dict[str, Any]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(data, indent=2, sort_keys=False) + "\n", encoding="utf-8")


def summary_markdown(run: dict[str, Any]) -> str:
    counts = Counter(r["verdict"] for r in run["results"])
    lines = [
        f"## Public endpoints run {run['generated_at'][:10]}",
        "",
        f"- endpoints probed: {len(run['results'])}",
        f"- PQ ready: {counts.get('ready', 0)}",
        f"- Not PQ ready: {counts.get('not_ready', 0)}",
        f"- Varies by edge: {counts.get('varies_by_edge', 0)}",
        f"- Unknown: {counts.get('unknown', 0)}",
        "",
        "| Endpoint | Verdict | Key exchange |",
        "|---|---|---|",
    ]
    for row in run["results"]:
        kex = f"`{row['key_exchange']}`" if row.get("key_exchange") else "n/a"
        lines.append(f"| `{row['id']}` | {row['verdict']} | {kex} |")
    lines.append("")
    return "\n".join(lines)


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--config", type=Path, default=DEFAULT_CONFIG)
    parser.add_argument("--out-dir", type=Path, default=DEFAULT_OUT)
    parser.add_argument("--binary", type=Path, required=True)
    parser.add_argument("--pq-doctor-version", default="")
    parser.add_argument("--tested-at", default="")
    parser.add_argument("--run-url", default="")
    parser.add_argument("--timeout", type=int, default=15)
    parser.add_argument("--summary-out", type=Path)
    parser.add_argument("--vantage", default="GitHub Actions hosted runner")
    args = parser.parse_args()

    tested_at = args.tested_at or datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    date = tested_at[:10]
    endpoints = load_endpoints(args.config)
    raw_dir = args.out_dir / "raw" / date
    results: list[dict[str, Any]] = []
    for endpoint in endpoints:
        raw, result = probe_one(args.binary, endpoint, args.timeout)
        raw_rel = f"endpoints/raw/{date}/{endpoint['id']}.json"
        write_json(raw_dir / f"{endpoint['id']}.json", raw)
        if endpoint.get("region_verdict") == "varies_by_edge":
            result["verdict"] = "varies_by_edge"
            result["detail"] = "Default handshake varies by edge; see /data/evidence/endpoints-infura-second-tool.json"
        results.append({
            "id": endpoint["id"],
            "name": endpoint["name"],
            "category": endpoint["category"],
            "kind": endpoint["kind"],
            "target": endpoint["target"],
            "note": endpoint["note"],
            "tested_at": tested_at,
            "raw_report": raw_rel,
            "run_url": args.run_url or None,
            **result,
        })
        print(f"{endpoint['id']}: {result['verdict']} {result['key_exchange']}", flush=True)

    run = {
        "format": "postquantumindex-endpoints/1",
        "generated_at": tested_at,
        "pq_doctor_version": args.pq_doctor_version,
        "run_url": args.run_url or None,
        "vantage": args.vantage,
        "results": results,
    }
    write_json(args.out_dir / "latest.json", run)
    write_json(args.out_dir / "history" / f"{date}.json", run)
    summary = summary_markdown(run)
    if args.summary_out:
        args.summary_out.write_text(summary, encoding="utf-8")
    print(summary)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
