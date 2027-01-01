#!/usr/bin/env python3
"""Q6: probe public endpoints and write provisional profile 1.1 checks.

Raw reports go to index/results/evidence/profile-1.1/endpoints/<date>/ and
computed checks go to index/results/overlays/profile-1.1/endpoints.json.
Frozen snapshot and index/endpoints/latest.json are not modified.
"""

from __future__ import annotations

import argparse
import json
import sys
import time
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT / "scripts") not in sys.path:
    sys.path.insert(0, str(ROOT / "scripts"))

import index_profile  # noqa: E402
import probe_endpoints  # noqa: E402
import profile_1_1_overlay as overlay  # noqa: E402

BINARY = ROOT / "target" / "debug" / "pq-doctor"
ENDPOINTS_CONFIG = ROOT / "index" / "endpoints.yaml"
EVIDENCE_DIR = ROOT / "index" / "results" / "evidence" / "profile-1.1" / "endpoints"
OUT_PATH = overlay.OVERLAY_DIR / "endpoints.json"


def probe_all(timeout: int, as_of: str) -> dict[str, Any]:
    endpoints = probe_endpoints.load_endpoints(ENDPOINTS_CONFIG)
    date = datetime.now(timezone.utc).strftime("%Y-%m-%d")
    raw_dir = EVIDENCE_DIR / date
    raw_dir.mkdir(parents=True, exist_ok=True)
    checked_at = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    resolver = overlay.TierResolver(as_of)
    plans: list[tuple[dict[str, Any], dict[str, Any], Path]] = []
    for endpoint in endpoints:
        raw, result = probe_endpoints.probe_one(BINARY, endpoint, timeout)
        slug = str(endpoint["id"]).replace("/", "-")
        raw_path = raw_dir / f"{slug}.json"
        raw_path.write_text(json.dumps(raw, indent=2, sort_keys=False) + "\n", encoding="utf-8")
        raw_rel = overlay.rel(raw_path)
        findings = [f for f in (raw.get("findings") or []) if isinstance(f, dict)]
        selected = next(
            (f for f in findings if (f.get("evidence") or {}).get("protocol") == "tls"),
            findings[0] if findings else {},
        )
        evidence = selected.get("evidence") if isinstance(selected.get("evidence"), dict) else {}
        cert = evidence.get("cert") if isinstance(evidence.get("cert"), dict) else {}
        cert_key = overlay.cert_key_type(cert) if cert else ""
        row: dict[str, Any] = {
            "key": f"endpoint/{endpoint['id']}",
            "id": endpoint["id"],
            "role": "server",
            "verdict": result.get("verdict") or "unknown",
            "key_exchange": result.get("key_exchange") or evidence.get("key_exchange") or "",
            "signature": evidence.get("signature") or result.get("signature") or "",
            "certificate_key": cert_key if "ML-DSA" in cert_key.upper() else "",
            "certificate_signature": result.get("certificate_signature") or "",
            "signature_verdict": result.get("signature_verdict") or "",
            "detail": result.get("detail") or "",
            "finding_id": selected.get("id") or "",
            "raw_report": raw_rel,
            "test_certificate": False,
            "evidence_level": "negotiated",
        }
        case = {"harness": "endpoint", "role": "server", "check": "tls", "config": "default"}
        measurement = {
            "certificate_origin": "public",
            "public_web_endpoint": True,
            "as_of": as_of,
        }
        plan = overlay.build_plan(row, None, case, measurement, resolver)
        plans.append((endpoint, plan, raw_path))
        print(f"{endpoint['id']}: {row['verdict']} {row['key_exchange']} leaf={cert_key}", flush=True)
    results, catalog_version = resolver.run()
    checks_def = index_profile.load_checks()
    entries: dict[str, Any] = {}
    for endpoint, plan, raw_path in plans:
        computed = overlay.compute_row(plan, results, checks_def, as_of, catalog_version)
        entries[str(endpoint["id"])] = {
            "id": endpoint["id"],
            "name": endpoint["name"],
            "target": endpoint["target"],
            "kind": endpoint["kind"],
            "tested_at": checked_at,
            "raw_report": overlay.rel(raw_path),
            "profile_version": overlay.PROFILE_VERSION,
            "role": "server",
            "protocol": "tls",
            "certificate_origin": "public",
            "checks": computed["checks"],
            "levels": computed["levels"],
        }
    payload = {
        "format": "postquantumindex-profile-1.1-overlay-endpoints/1",
        "profile_version": overlay.PROFILE_VERSION,
        "provisional": True,
        "as_of": as_of,
        "catalog_version": catalog_version,
        "generated_at": checked_at,
        "frozen_snapshot": "1.1.7",
        "endpoints": entries,
        "counts": {},
    }
    counts: dict[str, int] = {}
    for entry in entries.values():
        for check in entry["checks"].values():
            key = str(check.get("result"))
            counts[key] = counts.get(key, 0) + 1
    payload["counts"] = dict(sorted(counts.items()))
    if OUT_PATH.parent.exists() or True:
        OUT_PATH.parent.mkdir(parents=True, exist_ok=True)
        OUT_PATH.write_text(json.dumps(payload, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    return payload


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--timeout", type=int, default=15)
    parser.add_argument("--as-of", default=overlay.DEFAULT_AS_OF)
    args = parser.parse_args()
    result = probe_all(args.timeout, args.as_of)
    print(json.dumps({
        "endpoints": len(result["endpoints"]),
        "as_of": result["as_of"],
        "catalog_version": result["catalog_version"],
        "counts": result["counts"],
    }, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
