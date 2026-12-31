#!/usr/bin/env python3
"""Generate the measurement-rules v2 gap report for every existing row.

The report is deliberately mechanical: for each current result it lists the
B1-B12 requirements that cannot be evidenced from the stored result, raw report,
and signed snapshot receipt. It never invents missing evidence.
"""

from __future__ import annotations

import argparse
import json
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parents[1]
OUT = ROOT / "index" / "results" / "evidence" / "gap-report-v2.md"
SIGNED = ROOT / "index" / "results" / "signed"

REQUIREMENTS = [
    ("B1", "Identity and provenance"),
    ("B2", "Run provenance"),
    ("B3", "Handshake capture and pcap"),
    ("B4", "Four key-exchange cases"),
    ("B5", "Signature and mutual-TLS cases"),
    ("B6", "Two reference peers"),
    ("B7", "Controls before each run"),
    ("B8", "Independent packet/trace parse"),
    ("B9", "Three repetitions"),
    ("B10", "Refusal rule evidence"),
    ("B11", "Evidence file hashes in signed manifest"),
    ("B12", "methodology_version 2"),
]


def _raw_report(row: dict[str, Any]) -> dict[str, Any] | None:
    rel = str(row.get("raw_report") or "")
    if not rel:
        return None
    path = ROOT / rel
    if not path.exists():
        return None
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError):
        return None
    return data if isinstance(data, dict) else None


def _receipt(row: dict[str, Any]) -> dict[str, Any] | None:
    slug = str(row.get("key") or "").replace("/", "-")
    path = SIGNED / "results" / f"{slug}.json"
    if not path.exists():
        return None
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError):
        return None
    return data if isinstance(data, dict) else None


def _nonempty(value: Any) -> bool:
    if isinstance(value, str):
        return bool(value.strip())
    if isinstance(value, (list, dict)):
        return bool(value)
    return value is not None


def _missing_for(row: dict[str, Any], raw: dict[str, Any] | None, receipt: dict[str, Any] | None) -> list[str]:
    missing: list[str] = []
    # B1: identity fields and how they were read.
    identity_fields = (
        "id", "version", "version_exact", "role", "config", "variant",
        "platform", "platform_digest", "base_image_digest", "base_os",
        "tls_library", "tls_library_version",
    )
    if not all(_nonempty(row.get(field)) for field in identity_fields):
        missing.append("B1 identity fields incomplete")
    provenance = row.get("provenance") if isinstance(row.get("provenance"), dict) else {}
    if not all(_nonempty(provenance.get(field)) for field in ("image_read_command", "image_read_output", "base_os_command", "base_os_output", "tls_version_command", "tls_version_output")):
        missing.append("B1 read-command provenance")

    # B2: run provenance.
    run_fields = ("command", "pq_doctor_version", "tested_at", "run_url")
    if not all(_nonempty(row.get(field)) for field in run_fields):
        missing.append("B2 command/version/timestamp/CI run incomplete")
    if not _nonempty(row.get("harness_commit")) or not _nonempty(row.get("runner_image")):
        missing.append("B2 harness commit / runner image")

    # B3: raw handshake capture.
    finding = next((f for f in (raw or {}).get("findings") or [] if isinstance(f, dict)), {})
    evidence = finding.get("evidence") if isinstance(finding.get("evidence"), dict) else {}
    hello = (
        row.get("clienthello")
        or finding.get("clienthello")
        or evidence.get("clienthello")
        or (raw or {}).get("clienthello")
    )
    hello = hello.get("clienthello") if isinstance(hello, dict) and isinstance(hello.get("clienthello"), dict) else hello
    hello_ok = isinstance(hello, dict) and all(
        field in hello
        for field in (
            "supported_groups", "key_share_groups", "signature_algorithms",
            "signature_algorithms_cert", "supported_versions",
        )
    )
    if not hello_ok:
        missing.append("B3 ClientHello fields (including supported_versions)")
    if not _nonempty(row.get("handshake_capture")):
        missing.append("B3 parsed ServerHello/HRR group, version, cipher and alerts")
    if not _nonempty(row.get("pcap")) and not _nonempty(evidence.get("pcap")):
        missing.append("B3 handshake pcap")

    # B4: key-exchange cases per row.
    kex_cases = row.get("kex_cases") if isinstance(row.get("kex_cases"), dict) else {}
    required_kex = ("default", "pq_only", "classical_only", "hybrid_classical_key_share")
    if not all(_nonempty(kex_cases.get(name)) for name in required_kex):
        missing.append("B4 default/PQ-only/classical-only/hybrid-keyshare cases")

    # B5: signature cases and mTLS.
    sig_cases = row.get("signature_cases") if isinstance(row.get("signature_cases"), dict) else {}
    required_sig = ("default_classical", "all_mldsa_44", "all_mldsa_65", "all_mldsa_87", "mixed", "mtls_peer_mldsa")
    if not all(_nonempty(sig_cases.get(name)) for name in required_sig):
        missing.append("B5 default/all-ML-DSA-44-65-87/mixed/mTLS cases and chain fingerprints")

    # B6: two reference peers.
    peers = row.get("reference_peers") if isinstance(row.get("reference_peers"), dict) else {}
    if not all(_nonempty(peers.get(name)) for name in ("primary", "secondary")):
        missing.append("B6 second reference peer")

    # B7: controls.
    controls = row.get("controls") if isinstance(row.get("controls"), dict) else {}
    if not all(_nonempty(controls.get(name)) for name in ("positive_pq", "negative_classical", "mldsa")):
        missing.append("B7 positive/negative/ML-DSA controls")

    # B8: independent parse.
    second = row.get("second_tool") if isinstance(row.get("second_tool"), dict) else {}
    if not all(_nonempty(second.get(name)) for name in ("tool", "reading", "matches_pq_doctor")):
        missing.append("B8 independent tshark/trace parse")

    # B9: three repetitions.
    repeats = row.get("repetitions")
    if not isinstance(repeats, list) or len(repeats) != 3:
        missing.append("B9 three repetitions")

    # B10: refusal rule. Only not_ready rows need explicit refusal evidence;
    # every row needs an explicit field recording whether the rule applied.
    if not _nonempty(row.get("refusal_evidence")):
        missing.append("B10 refusal-rule evidence")
    if row.get("verdict") == "not_ready":
        refusal = row.get("refusal_evidence") if isinstance(row.get("refusal_evidence"), dict) else {}
        alert = _nonempty(refusal.get("alert")) or refusal.get("offered_algorithm") is False
        if not alert or (row.get("role") == "server" and not _nonempty(refusal.get("classical_handshake_completed"))):
            missing.append("B10 not-ready refusal proof (alert/hello + server classical handshake)")

    # B11: evidence files listed with SHA-256 in the signed manifest.
    files = row.get("evidence_files")
    if not isinstance(files, list) or not files or not all(
        isinstance(item, dict) and _nonempty(item.get("path")) and _nonempty(item.get("sha256"))
        for item in files
    ):
        missing.append("B11 evidence file SHA-256 list")
    if receipt is None or not _nonempty(receipt.get("raw_sha256")):
        missing.append("B11 signed receipt/raw hash")

    # B12: methodology version.
    if str(row.get("methodology_version") or "") != "2":
        missing.append("B12 methodology_version 2")
    return missing


def build_report(latest: dict[str, Any]) -> tuple[str, dict[str, Any]]:
    rows = [row for row in latest.get("results", []) if isinstance(row, dict)]
    details: list[dict[str, Any]] = []
    counts = {code: 0 for code, _ in REQUIREMENTS}
    for row in sorted(rows, key=lambda r: str(r.get("key") or "")):
        raw = _raw_report(row)
        receipt = _receipt(row)
        missing = _missing_for(row, raw, receipt)
        for code, _ in REQUIREMENTS:
            if any(item.startswith(code + " ") for item in missing):
                counts[code] += 1
        details.append({
            "key": str(row.get("key") or ""),
            "verdict": str(row.get("verdict") or ""),
            "methodology_version": str(row.get("methodology_version") or "missing"),
            "missing": missing,
        })
    total = len(rows)
    lines = [
        "# Measurement-rules v2 gap report",
        "",
        f"Rows audited: **{total}** (source: `index/results/latest.json`).",
        "",
        "This report is generated by `scripts/gap_report_v2.py` before any new v2",
        "measurement. Existing rows remain methodology v1 and are not relabelled;",
        "the table below is the work queue for re-measurement under v2.",
        "",
        "## Missing by rule",
        "",
        "| Rule | Requirement | Rows missing |",
        "|---|---|---:|",
    ]
    for code, label in REQUIREMENTS:
        lines.append(f"| {code} | {label} | {counts[code]} |")
    # Per-check coverage (addendum section 4). This is derived from the
    # profile mapping on the same rows and is intentionally separate from the
    # B1-B12 gap table above.
    try:
        import index_profile
        checks = index_profile.load_checks()
    except Exception:
        checks = []
    check_lines: list[str] = [
        "",
        "## Per-check coverage",
        "",
        "| Check | Applicable rows | Pass | Fail | Not tested | Could not test | Meets controls + 3 repeats + 2 peers |",
        "|---|---:|---:|---:|---:|---:|---:|",
    ]
    interop_notes: list[str] = []
    for item in checks:
        cid = str(item.get("id"))
        applicable = passed = failed = not_tested = could_not = meets = interop = 0
        for row in rows:
            payload = (row.get("checks") or {}).get(cid) if isinstance(row.get("checks"), dict) else None
            if not isinstance(payload, dict):
                continue
            result = str(payload.get("result") or "")
            if result == "not_applicable":
                continue
            applicable += 1
            if result == "pass":
                passed += 1
            elif result == "fail":
                failed += 1
            elif result == "not_tested":
                not_tested += 1
            elif result == "could_not_test":
                could_not += 1
            elif result == "interop_gap":
                interop += 1
            peers = payload.get("peers") if isinstance(payload.get("peers"), list) else []
            if payload.get("controls_passed") is True and int(payload.get("repeats") or 0) >= 3 and len(peers) >= 2:
                meets += 1
        if interop:
            interop_notes.append(f"{cid}: {interop} interop_gap")
        check_lines.append(
            f"| {cid} | {applicable} | {passed} | {failed} | {not_tested} | {could_not} | {meets} |"
        )
    check_lines.append("")
    if interop_notes:
        check_lines.append("Interop gaps are not counted as pass or fail: " + "; ".join(interop_notes) + ".")
        check_lines.append("")
    lines += check_lines
    lines += [
        "",
        "## Per-row missing items",
        "",
        "| Row | Verdict | methodology_version | Missing B items |",
        "|---|---|---|---|",
    ]
    for item in details:
        missing_text = "; ".join(item["missing"]) if item["missing"] else "none"
        lines.append(
            f"| `{item['key']}` | {item['verdict']} | {item['methodology_version']} | {missing_text} |"
        )
    lines.append("")
    return "\n".join(lines), {
        "rows": total,
        "counts": counts,
        "details": details,
    }


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--results", type=Path, default=ROOT / "index" / "results" / "latest.json")
    parser.add_argument("--out", type=Path, default=OUT)
    parser.add_argument("--json", action="store_true")
    args = parser.parse_args()
    latest = json.loads(args.results.read_text(encoding="utf-8"))
    report, summary = build_report(latest)
    args.out.parent.mkdir(parents=True, exist_ok=True)
    args.out.write_text(report, encoding="utf-8")
    if args.json:
        print(json.dumps(summary, indent=2))
    else:
        print(f"wrote {args.out}: {summary['rows']} rows; missing counts {summary['counts']}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
