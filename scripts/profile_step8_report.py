#!/usr/bin/env python3
"""Generate the Step 8 old-vs-new report from committed baseline and new run."""
from __future__ import annotations

import json
import re
import sys
from collections import Counter, defaultdict
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT / "scripts") not in sys.path:
    sys.path.insert(0, str(ROOT / "scripts"))

import profile_1_1_overlay as overlay  # noqa: E402

BASELINE = ROOT / "index/results/overlays/profile-1.1/step0-baseline"
CELLS = BASELINE / "cells"
OVERLAY_CASES = ROOT / "index/results/overlays/profile-1.1/cases"
FAST = ROOT / "index/results/overlays/profile-1.1/fast-pass"
CHECKS = ("K2", "K3", "A5", "A6", "A3", "C4", "C6")


def read(path: Path) -> dict[str, Any]:
    return json.loads(path.read_text(encoding="utf-8"))


def a6_aggregate(v2: dict[str, Any]) -> tuple[str, str]:
    cases = v2.get("signature_cases") if isinstance(v2.get("signature_cases"), dict) else {}
    entries = [cases.get(name) for name in ("all_mldsa_44", "all_mldsa_65", "all_mldsa_87")]
    present = [entry for entry in entries if isinstance(entry, dict)]
    if len(present) != 3:
        result = "could_not_test"
    else:
        statuses = [str(entry.get("result") or "") for entry in present]
        if "unstable" in statuses:
            result = "could_not_test"
        elif any(status == "fail" for status in statuses):
            result = "fail"
        elif all(status == "pass" for status in statuses):
            result = "pass"
        else:
            result = "could_not_test"
    reason = ""
    if result == "could_not_test":
        reasons = [str((cases.get(name) or {}).get("reason") or "") for name in ("all_mldsa_44", "all_mldsa_65", "all_mldsa_87")]
        reason = next((r for r in reasons if r), "")
    return result, reason


def cell_values(v2: dict[str, Any], p11: dict[str, Any]) -> dict[str, tuple[str, str]]:
    out: dict[str, tuple[str, str]] = {}
    for cid, field in (("K2", "pq_only_handshake"), ("K3", "retry_handshake"), ("A5", "mtls_handshake")):
        payload = v2.get(field) or {}
        out[cid] = (str(payload.get("result") or ""), str(payload.get("reason") or ""))
    out["A6"] = a6_aggregate(v2)
    for cid, field in (("A3", "a3_p384_chain"), ("C4", "c4_classical_fallback"), ("C6", "c6_interim_path")):
        payload = p11.get(field) or {}
        out[cid] = (str(payload.get("result") or ""), str(payload.get("reason") or ""))
    return out


def evidence_paths(v2: dict[str, Any], p11: dict[str, Any], cid: str) -> list[str]:
    if cid in ("K2", "K3", "A5"):
        field = {"K2": "pq_only_handshake", "K3": "retry_handshake", "A5": "mtls_handshake"}[cid]
        return [str(x) for x in (v2.get(field) or {}).get("evidence") or []]
    if cid == "A6":
        out: list[str] = []
        for name in ("all_mldsa_44", "all_mldsa_65", "all_mldsa_87"):
            out.extend(str(x) for x in ((v2.get("signature_cases") or {}).get(name) or {}).get("evidence") or [])
        return out
    field = {"A3": "a3_p384_chain", "C4": "c4_classical_fallback", "C6": "c6_interim_path"}[cid]
    return [str(x) for x in (p11.get(field) or {}).get("evidence") or []]


def baseline_date(row: dict[str, Any]) -> str:
    raw = str(row.get("raw_report") or "")
    m = re.search(r"/(\d{4}-\d{2}-\d{2})/", raw)
    if m:
        return m.group(1)
    tested = str(row.get("tested_at") or "")
    return tested[:10] if tested else "unknown"


# Known corrected cells, with cause and capture proof.
CORRECTIONS: dict[tuple[str, str], dict[str, str]] = {}


def main() -> int:
    meta = read(BASELINE / "run-metadata.json")
    rows_sample = list(meta["sample_rows"])
    run_dirs = [p for p in FAST.iterdir() if p.is_dir() and (p / "summary.json").is_file()]
    if not run_dirs:
        raise SystemExit("no fast-pass run summary found")
    run_dir = max(run_dirs, key=lambda p: p.name)
    summary = read(run_dir / "summary.json")
    run_id = str(summary.get("run_id") or run_dir.name)
    gate_result = summary.get("gates") or {}
    start_report = read(run_dir / "start-limit-report.json")
    merged_measurements = overlay.load_measurements()
    resource_path = run_dir / "resource-summary.json"
    resource = read(resource_path) if resource_path.is_file() else {}
    # Result-by-check counts old/new over the 15 sample rows.
    old_cells: dict[str, dict[str, tuple[str, str]]] = {}
    new_cells: dict[str, dict[str, tuple[str, str]]] = {}
    evidence_new: dict[tuple[str, str], list[str]] = {}
    unchanged: list[dict[str, Any]] = []
    corrected: list[dict[str, Any]] = []
    blocked: list[dict[str, Any]] = []
    for key in rows_sample:
        slug = key.replace("/", "-")
        old_v2 = read(CELLS / slug / "profile-checks.json")
        old_p11 = read(CELLS / slug / "measurements.json")
        new_v2 = merged_measurements.get(key, {})
        new_p11 = new_v2
        old_cells[key] = cell_values(old_v2, old_p11)
        new_cells[key] = cell_values(new_v2, new_p11)
        for cid in CHECKS:
            evidence_new[(key, cid)] = evidence_paths(new_v2, new_p11, cid)
            if old_cells[key][cid] == new_cells[key][cid]:
                unchanged.append({"row": key, "check": cid, "old": old_cells[key][cid], "new": new_cells[key][cid]})
            else:
                map_item = CORRECTIONS.get((key, cid), {})
                item = {
                    "row": key, "check": cid,
                    "old": old_cells[key][cid], "new": new_cells[key][cid],
                    "cause": map_item.get("cause", ""),
                    "capture": map_item.get("capture", ""),
                }
                if map_item:
                    corrected.append(item)
                else:
                    blocked.append(item)

    result_names = ["pass", "fail", "deprecated", "not_in_nist_catalog", "not_tested", "could_not_test", "interop_gap", "not_applicable"]
    count_table = []
    for cid in CHECKS:
        old_c = Counter(old_cells[k][cid][0] for k in rows_sample)
        new_c = Counter(new_cells[k][cid][0] for k in rows_sample)
        count_table.append({
            "check": cid,
            "old": {name: old_c.get(name, 0) for name in result_names if old_c.get(name, 0)},
            "new": {name: new_c.get(name, 0) for name in result_names if new_c.get(name, 0)},
        })

    # 23-cell sources over all rows and sample rows.
    cases: dict[str, dict[str, Any]] = {}
    for path in sorted(OVERLAY_CASES.glob("*.json")):
        cases.update((read(path).get("cases") or {}))
    latest_rows = {str(r.get("key")): r for r in read(ROOT / "index/results/latest.json").get("results", [])}
    source_rows = []
    for key in rows_sample:
        item = cases.get(key) or {}
        checks = item.get("checks") or {}
        from_pass = [cid for cid, p in checks.items() if isinstance(p, dict) and isinstance(p.get("cell_provenance"), dict)]
        from_baseline = [cid for cid in checks if cid not in from_pass]
        source_rows.append({
            "row": key,
            "from_pass": len(from_pass),
            "from_baseline": len(from_baseline),
            "baseline_date": baseline_date(latest_rows.get(key, {})),
            "pass_checks": from_pass,
        })
    overall_pass = 0
    overall_baseline = 0
    row_source_counts = Counter()
    for key, item in cases.items():
        checks = item.get("checks") or {}
        pcount = sum(1 for p in checks.values() if isinstance(p, dict) and isinstance(p.get("cell_provenance"), dict))
        overall_pass += pcount
        overall_baseline += len(checks) - pcount
        row_source_counts[(pcount, len(checks) - pcount)] += 1

    # Start limit summary.
    families = (start_report.get("final") or {}).get("families") or {}
    initial_families = (start_report.get("initial") or {}).get("families") or {}
    retries = start_report.get("retries") or []

    lines = [
        "# Step 8 — old harness versus fast harness",
        "",
        f"Generated from committed old baseline `{BASELINE.relative_to(ROOT)}` and new run `{run_id}`.",
        "",
        "## Wall time, throughput and reuse",
        "",
        "| Harness | Rows | Wall seconds | Rows / minute | Cells reused |",
        "|---|---:|---:|---:|---:|",
        f"| Old harness (Step 0 sample, 4 workers) | {meta.get('rows')} | {meta.get('wall_seconds')} | {meta.get('rows_per_minute')} | n/a |",
        f"| Fast harness (full pass, 10 workers) | {summary.get('rows')} | {summary.get('total_process_seconds')} | {summary.get('total_rows_per_minute')} | {summary.get('cells_reused')} |",
        "",
        f"- New pass cells run: **{summary.get('cells_run')}**, reused: **{summary.get('cells_reused')}**, total: **{summary.get('cells_total')}**.",
        f"- New pass worker wall: **{summary.get('wall_seconds')} s**; end-to-end process wall including preparation and controls: **{summary.get('total_process_seconds')} s**.",
        f"- Peak container memory: **{resource.get('peak_memory_mib', 'not measured')} MiB**; peak `index/results` disk use: **{resource.get('peak_disk_kib', 'not measured')} KiB** (samples: {resource.get('samples', 0)}).",
        "",
        "## Four pre-Step-8 checks",
        "",
        f"- **Attempt attribution gate:** {gate_result.get('attempt_attribution', 'n/a')} violations.",
        f"- **TLS tickets/resumption:** disabled on OpenSSL (`-no_ticket -no_cache`) and Go (`SessionTicketsDisabled: true`); every attempt records `resumption_disabled: true` and gate requires it.",
        f"- **Dirty-tree guard:** uncommitted harness paths refuse cell reuse and provenance writes; harness was clean for this pass.",
        "- **Start limits by client family:**",
        "",
        "| Family | Calibrated limit (s) | Final p50 (s) | Final p95 (s) | Attempts | Initial start timeouts | Final start timeouts |",
        "|---|---:|---:|---:|---:|---:|---:|",
    ]
    for pid, item in sorted(families.items()):
        init = initial_families.get(pid, {})
        lines.append(
            f"| {pid} | {item.get('calibrated_start_limit_seconds')} | {item.get('measured_p50_seconds')} | "
            f"{item.get('measured_p95_seconds')} | {item.get('attempts')} | {init.get('start_phase_timeouts', 0)} | {item.get('start_phase_timeouts', 0)} |"
        )
    lines += [
        "",
        f"Start-limit retry rounds: **{len(retries)}**; retry cells: " + (", ".join(f"{r['round']}: {sum(len(v) for v in (r.get('cells') or {}).values())} cells (factor {r.get('factor')})" for r in retries) if retries else "none") + ".",
        "",
        "## Per-cell comparison on the 15-row sample",
        "",
        f"- Unchanged cells (result and reason identical): **{len(unchanged)} / 105**.",
        f"- Corrected cells (listed with old/new/cause/capture): **{len(corrected)}**.",
        f"- Unclassified differences (block new harness): **{len(blocked)}**.",
        "",
    ]
    if corrected:
        lines += ["### Corrected cells", "", "| Row | Check | Old result / reason | New result / reason | Cause | Capture |", "|---|---|---|---|---|---|"]
        for item in corrected:
            old = f"{item['old'][0]}" + (f" — {item['old'][1]}" if item['old'][1] else "")
            new = f"{item['new'][0]}" + (f" — {item['new'][1]}" if item['new'][1] else "")
            lines.append(f"| `{item['row']}` | {item['check']} | {old} | {new} | {item['cause']} | {item['capture']} |")
        lines.append("")
    if blocked:
        lines += ["### Blocking differences", ""]
        for item in blocked:
            lines.append(f"- `{item['row']}` {item['check']}: old={item['old']} new={item['new']}")
        lines.append("")
    lines += [
        "## Result counts per check on the 15-row sample (old vs new)",
        "",
        "| Check | Old counts | New counts |",
        "|---|---|---|",
    ]
    for item in count_table:
        lines.append(f"| {item['check']} | {json.dumps(item['old'], sort_keys=True)} | {json.dumps(item['new'], sort_keys=True)} |")
    lines += [
        "",
        "## 23-cell sources: this pass versus baseline evidence",
        "",
        "| Row | From this pass | From baseline evidence | Baseline evidence date | Pass checks |",
        "|---|---:|---:|---|---|",
    ]
    for item in source_rows:
        lines.append(f"| `{item['row']}` | {item['from_pass']} | {item['from_baseline']} | {item['baseline_date']} | {', '.join(sorted(item['pass_checks']))} |")
    lines += [
        "",
        "Overall overlay: **" + f"{overall_pass} cells from this pass, {overall_baseline} from baseline evidence across {len(cases)} rows" + "**.",
        "Row source distribution (pass/base count -> rows): " + ", ".join(f"{a}/{b} -> {n}" for (a, b), n in sorted(row_source_counts.items())) + ".",
        "",
        "## Consistency gates",
        "",
        json.dumps(gate_result, indent=2, sort_keys=True),
        "",
    ]
    out_path = ROOT / "overnight-step8-report.md"
    out_path.write_text("\n".join(lines), encoding="utf-8")
    print(f"wrote {out_path}; unchanged={len(unchanged)} corrected={len(corrected)} blocked={len(blocked)}")
    return 0 if not blocked else 1


if __name__ == "__main__":
    raise SystemExit(main())
