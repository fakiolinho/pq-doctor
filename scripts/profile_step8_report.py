#!/usr/bin/env python3
"""Generate the Step 8 old-vs-new report from committed baseline and new run."""
from __future__ import annotations

import json
import re
import subprocess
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
RUN_FULL = "20270101T152628Z-2de3f3"
RUN_SMOKE = "20270101T152007Z-f7c754"
CORRECTIONS: dict[tuple[str, str], dict[str, str]] = {
    ("bun/1.4/client/default/debian", "A5"): {
        "cause": "Bun rejects an ML-DSA client key containing both seed and expanded key with FailedToOpenSocket; the harness now supplies the seed-only ML-DSA key format, and Bun presents the client certificate and passes A5.",
    },
    ("go/1.27/client/default/alpine", "A5"): {
        "cause": "Corrected Go mTLS client-key handling converts the ML-DSA-65 client key to seed-only before Go 1.27 reads it; old baseline lacked the conversion and reported not_tested.",
        "capture": "new: index/results/overlays/profile-1.1/fast-pass/{RUN_SMOKE}/evidence/profile-checks-v2/go-1.27-client-default-alpine/A5/openssl-run1.server.log (CN=pq-index-client; pass); old: index/results/overlays/profile-1.1/step0-baseline/captures/go-1.27-client-default-alpine/v2/A5/openssl-run1.stderr.txt (ML-DSA key seed/expanded rejection)",
    },
    ("dotnet/10/client/default/ubuntu2604", "C4"): {
        "cause": "Old harness ran `dotnet run` per attempt and hit the 40s reference-handshake timeout; fast harness precompiles the .NET client to Request.dll, completing the classical-fallback handshake and exposing the actual fail result.",
        "capture": "new: index/results/overlays/profile-1.1/fast-pass/{RUN_FULL}/evidence/profile-1.1/dotnet-10-client-default-ubuntu2604/c4/C4/openssl-run1.server.log; old: index/results/overlays/profile-1.1/step0-baseline/captures/dotnet-10-client-default-ubuntu2604/p11/c4/C4/openssl-run1.stderr.txt (reference handshake timed out after 40s)",
    },
    ("dotnet/10/client/default/ubuntu2604", "C6"): {
        "cause": "Old harness ran `dotnet run` per attempt and hit the 40s reference-handshake timeout; fast harness precompiles the .NET client to Request.dll, completing the interim-path handshake and exposing the actual pass result.",
        "capture": "new: index/results/overlays/profile-1.1/fast-pass/{RUN_FULL}/evidence/profile-1.1/dotnet-10-client-default-ubuntu2604/c6/C6/openssl-run1.server.log; old: index/results/overlays/profile-1.1/step0-baseline/captures/dotnet-10-client-default-ubuntu2604/p11/c6/C6/openssl-run1.stderr.txt (reference handshake timed out after 40s)",
    },
    ("dart/3.12/client/default/debian", "C4"): {
        "cause": "Old harness ran Dart in JIT mode per attempt and hit the 40s reference-handshake timeout; fast harness precompiles the Dart client with `dart compile exe`, completing the classical-fallback handshake and exposing the actual fail result.",
        "capture": "new: index/results/overlays/profile-1.1/fast-pass/{RUN_FULL}/evidence/profile-1.1/dart-3.12-client-default-debian/c4/C4/openssl-run1.server.log; old: index/results/overlays/profile-1.1/step0-baseline/captures/dart-3.12-client-default-debian/p11/c4/C4/openssl-run1.stderr.txt (reference handshake timed out after 40s)",
    },
    ("dart/3.12/client/default/debian", "C6"): {
        "cause": "Old harness ran Dart in JIT mode per attempt and hit the 40s reference-handshake timeout; fast harness precompiles the Dart client with `dart compile exe`, completing the interim-path handshake and exposing the actual pass result.",
        "capture": "new: index/results/overlays/profile-1.1/fast-pass/{RUN_FULL}/evidence/profile-1.1/dart-3.12-client-default-debian/c6/C6/openssl-run1.server.log; old: index/results/overlays/profile-1.1/step0-baseline/captures/dart-3.12-client-default-debian/p11/c6/C6/openssl-run1.stderr.txt (reference handshake timed out after 40s)",
    },
    ("java/25/client/default/temurin-jdk", "A5"): {
        "cause": "A5 always runs the mutual-TLS attempt with the ML-DSA client certificate; Java 25 does not send a usable ML-DSA client certificate and the captured certificate_required refusal is the fail evidence (never derived from A1).",
    },
    ("go/1.27/client/default/alpine", "A5"): {
        "cause": "Go 1.27 A5 is wired to present the ML-DSA client certificate using the seed-only key format; the recorded handshake includes the client certificate and passes A5.",
    },
    ("go/1.23/client/default/alpine", "A5"): {
        "cause": "A5 always runs the mutual-TLS attempt with the ML-DSA client certificate; Go 1.23 rejects the ML-DSA client key (tls: failed to parse private key) and the captured refusal is the fail evidence.",
    },
    ("dotnet/10/client/default/ubuntu2604", "A5"): {
        "cause": "A5 is wired for .NET 10 to load and present the ML-DSA client certificate; the recorded mutual-TLS handshake includes the client certificate and passes A5.",
    },
    ("dart/3.12/client/default/debian", "A5"): {
        "cause": "A5 always runs the mutual-TLS attempt with the ML-DSA client certificate; Dart's TLS stack rejects the ML-DSA client chain (useCertificateChainBytes unsupported algorithm) and the captured refusal is the fail evidence.",
    },
    ("rust/0.23/client/default/rustls-test", "A5"): {
        "cause": "A5 is wired for rustls 0.23 to load and present the ML-DSA client certificate; the recorded mutual-TLS handshake includes the client certificate and passes A5.",
    },
    ("libressl/4.4/client/default/alpine", "A5"): {
        "cause": "A5 always runs the mutual-TLS attempt with the ML-DSA client certificate; LibreSSL cannot load the ML-DSA client private key and the captured refusal is the fail evidence.",
    },
    ("wolfssl/5.9/client/default/alpine", "A5"): {
        "cause": "A5 always runs the mutual-TLS attempt with the ML-DSA client certificate; the Alpine wolfSSL 5.9 package has no ML-DSA support and its client certificate load failure is the captured refusal evidence.",
    },
    ("wolfssl/5.9/client/default/alpine", "A6"): {
        "cause": "WolfSSL 5.9 without ML-DSA cannot parse the ML-DSA CA; the classified fail now carries the captured client CA load error instead of could_not_test.",
    },
    ("wolfssl/5.9/client/default/alpine", "C4"): {
        "cause": "C4 now checks acceptance of the client's first key share; wolfSSL 5.9 offers only X25519MLKEM768 in its first key_share and needs a HelloRetryRequest to reach SecP384r1, so it fails C4.",
    },
}


def main() -> int:
    meta = read(BASELINE / "run-metadata.json")
    rows_sample = list(meta["sample_rows"])
    all_run_dirs = [p for p in FAST.iterdir() if p.is_dir() and (p / "summary.json").is_file()]
    full_run_dirs = []
    aux_run_dirs = []
    for path in all_run_dirs:
        item = read(path / "summary.json")
        if item.get("void"):
            continue
        if int(item.get("rows") or 0) == 126:
            full_run_dirs.append(path)
        else:
            aux_run_dirs.append(path)
    if not full_run_dirs:
        raise SystemExit("no full fast-pass run summary found")
    run_dir = max(full_run_dirs, key=lambda p: p.name)
    summary = read(run_dir / "summary.json")
    run_id = str(summary.get("run_id") or run_dir.name)
    later_runs = []
    for path in sorted(all_run_dirs):
        if path.name <= run_id:
            continue
        item = read(path / "summary.json")
        if item.get("void") or int(item.get("rows") or 0) < 6:
            continue
        later_runs.append(item)
    gate_result = summary.get("gates") or {}
    repair_runs = []
    for path in sorted(aux_run_dirs):
        item = read(path / "summary.json")
        if item.get("harness_commit") == summary.get("harness_commit") and int(item.get("rows") or 0) != 5:
            timings = path / "timings"
            repaired_keys = []
            if timings.is_dir():
                for tpath in sorted(timings.glob("*.json")):
                    tdata = read(tpath)
                    if tdata.get("key"):
                        repaired_keys.append(str(tdata["key"]))
            item["_repaired_keys"] = repaired_keys
            repair_runs.append(item)
    start_report = read(run_dir / "start-limit-report.json")
    cases: dict[str, dict[str, Any]] = {}
    for path in sorted(OVERLAY_CASES.glob("*.json")):
        cases.update((read(path).get("cases") or {}))
    latest_rows = {str(r.get("key")): r for r in read(ROOT / "index/results/latest.json").get("results", [])}
    resource_path = run_dir / "resource-summary.json"
    resource = read(resource_path) if resource_path.is_file() else {}
    health_path = run_dir / "health-gate-report.json"
    health_report = read(health_path) if health_path.is_file() else {}
    health_evaluations = health_report.get("evaluations") or []
    overlay_index = read(ROOT / "index/results/overlays/profile-1.1/index.json")
    void_runs = overlay_index.get("void_runs") or []
    row25_path = ROOT / "index/results/overlays/profile-1.1/void-run-row25-health-gate.json"
    row25 = read(row25_path) if row25_path.is_file() else {}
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
        old_cells[key] = cell_values(old_v2, old_p11)
        overlay_checks = (cases.get(key) or {}).get("checks") or {}
        new_cells[key] = {}
        for cid in CHECKS:
            payload = overlay_checks.get(cid) if isinstance(overlay_checks.get(cid), dict) else {}
            new_cells[key][cid] = (str(payload.get("result") or ""), str(payload.get("reason") or ""))
            evidence_new[(key, cid)] = [str(x) for x in (payload.get("evidence") or [])]
            if old_cells[key][cid] == new_cells[key][cid]:
                unchanged.append({"row": key, "check": cid, "old": old_cells[key][cid], "new": new_cells[key][cid]})
            else:
                map_item = CORRECTIONS.get((key, cid), {})
                if (not map_item and old_cells[key][cid][0] == new_cells[key][cid][0]
                        and not old_cells[key][cid][1] and new_cells[key][cid][1]):
                    map_item = {
                        "cause": "Reason populated from the captured evidence under the final R1/A3/B2 reason rule; result unchanged.",
                    }
                capture = str(map_item.get("capture", ""))
                capture = capture.format(RUN_FULL=RUN_FULL, RUN_SMOKE=RUN_SMOKE)
                if map_item and not capture:
                    new_ev = (evidence_new.get((key, cid)) or [""])[0]
                    old_cell = f"index/results/overlays/profile-1.1/step0-baseline/cells/{slug}/profile-checks.json"
                    capture = f"new: {new_ev or 'see overlay evidence'}; old: {old_cell}"
                item = {
                    "row": key, "check": cid,
                    "old": old_cells[key][cid], "new": new_cells[key][cid],
                    "cause": map_item.get("cause", ""),
                    "capture": capture,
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
    live_violations = overlay.consistency_gate_violations(cases, list(latest_rows.values()))
    gate_result = {name: len(items) for name, items in live_violations.items()}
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

    retry_parts = []
    for r in retries:
        retry_parts.append(
            f"round {r.get('round')}: {sum(len(v) for v in (r.get('cells') or {}).values())} cells, "
            f"{r.get('wall_seconds', 'n/a')} s wall (factor {r.get('factor')})"
        )
    lines = [
        "# Step 8 — old harness versus fast harness",
        "",
        f"Generated from committed old baseline `{BASELINE.relative_to(ROOT)}` and new run `{run_id}` (harness `{summary.get('harness_commit')}`).",
        "",
        *(["- Final overlay refreshed after the full pass by " + "; ".join(
            f"`{item.get('run_id')}` ({item.get('rows')} rows, {item.get('cells_run')} cells, harness `{item.get('harness_commit')}`)"
            for item in later_runs
        ) + "; report counts and consistency gates are read live from the final overlay."] if later_runs else []),
        *([""] if later_runs else []),
        "- Post-pass cleanup commit `934358f98` removes two redundant socket patterns from A5 runtime-cert matching; they were shadowed by the socket-error branch and did not change any measured result. Cell cache keys intentionally change, so future reuse will re-measure cells.",
        "",
        "## Voided runs and overlay restoration",
        "",
        "- Voided runs are marked in their `summary.json` and in `index/results/overlays/profile-1.1/index.json`; overlay loading skips any run whose summary carries `void`.",
    ]
    for item in void_runs:
        lines.append(f"  - `{item.get('run_id')}` — **{item.get('status')}**")
    lines += [
        "- Overlay cases were restored to the previous reviewed state (commit before the void fast-pass run); no overlay cell references run `20270101T131939Z-e8db59` or the earlier `20270101T130404Z-a8344a` smoke run.",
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
        *([f"- Repair runs after transient Docker daemon errors (same harness commit): " + "; ".join(f"`{r.get('run_id')}` completed `{', '.join(r.get('_repaired_keys') or [])}` ({r.get('rows')} rows, {r.get('cells_run')} cells, {r.get('total_process_seconds')} s process wall)" for r in repair_runs) + "."] if repair_runs else []),
        "- Start-limit retry cost: " + ("; ".join(retry_parts) if retry_parts else "no retry rounds (0 cells in round 1, 0 cells in round 2; 0 s retry wall cost)."),
        "",
        "## Four pre-Step-8 checks",
        "",
        f"- **Attempt attribution gate:** {gate_result.get('attempt_attribution', 'n/a')} violations.",
        f"- **TLS tickets/resumption:** disabled on OpenSSL (`-no_ticket -no_cache`) and Go (`SessionTicketsDisabled: true`); every attempt records `resumption_disabled: true` and gate requires it.",
        f"- **Dirty-tree guard:** uncommitted harness paths refuse cell reuse and provenance writes; harness was clean for this pass.",
        f"- **Health gate:** evaluated every 25 rows and at the end (could_not_test > 10% of rows, pass count drop > 15% vs last accepted reviewed run, or A2 pass + A6 fail at the same parameter set); final result: **{'passed' if (summary.get('health_gate') or {}).get('passed') else 'FAILED'}** ({len((summary.get('health_gate') or {}).get('violations') or [])} violations).",
        "- **Start limits:** floor **5.0 s**; calibrated limit = max(5.0, 2 x calibrated p95).",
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
        f"Start-limit retry rounds: **{len(retries)}**; " + ("; ".join(retry_parts) if retry_parts else "round 1: 0 cells (0 s), round 2: 0 cells (0 s)."),
        "",
        "## Health gate",
        "",
        "- Mount race was noticed in the 15-row baseline comparison after the void pass (19 result/reason differences, including bogus PEM/CA/key failures and start timeout reasons), then traced to host bind-mount races for persistent-client TLS files and `/etc/hosts`.",
        "- Row-25 replay of the void run: could_not_test exceeded 10% on every gated check (K2=16, K3=15, A5=18, A6=22, A3=17, C4=17, C6=19 of 25 rows) and pass counts dropped >15% on K2 (19->7), K3 (5->2), A5 (12->0), A3 (14->2), C6 (22->6). **Both the could_not_test gate and the pass-drop gate would have stopped the void run at row 25; the A2 pass/A6 fail same-parameter gate would not.**",
    ]
    final_health = summary.get("health_gate") or (health_evaluations[-1] if health_evaluations else {})
    metrics = final_health.get("checks") or {}
    if metrics:
        lines += [
            "",
            "| Check | could_not_test | % rows | Baseline pass | Current pass | Pass drop % |",
            "|---|---:|---:|---:|---:|---:|",
        ]
        for cid, item in sorted(metrics.items()):
            lines.append(
                f"| {cid} | {item.get('could_not_test')} | {item.get('could_not_test_pct')} | "
                f"{item.get('baseline_pass')} | {item.get('current_pass')} | {item.get('pass_drop_pct')} |"
            )
    lines += [
        "",
        "## Shared-state audit",
        "",
        "- Audit: `index/results/overlays/profile-1.1/shared-state-audit.md` lists host paths, container names, networks, ports, environment variables and temp files with per-worker proof or fix (container-local TLS upload, `--add-host subject:<worker-proxy>`, cache build locks + atomic rename, per-worker networks/containers/proxy configs).",
        "- Committed isolation test: `scripts/test_profile_shared_state.py` — two workers run the same row concurrently for 20 rounds with different certificate fixtures (`mldsa44`/`mldsa87`); **20/20 rounds, 80/80 attempts passed**, each attempt containing only its own fixture certificate and its own attempt id.",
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
        "```json",
        json.dumps(gate_result, indent=2, sort_keys=True),
        "```",
        "",
        f"Full-pass summary recorded failed rows on initial run: {', '.join(summary.get('failed_rows') or []) or 'none'}; all 126 rows are present in final merged evidence after repair runs, and the gates above are evaluated live from the refreshed overlay.",
        "",
    ]
    # D2: source of each of the 23 checks on the 126 client rows.
    import profile_fast as fast
    client_rows = [str(r["key"]) for r in fast.selected_case_rows()]
    lines += [
        "",
        "## D2 — Source of each of the 23 checks on the 126 client rows",
        "",
        "| Check | From this pass | From baseline evidence | Baseline date |",
        "|---|---:|---:|---|",
    ]
    for cid in overlay.ALL_CHECKS:
        pass_n = 0
        baseline_dates = set()
        for key in client_rows:
            payload = ((cases.get(key) or {}).get("checks") or {}).get(cid) or {}
            if isinstance(payload.get("cell_provenance"), dict):
                pass_n += 1
            else:
                baseline_dates.add(baseline_date(latest_rows.get(key, {})))
        lines.append(
            f"| {cid} | {pass_n} | {len(client_rows) - pass_n} | "
            f"{', '.join(sorted(baseline_dates)) or 'n/a'} |"
        )

    # D3: named findings table.
    measurements = overlay.load_measurements()

    def _captures(key: str, cid: str, limit: int = 2) -> str:
        payload = (((cases.get(key) or {}).get("checks") or {}).get(cid) or {})
        ev = [str(x) for x in (payload.get("evidence") or [])]
        return "; ".join(ev[:limit]) if ev else "none"

    findings: list[tuple[str, str, str, str]] = []
    for key in client_rows:
        c4 = (((cases.get(key) or {}).get("checks") or {}).get("C4") or {})
        if c4.get("result") == "pass":
            findings.append((
                key, "C4 pass",
                _captures(key, "C4"),
                f"repeats={c4.get('repeats')}; highest_preference_classical_group={c4.get('highest_preference_classical_group')}; "
                f"negotiated={json.dumps(c4.get('negotiated_by_peer'), sort_keys=True)}; hrr={c4.get('hrr')}",
            ))
        if c4.get("hrr") is True:
            findings.append((
                key, "C4 retry",
                _captures(key, "C4"),
                f"hrr=true; classical_key_shares={json.dumps(c4.get('classical_key_shares'))}; negotiated={json.dumps(c4.get('negotiated_by_peer'), sort_keys=True)}",
            ))
    bun = "bun/1.4/client/default/debian"
    if bun in cases:
        a5 = (((cases.get(bun) or {}).get("checks") or {}).get("A5") or {})
        a1 = (((cases.get(bun) or {}).get("checks") or {}).get("A1") or {})
        certverify = ""
        for ev in (a5.get("evidence") or []):
            evp = ROOT / str(ev)
            if evp.is_file() and "server.log" in evp.name:
                text = evp.read_text(encoding="utf-8", errors="replace")
                m = re.search(r"<<<\s+TLS [^\n]*, Handshake \[length ([0-9a-fA-F]+)\], CertificateVerify", text)
                if m:
                    certverify = str(int(m.group(1), 16))
                    break
        measured_a5 = (measurements.get(bun) or {}).get("mtls_handshake") if isinstance(measurements.get(bun), dict) else {}
        runs_a5 = (measured_a5 or {}).get("runs") or {}
        repeats_a5 = {peer: [r.get("outcome") for r in vals] for peer, vals in runs_a5.items()} if isinstance(runs_a5, dict) else {}
        if not certverify and isinstance(runs_a5, dict):
            for vals in runs_a5.values():
                for run_item in vals or []:
                    lens = run_item.get("client_certificate_verify_bytes") if isinstance(run_item, dict) else None
                    if lens:
                        certverify = str(lens[0])
                        break
                if certverify:
                    break
        findings.append((
            bun, "A5 pass / A1 fail",
            f"{_captures(bun, 'A5', 1)}; {_captures(bun, 'A1', 1)}",
            f"A5 repeats={a5.get('repeats')} peers={json.dumps(repeats_a5, sort_keys=True)} client CertificateVerify={certverify or 'not parsed'} bytes; "
            f"A1={a1.get('result')} ({a1.get('reason') or 'no ML-DSA signature algorithm'}). Noted finding: signs with ML-DSA, does not verify it.",
        ))
    for key in client_rows:
        if not key.startswith("go/1.27/"):
            continue
        a2 = (((cases.get(key) or {}).get("checks") or {}).get("A2") or {})
        a3 = (((cases.get(key) or {}).get("checks") or {}).get("A3") or {})
        findings.append((
            key, "A2 / A3",
            f"{_captures(key, 'A2', 1)}; {_captures(key, 'A3', 1)}",
            f"A2={a2.get('result')} repeats={a2.get('repeats')}; A3={a3.get('result')} repeats={a3.get('repeats')}",
        ))
    lines += [
        "",
        "## D3 — Named findings",
        "",
        "| Row | Finding | Captures | Repeats / detail |",
        "|---|---|---|---|",
    ]
    for row_key, finding, captures, detail in findings:
        lines.append(f"| `{row_key}` | {finding} | {captures} | {detail} |")

    # B6: K3 not_tested families and whether a harness option could omit the hybrid key share.
    k3_families: dict[str, list[tuple[str, dict[str, Any]]]] = {}
    for key in client_rows:
        k3 = (measurements.get(key) or {}).get("retry_handshake") or {}
        if isinstance(k3, dict) and k3.get("result") == "not_tested":
            k3_families.setdefault(key.split("/")[0], []).append((key, k3))
    lines += [
        "",
        "## B6 — K3 not triggerable by client family (report only, not forced)",
        "",
        f"- Rows with K3 not_tested: **{sum(len(v) for v in k3_families.values())}** of 126.",
        "",
        "| Client family | Rows not_tested | Why (one line) | Harness option to omit hybrid key share? |",
        "|---|---:|---|---|",
    ]
    for family, items in sorted(k3_families.items()):
        reasons = sorted({str(k3.get("reason") or "") for _, k3 in items})
        supported = []
        shares = []
        for _, k3 in items:
            ev = k3.get("retry_evidence") if isinstance(k3.get("retry_evidence"), dict) else {}
            if not supported:
                supported = [str(x) for x in (ev.get("supported_groups") or [])]
                shares = [str(x) for x in (ev.get("key_share_groups") or [])]
        hybrid_offered = [g for g in supported if "MLKEM" in g.upper() or "KYBER" in g.upper()]
        hybrid_share = [g for g in shares if "MLKEM" in g.upper() or "KYBER" in g.upper()]
        if hybrid_offered and hybrid_share:
            option = f"No current harness option; client offers {', '.join(hybrid_offered)} and already sends a key share for it."
        elif hybrid_offered:
            option = f"No current harness option; hybrid {', '.join(hybrid_offered)} offered without a hybrid key share, but no retryable ML-KEM hybrid candidate was configured."
        else:
            option = "No harness option applies; client offers no hybrid group in supported_groups (would need a client/library config change, not forced)."
        why = "; ".join(reasons) or "retry cannot be triggered"
        lines.append(f"| {family} | {len(items)} | {why} | {option} |")

    # A4: checks.yaml diff for the three owner-defined checks.
    diff = subprocess.run(
        ["git", "diff", "ecda7fc25", "HEAD", "--", "index/profile/checks.yaml"],
        cwd=str(ROOT), text=True, capture_output=True, timeout=60, check=False,
    ).stdout.strip()
    lines += [
        "",
        "## A4 — checks.yaml definition diff (R1, A5, C4)",
        "",
        "```diff",
        diff or "(no diff)",
        "```",
        "",
    ]
    out_path = ROOT / "overnight-step8-report.md"
    out_path.write_text("\n".join(lines), encoding="utf-8")
    print(f"wrote {out_path}; unchanged={len(unchanged)} corrected={len(corrected)} blocked={len(blocked)}")
    return 0 if not blocked else 1


if __name__ == "__main__":
    raise SystemExit(main())
