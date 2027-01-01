#!/usr/bin/env python3
"""Profile 1.1 overnight measurement queue (Q1-Q6) and morning report.

All new measurements are provisional and go to the profile 1.1 overlay;
index/results/latest.json and the frozen 1.1.7 snapshot are never modified.
The queue appends to overnight-log.md and commits/pushes after every product.
"""

from __future__ import annotations

import argparse
import concurrent.futures
import json
import os
import subprocess
import sys
import time
from collections import Counter, defaultdict
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT / "scripts") not in sys.path:
    sys.path.insert(0, str(ROOT / "scripts"))

import index_lib as lib  # noqa: E402
import profile_1_1_overlay as overlay  # noqa: E402

LOG_PATH = ROOT / "overnight-log.md"
REPORT_PATH = ROOT / "overnight-report.md"
AS_OF = os.environ.get("PQ_PROFILE_AS_OF", "2027-01-01")
PYTHON = sys.executable


def now() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def run(cmd: list[str], *, timeout: int = 120, check: bool = True) -> subprocess.CompletedProcess[str]:
    proc = subprocess.run(cmd, cwd=str(ROOT), text=True, capture_output=True, timeout=timeout)
    if check and proc.returncode != 0:
        raise RuntimeError(f"command failed ({proc.returncode}): {' '.join(cmd)}\n{proc.stdout[-2000:]}\n{proc.stderr[-2000:]}")
    return proc


def ensure_log() -> None:
    if not LOG_PATH.exists():
        LOG_PATH.write_text(
            "# Profile 1.1 overnight run log\n\n"
            f"Started: {now()}. Provisional measurements only; frozen snapshot 1.1.7 and latest.json are not edited.\n\n",
            encoding="utf-8",
        )


def append_log(line: str) -> None:
    ensure_log()
    with LOG_PATH.open("a", encoding="utf-8") as fh:
        fh.write(f"- {now()} {line}\n")


def load_rows() -> list[dict[str, Any]]:
    return [r for r in lib.load_results().get("results", []) if isinstance(r, dict)]


def case_map() -> dict[str, tuple[dict[str, Any], dict[str, Any]]]:
    out: dict[str, tuple[dict[str, Any], dict[str, Any]]] = {}
    for product in lib.load_products():
        for case in product.get("cases") or []:
            if isinstance(case, dict):
                out[lib.case_key(product, case)] = (product, case)
    return out


def products_for(queue: str) -> dict[str, list[str]]:
    rows = load_rows()
    cases = case_map()
    grouped: dict[str, list[str]] = defaultdict(list)
    for row in rows:
        key = str(row.get("key") or "")
        product, case = cases.get(key, (None, None))
        if product is None or case is None:
            continue
        harness = str(case.get("harness") or "")
        if queue in ("q2", "q3", "q4") and harness != "client-tls":
            continue
        if queue == "q5" and harness not in ("server-tls", "server-ssh"):
            continue
        grouped[str(product["id"])].append(key)
    return {pid: keys for pid, keys in sorted(grouped.items())}


def _measurement_path(case_key: str) -> Path:
    return overlay.STAGED_11_DIR / case_key.replace("/", "-") / "measurements.json"


def _v2_path(case_key: str) -> Path:
    return overlay.STAGED_V2_DIR / case_key.replace("/", "-") / "profile-checks.json"


def already_measured(queue: str, key: str, checks: list[str] | None = None) -> bool:
    if queue == "q2":
        data = overlay.read_json(_v2_path(key))
        return bool(data and data.get("profile_checks_version") == "v2" and data.get("pq_only_offer") is not None)
    data = overlay.read_json(_measurement_path(key)) or {}
    if checks is None:
        checks = ["a3"] if queue == "q3" else ["c4", "c6"]
    field_by = {"a3": "a3_p384_chain", "c4": "c4_classical_fallback", "c6": "c6_interim_path"}
    return all(isinstance(data.get(field_by[check]), dict) for check in checks if check in field_by)


def measure_task(queue: str, key: str, timeout: int) -> dict[str, Any]:
    if queue == "q2":
        cmd = [PYTHON, "scripts/measure_profile_checks.py", "--case-key", key]
        checks = None
    elif queue == "q3":
        cmd = [PYTHON, "scripts/measure_profile_1_1.py", "--case-key", key, "--checks", "a3"]
        checks = ["a3"]
    else:
        cmd = [PYTHON, "scripts/measure_profile_1_1.py", "--case-key", key, "--checks", "c4,c6"]
        checks = ["c4", "c6"]
    started = time.time()
    try:
        proc = run(cmd, timeout=timeout, check=False)
        ok = proc.returncode == 0
        detail = (proc.stdout or "")[-1200:] + (proc.stderr or "")[-800:]
        return {"key": key, "ok": ok, "detail": detail.strip(), "seconds": round(time.time() - started, 1)}
    except subprocess.TimeoutExpired:
        return {"key": key, "ok": False, "detail": f"timeout after {timeout}s", "seconds": round(time.time() - started, 1)}
    except Exception as exc:  # noqa: BLE001
        return {"key": key, "ok": False, "detail": str(exc), "seconds": round(time.time() - started, 1)}


def refresh_overlay() -> None:
    run([PYTHON, "scripts/profile_1_1_overlay.py", "--as-of", AS_OF], timeout=180)


def commit_and_push(paths: list[str], message: str) -> str | None:
    existing = [p for p in paths if (ROOT / p).exists()]
    if not existing:
        return None
    run(["git", "add", "--", *existing], timeout=60)
    staged = run(["git", "diff", "--cached", "--name-only"], timeout=30).stdout.strip()
    if not staged:
        return None
    run(["git", "commit", "-m", message], timeout=120)
    proc = run(["git", "push", "origin", "HEAD:main"], timeout=180, check=False)
    if proc.returncode != 0:
        raise RuntimeError(f"git push failed: {proc.stderr[-1500:]}")
    return run(["git", "rev-parse", "--short", "HEAD"], timeout=30).stdout.strip()


def run_client_queue(queue: str, workers: int, timeout: int, limit_products: int | None = None) -> None:
    grouped = products_for(queue)
    if limit_products:
        grouped = dict(list(grouped.items())[:limit_products])
    total = sum(len(v) for v in grouped.values())
    append_log(f"**{queue.upper()}** started: {len(grouped)} products, {total} client-tls rows, workers={workers}.")
    done_rows = 0
    for product_id, keys in grouped.items():
        pending = [k for k in keys if not already_measured(queue, k, ["a3"] if queue == "q3" else ["c4", "c6"])]
        results_by_key = {k: {"key": k, "ok": True, "detail": "already measured", "seconds": 0.0} for k in keys if k not in pending}
        if pending:
            with concurrent.futures.ThreadPoolExecutor(max_workers=workers) as pool:
                futures = {pool.submit(measure_task, queue, key, timeout): key for key in pending}
                for future in concurrent.futures.as_completed(futures):
                    key = futures[future]
                    try:
                        results_by_key[key] = future.result()
                    except Exception as exc:  # noqa: BLE001
                        results_by_key[key] = {"key": key, "ok": False, "detail": str(exc), "seconds": 0.0}
        ok_count = sum(1 for item in results_by_key.values() if item.get("ok"))
        done_rows += len(keys)
        failures = [item for item in results_by_key.values() if not item.get("ok")]
        summary = f"**{queue.upper()}** product `{product_id}`: {ok_count}/{len(keys)} rows measured"
        if failures:
            summary += "; failures: " + "; ".join(f"`{f['key']}` ({str(f['detail']).replace(chr(10), ' ')[:160]})" for f in failures)
        summary += f" ({done_rows}/{total} rows in queue)."
        append_log(summary)
        refresh_overlay()
        paths = [
            "overnight-log.md",
            "index/results/overlays/profile-1.1/index.json",
            f"index/results/overlays/profile-1.1/cases/{product_id}.json",
        ]
        for key in keys:
            slug = key.replace("/", "-")
            if queue == "q2":
                paths.append(f"index/results/evidence/profile-checks-v2/{slug}")
            else:
                paths.append(f"index/results/evidence/profile-1.1/{slug}")
        commit_message = f"overnight({queue}): {product_id} ({ok_count}/{len(keys)} rows)"
        sha = commit_and_push(paths, commit_message)
        print(f"{summary} commit={sha}", flush=True)


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("queue", choices=["q2", "q3", "q4", "q5", "q6", "morning"])
    parser.add_argument("--workers", type=int, default=int(os.environ.get("PQ_OVERNIGHT_WORKERS", "4")))
    parser.add_argument("--timeout", type=int, default=int(os.environ.get("PQ_OVERNIGHT_ROW_TIMEOUT", "300")))
    parser.add_argument("--limit-products", type=int, default=None)
    args = parser.parse_args()
    if args.queue in ("q2", "q3", "q4"):
        run_client_queue(args.queue, args.workers, args.timeout, args.limit_products)
        return 0
    if args.queue == "q5":
        print("Q5 handler not implemented yet", file=sys.stderr)
        return 2
    if args.queue == "q6":
        print("Q6 handler not implemented yet", file=sys.stderr)
        return 2
    if args.queue == "morning":
        print("morning report handler not implemented yet", file=sys.stderr)
        return 2
    return 2


if __name__ == "__main__":
    raise SystemExit(main())
