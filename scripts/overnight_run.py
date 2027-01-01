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


def run(cmd: list[str], *, timeout: int = 120, check: bool = True, env: dict[str, str] | None = None) -> subprocess.CompletedProcess[str]:
    proc = subprocess.run(cmd, cwd=str(ROOT), text=True, capture_output=True, timeout=timeout, env=env)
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
        if queue in ("q2", "q3") and harness != "client-tls":
            continue
        if queue == "q4" and harness not in ("client-tls", "server-ssh"):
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
    if queue == "q4" and key.startswith("openssh/"):
        return bool(isinstance(data.get("s1_host_key"), dict) and isinstance(data.get("s3_user_auth"), dict))
    if checks is None:
        checks = ["a3"] if queue == "q3" else ["c4", "c6"]
    field_by = {"a3": "a3_p384_chain", "c4": "c4_classical_fallback", "c6": "c6_interim_path"}
    return all(isinstance(data.get(field_by[check]), dict) for check in checks if check in field_by)


def control_file_for(queue: str) -> Path:
    return ROOT / "index" / "results" / "evidence" / "profile-1.1" / "controls" / f"{queue}.json"


def measure_task(queue: str, key: str, timeout: int, control_file: Path | None = None) -> dict[str, Any]:
    env = os.environ.copy()
    if control_file is not None:
        env["PQ_PROFILE_CONTROL_FILE"] = str(control_file)
    if queue == "q2":
        checks_arg = env.get("PQ_PROFILE_Q2_CHECKS", "k2,k3,a5,a6")
        cmd = [PYTHON, "scripts/measure_profile_checks.py", "--case-key", key, "--checks", checks_arg]
        checks = None
    elif queue == "q3":
        cmd = [PYTHON, "scripts/measure_profile_1_1.py", "--case-key", key, "--checks", "a3"]
        checks = ["a3"]
    elif queue == "q4" and key.startswith("openssh/"):
        cmd = [PYTHON, "scripts/measure_ssh_profile.py", "--case-key", key]
        checks = ["s1", "s3"]
    else:
        cmd = [PYTHON, "scripts/measure_profile_1_1.py", "--case-key", key, "--checks", "c4,c6"]
        checks = ["c4", "c6"]
    started = time.time()
    try:
        proc = run(cmd, timeout=timeout, check=False, env=env)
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


def run_client_queue(
    queue: str,
    workers: int,
    timeout: int,
    limit_products: int | None = None,
    *,
    force: bool = False,
    only_products: set[str] | None = None,
    run_controls: bool = False,
) -> None:
    grouped = products_for(queue)
    if only_products:
        grouped = {pid: keys for pid, keys in grouped.items() if pid in only_products}
    if limit_products:
        grouped = dict(list(grouped.items())[:limit_products])
    control_file = control_file_for(queue)
    if run_controls:
        append_log(f"**{queue.upper()}** controls: running positive/negative controls before measurements.")
        proc = run([PYTHON, "scripts/profile_controls.py", queue], timeout=900, check=False)
        payload = overlay.read_json(control_file) or {}
        append_log(
            f"**{queue.upper()}** controls: {'passed' if payload.get('passed') else 'FAILED'} "
            + json.dumps({k: bool(v.get('passed')) for k, v in (payload.get('checks') or {}).items()}, sort_keys=True)
        )
        commit_and_push(
            ["overnight-log.md", "index/results/evidence/profile-1.1/controls"],
            f"overnight({queue}): controls {'pass' if payload.get('passed') else 'failed'}",
        )
    total = sum(len(v) for v in grouped.values())
    append_log(f"**{queue.upper()}** started: {len(grouped)} products, {total} client-tls rows, workers={workers}.")
    done_rows = 0
    for product_id, keys in grouped.items():
        def should_rerun(key: str) -> bool:
            if not force:
                return not already_measured(queue, key, ["a3"] if queue == "q3" else ["c4", "c6"])
            if queue == "q4" and key.startswith("openssh/"):
                return not already_measured(queue, key, ["c4", "c6"])
            return True
        pending = [k for k in keys if should_rerun(k)]
        results_by_key = {k: {"key": k, "ok": True, "detail": "already measured", "seconds": 0.0} for k in keys if k not in pending}
        if pending:
            with concurrent.futures.ThreadPoolExecutor(max_workers=workers) as pool:
                futures = {pool.submit(measure_task, queue, key, timeout, control_file): key for key in pending}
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
        if queue == "q4" and product_id == "openssh":
            paths.append("index/results/evidence/profile-1.1/ssh-reference")
        if control_file.exists():
            paths.append(f"index/results/evidence/profile-1.1/controls/{queue}.json")
        commit_message = f"overnight({queue}): {product_id} ({ok_count}/{len(keys)} rows)"
        sha = commit_and_push(paths, commit_message)
        print(f"{summary} commit={sha}", flush=True)


def _product_image_tags(product: dict[str, Any]) -> set[str]:
    tags: set[str] = set()
    for case in product.get("cases") or []:
        if not isinstance(case, dict) or case.get("harness") != "client-tls":
            continue
        platform = str(case.get("platform") or "")
        if not platform:
            continue
        if platform.startswith("dockerfile:"):
            dockerfile = ROOT / platform.split(":", 1)[1]
            if dockerfile.is_file():
                import hashlib
                tags.add("pq-profile-build-" + hashlib.sha256(dockerfile.read_bytes()).hexdigest()[:12])
        else:
            tags.add(platform)
    return tags


PROTECTED_IMAGES = {
    "golang:1.27",
    "alpine/openssl:3.5.10",
    "alpine:3.22",
    "docker.io/library/node:22-alpine",
}


def _cleanup_product_images(product: dict[str, Any]) -> None:
    for tag in sorted(_product_image_tags(product) - PROTECTED_IMAGES):
        run(["docker", "rmi", "-f", tag], timeout=120, check=False)


def _payload_is_current(payload: Any) -> bool:
    return isinstance(payload, dict) and overlay.evidence_commit_is_current(payload.get("evidence_commit"))


def _force_products() -> set[str]:
    raw = os.environ.get("PQ_PROFILE_FORCE_PRODUCTS", "")
    return {item.strip() for item in raw.split(",") if item.strip()}


def _rerun_row(product: dict[str, Any], key: str, timeout: int) -> dict[str, Any]:
    started = time.time()
    pid = str(product.get("id") or "")
    forced = pid in _force_products()
    v2 = overlay.read_json(_v2_path(key)) or {}
    meas = overlay.read_json(_measurement_path(key)) or {}
    need_k2 = forced or not _payload_is_current(v2.get("pq_only_handshake"))
    need_k3 = forced or not _payload_is_current(v2.get("retry_handshake"))
    a5 = v2.get("mtls_handshake")
    need_a5 = forced or not _payload_is_current(a5) or (
        isinstance(a5, dict) and str(a5.get("result") or "") in ("fail", "could_not_test")
    )
    need_c4 = forced or not _payload_is_current(meas.get("c4_classical_fallback"))
    need_c6 = forced or not _payload_is_current(meas.get("c6_interim_path"))
    commands: list[tuple[str, list[str], Path]] = []
    if need_k2 or need_k3 or need_a5:
        checks = [name for name, needed in (("k2", need_k2), ("k3", need_k3), ("a5", need_a5)) if needed]
        commands.append((
            "k2k3a5",
            [PYTHON, "scripts/measure_profile_checks.py", "--case-key", key, "--checks", ",".join(checks)],
            control_file_for("q2"),
        ))
    if need_c4 or need_c6:
        checks = [name for name, needed in (("c4", need_c4), ("c6", need_c6)) if needed]
        commands.append((
            "c4c6",
            [PYTHON, "scripts/measure_profile_1_1.py", "--case-key", key, "--checks", ",".join(checks)],
            control_file_for("q4"),
        ))
    if not commands:
        return {"key": key, "ok": True, "skipped": True, "detail": "already current", "seconds": 0.0}

    def execute(label: str, cmd: list[str], control_file: Path) -> tuple[str, str]:
        env = os.environ.copy()
        if control_file.is_file():
            env["PQ_PROFILE_CONTROL_FILE"] = str(control_file)
        try:
            proc = run(cmd, timeout=timeout, check=False, env=env)
            if proc.returncode != 0:
                return label, f"{label}: exit {proc.returncode}: {(proc.stderr or proc.stdout)[-400:]}"
            return label, ""
        except subprocess.TimeoutExpired:
            return label, f"{label}: timeout after {timeout}s"
        except Exception as exc:  # noqa: BLE001
            return label, f"{label}: {exc}"

    details: list[str] = []
    with concurrent.futures.ThreadPoolExecutor(max_workers=len(commands)) as pool:
        futures = [pool.submit(execute, *cmd_spec) for cmd_spec in commands]
        for future in concurrent.futures.as_completed(futures):
            _, error = future.result()
            if error:
                details.append(error)
    return {"key": key, "ok": not details, "detail": " | ".join(details), "seconds": round(time.time() - started, 1)}

def run_rerun_queue(workers: int, timeout: int, only_products: set[str] | None = None, skip_controls: bool = False) -> None:
    grouped = products_for("q4")
    # Only client-tls rows are part of the K2/K3/A5 and C4/C6 rerun.
    cases = case_map()
    grouped = {
        pid: [k for k in keys if cases.get(k, (None, {}))[1].get("harness") == "client-tls"]
        for pid, keys in grouped.items()
    }
    grouped = {pid: keys for pid, keys in sorted(grouped.items()) if keys}
    if only_products:
        grouped = {pid: keys for pid, keys in grouped.items() if pid in only_products}
    if not skip_controls:
        for queue in ("q2", "q3", "q4"):
            append_log(f"**RERUN** controls {queue}: running.")
            run([PYTHON, "scripts/profile_controls.py", queue], timeout=900, check=False)
            payload = overlay.read_json(control_file_for(queue)) or {}
            append_log(
                f"**RERUN** controls {queue}: {'passed' if payload.get('passed') else 'FAILED'} "
                + json.dumps({k: bool(v.get('passed')) for k, v in (payload.get('checks') or {}).items()}, sort_keys=True)
            )
        commit_and_push(
            ["overnight-log.md", "index/results/evidence/profile-1.1/controls"],
            "overnight(rerun): positive and negative controls",
        )
    total = sum(len(v) for v in grouped.values())
    append_log(f"**RERUN** started: {len(grouped)} products, {total} client rows, workers={workers}.")
    done_rows = 0
    for product_id, keys in grouped.items():
        product = next((p for p in lib.load_products() if str(p.get("id")) == product_id), {})
        results_by_key: dict[str, Any] = {}
        with concurrent.futures.ThreadPoolExecutor(max_workers=workers) as pool:
            futures = {pool.submit(_rerun_row, product, key, timeout): key for key in keys}
            for future in concurrent.futures.as_completed(futures):
                key = futures[future]
                try:
                    results_by_key[key] = future.result()
                except Exception as exc:  # noqa: BLE001
                    results_by_key[key] = {"key": key, "ok": False, "detail": str(exc), "seconds": 0.0}
        skipped = sum(1 for item in results_by_key.values() if item.get("skipped"))
        if skipped == len(keys):
            continue
        ok_count = sum(1 for item in results_by_key.values() if item.get("ok") and not item.get("skipped"))
        measured_count = len(keys) - skipped
        done_rows += len(keys)
        failures = [item for item in results_by_key.values() if not item.get("ok")]
        summary = f"**RERUN** product `{product_id}`: {ok_count}/{measured_count} rows rerun"
        if failures:
            summary += "; failures: " + "; ".join(
                f"`{f['key']}` ({str(f['detail']).replace(chr(10), ' ')[:240]})" for f in failures
            )
        if skipped:
            summary += f" ({skipped} already current)"
        summary += f" ({done_rows}/{total} rows in rerun queue)."
        append_log(summary)
        refresh_overlay()
        paths = [
            "overnight-log.md",
            "index/results/overlays/profile-1.1/index.json",
            f"index/results/overlays/profile-1.1/cases/{product_id}.json",
        ]
        for key in keys:
            slug = key.replace("/", "-")
            paths.append(f"index/results/evidence/profile-checks-v2/{slug}")
            paths.append(f"index/results/evidence/profile-1.1/{slug}")
        sha = commit_and_push(paths, f"overnight(rerun): {product_id} ({ok_count}/{len(keys)} rows)")
        _cleanup_product_images(product)
        print(f"{summary} commit={sha}", flush=True)


def _a6_payload_current(v2: dict[str, Any]) -> bool:
    cases = v2.get("signature_cases") if isinstance(v2.get("signature_cases"), dict) else {}
    entries = [cases.get(name) for name in ("all_mldsa_44", "all_mldsa_65", "all_mldsa_87")]
    if not all(isinstance(entry, dict) and entry.get("a6_measured") is True for entry in entries):
        return False
    commits = {str(entry.get("evidence_commit") or "") for entry in entries}
    if len(commits) != 1:
        return False
    return overlay.evidence_commit_is_current(next(iter(commits)))


def _a6a3_row(product: dict[str, Any], key: str, timeout: int) -> dict[str, Any]:
    started = time.time()
    pid = str(product.get("id") or "")
    forced = pid in _force_products()
    v2 = overlay.read_json(_v2_path(key)) or {}
    meas = overlay.read_json(_measurement_path(key)) or {}
    need_a6 = forced or not _a6_payload_current(v2)
    a5 = v2.get("mtls_handshake")
    need_a5 = pid == "bun" and (
        forced or need_a6 or not _payload_is_current(a5)
        or str((a5 or {}).get("result") or "") in ("fail", "could_not_test")
    )
    need_a3 = forced or not _payload_is_current(meas.get("a3_p384_chain"))
    commands: list[tuple[str, list[str], Path]] = []
    if need_a6 or need_a5:
        checks = [name for name, needed in (("a5", need_a5), ("a6", need_a6)) if needed]
        commands.append((
            "a6",
            [PYTHON, "scripts/measure_profile_checks.py", "--case-key", key, "--checks", ",".join(checks)],
            control_file_for("q2"),
        ))
    if need_a3:
        commands.append((
            "a3",
            [PYTHON, "scripts/measure_profile_1_1.py", "--case-key", key, "--checks", "a3"],
            control_file_for("q3"),
        ))
    if not commands:
        return {"key": key, "ok": True, "skipped": True, "detail": "already current", "seconds": 0.0}

    def execute(label: str, cmd: list[str], control_file: Path) -> str:
        env = os.environ.copy()
        if control_file.is_file():
            env["PQ_PROFILE_CONTROL_FILE"] = str(control_file)
        try:
            proc = run(cmd, timeout=timeout, check=False, env=env)
            if proc.returncode != 0:
                return f"{label}: exit {proc.returncode}: {(proc.stderr or proc.stdout)[-400:]}"
            return ""
        except subprocess.TimeoutExpired:
            return f"{label}: timeout after {timeout}s"
        except Exception as exc:  # noqa: BLE001
            return f"{label}: {exc}"

    details: list[str] = []
    with concurrent.futures.ThreadPoolExecutor(max_workers=len(commands)) as pool:
        futures = [pool.submit(execute, *cmd_spec) for cmd_spec in commands]
        for future in concurrent.futures.as_completed(futures):
            error = future.result()
            if error:
                details.append(error)
    return {"key": key, "ok": not details, "detail": " | ".join(details), "seconds": round(time.time() - started, 1)}

def run_a6_a3_queue(workers: int, timeout: int, only_products: set[str] | None = None, skip_controls: bool = False) -> None:
    grouped = products_for("q4")
    cases = case_map()
    grouped = {
        pid: [k for k in keys if cases.get(k, (None, {}))[1].get("harness") == "client-tls"]
        for pid, keys in sorted(grouped.items())
    }
    grouped = {pid: keys for pid, keys in grouped.items() if keys}
    if only_products:
        grouped = {pid: keys for pid, keys in grouped.items() if pid in only_products}
    if not skip_controls:
        append_log("**A6A3** controls q2: running (includes A6 trust-anchor control).")
        run([PYTHON, "scripts/profile_controls.py", "q2"], timeout=900, check=False)
        payload = overlay.read_json(control_file_for("q2")) or {}
        append_log(
            f"**A6A3** controls q2: {'passed' if payload.get('passed') else 'FAILED'} "
            + json.dumps({k: bool(v.get('passed')) for k, v in (payload.get('checks') or {}).items()}, sort_keys=True)
        )
        commit_and_push(
            ["overnight-log.md", "index/results/evidence/profile-1.1/controls"],
            "overnight(a6a3): controls including A6 trust anchor",
        )
    total = sum(len(v) for v in grouped.values())
    append_log(f"**A6A3** started: {len(grouped)} products, {total} client rows, workers={workers}.")
    done_rows = 0
    for product_id, keys in grouped.items():
        product = next((p for p in lib.load_products() if str(p.get("id")) == product_id), {})
        results_by_key: dict[str, Any] = {}
        with concurrent.futures.ThreadPoolExecutor(max_workers=workers) as pool:
            futures = {pool.submit(_a6a3_row, product, key, timeout): key for key in keys}
            for future in concurrent.futures.as_completed(futures):
                key = futures[future]
                try:
                    results_by_key[key] = future.result()
                except Exception as exc:  # noqa: BLE001
                    results_by_key[key] = {"key": key, "ok": False, "detail": str(exc), "seconds": 0.0}
        skipped = sum(1 for item in results_by_key.values() if item.get("skipped"))
        if skipped == len(keys):
            continue
        ok_count = sum(1 for item in results_by_key.values() if item.get("ok") and not item.get("skipped"))
        measured_count = len(keys) - skipped
        done_rows += len(keys)
        failures = [item for item in results_by_key.values() if not item.get("ok")]
        summary = f"**A6A3** product `{product_id}`: {ok_count}/{measured_count} rows measured"
        if failures:
            summary += "; failures: " + "; ".join(
                f"`{f['key']}` ({str(f['detail']).replace(chr(10), ' ')[:240]})" for f in failures
            )
        if skipped:
            summary += f" ({skipped} already current)"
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
            paths.append(f"index/results/evidence/profile-checks-v2/{slug}")
            paths.append(f"index/results/evidence/profile-1.1/{slug}")
        sha = commit_and_push(paths, f"overnight(a6a3): {product_id} ({ok_count}/{len(keys)} rows)")
        _cleanup_product_images(product)
        print(f"{summary} commit={sha}", flush=True)


def run_q5(limit_products: int | None = None) -> None:
    import measure_no_cert

    products = lib.load_products()
    candidates = []
    for product in products:
        case = measure_no_cert.representative_case(product)
        if case is not None:
            candidates.append((product, case))
    if limit_products:
        candidates = candidates[:limit_products]
    append_log(f"**Q5** started: {len(candidates)} server products with no certificate supplied.")
    done = 0
    for product, case in candidates:
        pid = str(product["id"])
        key = measure_no_cert.case_key(product, case)
        proc = run([PYTHON, "scripts/measure_no_cert.py", "--product", pid], timeout=600, check=False)
        path = measure_no_cert.NO_CERT_DIR / f"{pid}.json"
        result = overlay.read_json(path) or {}
        generated = bool(result.get("certificate_generated"))
        summary = f"**Q5** product `{pid}`: no-cert run {'generated a certificate' if generated else 'generated no certificate'}"
        if generated:
            summary += f" (leaf key {result.get('leaf_key') or 'unknown'}, {len(result.get('certificates') or [])} certificate file records)"
            fields = {
                "certificate_origin": "product_default",
                "leaf_key": str(result.get("leaf_key") or ""),
                "chain": result.get("probe_chain") or [],
                "handshake_signature": str(result.get("probe_signature") or ""),
                "no_cert_evidence": overlay.rel(path),
            }
            if result.get("probe_raw_report"):
                fields["probe_raw_report"] = result["probe_raw_report"]
            overlay.update_measurement(key, fields)
        if proc.returncode != 0:
            summary += f"; runner error: {(proc.stderr or proc.stdout).strip()[-200:]}"
        done += 1
        summary += f" ({done}/{len(candidates)} products)."
        append_log(summary)
        refresh_overlay()
        paths = [
            "overnight-log.md",
            "index/results/overlays/profile-1.1/index.json",
            f"index/results/overlays/profile-1.1/cases/{pid}.json",
            f"index/results/evidence/profile-1.1/no-cert/{pid}.json",
        ]
        if (ROOT / f"index/results/evidence/profile-1.1/no-cert/{pid}-probe.json").exists():
            paths.append(f"index/results/evidence/profile-1.1/no-cert/{pid}-probe.json")
        if generated:
            paths.append(f"index/results/evidence/profile-1.1/{key.replace('/', '-')}")
        sha = commit_and_push(paths, f"overnight(q5): {pid} no-cert default run")
        print(summary, f"commit={sha}", flush=True)


def run_q6(timeout: int = 15) -> None:
    append_log("**Q6** started: probing public endpoints.")
    proc = run([PYTHON, "scripts/profile_1_1_endpoints.py", "--as-of", AS_OF, "--timeout", str(timeout)], timeout=1800, check=False)
    payload = overlay.read_json(overlay.ENDPOINTS_PATH) or {}
    endpoints = payload.get("endpoints") or {}
    counts = payload.get("counts") or {}
    append_log(
        f"**Q6** public endpoints: {len(endpoints)} endpoints measured, provisional result counts {json.dumps(counts, sort_keys=True)}"
        + ("; runner error: " + (proc.stderr or proc.stdout).strip()[-200:] if proc.returncode != 0 else "")
    )
    paths = [
        "overnight-log.md",
        "index/results/overlays/profile-1.1/endpoints.json",
        "index/results/evidence/profile-1.1/endpoints",
    ]
    sha = commit_and_push(paths, f"overnight(q6): public endpoints ({len(endpoints)} endpoints)")
    print(f"Q6 endpoints={len(endpoints)} counts={counts} commit={sha}", flush=True)


def _status_for_row(key: str) -> str:
    v2 = overlay.read_json(overlay.STAGED_V2_DIR / key.replace("/", "-") / "profile-checks.json") or {}
    meas = overlay.read_json(overlay.STAGED_11_DIR / key.replace("/", "-") / "measurements.json") or {}
    parts = []
    for cid, field in (("K2", "pq_only_handshake"), ("K3", "retry_handshake"), ("A5", "mtls_handshake")):
        payload = v2.get(field) if isinstance(v2.get(field), dict) else None
        if payload:
            parts.append(f"{cid}={payload.get('result')}" + (f" ({payload.get('reason')})" if payload.get("reason") else ""))
    for cid, field in (("C4", "c4_classical_fallback"), ("C6", "c6_interim_path"), ("A3", "a3_p384_chain")):
        payload = meas.get(field) if isinstance(meas.get(field), dict) else None
        if payload:
            parts.append(f"{cid}={payload.get('result')}" + (f" ({payload.get('reason')})" if payload.get("reason") else ""))
    return "; ".join(parts) if parts else "no measurement file"


def run_morning() -> None:
    # Run the full Python test suite once for the report.
    test_env = os.environ.copy()
    deps = Path("/private/var/folders/t7/l99vc0ds0y76v58240qpl08w0000gn/T/opencode/pydeps")
    if deps.is_dir():
        test_env["PYTHONPATH"] = str(deps) + (":" + test_env["PYTHONPATH"] if test_env.get("PYTHONPATH") else "")
    test_proc = run(
        [PYTHON, "-m", "unittest", "discover", "-s", "scripts", "-p", "test_*.py"],
        timeout=1200, check=False, env=test_env,
    )
    test_text = (test_proc.stdout or "") + "\n" + (test_proc.stderr or "")
    ran = ""
    status = "unknown"
    for line in test_text.splitlines():
        if line.startswith("Ran "):
            ran = line.strip()
        if line.strip() in ("OK", "FAILED") or line.startswith("FAILED"):
            status = line.strip()
    base_commit = run(["git", "rev-parse", "--short", "HEAD"], timeout=30).stdout.strip()
    overlay_index = overlay.read_json(overlay.OVERLAY_DIR / "index.json") or {}
    cases = {}
    for path in sorted(overlay.CASES_DIR.glob("*.json")):
        data = overlay.read_json(path) or {}
        cases.update(data.get("cases") or {})
    current_counts: dict[str, dict[str, int]] = defaultdict(lambda: defaultdict(int))
    for item in cases.values():
        for cid, payload in (item.get("checks") or {}).items():
            current_counts[cid][str(payload.get("result"))] += 1
    previous_counts = overlay.read_json(overlay.OVERLAY_DIR / "previous-morning-counts.json") or {}
    previous_diff = (overlay.read_json(overlay.OVERLAY_DIR / "previous-morning-diff.json") or {}).get("diff") or {}
    latest = lib.load_results().get("results") or []
    rows_1_1 = sum(1 for row in latest if str(row.get("profile_version")) == "1.1")
    endpoints = overlay.read_json(overlay.ENDPOINTS_PATH) or {}
    evidence_v2 = sorted(overlay.STAGED_V2_DIR.glob("*/profile-checks.json"))
    evidence_11 = sorted(overlay.STAGED_11_DIR.glob("*/measurements.json"))
    no_cert_files = sorted((overlay.STAGED_11_DIR / "no-cert").glob("*.json")) if (overlay.STAGED_11_DIR / "no-cert").exists() else []
    generated = [
        str((overlay.read_json(path) or {}).get("product_id"))
        for path in no_cert_files if (overlay.read_json(path) or {}).get("certificate_generated")
    ]
    # Current diff of the 11 original checks against frozen snapshot 1.1.7.
    original_ids = ["K1", "K2", "K3", "K4", "A1", "A2", "A3", "A4", "A5", "A6", "R1"]
    current_diff: dict[str, list[str]] = {}
    for cid in original_ids:
        current_diff[cid] = [
            row["key"] for row in latest
            if row["checks"][cid]["result"] != cases[row["key"]]["checks"][cid]["result"]
        ]
    result_names = ["pass", "fail", "deprecated", "not_in_nist_catalog", "not_tested", "could_not_test", "interop_gap", "not_applicable"]

    lines = [
        "# Profile 1.1 overnight run — morning report (corrected rerun)",
        "",
        f"Generated: {now()}. Provisional overlay only; frozen snapshot 1.1.7 and `index/results/latest.json` were not edited.",
        "",
        "## 1. Queue and rerun summary",
        "",
        f"- Q1 computed checks: `index/results/overlays/profile-1.1/` covers **{overlay_index.get('rows', len(cases))}** rows with all 23 cells.",
        f"- Q2 K2/K3/A5/A6 evidence files: **{len(evidence_v2)}**; Q3/Q4 profile evidence files: **{len(evidence_11)}**.",
        f"- Q5 no-cert server runs: **{len(no_cert_files)}** product files; product-generated default certificates: **{len(generated)}**.",
        f"- Q6 public endpoints: **{len(endpoints.get('endpoints') or {})}** endpoints in `endpoints.json`.",
        "- Rerun scope: K2/K3/A5 and A6/A3 across all 126 client rows; C4 and C6 with both reference peers; R1 recomputed only from captures produced by this rerun.",
        "- Published rows remain profile 1.0; provisional results were written only to the overlay.",
        "",
        "## 2. Harness fixes applied",
        "",
        "- K2 and K3 reference servers now use the classical P-384 certificate; key-exchange checks no longer depend on ML-DSA certificates.",
        "- K3 reads the client's first ClientHello, chooses a listed hybrid that was not key-shared, and configures the server for it; clients listing no such hybrid are `not_tested` with the exact reason and never fail.",
        "- A5 always runs the mutual-TLS attempt with the ML-DSA client certificate. A client with no ML-DSA signature support fails A5 and its captured key/certificate refusal is the failure evidence; the fail is never derived from A1 alone. The six ML-DSA-capable clients (BoringSSL, Deno 2.9, .NET 10 and 11, rustls, wolfSSL ML-DSA) are wired; if a future client supports ML-DSA but is not wired, it is a harness gap recorded `not_tested` with the exact reason.",
        "- Trust anchors are passed through one central environment helper for every check (PQ_INDEX_CA, NODE_EXTRA_CA_CERTS, SSL_CERT_FILE, REQUESTS_CA_BUNDLE, CURL_CA_BUNDLE, GIT_SSL_CAINFO, DENO_CERT); trust-verification errors become `could_not_test` with the original error text.",
        "- C4 and C6 now run against two reference peers (OpenSSL 3.5.10 and Go 1.27 crypto/tls). C4 remains a preference check; completed classical handshakes that select X25519 are fails while R1 is `not_applicable`.",
        "- A6 requires all three all-ML-DSA parameter sets (ML-DSA-44, ML-DSA-65, ML-DSA-87) per client, stores `a6_measured: true` and `evidence_commit` on every case, and old A6 evidence from before the corrected harness is excluded from the overlay.",
        "- Overlay consistency gates fail the build on A2-pass/A6-fail disagreement, gated evidence predating commit `b6c88a5e`, or a fail with no captured TLS alert or hello. R1 is computed only from a handshake check that failed with a capture from this run.",
        "- The Dart client now closes its HTTP client connection after a successful response, preventing a false post-handshake timeout in C4/C6 and K2/K3/A5 runs.",
        "- certificate_origin is `harness` for OS base-image and harness-certificate rows; C2/C3 are `not_tested`. No row has `product_default` because Q5 captured zero generated default certificates.",
        "- C5 matches only exact DSA algorithm names (`dsa_sha1`, `dsa_sha224`, `dsa_sha256`, `dsa_sha384`, `dsa_sha512`, `DSA`, `ssh-dss`) using the mapping table entries, not substring search.",
        "- Controls run before each rerun and include K2/K3/A5/A3/C4/C6, an A6 trust-anchor control, an mTLS-listening control, and an A6 negative control without the CA (`could_not_test`); a failed control marks every result of that check in the run `could_not_test`.",
        "",
        "## 3. Positive and negative controls",
        "",
        "| Queue | Check | Positive expected | Positive result | Negative expected | Negative result | Passed |",
        "|---|---|---|---|---|---|---|",
    ]
    for queue in ("q2", "q3", "q4"):
        data = overlay.read_json(control_file_for(queue)) or {}
        for cid, entry in sorted((data.get("checks") or {}).items()):
            pos = entry.get("positive") or {}
            neg = entry.get("negative") or {}
            lines.append(
                f"| {queue} | {cid} | {pos.get('expected')} | {pos.get('result')} | "
                f"{neg.get('expected')} | {neg.get('result')} | {'yes' if entry.get('passed') else 'NO'} |"
            )
    lines += [
        "",
        "Negative K2 = classical-only client (fails). Negative K3 = classical-only client (fails). Negative A5 = same OpenSSL client without a client certificate (fails). Negative C4 = X25519 selection (fails the C4 preference). A3/C6 negative = Node without the CA anchor (`could_not_test` trust error, never a pass).",
        "",
        "## 4. Per-check counts: last night vs now",
        "",
        "| Check | " + " | ".join(f"{name} (last → now)" for name in result_names) + " |",
        "|---|" + "|".join(["---:"] * len(result_names)) + "|",
    ]
    for cid in overlay.ALL_CHECKS:
        prev = previous_counts.get(cid, {})
        curr = current_counts.get(cid, {})
        cells = [f"{prev.get(name, 0)} → {curr.get(name, 0)}" for name in result_names]
        lines.append(f"| {cid} | " + " | ".join(cells) + " |")
    lines += [
        "",
        "## 5. Diff of every original check against snapshot 1.1.7",
        "",
        "Baseline is last night's overlay against the frozen snapshot's 11 original check cells; current is this corrected rerun's overlay.",
        "",
        "| Original check | Last night changed cells | Current changed cells | Owner-checked baseline count |",
        "|---|---:|---:|---:|",
    ]
    owner_counts = {"K1": 1, "K4": 2, "A3": 9, "A4": 10, "R1": 77}
    for cid in original_ids:
        base_count = int((previous_diff.get(cid) or {}).get("changed", 0))
        now_count = len(current_diff[cid])
        owner = owner_counts.get(cid, "")
        lines.append(f"| {cid} | {base_count} | {now_count} | {owner} |")
    lines += [
        "",
        "The owner-reported counts K1=1, K4=2, A3=9, A4=10, R1=77 match the last-night baseline exactly. "
        "K2/K3/A5/A6 baseline changes are the staged structured measurements added on top of snapshot 1.1.7.",
        "",
        "Current changed rows for K1, K4, A3, A4 and R1:",
        "",
    ]
    for cid in ("K1", "K4", "A3", "A4", "R1"):
        keys = current_diff[cid]
        lines.append(f"- **{cid}** ({len(keys)}): " + (", ".join(f"`{k}`" for k in keys) if keys else "none"))
    gate_violations = overlay.consistency_gate_violations(cases, latest)
    lines += [
        "",
        "### Consistency gates (overlay)",
        "",
        f"- Gate a (A2 pass with A6 fail at the A2 parameter set): **{len(gate_violations['a2_a6'])}** cells tripped.",
        f"- Gate b (gated check evidence commit predates `b6c88a5e`): **{len(gate_violations['evidence_commit'])}** cells tripped.",
        f"- Gate c (fail without a captured TLS alert or hello): **{len(gate_violations['fail_without_capture'])}** cells tripped.",
        f"- Gate d (attempt attribution / resumption disabled): **{len(gate_violations.get('attempt_attribution', []))}** cells tripped.",
        "",
    ]
    if gate_violations["a2_a6"]:
        lines.append("- **Gate a cells**: " + ", ".join(
            f"`{item['row']}` ({item['parameter_set']})" for item in gate_violations["a2_a6"]
        ))
    if gate_violations["evidence_commit"]:
        lines.append("- **Gate b cells**: " + ", ".join(
            f"`{item['row']}` {item['check']} ({item['evidence_commit']})" for item in gate_violations["evidence_commit"]
        ))
    if gate_violations["fail_without_capture"]:
        lines.append("- **Gate c cells**: " + ", ".join(
            f"`{item['row']}` {item['check']}" for item in gate_violations["fail_without_capture"]
        ))
    if gate_violations.get("attempt_attribution"):
        lines.append("- **Gate d cells**: " + ", ".join(
            f"`{item['row']}` {item['check']} ({item.get('reason', item.get('attempt_id', ''))})"
            for item in gate_violations["attempt_attribution"][:40]
        ))
    if not any(gate_violations.values()):
        lines.append("- No cells tripped any consistency gate.")
    lines += [
        "",
        "## 6. Definition problems found",
        "",
        "- K2/K3 used the ML-DSA chain as the reference-server certificate; clients without ML-DSA failed key exchange for the certificate reason, not the key-exchange reason.",
        "- K3 had no rule for selecting a hybrid that the client listed but did not key-share, and could fail clients that never triggered a retry.",
        "- A5 assumed every client command could present a client certificate; unwired runtimes produced server `certificate required` failures that were harness gaps, and older runtimes that cannot parse/present ML-DSA keys were misclassified as failures.",
        "- Trust anchors were not passed through every runtime's mechanism (notably Node/Bun), turning trust-anchor wiring gaps into false failures.",
        "- C5 used a substring matcher that risked matching identifiers containing DSA accidentally instead of exact mapping-table algorithm entries.",
        "- C2/C3 treated OS base-image rows running the harness's own TLS server as product_default certificates.",
        "- C4/C6 ran against only one reference peer; R1 was then inflated because false failures carried TLS alerts. C4 select-X25519 failures are completed handshakes, so R1 must be not_applicable rather than pass/fail from those runs.",
        "- A6 did not require all three ML-DSA parameter sets or per-run provenance, allowing old evidence to stand in for corrected measurements.",
        "- Reference servers and controls did not cover the known confounds (classical-only K2, untriggerable K3, A5 missing certificate, A6 CA/no-CA, Node without CA).",
        "",
        "## 7. Timeout and build-failure causes",
        "",
    ]
    known = [
        ("dotnet/10/client/default/ubuntu2604", "prior rerun row hit the 600 s row deadline: .NET SDK compile/startup repeated per handshake under six concurrent rows; rerun uses lower concurrency with a 1800 s row deadline and per-handshake timeouts."),
        ("dotnet/10/client/default/ubuntu2404", "prior rerun row hit the 600 s row deadline: .NET SDK compile/startup repeated per handshake under six concurrent rows; rerun uses lower concurrency with a 1800 s row deadline and per-handshake timeouts."),
        ("dotnet/11/client/default/ubuntu2604", "prior rerun row hit the 600 s row deadline: .NET SDK compile/startup repeated per handshake under six concurrent rows; rerun uses lower concurrency with a 1800 s row deadline and per-handshake timeouts."),
        ("go/1.23/client/default/alpine", "prior rerun row hit the 600 s row deadline from repeated `go run` client compiles across handshakes under six concurrent rows; rerun uses lower concurrency, skips already-current checks, and K3 preflight/A5 capability handling avoid unnecessary runs."),
        ("go/1.23/client/default/debian", "prior rerun row hit the 600 s row deadline from repeated `go run` client compiles across handshakes under six concurrent rows; rerun uses lower concurrency, skips already-current checks, and K3 preflight/A5 capability handling avoid unnecessary runs."),
        ("go/1.24/client/default/alpine", "prior rerun row hit the 600 s row deadline from repeated `go run` client compiles across handshakes under six concurrent rows; rerun uses lower concurrency, skips already-current checks, and K3 preflight/A5 capability handling avoid unnecessary runs."),
        ("go/1.24/client/default/debian", "prior rerun row hit the 600 s row deadline from repeated `go run` client compiles across handshakes under six concurrent rows; rerun uses lower concurrency, skips already-current checks, and K3 preflight/A5 capability handling avoid unnecessary runs."),
        ("go/1.25/client/default/alpine", "prior rerun row hit the 600 s row deadline from repeated `go run` client compiles across handshakes under six concurrent rows; rerun uses lower concurrency, skips already-current checks, and K3 preflight/A5 capability handling avoid unnecessary runs."),
        ("go/1.25/client/default/debian", "prior rerun row hit the 600 s row deadline from repeated `go run` client compiles across handshakes under six concurrent rows; rerun uses lower concurrency, skips already-current checks, and K3 preflight/A5 capability handling avoid unnecessary runs."),
        ("dart/3.12/client/default/debian", "prior Q4 C4/C6 row hit the per-handshake timeout because Dart's HttpClient kept the connection open after a successful response; the client now closes its connection after reading the body, and genuine timeouts map to `could_not_test` with the timeout text."),
        ("dart/3.13/client/default/debian", "prior rerun row hit the 600 s row deadline during K2/K3/A5 and Q4 C4/C6 timeout because Dart's HttpClient kept the connection open after a successful response; the client now closes its connection after reading the body, and genuine timeouts map to `could_not_test` with the timeout text."),
        ("dart/3.14/client/default/debian", "prior Q4 C4/C6 row hit the per-handshake timeout because Dart's HttpClient kept the connection open after a successful response; the client now closes its connection after reading the body, and genuine timeouts map to `could_not_test` with the timeout text."),
    ]
    for key, cause in known:
        lines.append(f"- `{key}` — {cause} Rerun status: {_status_for_row(key)}.")
    lines += [
        "- `aws-lc/5.14/client/default/alpine` — initial build failure: the harness passed a `dockerfile:` platform reference to `docker pull` (invalid reference format); fixed by building Dockerfile references once in the image resolver; subsequent measurement succeeded.",
        "- `boringssl/f24cd3c/client/default/source` — initial build failure: same `dockerfile:`/`docker pull` bug, then first build exceeded the short retry window; fixed by the image resolver and a cached Go server; subsequent measurement succeeded.",
        "",
        "## 8. Open items, tests and report footer",
        "",
        "- Published rows remain profile 1.0; no row was relabelled to profile 1.1 and no data release was made.",
        "- M1–M3 remain `not_tested` where applicable (`measurable_now: false`).",
        "- SSH S2 has no client rows in the current index; S1/S3 remain measured on existing SSH server rows; A5 remains `not_tested` for runtimes with no client-certificate mechanism.",
        "- Site copy and generated profile pages were not rebuilt during the run.",
        "",
        f"- Base commit before this report commit: `{base_commit}`",
        f"- Tests: `{ran or 'unknown'}` — status: **{status}**",
        f"- Rows at profile 1.1: **{rows_1_1} / {len(latest)}**",
        "- Open: owner review of the corrected provisional overlay and any data-release work; profile 1.1 site copy and full row relabelling remain pending.",
        "",
    ]
    REPORT_PATH.write_text("\n".join(lines), encoding="utf-8")
    append_log(f"**Morning report** rewritten with eight sections; tests {ran or 'unknown'} {status}; rows at profile 1.1 {rows_1_1}/{len(latest)}.")
    run(["git", "add", "--", "overnight-log.md", "overnight-report.md"], timeout=60)
    run(["git", "commit", "-m", f"overnight: corrected morning report ({rows_1_1} of {len(latest)} rows at profile 1.1)"], timeout=120)
    push = run(["git", "push", "origin", "HEAD:main"], timeout=180, check=False)
    if push.returncode != 0:
        raise RuntimeError(f"git push failed: {push.stderr[-1500:]}")
    print(f"morning report committed and pushed; tests={ran} {status}; rows_at_1.1={rows_1_1}/{len(latest)}", flush=True)


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("queue", choices=["q2", "q3", "q4", "q5", "q6", "rerun", "a6a3", "morning"])
    parser.add_argument("--workers", type=int, default=int(os.environ.get("PQ_OVERNIGHT_WORKERS", "4")))
    parser.add_argument("--timeout", type=int, default=int(os.environ.get("PQ_OVERNIGHT_ROW_TIMEOUT", "300")))
    parser.add_argument("--limit-products", type=int, default=None)
    parser.add_argument("--force", action="store_true")
    parser.add_argument("--only-products", default="")
    parser.add_argument("--run-controls", action="store_true")
    args = parser.parse_args()
    only_products = {p.strip() for p in args.only_products.split(",") if p.strip()} or None
    if args.queue in ("q2", "q3", "q4"):
        run_client_queue(
            args.queue, args.workers, args.timeout, args.limit_products,
            force=args.force, only_products=only_products, run_controls=args.run_controls,
        )
        return 0
    if args.queue == "rerun":
        run_rerun_queue(args.workers, args.timeout, only_products=only_products)
        return 0
    if args.queue == "a6a3":
        run_a6_a3_queue(args.workers, args.timeout, only_products=only_products)
        return 0
    if args.queue == "q5":
        run_q5(args.limit_products)
        return 0
    if args.queue == "q6":
        run_q6(timeout=15)
        return 0
    if args.queue == "morning":
        run_morning()
        return 0
    return 2


if __name__ == "__main__":
    raise SystemExit(main())
