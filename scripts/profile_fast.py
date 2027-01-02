#!/usr/bin/env python3
"""Fast, resumable profile 1.1 client pass (K2/K3/A5/A6/A3/C4/C6).

Uses one global worker pool, one Docker network and persistent reference
servers per worker, once-per-harness controls, prebuilt/prewarmed clients,
cell-level provenance reuse, phase timeouts and batched git commits.
"""
from __future__ import annotations

import argparse
import concurrent.futures
import hashlib
import json
import os
import queue
import re
import shutil
import signal
import subprocess
import sys
import threading
import time
import uuid
from collections import Counter, defaultdict
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT / "scripts") not in sys.path:
    sys.path.insert(0, str(ROOT / "scripts"))

import index_lib as lib  # noqa: E402
import measure_profile_checks as mpc  # noqa: E402
import measure_profile_1_1 as mp11  # noqa: E402
import profile_1_1_overlay as overlay  # noqa: E402
import profile_cells as cells  # noqa: E402

PYTHON = sys.executable
OVERLAY_DIR = overlay.OVERLAY_DIR
V2_DIR = overlay.STAGED_V2_DIR
P11_DIR = overlay.STAGED_11_DIR
PEER_IMAGES = {"openssl": mpc.OPENSSL_IMAGE, "go": mpc.GO_RUNTIME}
CHECKS = ("K1", "K2", "K3", "A5", "A6", "A1", "A2", "A3", "C4", "C6", "C1", "C5")
V2_FIELDS = {
    "K1": "default_handshake",
    "K2": "pq_only_handshake",
    "K3": "retry_handshake",
    "A5": "mtls_handshake",
    "A1": "client_signature_algorithms",
    "A2": "mldsa_chain_handshake",
    "C1": "classical_tier",
    "C5": "mitigate_now",
}
P11_FIELDS = {"A3": "a3_p384_chain", "C4": "c4_classical_fallback", "C6": "c6_interim_path"}
V2_CHECK_IDS = tuple(V2_FIELDS) + ("A6",)


def now() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def read_json(path: Path) -> dict[str, Any]:
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError):
        return {}
    return data if isinstance(data, dict) else {}


def write_json(path: Path, data: Any) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_suffix(path.suffix + ".tmp")
    tmp.write_text(json.dumps(data, indent=2, sort_keys=False) + "\n", encoding="utf-8")
    tmp.replace(path)


def append_jsonl(path: Path, item: dict[str, Any], lock: threading.Lock | None = None) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    line = json.dumps(item, sort_keys=False) + "\n"
    if lock:
        with lock:
            with path.open("a", encoding="utf-8") as fh:
                fh.write(line)
    else:
        with path.open("a", encoding="utf-8") as fh:
            fh.write(line)


def write_interrupted_marker(
    prep: "Prepared",
    reason: str,
    *,
    at_row: int | None = None,
    violations: list[dict[str, Any]] | None = None,
) -> None:
    """Leave a durable trace when a run stops without completing."""
    payload: dict[str, Any] = {
        "run_id": prep.run_id,
        "started_at": getattr(prep, "started_at", now()),
        "stopped_at": now(),
        "reason": reason,
    }
    if at_row is not None:
        payload["at_row"] = at_row
    if violations:
        payload["violations"] = violations
    try:
        write_json(prep.out_dir / "INTERRUPTED.json", payload)
        lines = [
            f"# Interrupted run — {payload['run_id']}",
            "",
            f"- Run id: `{payload['run_id']}`",
            f"- Started at (UTC): {payload['started_at']}",
            f"- Stopped at (UTC): {payload['stopped_at']}",
            f"- Reason: {reason}",
        ]
        if at_row is not None:
            lines.append(f"- Stopped at row: {at_row}")
        lines.append("")
        (prep.out_dir / "INTERRUPTED.md").write_text("\n".join(lines), encoding="utf-8")
    except OSError:
        pass


def git_commit() -> str:
    proc = subprocess.run(
        ["git", "log", "-1", "--format=%h", "--", *cells.HARNESS_PATHS],
        cwd=str(ROOT), text=True, capture_output=True, timeout=30,
    )
    value = proc.stdout.strip()
    if value:
        return value
    proc = subprocess.run(["git", "rev-parse", "--short", "HEAD"], cwd=str(ROOT), text=True, capture_output=True, timeout=30)
    return proc.stdout.strip() or "unknown"


def git_head_commit() -> str:
    proc = subprocess.run(
        ["git", "rev-parse", "--short", "HEAD"],
        cwd=str(ROOT), text=True, capture_output=True, timeout=30, check=False,
    )
    return (proc.stdout or "").strip() or "unknown"


def selected_case_rows(only_rows: set[str] | None = None) -> list[dict[str, Any]]:
    latest = lib.load_results().get("results", [])
    case_map = {}
    for product in lib.load_products():
        for case in product.get("cases") or []:
            if isinstance(case, dict):
                case_map[lib.case_key(product, case)] = (product, case)
    rows = []
    for row in latest:
        key = str(row.get("key") or "")
        product, case = case_map.get(key, (None, None))
        if product is None or case is None:
            continue
        if case.get("harness") != "client-tls" or case.get("role") != "client":
            continue
        if only_rows and key not in only_rows:
            continue
        rows.append(row)
    return rows


def interleave_rows(rows: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """Round-robin rows across product families for representative health gates."""
    groups: dict[str, list[dict[str, Any]]] = {}
    order: list[str] = []
    for row in rows:
        product_id = str(row.get("key") or "").split("/", 1)[0]
        if product_id not in groups:
            groups[product_id] = []
            order.append(product_id)
        groups[product_id].append(row)
    out: list[dict[str, Any]] = []
    while any(groups[product_id] for product_id in order):
        for product_id in order:
            if groups[product_id]:
                out.append(groups[product_id].pop(0))
    return out


def docker_image_digest(ref: str) -> str:
    resolved = mpc.ensure_image(ref)
    proc = subprocess.run(
        ["docker", "image", "inspect", resolved, "--format", "{{.Id}}"],
        text=True, capture_output=True, timeout=60,
    )
    return proc.stdout.strip() or resolved


def verify_docker_networks(count: int = 20) -> int:
    created: list[str] = []
    failure = ""
    for i in range(count):
        name = f"pq-pooltest-{os.getpid()}-{i}-{uuid.uuid4().hex[:6]}"
        proc = subprocess.run(["docker", "network", "create", name], capture_output=True, text=True, timeout=30)
        if proc.returncode != 0:
            failure = (proc.stderr or proc.stdout).strip()
            break
        created.append(name)
    for name in created:
        subprocess.run(["docker", "network", "rm", name], capture_output=True, timeout=30)
    if len(created) < count:
        print(f"Docker address pool test: created {len(created)}/{count} networks. {failure}")
        print("OWNER ACTION: widen Docker default address pools in Docker Desktop -> Settings -> Docker Engine:")
        print('  "default-address-pools": [{"base": "172.20.0.0/14", "size": 24}, {"base": "10.10.0.0/16", "size": 24}]')
        print("Apply & Restart Docker, then rerun. Continuing with the worker count the pools allow.")
    else:
        print(f"Docker address pool test: created {count}/{count} networks successfully.")
    return max(1, len(created))


class Prepared:
    def __init__(self) -> None:
        self.run_harness_commit = git_commit()
        self.baseline_commit = git_head_commit()
        self.started_at = now()
        self.run_id = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ") + "-" + uuid.uuid4().hex[:6]
        self.out_dir = OVERLAY_DIR / "fast-pass" / self.run_id
        if self.out_dir.exists():
            raise SystemExit(f"refusing to write into existing run folder: {self.out_dir}")
        self.out_dir.mkdir(parents=True, exist_ok=False)
        self.evidence_root = self.out_dir / "evidence"
        self.v2_root = self.evidence_root / "profile-checks-v2"
        self.p11_root = self.evidence_root / "profile-1.1"
        self.v2_root.mkdir(parents=True, exist_ok=True)
        self.p11_root.mkdir(parents=True, exist_ok=True)
        self.controls_root = self.out_dir / "controls"
        self.subject_digests: dict[str, str] = {}
        self.image_digests: dict[str, str] = {}
        self.peer_versions: dict[str, str] = {}
        self.client_override: dict[str, str] = {}
        self.compile_seconds: dict[str, float] = {}
        self.start_limits: dict[str, float] = {}
        self.calibration: dict[str, Any] = {}
        self.controls_ref: dict[str, Any] | None = None
        self.timing: dict[str, float] = defaultdict(float)


def prepare_images(prep: Prepared, rows: list[dict[str, Any]], workers: int) -> None:
    case_map = {}
    for product in lib.load_products():
        for case in product.get("cases") or []:
            if isinstance(case, dict):
                case_map[lib.case_key(product, case)] = (product, case)
    unique_refs = sorted({str(case_map[str(r["key"])][1]["platform"]) for r in rows})
    build_sem = threading.Semaphore(2)
    pull_sem = threading.Semaphore(max(2, workers))
    ref_digest: dict[str, str] = {}
    lock = threading.Lock()

    def one(ref: str) -> None:
        started = time.time()
        sem = build_sem if ref.startswith("dockerfile:") else pull_sem
        with sem:
            resolved = mpc.ensure_image(ref)
            digest = docker_image_digest(ref)
        with lock:
            ref_digest[ref] = digest
            ref_digest[resolved] = digest
            prep.timing["build_pull"] += time.time() - started

    def peer(ref: str) -> None:
        started = time.time()
        mpc.ensure_image(ref)
        with lock:
            prep.timing["build_pull"] += time.time() - started

    started_all = time.time()
    with concurrent.futures.ThreadPoolExecutor(max_workers=max(4, workers)) as pool:
        futs = [pool.submit(one, ref) for ref in unique_refs]
        futs += [pool.submit(peer, ref) for ref in PEER_IMAGES.values()]
        for fut in concurrent.futures.as_completed(futs):
            fut.result()
    prep.timing["prepare_images"] = time.time() - started_all
    peer_digests = {name: ref_digest.get(ref) or docker_image_digest(ref) for name, ref in PEER_IMAGES.items()}
    prep.peer_versions = cells.reference_peer_versions(peer_digests)
    prep.image_digests = ref_digest
    for row in rows:
        key = str(row["key"])
        product, case = case_map[key]
        prep.subject_digests[key] = ref_digest.get(str(case["platform"])) or docker_image_digest(str(case["platform"]))
    started = time.time()
    mpc._cached_go_server()
    prep.timing["go_server_build"] = time.time() - started
    started = time.time()
    mpc._cached_attempt_proxy()
    prep.timing["proxy_build"] = time.time() - started


def client_target(case: dict[str, Any]) -> str:
    target = str(case.get("target") or "")
    if target:
        return target
    cmd = str(case.get("client_command") or "")
    match = re.search(r"(https?://\S+)$", cmd.strip())
    return match.group(1) if match else "https://subject:8443/cdn-cgi/trace"


def client_cache_slug(product: dict[str, Any], case: dict[str, Any], digest: str) -> str:
    command_hash = cells.client_command_script_hash(product, case)
    return hashlib.sha256(f"{digest}:{command_hash}".encode()).hexdigest()[:20]


def prebuild_clients(prep: Prepared, rows: list[dict[str, Any]], workers: int) -> None:
    case_map = {}
    for product in lib.load_products():
        for case in product.get("cases") or []:
            if isinstance(case, dict):
                case_map[lib.case_key(product, case)] = (product, case)
    cache_root = mpc.CACHE_DIR / "fast-clients"
    cache_root.mkdir(parents=True, exist_ok=True)
    nuget = cache_root / "NuGet.Config"
    nuget.write_text(
        '<?xml version="1.0" encoding="utf-8"?>\n'
        "<configuration><packageSources><clear /></packageSources></configuration>\n",
        encoding="utf-8",
    )
    needed: dict[str, dict[str, Any]] = {}
    for row in rows:
        key = str(row["key"])
        product, case = case_map[key]
        pid = str(product.get("id") or "")
        if pid not in ("go", "dotnet", "dart", "java"):
            continue
        digest = prep.subject_digests[key]
        platform = str(case["platform"])
        slug = client_cache_slug(product, case, digest)
        needed.setdefault(slug, {
            "product": product, "case": case, "platform": platform,
            "pid": pid, "digest": digest, "slug": slug,
            "dir": cache_root / slug,
        })
    sem = threading.Semaphore(2)
    lock = threading.Lock()

    def build(item: dict[str, Any]) -> None:
        slug = item["slug"]
        out_dir = item["dir"]
        if (out_dir / ".ready").is_file():
            with lock:
                prep.compile_seconds[slug] = 0.0
            return
        if out_dir.exists():
            shutil.rmtree(out_dir, ignore_errors=True)
        out_dir.mkdir(parents=True, exist_ok=True)
        image = mpc.ensure_image(str(item["platform"]))
        clients_dir = ROOT / "index" / "harness" / "clients"
        started = time.time()
        if item["pid"] == "go":
            cmd = (
                "cd /harness/clients/go && "
                "go build -o /out/client main.go"
            )
            args = ["docker", "run", "--rm", "--network", "none",
                    "-v", f"{clients_dir.resolve()}:/harness/clients:ro",
                    "-v", f"{out_dir.resolve()}:/out",
                    "--entrypoint", "sh", image, "-c", cmd]
        elif item["pid"] == "dart":
            cmd = "dart compile exe /harness/clients/dart/request.dart -o /out/client"
            args = ["docker", "run", "--rm", "--network", "none",
                    "-v", f"{clients_dir.resolve()}:/harness/clients:ro",
                    "-v", f"{out_dir.resolve()}:/out",
                    "--entrypoint", "sh", image, "-c", cmd]
        elif item["pid"] == "java":
            cmd = "mkdir -p /out/classes && javac -d /out/classes /harness/clients/java/Request.java"
            args = ["docker", "run", "--rm", "--network", "none",
                    "-v", f"{clients_dir.resolve()}:/harness/clients:ro",
                    "-v", f"{out_dir.resolve()}:/out",
                    "--entrypoint", "sh", image, "-c", cmd]
        else:  # dotnet
            version = str(item["case"].get("version") or "")
            if version.startswith("8") or ":sdk:8" in str(item["platform"]):
                cmd = (
                    "mkdir -p /root/.nuget/NuGet && cp /tmp/NuGet.Config /root/.nuget/NuGet/NuGet.Config && "
                    "cp -r /harness/clients/dotnet8 /tmp/dotnet8 && cd /tmp/dotnet8 && "
                    "dotnet publish -c Release -o /out -p:PublishAot=false -p:SelfContained=false -p:NuGetAudit=false"
                )
            else:
                cmd = (
                    "mkdir -p /root/.nuget/NuGet && cp /tmp/NuGet.Config /root/.nuget/NuGet/NuGet.Config && "
                    "dotnet publish /harness/clients/dotnet/Request.cs -c Release -o /out "
                    "-p:PublishAot=false -p:SelfContained=false -p:NuGetAudit=false"
                )
            args = ["docker", "run", "--rm", "--network", "none",
                    "-v", f"{clients_dir.resolve()}:/harness/clients:ro",
                    "-v", f"{nuget.resolve()}:/tmp/NuGet.Config:ro",
                    "-v", f"{out_dir.resolve()}:/out",
                    "--entrypoint", "sh", image, "-c", cmd]
        with sem:
            proc = subprocess.run(args, cwd=str(ROOT), text=True, capture_output=True, timeout=600)
        if proc.returncode != 0:
            raise RuntimeError(f"client prebuild failed for {item['pid']} {item['platform']}: {(proc.stdout + proc.stderr)[-1200:]}")
        if item["pid"] == "java":
            if not (out_dir / "classes" / "Request.class").exists():
                raise RuntimeError(f"client prebuild produced no class in {out_dir}")
        elif not (out_dir / "Request.dll").exists() and not (out_dir / "client").exists():
            raise RuntimeError(f"client prebuild produced no binary in {out_dir}")
        (out_dir / ".ready").write_text(now() + "\n", encoding="utf-8")
        with lock:
            prep.compile_seconds[slug] = time.time() - started
        mpc.add_timing("client_precompile", time.time() - started)
        print(f"[prepare] prebuilt {item['pid']} {item['platform']} in {time.time()-started:.2f}s", flush=True)

    started_all = time.time()
    with concurrent.futures.ThreadPoolExecutor(max_workers=max(2, min(workers, 4))) as pool:
        futs = [pool.submit(build, item) for item in needed.values()]
        for fut in concurrent.futures.as_completed(futs):
            fut.result()
    prep.timing["prebuild_clients"] = time.time() - started_all
    for row in rows:
        key = str(row["key"])
        product, case = case_map[key]
        pid = str(product.get("id") or "")
        if pid not in ("go", "dotnet", "dart", "java"):
            continue
        digest = prep.subject_digests[key]
        slug = client_cache_slug(product, case, digest)
        target = client_target(case)
        if pid == "go":
            prep.client_override[key] = f"/pq-cache/{slug}/client {target}"
        elif pid == "dart":
            prep.client_override[key] = f"/pq-cache/{slug}/client {target}"
        elif pid == "java":
            prep.client_override[key] = f"java -cp /pq-cache/{slug}/classes Request {target}"
        else:
            prep.client_override[key] = f"dotnet /pq-cache/{slug}/Request.dll {target}"


def calibrate_start_limits(prep: Prepared, rows: list[dict[str, Any]], workers: int, attempts: int = 9) -> None:
    case_map = {}
    for product in lib.load_products():
        for case in product.get("cases") or []:
            if isinstance(case, dict):
                case_map[lib.case_key(product, case)] = (product, case)
    family_image: dict[str, str] = {}
    for row in rows:
        key = str(row["key"])
        product, case = case_map[key]
        pid = str(product.get("id") or "")
        if pid not in family_image:
            family_image[pid] = mpc.ensure_image(str(case["platform"]))
    cache_root = mpc.CACHE_DIR / "calibration"
    cache_root.mkdir(parents=True, exist_ok=True)
    lock = threading.Lock()
    results: dict[str, Any] = {}

    def one(pid: str, image: str, idx: int) -> None:
        d = cache_root / f"{pid}-{idx}-{uuid.uuid4().hex[:8]}"
        d.mkdir(parents=True, exist_ok=True)
        name = f"pq-cal-{os.getpid()}-{uuid.uuid4().hex[:8]}"
        cstarted = time.time()
        container_rc = subprocess.run([
            "docker", "run", "-d", "--rm", "--name", name,
            "-v", f"{d.resolve()}:/harness/run",
            "--entrypoint", "sh", image, "-c", "while true; do sleep 3600; done",
        ], capture_output=True, text=True, timeout=120)
        container_seconds = time.time() - cstarted
        values: list[float] = []
        if container_rc.returncode == 0:
            for _ in range(attempts):
                launched = time.time()
                try:
                    subprocess.run(
                        ["docker", "exec", name, "sh", "-c", "echo start >&2"],
                        stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                        timeout=15, check=False,
                    )
                except subprocess.TimeoutExpired:
                    continue
                values.append(time.time() - launched)
            subprocess.run(["docker", "rm", "-f", name], capture_output=True, timeout=30)
        shutil.rmtree(d, ignore_errors=True)
        with lock:
            results[pid] = {"samples": [round(v, 4) for v in sorted(values)], "container_start_seconds": round(container_seconds, 3)}
            print(f"[calibrate] {pid}: container={container_seconds:.2f}s exec_samples={len(values)}", flush=True)

    started_all = time.time()
    with concurrent.futures.ThreadPoolExecutor(max_workers=max(1, workers)) as pool:
        futs = [pool.submit(one, pid, image, idx) for idx, (pid, image) in enumerate(sorted(family_image.items()))]
        for fut in concurrent.futures.as_completed(futs):
            fut.result()
    prep.timing["calibrate_start"] = time.time() - started_all
    for pid, item in sorted(results.items()):
        ordered = item["samples"]
        if ordered:
            idx = max(0, min(len(ordered) - 1, int((len(ordered) - 1) * 0.95)))
            p95 = ordered[idx]
        else:
            p95 = 0.5
        limit = max(5.0, round(p95 * 2.0, 2))
        prep.start_limits[pid] = limit
        item["p95"] = round(p95, 4)
        item["start_limit"] = limit
        prep.calibration[pid] = item
    write_json(prep.out_dir / "start-limits.json", {
        "generated_at": now(),
        "run_id": prep.run_id,
        "source": "5 persistent-container docker-exec start-marker samples per client family at pass concurrency; go/dotnet/dart/dart precompiled outside attempts",
        "families": prep.calibration,
        "start_limit_floor_seconds": 5.0,
        "connect_limit_seconds": 5.0,
        "tls_handshake_limit_seconds": 15.0,
    })
    print(f"[prepare] calibrated exec start limits for {len(prep.start_limits)} families in {time.time()-started_all:.1f}s", flush=True)

def start_resource_sampler(out_dir: Path) -> tuple[threading.Event, threading.Thread, dict[str, Any]]:
    """Sample active pass-container memory and index/results disk use."""
    stop = threading.Event()
    state: dict[str, Any] = {
        "started_at": now(), "samples": 0,
        "peak_memory_mib": 0.0, "peak_disk_kib": 0,
        "container_memory_current_mib": 0.0, "disk_current_kib": 0,
    }
    lock = threading.Lock()
    path = out_dir / "resource-summary.json"
    unit_to_mib = {"B": 1 / (1024 * 1024), "KB": 0.001 / 1.024, "KIB": 1 / 1024,
                   "MB": 1 / 1.048576, "MIB": 1.0, "GB": 1000 / 1.048576,
                   "GIB": 1024.0, "TB": 1000000 / 1.048576, "TIB": 1048576.0}

    def parse_mib(text: str) -> float:
        m = re.match(r"^([0-9.]+)\s*([A-Za-z]+)$", text.strip())
        if not m:
            return 0.0
        return float(m.group(1)) * unit_to_mib.get(m.group(2).upper(), 0.0)

    def sample_once() -> None:
        memory = 0.0
        try:
            proc = subprocess.run(
                ["docker", "stats", "--no-stream", "--format", "{{.Name}}\t{{.MemUsage}}"],
                text=True, capture_output=True, timeout=20, check=False,
            )
            for line in (proc.stdout or "").splitlines():
                parts = line.split("\t", 1)
                if len(parts) != 2:
                    continue
                name, usage = parts[0], parts[1]
                if not (name.startswith("pq-worker") or name.startswith("pq-cal-")):
                    continue
                memory += parse_mib(usage.split("/", 1)[0])
        except Exception:
            pass
        disk = 0
        try:
            proc = subprocess.run(
                ["du", "-sk", str(ROOT / "index/results")],
                text=True, capture_output=True, timeout=20, check=False,
            )
            disk = int((proc.stdout or "0").split()[0])
        except Exception:
            pass
        with lock:
            state["samples"] = int(state.get("samples") or 0) + 1
            state["container_memory_current_mib"] = round(memory, 1)
            state["disk_current_kib"] = disk
            state["peak_memory_mib"] = round(max(float(state.get("peak_memory_mib") or 0.0), memory), 1)
            state["peak_disk_kib"] = max(int(state.get("peak_disk_kib") or 0), disk)
            state["updated_at"] = now()
            write_json(path, state)

    def loop() -> None:
        while not stop.wait(5.0):
            sample_once()

    sample_once()
    thread = threading.Thread(target=loop, name="resource-sampler", daemon=True)
    thread.start()
    return stop, thread, state


def controls_key(prep: Prepared) -> str:
    payload = {
        "harness_commit": prep.run_harness_commit,
        "peer_versions": prep.peer_versions,
        "check_definition_hashes": {cid: cells.check_definition_hash(cid) for cid in CHECKS},
        "judging_date": cells.judging_date(),
        "catalog_version": cells.catalog_version(),
    }
    return hashlib.sha256(json.dumps(payload, sort_keys=True, separators=(",", ":")).encode()).hexdigest()


def _prior_controls(key: str, prep: Prepared) -> tuple[dict[str, Any], Path, Path] | None:
    base = OVERLAY_DIR / "fast-pass"
    if not base.is_dir():
        return None
    for run_dir in sorted((p for p in base.iterdir() if p.is_dir()), reverse=True):
        if run_dir.resolve() == prep.out_dir.resolve():
            continue
        prov_path = run_dir / "controls-provenance.json"
        prov = read_json(prov_path)
        if prov.get("key") != key or prov.get("passed") is not True:
            continue
        if not isinstance(prov.get("b7_controls"), dict) or prov["b7_controls"].get("passed") is not True:
            continue
        controls_root = run_dir / "controls"
        qfiles = [controls_root / f"{q}.json" for q in ("q2", "q3", "q4")]
        if all(p.is_file() and read_json(p).get("passed") is True for p in qfiles):
            return prov, controls_root, prov_path
    return None


def run_controls_once(prep: Prepared, force: bool = False) -> None:
    key = controls_key(prep)
    prior = None if force else _prior_controls(key, prep)
    if prior:
        existing, controls_root, prov_path = prior
        prep.controls_root = controls_root
        os.environ["PQ_PROFILE_CONTROLS_ROOT"] = str(controls_root)
        b7 = existing["b7_controls"]
        mpc.set_controls_cache(b7)
        prep.timing["controls"] = 0.0
        prep.timing["controls_b7"] = 0.0
        prep.controls_ref = {
            "path": overlay.rel(prov_path),
            "key": key,
            "sha256": mpc.sha256_file(prov_path),
        }
        print(f"[controls] reusing controls for key {key[:12]} from {prov_path.parent.name} ({existing.get('run_at')})", flush=True)
        return
    controls_root = prep.controls_root
    if controls_root.exists():
        raise SystemExit(f"refusing to overwrite existing controls root: {controls_root}")
    controls_root.mkdir(parents=True, exist_ok=False)
    os.environ["PQ_PROFILE_CONTROLS_ROOT"] = str(controls_root)
    started = time.time()
    results: dict[str, Any] = {}
    child_env = os.environ.copy()
    child_env["PQ_PROFILE_CONTROLS_ROOT"] = str(controls_root)
    for q in ("q2", "q3", "q4"):
        proc = subprocess.run(
            [PYTHON, "scripts/profile_controls.py", q], cwd=str(ROOT),
            text=True, capture_output=True, timeout=1200, env=child_env,
        )
        data = read_json(controls_root / f"{q}.json")
        results[q] = {"returncode": proc.returncode, "passed": bool(data.get("passed"))}
        print(f"[controls] {q}: {'passed' if data.get('passed') else 'FAILED'} ({proc.returncode})", flush=True)
    prep.timing["controls"] = time.time() - started
    passed = all(item["passed"] and item["returncode"] == 0 for item in results.values())
    # B7 controls cache used by legacy measurement functions: run once and store here.
    started = time.time()
    b7 = mpc.v2.run_controls(None)
    prep.timing["controls_b7"] = time.time() - started
    mpc.set_controls_cache(b7)
    if not b7.get("passed"):
        print("[controls] B7 controls FAILED", flush=True)
    prov_path = prep.out_dir / "controls-provenance.json"
    qfiles = [controls_root / f"{q}.json" for q in ("q2", "q3", "q4")]
    payload = {
        "key": key,
        "harness_commit": prep.run_harness_commit,
        "peer_versions": prep.peer_versions,
        "check_definition_hashes": {cid: cells.check_definition_hash(cid) for cid in CHECKS},
        "judging_date": cells.judging_date(),
        "catalog_version": cells.catalog_version(),
        "run_at": now(),
        "passed": passed,
        "queues": results,
        "b7_controls": b7,
        "files": {q: {"path": overlay.rel(p), "sha256": mpc.sha256_file(p)} for q, p in zip(("q2", "q3", "q4"), qfiles) if p.is_file()},
    }
    write_json(prov_path, payload)
    prep.controls_ref = {
        "path": overlay.rel(prov_path),
        "key": key,
        "sha256": mpc.sha256_file(prov_path),
    }

def row_provenance(prep: Prepared, product: dict[str, Any], case: dict[str, Any], key: str) -> dict[str, dict[str, Any]]:
    digest = prep.subject_digests[key]
    return {
        cid: cells.cell_provenance(
            product=product, case=case, check_id=cid,
            subject_image_digest=digest, peer_versions=prep.peer_versions,
        )
        for cid in CHECKS
    }


def _v2_reusable(existing: dict[str, Any], provs: dict[str, dict[str, Any]]) -> dict[str, bool]:
    out = {}
    for cid, field in V2_FIELDS.items():
        out[cid] = cells.is_reusable(existing.get(field), provs[cid])
    cases = existing.get("signature_cases") if isinstance(existing.get("signature_cases"), dict) else {}
    entries = [cases.get(name) for name in ("all_mldsa_44", "all_mldsa_65", "all_mldsa_87")]
    out["A6"] = all(
        isinstance(entry, dict)
        and entry.get("a6_measured") is True
        and cells.is_reusable(entry, provs["A6"])
        for entry in entries
    )
    return out


def _p11_reusable(existing: dict[str, Any], provs: dict[str, dict[str, Any]]) -> dict[str, bool]:
    return {cid: cells.is_reusable(existing.get(field), provs[cid]) for cid, field in P11_FIELDS.items()}


def _payloads_for_row(existing_v2: dict[str, Any], existing_p11: dict[str, Any]):
    for cid, field in V2_FIELDS.items():
        payload = existing_v2.get(field)
        if isinstance(payload, dict):
            yield cid, payload
    cases = existing_v2.get("signature_cases") if isinstance(existing_v2.get("signature_cases"), dict) else {}
    for name in ("all_mldsa_44", "all_mldsa_65", "all_mldsa_87"):
        payload = cases.get(name)
        if isinstance(payload, dict):
            yield "A6", payload
    for cid, field in P11_FIELDS.items():
        payload = existing_p11.get(field)
        if isinstance(payload, dict):
            yield cid, payload


def collect_start_stats(prep: Prepared, rows: list[dict[str, Any]], case_map: dict[str, Any]) -> tuple[dict[str, Any], dict[str, set[str]]]:
    merged_measurements = overlay.load_measurements()
    family_samples: dict[str, list[float]] = defaultdict(list)
    family_timeouts: dict[str, int] = defaultdict(int)
    family_attempts: dict[str, int] = defaultdict(int)
    affected: dict[str, set[str]] = defaultdict(set)
    for row in rows:
        key = str(row["key"])
        product, case = case_map[key]
        pid = str(product.get("id") or "")
        data = merged_measurements.get(key) or {}
        for cid, payload in _payloads_for_row(data, data):
            runs_obj = {}
            if isinstance(payload.get("runs"), dict):
                runs_obj.update(payload["runs"])
            if isinstance(payload.get("preflight_runs"), dict):
                for peer, items in payload["preflight_runs"].items():
                    if isinstance(items, list):
                        runs_obj.setdefault(peer, [])
                        if isinstance(runs_obj[peer], list):
                            runs_obj[peer] = list(runs_obj[peer]) + items
            for peer, items in runs_obj.items():
                if not isinstance(items, list):
                    continue
                for run_item in items:
                    if not isinstance(run_item, dict):
                        continue
                    family_attempts[pid] += 1
                    phase = run_item.get("phase_timing") if isinstance(run_item.get("phase_timing"), dict) else {}
                    cs = phase.get("client_start_seconds")
                    if isinstance(cs, (int, float)):
                        family_samples[pid].append(float(cs))
                    if phase.get("failure_phase") == "client_start":
                        family_timeouts[pid] += 1
                        affected[key].add(cid)
    families: dict[str, Any] = {}
    for pid in sorted(set(prep.start_limits) | set(family_attempts)):
        samples = sorted(family_samples.get(pid, []))
        def pct(p: float) -> float:
            if not samples:
                return 0.0
            idx = max(0, min(len(samples) - 1, int(round((len(samples) - 1) * p))))
            return round(samples[idx], 4)
        cal = prep.calibration.get(pid, {})
        families[pid] = {
            "calibrated_start_limit_seconds": prep.start_limits.get(pid),
            "calibration_p95_seconds": cal.get("p95"),
            "calibration_samples": cal.get("samples"),
            "attempts": family_attempts.get(pid, 0),
            "measured_p50_seconds": pct(0.50),
            "measured_p95_seconds": pct(0.95),
            "start_phase_timeouts": family_timeouts.get(pid, 0),
        }
    report = {
        "generated_at": now(),
        "families": families,
        "start_timeouts_total": sum(family_timeouts.values()),
        "affected_cells": {key: sorted(checks) for key, checks in sorted(affected.items())},
    }
    return report, {key: set(checks) for key, checks in affected.items()}


PARAM_FIELD = {"ML-DSA-44": "all_mldsa_44", "ML-DSA-65": "all_mldsa_65", "ML-DSA-87": "all_mldsa_87"}


def load_accepted_overlay_cases() -> dict[str, dict[str, Any]]:
    cases: dict[str, dict[str, Any]] = {}
    for path in sorted(overlay.CASES_DIR.glob("*.json")):
        data = read_json(path)
        cases.update(data.get("cases") or {})
    return cases


def _current_run_evidence_roots(prep: Prepared) -> list[Path]:
    roots = [prep.evidence_root]
    for path in sorted(prep.out_dir.iterdir()):
        if path.is_dir() and path.name.startswith("retry-") and path.name.endswith("-evidence"):
            roots.append(path)
    return roots


def current_row_values(prep: Prepared, key: str) -> tuple[dict[str, str], dict[str, str], bool]:
    """Return accepted/current gated results, A6 parameter results, and presence."""
    slug = key.replace("/", "-")
    v2: dict[str, Any] = {}
    p11: dict[str, Any] = {}
    for root in overlay.fast_pass_evidence_roots():
        rv = read_json(root / "profile-checks-v2" / slug / "profile-checks.json")
        if rv:
            v2.update(rv)
        rp = read_json(root / "profile-1.1" / slug / "measurements.json")
        if rp:
            p11.update(rp)
    present = bool(v2 or p11)
    values: dict[str, str] = {}
    for cid, field in (
        ("K1", "default_handshake"),
        ("K2", "pq_only_handshake"),
        ("K3", "retry_handshake"),
        ("A5", "mtls_handshake"),
        ("A1", "client_signature_algorithms"),
        ("A2", "mldsa_chain_handshake"),
        ("C1", "classical_tier"),
        ("C5", "mitigate_now"),
    ):
        payload = v2.get(field) if isinstance(v2.get(field), dict) else {}
        values[cid] = str(payload.get("result") or "could_not_test") if v2 else "could_not_test"
    cases = v2.get("signature_cases") if isinstance(v2.get("signature_cases"), dict) else {}
    param_results: dict[str, str] = {}
    statuses = []
    for name in ("all_mldsa_44", "all_mldsa_65", "all_mldsa_87"):
        entry = cases.get(name) if isinstance(cases.get(name), dict) else {}
        status = str(entry.get("result") or "")
        param_results[name] = status
        statuses.append(status)
    if not cases or len([s for s in statuses if s]) != 3:
        values["A6"] = "could_not_test"
    elif "unstable" in statuses:
        values["A6"] = "could_not_test"
    elif any(s == "fail" for s in statuses):
        values["A6"] = "fail"
    elif all(s == "pass" for s in statuses):
        values["A6"] = "pass"
    else:
        values["A6"] = "could_not_test"
    for cid, field in (("A3", "a3_p384_chain"), ("C4", "c4_classical_fallback"), ("C6", "c6_interim_path")):
        payload = p11.get(field) if isinstance(p11.get(field), dict) else {}
        values[cid] = str(payload.get("result") or "could_not_test") if p11 else "could_not_test"
    return values, param_results, present


def _health_explanation_applies(
    explanation: Any,
    *,
    base_results: list[str],
    cur_results: list[str],
    run_id: str,
    baseline_id: str,
) -> bool:
    if isinstance(explanation, str):
        # Legacy unscoped explanations (for example C4) keep their existing meaning.
        return True
    if not isinstance(explanation, dict):
        return False
    if not run_id or str(explanation.get("run_id") or "") != run_id:
        return False
    if not baseline_id or str(explanation.get("baseline") or "") != baseline_id:
        return False
    from_result = str(explanation.get("from") or "pass")
    to_result = str(explanation.get("to") or "")
    expected = explanation.get("expected_count")
    if not to_result or not isinstance(expected, int) or expected < 0:
        return False
    changed = [
        (base, cur) for base, cur in zip(base_results, cur_results)
        if base == from_result and cur != from_result
    ]
    if len(changed) > expected:
        return False
    if any(cur != to_result for _, cur in changed):
        return False
    base_from = sum(1 for value in base_results if value == from_result)
    cur_from = sum(1 for value in cur_results if value == from_result)
    return base_from - cur_from == len(changed)


def evaluate_health_gate(
    prep: Prepared,
    row_keys: list[str],
    accepted_cases: dict[str, dict[str, Any]],
    latest_rows: dict[str, dict[str, Any]],
    explanations: dict[str, Any] | None = None,
    *,
    run_id: str | None = None,
    baseline_id: str | None = None,
) -> dict[str, Any]:
    explanations = explanations or {}
    if run_id is None:
        run_id = str(getattr(prep, "run_id", "") or "")
    if baseline_id is None:
        baseline_id = str(getattr(prep, "baseline_commit", "") or "")
    violations: list[dict[str, Any]] = []
    if not row_keys:
        return {"rows": 0, "checks": {}, "violations": [], "passed": True}
    all_checks = sorted(next(iter(accepted_cases.values()))["checks"].keys()) if accepted_cases else list(CHECKS)
    current_gated: dict[str, dict[str, str]] = {}
    current_params: dict[str, dict[str, str]] = {}
    present_map: dict[str, bool] = {}
    for key in row_keys:
        vals, params, present = current_row_values(prep, key)
        current_gated[key] = vals
        current_params[key] = params
        present_map[key] = present
    metrics: dict[str, Any] = {}
    n = len(row_keys)
    for cid in all_checks:
        base_results = []
        cur_results = []
        for key in row_keys:
            accepted_checks = (accepted_cases.get(key) or {}).get("checks") or {}
            base = str((accepted_checks.get(cid) or {}).get("result") or "")
            base_results.append(base)
            if cid in CHECKS:
                cur_results.append(current_gated[key].get(cid, "could_not_test"))
            else:
                cur_results.append(base)
        could_count = sum(1 for value in cur_results if value == "could_not_test")
        base_pass = sum(1 for value in base_results if value == "pass")
        cur_pass = sum(1 for value in cur_results if value == "pass")
        drop_pct = round(100.0 * (base_pass - cur_pass) / base_pass, 2) if base_pass else 0.0
        metrics[cid] = {
            "could_not_test": could_count,
            "could_not_test_pct": round(100.0 * could_count / n, 2),
            "baseline_pass": base_pass,
            "current_pass": cur_pass,
            "pass_drop_pct": drop_pct,
        }
        if could_count > 0.10 * n:
            violations.append({
                "gate": "could_not_test",
                "check": cid,
                "count": could_count,
                "rows": n,
                "threshold_pct": 10.0,
                "detail": f"{could_count}/{n} rows ({100.0 * could_count / n:.1f}%) are could_not_test",
            })
        explanation = explanations.get(cid)
        explained = (
            cid in explanations
            and _health_explanation_applies(
                explanation,
                base_results=base_results,
                cur_results=cur_results,
                run_id=run_id,
                baseline_id=baseline_id,
            )
        )
        if base_pass > 0 and drop_pct > 15.0 and not explained:
            violations.append({
                "gate": "pass_drop",
                "check": cid,
                "baseline_pass": base_pass,
                "current_pass": cur_pass,
                "drop_pct": drop_pct,
                "detail": f"pass count dropped {drop_pct:.1f}% ({base_pass} -> {cur_pass}) without an accepted explanation",
            })
    for key in row_keys:
        accepted_checks = (accepted_cases.get(key) or {}).get("checks") or {}
        a2 = str((accepted_checks.get("A2") or {}).get("result") or "")
        if a2 != "pass":
            continue
        row = latest_rows.get(key) or {}
        chain = row.get("signature_mldsa_chain") if isinstance(row.get("signature_mldsa_chain"), dict) else {}
        used = str(chain.get("certificate_key") or row.get("certificate_key") or "ML-DSA-65")
        field = PARAM_FIELD.get(used, "all_mldsa_65")
        if current_params.get(key, {}).get(field) == "fail":
            violations.append({
                "gate": "a2_a6_parameter",
                "row": key,
                "check": "A6",
                "parameter_set": used,
                "field": field,
                "detail": f"A2 pass and A6 fail at {used} ({field})",
            })
    return {
        "rows": n,
        "checks": metrics,
        "violations": violations,
        "passed": not violations,
        "missing_evidence_rows": sum(1 for key in row_keys if not present_map.get(key)),
    }


def latest_existing_evidence(slug: str) -> tuple[dict[str, Any], dict[str, Any]]:
    v2: dict[str, Any] = {}
    p11: dict[str, Any] = {}
    for root in overlay.fast_pass_evidence_roots():
        rv = read_json(root / "profile-checks-v2" / slug / "profile-checks.json")
        if rv:
            v2 = rv
        rp = read_json(root / "profile-1.1" / slug / "measurements.json")
        if rp:
            p11 = rp
    return v2, p11


def process_row(
    prep: Prepared,
    worker_id: int,
    lab: mpc.DockerLab,
    row: dict[str, Any],
    product: dict[str, Any],
    case: dict[str, Any],
    *,
    force: bool,
    results_queue: "queue.Queue[dict[str, Any]]",
    error_lock: threading.Lock,
    force_checks: set[str] | None = None,
    start_limit_override: float | None = None,
    v2_root: Path | None = None,
    p11_root: Path | None = None,
    reuse_existing_unforced: bool = False,
) -> None:
    key = str(row["key"])
    slug = key.replace("/", "-")
    started = time.time()
    mpc.reset_timing()
    lab.current_cell = key
    mpc.CLIENT_PHASE.set_limits({
        "start": float(start_limit_override if start_limit_override is not None else prep.start_limits.get(str(product.get("id")), 10.0)),
        "connect": 5.0,
        "handshake": 15.0,
    })
    mpc.CLIENT_COMMAND_OVERRIDES.set({key: prep.client_override[key]} if key in prep.client_override else {})
    mpc.CLIENT_EXTRA_MOUNTS.set([(mpc.CACHE_DIR / "fast-clients", "/pq-cache")])
    v2_root = Path(v2_root) if v2_root is not None else prep.v2_root
    p11_root = Path(p11_root) if p11_root is not None else prep.p11_root
    v2_dir = v2_root / slug
    p11_dir = p11_root / slug
    existing_v2, existing_p11 = latest_existing_evidence(slug)
    provs = row_provenance(prep, product, case, key)
    forced = set(force_checks or set())
    if reuse_existing_unforced:
        v2_ok = {
            cid: (cid not in forced and isinstance(existing_v2.get(field), dict))
            for cid, field in V2_FIELDS.items()
        }
        cases_existing = existing_v2.get("signature_cases") if isinstance(existing_v2.get("signature_cases"), dict) else {}
        v2_ok["A6"] = (
            "A6" not in forced
            and all(
                isinstance(cases_existing.get(name), dict) and cases_existing[name].get("a6_measured") is True
                for name in ("all_mldsa_44", "all_mldsa_65", "all_mldsa_87")
            )
        )
        p11_ok = {
            cid: (cid not in forced and isinstance(existing_p11.get(field), dict))
            for cid, field in P11_FIELDS.items()
        }
    else:
        v2_ok = _v2_reusable(existing_v2, provs) if not force else {cid: False for cid in V2_CHECK_IDS}
        p11_ok = _p11_reusable(existing_p11, provs) if not force else {cid: False for cid in ("A3", "C4", "C6")}
        if force_checks:
            for cid in force_checks:
                if cid in v2_ok:
                    v2_ok[cid] = False
                if cid in p11_ok:
                    p11_ok[cid] = False
    missing_v2 = [cid for cid in V2_CHECK_IDS if not v2_ok[cid]]
    missing_p11 = [cid for cid in ("A3", "C4", "C6") if not p11_ok[cid]]
    reused = [cid for cid in CHECKS if cid not in missing_v2 and cid not in missing_p11]
    outcome: dict[str, Any] = {
        "key": key, "worker": worker_id, "started_at": now(),
        "reused": reused, "ran": missing_v2 + missing_p11,
        "timing": {}, "wall_seconds": 0.0, "ok": True,
        "retry_checks": sorted(force_checks) if force_checks else [],
        "start_limit_used": float(start_limit_override if start_limit_override is not None else prep.start_limits.get(str(product.get("id")), 10.0)),
    }
    try:
        if missing_v2:
            if (v2_dir / "profile-checks.json").exists():
                raise RuntimeError(f"refusing to overwrite existing evidence: {v2_dir / 'profile-checks.json'}")
            selected = [cid.lower() for cid in missing_v2]
            stored = mpc.measure_row(product, case, row, v2_dir, checks=selected, lab=lab)
            # Preserve reused cells from the previous evidence root in this run's file.
            for cid, field in V2_FIELDS.items():
                if cid not in missing_v2 and not isinstance(stored.get(field), dict):
                    if isinstance(existing_v2.get(field), dict):
                        stored[field] = existing_v2[field]
            if "A6" not in missing_v2 and isinstance(existing_v2.get("signature_cases"), dict):
                stored["signature_cases"] = existing_v2["signature_cases"]
            if existing_v2.get("pq_only_offer") is not None and stored.get("pq_only_offer") is None:
                stored["pq_only_offer"] = existing_v2["pq_only_offer"]
            cells.attach_v2_provenance(
                stored, product=product, case=case,
                subject_image_digest=prep.subject_digests[key],
                peer_versions=prep.peer_versions, controls_ref=prep.controls_ref,
                only_checks=set(missing_v2) if reuse_existing_unforced else None,
            )
            write_json(v2_dir / "profile-checks.json", stored)
        if missing_p11:
            if (p11_dir / "measurements.json").exists():
                raise RuntimeError(f"refusing to overwrite existing evidence: {p11_dir / 'measurements.json'}")
            selected = [cid.lower() for cid in missing_p11]
            mp11.measure_case(key, selected, out_root=p11_root, lab=lab)
            p11_file = p11_root / slug / "measurements.json"
            current_p11 = read_json(p11_file)
            for cid, field in P11_FIELDS.items():
                if cid not in missing_p11 and field not in current_p11 and isinstance(existing_p11.get(field), dict):
                    current_p11[field] = existing_p11[field]
            if current_p11.get("test_chain") is None and existing_p11.get("test_chain") is not None:
                current_p11["test_chain"] = existing_p11["test_chain"]
            write_json(p11_file, current_p11)
            cells.attach_p11_provenance(
                key, product=product, case=case,
                subject_image_digest=prep.subject_digests[key],
                peer_versions=prep.peer_versions, controls_ref=prep.controls_ref,
                evidence_root=p11_root,
                only_checks=set(missing_p11) if reuse_existing_unforced else None,
            )
    except Exception as exc:  # noqa: BLE001
        outcome["ok"] = False
        outcome["error"] = str(exc)
        outcome["trace_tail"] = ""
        with error_lock:
            append_jsonl(prep.out_dir / "errors.jsonl", {
                "key": key, "worker": worker_id, "time": now(), "error": str(exc),
            })
        print(f"[worker {worker_id}] ERROR {key}: {exc}", flush=True)
    outcome["wall_seconds"] = round(time.time() - started, 2)
    outcome["timing"] = mpc.timing_snapshot()
    write_json(prep.out_dir / "timings" / f"{slug}.json", outcome)
    results_queue.put(outcome)


def worker_loop(
    prep: Prepared,
    worker_id: int,
    task_queue: "queue.Queue[tuple[Any, ...]]",
    results_queue: "queue.Queue[dict[str, Any]]",
    error_lock: threading.Lock,
    force: bool,
    stop_event: threading.Event | None = None,
    reuse_existing_unforced: bool = False,
) -> None:
    lab_out = prep.out_dir / "labs" / f"worker-{worker_id}"
    lab_out.mkdir(parents=True, exist_ok=True)
    registry_path = prep.out_dir / "servers" / f"worker-{worker_id}.json"
    lab = mpc.DockerLab(lab_out, worker_id=worker_id, registry_path=registry_path)
    mpc.CLIENT_PERSISTENT.set(True)
    try:
        while True:
            if stop_event is not None and stop_event.is_set():
                break
            try:
                task = task_queue.get_nowait()
            except queue.Empty:
                break
            row, product, case = task[0], task[1], task[2]
            force_checks = task[3] if len(task) > 3 else None
            start_override = task[4] if len(task) > 4 else None
            task_v2_root = task[5] if len(task) > 5 else None
            task_p11_root = task[6] if len(task) > 6 else None
            try:
                process_row(
                    prep, worker_id, lab, row, product, case,
                    force=force, results_queue=results_queue, error_lock=error_lock,
                    force_checks=force_checks, start_limit_override=start_override,
                    v2_root=task_v2_root, p11_root=task_p11_root,
                    reuse_existing_unforced=reuse_existing_unforced,
                )
            finally:
                lab.stop_persistent_client()
            task_queue.task_done()
    finally:
        lab.close()


def refresh_overlay(as_of: str) -> None:
    subprocess.run(
        [PYTHON, "scripts/profile_1_1_overlay.py", "--as-of", as_of],
        cwd=str(ROOT), check=True, text=True, capture_output=True, timeout=300,
    )


def current_branch() -> str:
    proc = subprocess.run(
        ["git", "rev-parse", "--abbrev-ref", "HEAD"],
        cwd=str(ROOT), text=True, capture_output=True, timeout=30, check=False,
    )
    value = (proc.stdout or "").strip()
    return value if value and value != "HEAD" else "main"


def commit_batch(paths: list[str], message: str) -> None:
    existing = [p for p in dict.fromkeys(paths) if (ROOT / p).exists()]
    if not existing:
        return
    started = time.time()
    subprocess.run(["git", "add", "--", *existing], cwd=str(ROOT), check=True, timeout=120)
    staged = subprocess.run(["git", "diff", "--cached", "--name-only"], cwd=str(ROOT), text=True, capture_output=True, timeout=60).stdout.strip()
    if not staged:
        return
    subprocess.run(["git", "commit", "-m", message], cwd=str(ROOT), check=True, timeout=300)
    branch = current_branch()
    push = subprocess.run(["git", "push", "origin", f"HEAD:{branch}"], cwd=str(ROOT), text=True, capture_output=True, timeout=300, check=False)
    print(f"[git] {message}: {time.time()-started:.2f}s push_rc={push.returncode}", flush=True)


def verify_origin_overlay(run_id: str) -> tuple[bool, str]:
    """Every run ends by proving its run id is present on the current origin branch."""
    branch = current_branch()
    fetch = subprocess.run(
        ["git", "fetch", "origin", branch],
        cwd=str(ROOT), text=True, capture_output=True, timeout=300, check=False,
    )
    if fetch.returncode != 0:
        return False, f"git fetch origin {branch} failed: {(fetch.stderr or fetch.stdout).strip()[:300]}"
    rev_proc = subprocess.run(
        ["git", "rev-parse", f"origin/{branch}"], cwd=str(ROOT), text=True, capture_output=True, timeout=60, check=False,
    )
    rev = (rev_proc.stdout or "").strip()
    summary_rel = f"index/results/overlays/profile-1.1/fast-pass/{run_id}/summary.json"
    exists = subprocess.run(
        ["git", "cat-file", "-e", f"origin/{branch}:{summary_rel}"],
        cwd=str(ROOT), text=True, capture_output=True, timeout=60, check=False,
    )
    if exists.returncode != 0:
        return False, f"origin/{branch} {rev or 'unknown'} does not contain {summary_rel}"
    show = subprocess.run(
        ["git", "show", f"origin/{branch}:{summary_rel}"],
        cwd=str(ROOT), text=True, capture_output=True, timeout=60, check=False,
    )
    try:
        summary = json.loads(show.stdout or "{}")
    except json.JSONDecodeError:
        summary = {}
    if str(summary.get("run_id") or "") != run_id:
        return False, f"origin/{branch} {rev} summary for {run_id} reports run_id={summary.get('run_id')!r}"
    cited = subprocess.run(
        ["git", "grep", "-q", run_id, f"origin/{branch}", "--",
         "index/results/overlays/profile-1.1/cases",
         "index/results/overlays/profile-1.1/index.json"],
        cwd=str(ROOT), text=True, capture_output=True, timeout=120, check=False,
    )
    if cited.returncode != 0:
        return False, f"origin/{branch} {rev} overlay does not cite run id {run_id}"
    return True, f"origin/{branch} {rev} contains and cites run {run_id}"


def main() -> int:
    process_start = time.time()
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--workers", type=int, default=10)
    parser.add_argument("--force", action="store_true")
    parser.add_argument("--rows", default="", help="comma-separated exact row keys (default all client rows)")
    parser.add_argument("--rows-file", type=Path, default=None)
    parser.add_argument("--cells-file", type=Path, default=None,
                        help="JSON object mapping row key to list of affected checks to rerun; other checks are reused")
    parser.add_argument("--no-batch-commit", action="store_true")
    parser.add_argument("--batch-rows", type=int, default=25)
    parser.add_argument("--batch-seconds", type=int, default=600)
    parser.add_argument("--skip-gates", action="store_true")
    parser.add_argument("--verify-origin-run", default="", help="only verify that a run id is present on origin/main")
    args = parser.parse_args()
    if args.verify_origin_run:
        ok, detail = verify_origin_overlay(args.verify_origin_run)
        print(f"[origin] {'passed' if ok else 'FAILED'}: {detail}", flush=True)
        return 0 if ok else 4
    only_rows: set[str] | None = None
    if args.rows:
        only_rows = {s.strip() for s in args.rows.split(",") if s.strip()}
    if args.rows_file:
        only_rows = {line.strip() for line in args.rows_file.read_text(encoding="utf-8").splitlines() if line.strip()}
    cells_spec: dict[str, set[str]] = {}
    if args.cells_file:
        raw_spec = json.loads(args.cells_file.read_text(encoding="utf-8"))
        if not isinstance(raw_spec, dict):
            raise SystemExit("--cells-file must be a JSON object of row key -> check list")
        cells_spec = {str(k): {str(c).upper() for c in (v or [])} for k, v in raw_spec.items()}
        if only_rows is not None:
            cells_spec = {k: v for k, v in cells_spec.items() if k in only_rows}
        only_rows = set(cells_spec)
    rows = selected_case_rows(only_rows)
    if not rows:
        raise SystemExit("no client-tls client rows selected")
    if cells_spec:
        rows = [r for r in rows if str(r.get("key")) in cells_spec]
    rows = interleave_rows(rows)
    case_map = {}
    for product in lib.load_products():
        for case in product.get("cases") or []:
            if isinstance(case, dict):
                case_map[lib.case_key(product, case)] = (product, case)

    dirty_harness = cells.dirty_harness_files()
    if dirty_harness:
        print("[dirty] uncommitted harness paths:", flush=True)
        for path in dirty_harness:
            print(f"  {path}", flush=True)
        print("Refusing cell reuse and provenance writes. Commit the harness paths and rerun.", flush=True)
        return 3
    prep = Prepared()

    def _stop_on_signal(signum: int, _frame: Any) -> None:
        write_interrupted_marker(prep, f"stopped by signal {signum}")
        raise SystemExit(3)

    for sig in (signal.SIGTERM, signal.SIGINT):
        try:
            signal.signal(sig, _stop_on_signal)
        except (OSError, ValueError):
            pass
    resource_stop, resource_thread, resource_state = start_resource_sampler(prep.out_dir)
    os.environ["PQ_HARNESS_COMMIT"] = prep.run_harness_commit
    print(f"[start] run_id={prep.run_id} rows={len(rows)} workers={args.workers} harness_commit={prep.run_harness_commit}", flush=True)
    verify_docker_networks(20)
    prepare_images(prep, rows, args.workers)
    print(f"[prepare] images ready in {prep.timing.get('prepare_images', 0):.1f}s", flush=True)
    prebuild_clients(prep, rows, args.workers)
    print(f"[prepare] client prewarm in {prep.timing.get('prebuild_clients', 0):.1f}s", flush=True)
    calibrate_start_limits(prep, rows, args.workers)
    run_controls_once(prep, force=args.force)
    accepted_cases = load_accepted_overlay_cases()
    latest_rows = {str(item.get("key")): item for item in (lib.load_results().get("results") or [])}
    explanations = read_json(OVERLAY_DIR / "health-gate-explanations.json")
    health_evaluations: list[dict[str, Any]] = []

    if cells_spec:
        write_json(prep.out_dir / "rerun-plan.json", {
            "generated_at": now(),
            "affected_cells": {key: sorted(value) for key, value in sorted(cells_spec.items())},
        })
    task_queue: "queue.Queue[tuple[Any, ...]]" = queue.Queue()
    for row in rows:
        product, case = case_map[str(row["key"])]
        force_checks = cells_spec.get(str(row["key"])) if cells_spec else None
        task_queue.put((row, product, case, force_checks, None, prep.v2_root, prep.p11_root))
    results_queue: "queue.Queue[dict[str, Any]]" = queue.Queue()
    error_lock = threading.Lock()
    stop_event = threading.Event()
    workers = max(1, min(args.workers, len(rows)))
    threads = []
    overall_start = time.time()
    for idx in range(workers):
        t = threading.Thread(
            target=worker_loop,
            args=(prep, idx, task_queue, results_queue, error_lock, args.force, stop_event, bool(cells_spec)),
            name=f"profile-worker-{idx}",
            daemon=True,
        )
        t.start()
        threads.append(t)

    completed: list[dict[str, Any]] = []
    batch_keys: list[str] = []
    last_commit = time.time()
    while len(completed) < len(rows) and not stop_event.is_set():
        item = results_queue.get()
        completed.append(item)
        batch_keys.append(str(item["key"]))
        print(
            f"[{len(completed)}/{len(rows)}] {item['key']} worker={item['worker']} "
            f"wall={item['wall_seconds']}s ran={','.join(item['ran']) or '-'} reused={len(item['reused'])} ok={item['ok']}",
            flush=True,
        )
        if len(completed) % 25 == 0:
            health = evaluate_health_gate(
                prep, [str(x["key"]) for x in completed], accepted_cases, latest_rows, explanations,
            )
            record = {"at_row": len(completed), "phase": "periodic", **health}
            health_evaluations.append(record)
            write_json(prep.out_dir / "health-gate-report.json", {
                "generated_at": now(), "run_id": prep.run_id, "evaluations": health_evaluations,
            })
            print(
                f"[health] row {len(completed)}: passed={health['passed']} violations={len(health['violations'])}",
                flush=True,
            )
            if not health["passed"]:
                stop_event.set()
                while True:
                    try:
                        task_queue.get_nowait()
                        task_queue.task_done()
                    except queue.Empty:
                        break
                detail = "; ".join(
                    f"{item.get('check')} {item.get('gate')}: {item.get('detail')}"
                    for item in health.get("violations") or []
                ) or "health gate failed"
                write_interrupted_marker(
                    prep,
                    f"health gate STOP at row {len(completed)}: {detail}",
                    at_row=len(completed),
                    violations=health.get("violations") or [],
                )
                print(f"[health] STOP at row {len(completed)}; no overlay changes or commits", flush=True)
                break
        now_ts = time.time()
        if not args.no_batch_commit and (len(batch_keys) >= args.batch_rows or now_ts - last_commit >= args.batch_seconds):
            paths = [f"index/results/overlays/profile-1.1/fast-pass/{prep.run_id}"]
            for key in batch_keys:
                slug = key.replace("/", "-")
                paths.extend([
                    f"index/results/overlays/profile-1.1/fast-pass/{prep.run_id}/evidence/profile-checks-v2/{slug}",
                    f"index/results/overlays/profile-1.1/fast-pass/{prep.run_id}/evidence/profile-1.1/{slug}",
                    f"index/results/overlays/profile-1.1/fast-pass/{prep.run_id}/timings/{slug}.json",
                ])
            commit_batch(paths, f"overnight(fast-profile): batch {len(completed)}/{len(rows)} rows")
            batch_keys = []
            last_commit = time.time()
    for t in threads:
        t.join()
    if stop_event.is_set():
        resource_stop.set()
        resource_thread.join(timeout=3)
        with_resource = dict(resource_state)
        with_resource["finished_at"] = now()
        write_json(prep.out_dir / "resource-summary.json", with_resource)
        return 3
    initial_stat_report, affected = collect_start_stats(prep, rows, case_map)
    retry_records: list[dict[str, Any]] = []
    combined_completed = list(completed)
    rows_by_key = {str(r["key"]): r for r in rows}
    if affected:
        print(f"[retry] start-phase timeouts in {len(affected)} cells; rerunning with doubled limits", flush=True)
    retry_factor = 2.0
    retry_round = 0
    while affected and retry_round < 2:
        retry_round += 1
        retry_started = time.time()
        retry_queue: "queue.Queue[tuple[Any, ...]]" = queue.Queue()
        retry_cells: dict[str, list[str]] = {}
        retry_evidence_root = prep.out_dir / f"retry-{retry_round}-evidence"
        if retry_evidence_root.exists():
            raise SystemExit(f"refusing to write into existing retry evidence: {retry_evidence_root}")
        retry_v2_root = retry_evidence_root / "profile-checks-v2"
        retry_p11_root = retry_evidence_root / "profile-1.1"
        retry_v2_root.mkdir(parents=True, exist_ok=False)
        retry_p11_root.mkdir(parents=True, exist_ok=True)
        for key, check_set in sorted(affected.items()):
            row = rows_by_key[key]
            product, case = case_map[key]
            pid = str(product.get("id") or "")
            override = round(float(prep.start_limits.get(pid, 10.0)) * retry_factor, 2)
            retry_queue.put((row, product, case, set(check_set), override, retry_v2_root, retry_p11_root))
            retry_cells[key] = sorted(check_set)
        retry_results_queue: "queue.Queue[dict[str, Any]]" = queue.Queue()
        retry_workers = max(1, min(workers, len(retry_cells)))
        retry_threads = []
        for idx in range(retry_workers):
            t = threading.Thread(
                target=worker_loop,
                args=(prep, idx, retry_queue, retry_results_queue, error_lock, False, None, bool(cells_spec)),
                name=f"profile-retry-{retry_round}-{idx}",
                daemon=True,
            )
            t.start()
            retry_threads.append(t)
        retry_results: list[dict[str, Any]] = []
        while len(retry_results) < len(retry_cells):
            item = retry_results_queue.get()
            retry_results.append(item)
            combined_completed.append(item)
            print(f"[retry {retry_round}] {item['key']} ran={','.join(item['ran'])} limit={item.get('start_limit_used')} ok={item['ok']}", flush=True)
        for t in retry_threads:
            t.join()
        retry_records.append({
            "round": retry_round,
            "factor": retry_factor,
            "cells": retry_cells,
            "wall_seconds": round(time.time() - retry_started, 2),
            "results": [{"key": item["key"], "ran": item["ran"], "ok": item["ok"], "limit": item.get("start_limit_used")} for item in retry_results],
        })
        retry_factor *= 2.0
        _, affected = collect_start_stats(prep, rows, case_map)
    final_stat_report, _ = collect_start_stats(prep, rows, case_map)
    start_report = {
        "generated_at": now(),
        "run_id": prep.run_id,
        "initial": initial_stat_report,
        "final": final_stat_report,
        "retries": retry_records,
    }
    write_json(prep.out_dir / "start-limit-report.json", start_report)
    final_health = evaluate_health_gate(
        prep, [str(r["key"]) for r in rows], accepted_cases, latest_rows, explanations,
    )
    health_evaluations.append({"at_row": len(rows), "phase": "final", **final_health})
    write_json(prep.out_dir / "health-gate-report.json", {
        "generated_at": now(), "run_id": prep.run_id, "evaluations": health_evaluations,
    })
    print(
        f"[health] final: passed={final_health['passed']} violations={len(final_health['violations'])}",
        flush=True,
    )
    if not final_health["passed"]:
        resource_stop.set()
        resource_thread.join(timeout=3)
        with_resource = dict(resource_state)
        with_resource["finished_at"] = now()
        write_json(prep.out_dir / "resource-summary.json", with_resource)
        detail = "; ".join(
            f"{item.get('check')} {item.get('gate')}: {item.get('detail')}"
            for item in final_health.get("violations") or []
        ) or "health gate failed"
        write_interrupted_marker(
            prep,
            f"final health gate STOP: {detail}",
            at_row=len(rows),
            violations=final_health.get("violations") or [],
        )
        print(f"[health] STOP at final gate; no overlay changes or commits", flush=True)
        return 3
    wall = time.time() - overall_start
    refresh_overlay(cells.judging_date())
    gate_result: dict[str, Any] = {}
    if not args.skip_gates:
        cases = {}
        for path in sorted(overlay.CASES_DIR.glob("*.json")):
            data = read_json(path)
            cases.update(data.get("cases") or {})
        violations = overlay.consistency_gate_violations(cases, lib.load_results().get("results") or [])
        gate_result = {name: len(items) for name, items in violations.items()}
        if args.rows:
            # Smoke/subset gate: restrict cell-gate lists to the selected rows.
            subset = {k: v for k, v in cases.items() if k in {str(r["key"]) for r in rows}}
            sub_viol = overlay.consistency_gate_violations(subset, lib.load_results().get("results") or [])
            gate_result["selected_rows"] = {name: len(items) for name, items in sub_viol.items()}
        print(f"[gates] {json.dumps(gate_result, sort_keys=True)}", flush=True)

    ran_count = sum(len(item["ran"]) for item in combined_completed)
    reused_count = sum(len(item["reused"]) for item in completed)
    final_by_key: dict[str, dict[str, Any]] = {}
    for item in combined_completed:
        final_by_key[str(item["key"])] = item
    failed = [item for key, item in sorted(final_by_key.items()) if not item["ok"]]
    summary = {
        "run_id": prep.run_id,
        "harness_commit": prep.run_harness_commit,
        "rows": len(rows),
        "cells_total": len(rows) * len(CHECKS),
        "cells_run": ran_count,
        "cells_reused": reused_count,
        "rows_ok": len(rows) - len(failed),
        "rows_failed": len(failed),
        "wall_seconds": round(wall, 2),
        "total_process_seconds": round(time.time() - process_start, 2),
        "rows_per_minute": round(len(completed) / max(wall / 60.0, 0.001), 3),
        "total_rows_per_minute": round(len(completed) / max((time.time() - process_start) / 60.0, 0.001), 3),
        "prep_timing": dict(prep.timing),
        "start_limits": prep.start_limits,
        "gates": gate_result,
        "health_gate": final_health,
        "start_limit_report": start_report,
        "failed_rows": [item["key"] for item in failed],
        "rerun_affected_cells_only": bool(cells_spec),
        "completed_at": now(),
    }
    resource_stop.set()
    resource_thread.join(timeout=3)
    with_resource = dict(resource_state)
    with_resource["finished_at"] = now()
    write_json(prep.out_dir / "resource-summary.json", with_resource)
    write_json(prep.out_dir / "summary.json", summary)
    # Commit the complete run including summary and resource sample.
    if not args.no_batch_commit:
        commit_batch(
            ["index/results/overlays/profile-1.1"],
            f"overnight(fast-profile): complete {len(rows)} rows in {wall:.0f}s",
        )
    print(json.dumps(summary, indent=2), flush=True)
    origin_ok, origin_detail = verify_origin_overlay(prep.run_id)
    print(f"[origin] {'passed' if origin_ok else 'FAILED'}: {origin_detail}", flush=True)
    if not origin_ok:
        return 4
    if failed:
        return 1
    if not args.skip_gates:
        sub = gate_result.get("selected_rows", gate_result) if args.rows else gate_result
        if any(sub.values()):
            return 2
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
