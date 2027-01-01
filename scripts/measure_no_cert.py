#!/usr/bin/env python3
"""Q5: run each server product with no harness certificate supplied.

Starts the representative latest default server-tls image with its own default
entrypoint and no /harness/tls mount, records generated certificate files, and
extracts the product-default leaf/chain.  Results are staged provisionally in
index/results/evidence/profile-1.1/no-cert/.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import time
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT / "scripts") not in sys.path:
    sys.path.insert(0, str(ROOT / "scripts"))

import index_lib as lib  # noqa: E402
import measure_profile_checks as mpc  # noqa: E402
import profile_1_1_overlay as overlay  # noqa: E402

NO_CERT_DIR = ROOT / "index" / "results" / "evidence" / "profile-1.1" / "no-cert"
OPENSSL_IMAGE = "alpine/openssl:3.5.10"


def now() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def run(cmd: list[str], *, timeout: int = 120, check: bool = False) -> subprocess.CompletedProcess[str]:
    return subprocess.run(cmd, cwd=str(ROOT), text=True, capture_output=True, timeout=timeout, check=check)


def representative_case(product: dict[str, Any]) -> dict[str, Any] | None:
    row_keys = {str(row.get("key")) for row in lib.load_results().get("results", []) if isinstance(row, dict)}
    cases = [
        case for case in (product.get("cases") or [])
        if isinstance(case, dict) and case.get("harness") == "server-tls"
        and case.get("role") == "server" and case.get("config", "default") == "default"
        and case.get("check") != "ike"
        and lib.case_key(product, case) in row_keys
    ]
    if not cases:
        return None
    latest = lib.latest_version(product)
    if latest:
        matching = [case for case in cases if str(case.get("version")) == str(latest)]
        if matching:
            cases = matching
    # Prefer a Debian/glibc variant when the product has both, otherwise first.
    debian = [case for case in cases if "debian" in str(case.get("variant") or "")]
    return (debian or cases)[0]


def case_key(product: dict[str, Any], case: dict[str, Any]) -> str:
    return lib.case_key(product, case)


def inspect_cert(path: Path) -> dict[str, Any] | None:
    text = path.read_text(encoding="utf-8", errors="replace")
    if "BEGIN CERTIFICATE" not in text:
        return None
    proc = subprocess.run(
        ["openssl", "x509", "-in", str(path), "-noout", "-text"],
        text=True, capture_output=True, timeout=30,
    )
    out = (proc.stdout or "") + (proc.stderr or "")
    if proc.returncode != 0 or "Public Key Algorithm" not in out:
        # Fall back to OpenSSL 3.5 in Docker for algorithms host LibreSSL cannot parse.
        proc2 = subprocess.run(
            [
                "docker", "run", "--rm", "--entrypoint", "sh",
                "-v", f"{path.resolve()}:/cert:ro", OPENSSL_IMAGE, "-c",
                "openssl x509 -in /cert -noout -text",
            ],
            text=True, capture_output=True, timeout=60,
        )
        out = (proc2.stdout or "") + (proc2.stderr or "")
        if proc2.returncode != 0 or "Public Key Algorithm" not in out:
            return None
    ca = bool(re.search(r"CA:TRUE", out))
    key_type = ""
    if "ML-DSA-44" in out:
        key_type = "ML-DSA-44"
    elif "ML-DSA-65" in out:
        key_type = "ML-DSA-65"
    elif "ML-DSA-87" in out:
        key_type = "ML-DSA-87"
    elif "id-ecPublicKey" in out:
        if "secp384r1" in out or "P-384" in out:
            key_type = "EC P-384"
        elif "secp256r1" in out or "prime256v1" in out or "P-256" in out:
            key_type = "EC P-256"
        elif "secp521r1" in out or "P-521" in out:
            key_type = "EC P-521"
    else:
        m = re.search(r"Public-Key:\s*\((\d+)\s*bit\)", out)
        if m and "rsa" in out.lower():
            key_type = f"RSA-{m.group(1)}"
    sigalg = ""
    m = re.search(r"Signature Algorithm:\s*([^\n]+)", out)
    if m:
        sigalg = m.group(1).strip()
    certs = text.count("BEGIN CERTIFICATE")
    return {"key_type": key_type or "unknown", "signature_algorithm": sigalg, "is_ca": ca, "certificates_in_file": certs}


def extract_text(container: str, path: str, dest_dir: Path) -> Path | None:
    name = path.strip("/").replace("/", "_")
    dest = dest_dir / name
    proc = run(["docker", "cp", f"{container}:{path}", str(dest)], timeout=30)
    if proc.returncode != 0:
        return None
    if dest.is_dir():
        shutil.rmtree(dest, ignore_errors=True)
        return None
    return dest


def run_no_cert(product: dict[str, Any], case: dict[str, Any], wait_seconds: float) -> dict[str, Any]:
    image = mpc.ensure_image(str(case["platform"]))
    name = f"pq-nocert-{os.getpid()}-{re.sub(r'[^a-z0-9]', '', product['id'].lower())}"
    run(["docker", "rm", "-f", name], timeout=30)
    env_args: list[str] = []
    pid = product["id"]
    if pid == "mysql":
        env_args += ["-e", "MYSQL_ALLOW_EMPTY_PASSWORD=yes", "-e", "MYSQL_ROOT_HOST=%"]
    elif pid == "mariadb":
        env_args += ["-e", "MARIADB_ALLOW_EMPTY_ROOT_PASSWORD=1"]
    elif pid == "postgresql":
        env_args += ["-e", "POSTGRES_HOST_AUTH_METHOD=trust"]
    elif pid in ("rabbitmq", "elasticsearch", "opensearch", "kafka", "mongodb"):
        env_args += ["-e", "PQ_NOCERT=1"]
    started = now()
    network = f"pq-nocert-net-{os.getpid()}-{re.sub(r'[^a-z0-9]', '', product['id'].lower())}"
    run(["docker", "network", "rm", "-f", network], timeout=30)
    run(["docker", "network", "create", network], timeout=30)
    proc = run([
        "docker", "run", "-d", "--name", name,
        "--network", network, "--network-alias", "subject",
        *env_args, image,
    ], timeout=180)
    container_id = proc.stdout.strip() if proc.returncode == 0 else ""
    error = "" if proc.returncode == 0 else (proc.stderr or proc.stdout).strip()[-1000:]
    logs = ""
    state = ""
    diff_paths: list[str] = []
    cert_records: list[dict[str, Any]] = []
    probe_path: Path | None = None
    probe_raw: dict[str, Any] | None = None
    leaf_key_override = ""
    if not container_id:
        run(["docker", "network", "rm", "-f", network], timeout=30)
    if container_id:
        deadline = time.time() + wait_seconds
        while time.time() < deadline:
            state_proc = run(["docker", "inspect", "-f", "{{.State.Status}} {{.State.ExitCode}}", name], timeout=15)
            state = state_proc.stdout.strip()
            if state and not state.startswith("running") and not state.startswith("created"):
                break
            time.sleep(0.5)
        log_proc = run(["docker", "logs", name], timeout=30)
        logs = ((log_proc.stdout or "") + "\n" + (log_proc.stderr or "")).strip()
        diff_proc = run(["docker", "diff", name], timeout=30)
        diff_paths = [line[2:].strip() for line in (diff_proc.stdout or "").splitlines() if len(line) > 2 and line[0] in "AC"]
        tmp = Path(tempfile.mkdtemp(prefix="pq-nocert-"))
        try:
            for path in diff_paths:
                if not re.search(r"(?i)\.(pem|crt|cer|cert|p12|pfx|jks|key)$", path):
                    continue
                if any(part in path for part in ("/proc/", "/sys/", "/dev/")):
                    continue
                local = extract_text(name, path, tmp)
                if local is None:
                    continue
                info = inspect_cert(local)
                if info is not None:
                    info["path"] = path
                    info["bytes"] = local.stat().st_size
                    info["sha256"] = hashlib.sha256(local.read_bytes()).hexdigest()
                    cert_records.append(info)
        finally:
            shutil.rmtree(tmp, ignore_errors=True)
        target = str(case.get("target") or "")
        if cert_records and target and (ROOT / "dist" / "pq-doctor").is_file():
            probe_proc = run([
                "docker", "run", "--rm", "--network", network,
                "-v", f"{(ROOT / 'dist' / 'pq-doctor').resolve()}:/pq-doctor:ro",
                "--entrypoint", "/pq-doctor", "alpine:3.22",
                "probe", target, "--json", "--timeout", "12",
            ], timeout=45)
            if probe_proc.stdout.strip():
                try:
                    loaded = json.loads(probe_proc.stdout)
                    if isinstance(loaded, dict):
                        probe_raw = loaded
                        NO_CERT_DIR.mkdir(parents=True, exist_ok=True)
                        probe_path = NO_CERT_DIR / f"{product['id']}-probe.json"
                        probe_path.write_text(json.dumps(probe_raw, indent=2) + "\n", encoding="utf-8")
                except json.JSONDecodeError:
                    probe_raw = None
        if probe_path is not None and probe_raw is not None:
            for finding in probe_raw.get("findings") or []:
                if not isinstance(finding, dict):
                    continue
                ev = finding.get("evidence") if isinstance(finding.get("evidence"), dict) else {}
                if ev.get("protocol") != "tls":
                    continue
                cert = ev.get("cert") if isinstance(ev.get("cert"), dict) else {}
                if cert:
                    key_type = overlay.cert_key_type(cert)
                    if key_type and key_type != "unknown":
                        leaf_key_override = key_type
                # Keep probe raw path for the measurement handler.
                break
        run(["docker", "rm", "-f", name], timeout=30)
        run(["docker", "network", "rm", "-f", network], timeout=30)
    leaf_candidates = [item for item in cert_records if not item["is_ca"] and item["key_type"] != "unknown"]
    leaf = leaf_candidates[0] if leaf_candidates else None
    generated = bool(leaf)
    result: dict[str, Any] = {
        "format": "postquantumindex-no-cert-run/1",
        "probe_raw_report": overlay.rel(probe_path) if probe_path else None,
        "probe_key_exchange": "",
        "probe_signature": "",
        "probe_chain": None,
        "product_id": product["id"],
        "case_key": case_key(product, case),
        "image": image,
        "started_at": started,
        "container_state": state,
        "error": error,
        "logs_tail": logs[-3000:],
        "changed_paths": diff_paths[:400],
        "certificates": cert_records,
        "certificate_generated": generated,
        "certificate_origin": "product_default" if generated else "harness",
        "leaf_key": leaf_key_override or (leaf["key_type"] if leaf else ""),
        "chain_keys": [item["key_type"] for item in cert_records],
        "note": "no harness certificate was mounted; default product entrypoint run",
    }
    if probe_raw is not None:
        result["probe_verdict"] = ""
        for finding in probe_raw.get("findings") or []:
            if not isinstance(finding, dict):
                continue
            ev = finding.get("evidence") if isinstance(finding.get("evidence"), dict) else {}
            if ev.get("protocol") != "tls":
                continue
            result["probe_verdict"] = str(finding.get("status") or "")
            result["probe_key_exchange"] = str(ev.get("key_exchange") or "")
            result["probe_signature"] = str(ev.get("signature") or "")
            result["probe_chain"] = ev.get("chain") if isinstance(ev.get("chain"), list) else None
            result["probe_signature_verdict"] = str(finding.get("signature_verdict") or "")
            break
    return result


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--product", required=False)
    parser.add_argument("--wait", type=float, default=8.0)
    args = parser.parse_args()
    products = lib.load_products()
    out = []
    for product in products:
        if args.product and product["id"] != args.product:
            continue
        case = representative_case(product)
        if case is None:
            continue
        result = run_no_cert(product, case, args.wait)
        NO_CERT_DIR.mkdir(parents=True, exist_ok=True)
        path = NO_CERT_DIR / f"{product['id']}.json"
        path.write_text(json.dumps(result, indent=2, sort_keys=False) + "\n", encoding="utf-8")
        print(json.dumps({
            "product_id": result["product_id"],
            "case_key": result["case_key"],
            "certificate_generated": result["certificate_generated"],
            "leaf_key": result["leaf_key"],
            "certificates": len(result["certificates"]),
        }), flush=True)
        out.append(result)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
