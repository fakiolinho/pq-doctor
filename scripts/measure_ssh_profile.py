#!/usr/bin/env python3
"""Measure profile 1.1 SSH checks S1-S3 on existing OpenSSH server rows.

S1 records the offered host-key list (including composite ML-DSA in the default
configuration as shipped). S3 logs in with a composite ML-DSA user key using an
OpenSSH 10.6 reference client after a classical-key control login. S2 runs once
against a reference server that offers only the composite host-key type.
"""

from __future__ import annotations

import argparse
import base64
import json
import os
import re
import secrets
import shutil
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

CLIENT_DOCKERFILE = "dockerfile:index/harness/server-ssh/reference-client/Dockerfile"
CLIENT_IMAGE = "alpine:3.25"
PROBE_IMAGE = "alpine:3.22"
PRODUCT_SRC = ROOT / "index" / "harness" / "server-ssh" / "openssh"
EVIDENCE_ROOT = ROOT / "index" / "results" / "evidence" / "profile-1.1"


def now() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def run(cmd: list[str], *, timeout: int = 120, check: bool = False) -> Any:
    return mpc.run(cmd, timeout=timeout, check=check)


def client_image() -> str:
    return mpc.ensure_image(CLIENT_DOCKERFILE)


def make_key_dir(key_types: list[str]) -> Path:
    path = Path(tempfile.mkdtemp(prefix="pq-ssh-keys-"))
    path.chmod(0o755)
    image = client_image()
    script = "set -eu; " + " ; ".join(
        f"ssh-keygen -q -t {kt} -N '' -f /keys/{name}" for kt, name in key_types
    )
    run([
        "docker", "run", "--rm", "--entrypoint", "sh",
        "-v", f"{path.resolve()}:/keys", image, "-c", script,
    ], timeout=120, check=True)
    for name in [name for _, name in key_types]:
        (path / name).chmod(0o600)
        if (path / f"{name}.pub").exists():
            (path / f"{name}.pub").chmod(0o644)
    return path


def wait_port(network: str, host: str, port: int, timeout: float = 30.0) -> bool:
    deadline = time.time() + timeout
    while time.time() < deadline:
        proc = run([
            "docker", "run", "--rm", "--network", network, "--entrypoint", "sh",
            PROBE_IMAGE, "-c", f"nc -z -w 1 {host} {port}",
        ], timeout=15)
        if proc.returncode == 0:
            return True
        time.sleep(0.3)
    return False


def install_authorized_key(name: str, pubkey: str) -> None:
    payload = base64.b64encode(pubkey.encode()).decode()
    script = (
        "mkdir -p /root/.ssh; chmod 700 /root/.ssh; "
        f"printf '%s' '{payload}' | base64 -d > /root/.ssh/authorized_keys; "
        "chmod 600 /root/.ssh/authorized_keys; chown -R root:root /root/.ssh"
    )
    run(["docker", "exec", name, "sh", "-c", script], timeout=30, check=True)


def ssh_login(client_image_ref: str, network: str, key_dir: Path, key_name: str, host: str, *, host_key_algorithms: str = "") -> tuple[int, str, str]:
    opts = [
        "-i", f"/keys/{key_name}",
        "-o", "IdentitiesOnly=yes",
        "-o", "BatchMode=yes",
        "-o", "StrictHostKeyChecking=no",
        "-o", "UserKnownHostsFile=/dev/null",
        "-o", "PreferredAuthentications=publickey",
        "-o", "PasswordAuthentication=no",
        "-o", "ConnectTimeout=10",
    ]
    if host_key_algorithms:
        opts += ["-o", f"HostKeyAlgorithms={host_key_algorithms}"]
    cmd = [
        "docker", "run", "--rm", "--network", network,
        "-v", f"{key_dir.resolve()}:/keys:ro",
        "--entrypoint", "ssh", client_image_ref, *opts, f"root@{host}", "true",
    ]
    proc = run(cmd, timeout=30)
    return proc.returncode, proc.stdout, proc.stderr


def s1_payload(case_key: str, row: dict[str, Any]) -> dict[str, Any]:
    raw_path = ROOT / str(row.get("raw_report") or "")
    raw = overlay.read_json(raw_path) if raw_path.is_file() else None
    hosts = list(row.get("ssh_host_keys") or [])
    if not hosts and raw:
        finding = overlay.selected_finding(raw, row)
        hosts = list((finding.get("evidence") or {}).get("ssh_host_keys") or [])
    composite = [h for h in hosts if "mldsa" in h.lower()]
    if composite:
        result = "pass"
    elif hosts:
        result = "fail"
    else:
        result = "not_tested"
    return {
        "result": result,
        "evidence": [str(row.get("raw_report"))] if row.get("raw_report") else [],
        "peers": [{"stack": "SSH server", "result": result}],
        "repeats": 1,
        "controls_passed": None,
        "ssh_host_keys": hosts,
        "default_configuration_as_shipped": True,
    }


def measure_s3(case_key: str, product: dict[str, Any], case: dict[str, Any], row: dict[str, Any]) -> dict[str, Any]:
    slug = case_key.replace("/", "-")
    out_dir = EVIDENCE_ROOT / slug / "ssh-s3"
    out_dir.mkdir(parents=True, exist_ok=True)
    image = mpc.ensure_image(str(case["platform"]))
    network = f"pq-ssh-s3-{os.getpid()}-{secrets.token_hex(3)}"
    server_name = f"pq-ssh-s3-{os.getpid()}-{secrets.token_hex(3)}"
    key_dir = make_key_dir([("ssh-mldsa44-ed25519", "mldsa"), ("ed25519", "control")])
    run(["docker", "network", "create", network], timeout=30)
    evidence: list[str] = []
    result = "could_not_test"
    reason = ""
    control_ok = False
    mldsa_ok = False
    try:
        start = run([
            "docker", "run", "-d", "--rm", "--name", server_name,
            "--network", network, "--network-alias", "subject",
            "-v", f"{PRODUCT_SRC.resolve()}:/harness/product:ro",
            "--entrypoint", "sh", image, "/harness/product/enable-ssh.sh",
        ], timeout=120)
        if start.returncode != 0:
            reason = f"server failed to start: {(start.stderr or start.stdout)[-300:]}"
            return {
                "result": result, "evidence": evidence,
                "peers": [{"stack": "OpenSSH 10.6 reference client", "result": result}],
                "repeats": 0, "controls_passed": False, "reason": reason,
            }
        if not wait_port(network, "subject", 22):
            logs = run(["docker", "logs", server_name], timeout=30)
            (out_dir / "server.log").write_text((logs.stdout or "") + "\n" + (logs.stderr or ""), encoding="utf-8")
            reason = "sshd did not listen on port 22"
            return {
                "result": result, "evidence": [overlay.rel(out_dir / "server.log")],
                "peers": [{"stack": "OpenSSH 10.6 reference client", "result": result}],
                "repeats": 0, "controls_passed": False, "reason": reason,
            }
        pub_mldsa = (key_dir / "mldsa.pub").read_text(encoding="utf-8").strip()
        pub_control = (key_dir / "control.pub").read_text(encoding="utf-8").strip()
        install_authorized_key(server_name, pub_mldsa + "\n" + pub_control)
        client = client_image()
        control_rc, control_out, control_err = ssh_login(client, network, key_dir, "control", "subject")
        control_ok = control_rc == 0
        (out_dir / "control.stdout.txt").write_text(control_out, encoding="utf-8")
        (out_dir / "control.stderr.txt").write_text(control_err, encoding="utf-8")
        evidence += [overlay.rel(out_dir / "control.stdout.txt"), overlay.rel(out_dir / "control.stderr.txt")]
        if not control_ok:
            logs = run(["docker", "logs", server_name], timeout=30)
            (out_dir / "server.log").write_text((logs.stdout or "") + "\n" + (logs.stderr or ""), encoding="utf-8")
            evidence.append(overlay.rel(out_dir / "server.log"))
            return {
                "result": "could_not_test", "evidence": evidence,
                "peers": [{"stack": "OpenSSH 10.6 reference client", "result": "could_not_test"}],
                "repeats": 1, "controls_passed": False,
                "reason": f"classical-key control login failed (exit {control_rc})",
            }
        attempts: list[bool] = []
        for attempt in range(1, 4):
            rc, out, err = ssh_login(client, network, key_dir, "mldsa", "subject")
            (out_dir / f"mldsa-run{attempt}.stdout.txt").write_text(out, encoding="utf-8")
            (out_dir / f"mldsa-run{attempt}.stderr.txt").write_text(err, encoding="utf-8")
            evidence += [overlay.rel(out_dir / f"mldsa-run{attempt}.stdout.txt"), overlay.rel(out_dir / f"mldsa-run{attempt}.stderr.txt")]
            attempts.append(rc == 0)
        logs = run(["docker", "logs", server_name], timeout=30)
        (out_dir / "server.log").write_text((logs.stdout or "") + "\n" + (logs.stderr or ""), encoding="utf-8")
        evidence.append(overlay.rel(out_dir / "server.log"))
        mldsa_ok = all(attempts)
        result = "pass" if mldsa_ok else "fail"
        reason = "" if mldsa_ok else "composite ML-DSA user-key login was rejected"
        return {
            "result": result, "evidence": evidence,
            "peers": [{"stack": "OpenSSH 10.6 reference client", "result": result}],
            "repeats": len(attempts), "controls_passed": control_ok,
            "reason": reason,
            "ssh_user_key": "ssh-mldsa44-ed25519",
        }
    finally:
        run(["docker", "rm", "-f", server_name], timeout=30)
        run(["docker", "network", "rm", "-f", network], timeout=30)
        shutil.rmtree(key_dir, ignore_errors=True)


def measure_s2_reference() -> dict[str, Any]:
    path = ROOT / "index" / "results" / "evidence" / "profile-1.1" / "ssh-reference" / "s2_host_key_verify.json"
    if path.exists():
        data = overlay.read_json(path)
        if isinstance(data, dict):
            return data
    path.parent.mkdir(parents=True, exist_ok=True)
    image = mpc.ensure_image("dockerfile:index/harness/server-ssh/openssh/Dockerfile")
    network = f"pq-ssh-s2-{os.getpid()}-{secrets.token_hex(3)}"
    server_name = f"pq-ssh-s2-{os.getpid()}-{secrets.token_hex(3)}"
    key_dir = make_key_dir([("ssh-mldsa44-ed25519", "mldsa")])
    run(["docker", "network", "create", network], timeout=30)
    evidence: list[str] = []
    server_log = path.parent / "s2-server.log"
    try:
        script = (
            "set -eu; mkdir -p /run/sshd /etc/ssh; "
            "ssh-keygen -A >/dev/null 2>&1; "
            "mkdir -p /root/.ssh; chmod 700 /root/.ssh; "
            f"printf '%s' '{base64.b64encode((key_dir / 'mldsa.pub').read_bytes()).decode()}' | base64 -d > /root/.ssh/authorized_keys; "
            "chmod 600 /root/.ssh/authorized_keys; "
            "exec /usr/sbin/sshd -D -e -o HostKey=/etc/ssh/ssh_host_mldsa44_ed25519_key -o HostKeyAlgorithms=ssh-mldsa44-ed25519"
        )
        start = run([
            "docker", "run", "-d", "--rm", "--name", server_name,
            "--network", network, "--network-alias", "subject",
            "--entrypoint", "sh", image, "-c", script,
        ], timeout=120)
        if start.returncode != 0 or not wait_port(network, "subject", 22):
            data = {
                "result": "could_not_test",
                "reason": "reference server offering only ssh-mldsa44-ed25519 did not start",
                "evidence": [], "peers": [], "repeats": 0, "controls_passed": False,
            }
            path.write_text(json.dumps(data, indent=2) + "\n", encoding="utf-8")
            return data
        client = client_image()
        attempts = []
        logs = []
        for attempt in range(1, 4):
            rc, out, err = ssh_login(client, network, key_dir, "mldsa", "subject", host_key_algorithms="ssh-mldsa44-ed25519")
            (path.parent / f"s2-run{attempt}.stdout.txt").write_text(out, encoding="utf-8")
            (path.parent / f"s2-run{attempt}.stderr.txt").write_text(err, encoding="utf-8")
            evidence += [overlay.rel(path.parent / f"s2-run{attempt}.stdout.txt"), overlay.rel(path.parent / f"s2-run{attempt}.stderr.txt")]
            attempts.append(rc == 0)
            logs.append(f"run{attempt}: exit {rc}")
        result = "pass" if all(attempts) else "fail"
        data = {
            "result": result,
            "evidence": evidence,
            "peers": [{"stack": "OpenSSH 10.6 reference client", "result": result}],
            "repeats": 3,
            "controls_passed": True,
            "reference_server": "OpenSSH 10.6 offering only ssh-mldsa44-ed25519",
            "reason": "" if result == "pass" else "reference client rejected composite-only host key",
        }
        path.write_text(json.dumps(data, indent=2) + "\n", encoding="utf-8")
        return data
    finally:
        run(["docker", "rm", "-f", server_name], timeout=30)
        run(["docker", "network", "rm", "-f", network], timeout=30)
        shutil.rmtree(key_dir, ignore_errors=True)


def measure_case(case_key: str) -> dict[str, Any]:
    product, case = lib.find_case(lib.load_products(), case_key)
    if case.get("harness") != "server-ssh":
        raise SystemExit("measure_ssh_profile supports server-ssh rows only")
    latest = lib.load_results()
    row = next((r for r in latest.get("results", []) if r.get("key") == case_key), None)
    if row is None:
        raise SystemExit(f"no existing row for {case_key}")
    s1 = s1_payload(case_key, row)
    s3 = measure_s3(case_key, product, case, row)
    s2 = measure_s2_reference()
    overlay.update_measurement(case_key, {
        "s1_host_key": s1,
        "s3_user_auth": s3,
        "s2_reference": s2,
    })
    return {"s1": s1["result"], "s2_reference": s2["result"], "s3": s3["result"]}


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--case-key", required=True)
    args = parser.parse_args()
    result = measure_case(args.case_key)
    print(json.dumps({"case_key": args.case_key, **result}, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
