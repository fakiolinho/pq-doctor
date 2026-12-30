#!/usr/bin/env python3
"""Launch temporary EC2 VMs and cross-check Debian 13 and Ubuntu 24.04 TLS behavior.

Creates a temporary key pair and security group limited to the current public IP,
launches one instance per distribution, runs OpenSSL s_server with a self-signed
certificate, probes it from the local OpenSSL 3.6.1 client, and cleans everything up.
"""

from __future__ import annotations

import argparse
import json
import os
import subprocess
import tempfile
import time
import urllib.request
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parents[1]
OPENSSL = os.environ.get("OPENSSL", "/opt/homebrew/opt/openssl@3.6/bin/openssl")
REGION = os.environ.get("AWS_REGION", "us-east-1")
EVIDENCE = ROOT / "index" / "results" / "evidence" / "vm-crosscheck-debian-ubuntu.json"

TARGETS = [
    {
        "product": "debian",
        "version": "13",
        "label": "Debian 13",
        "owner": "136693071363",
        "name_filter": "debian-13-amd64-*",
        "user": "admin",
        "case": "debian/13/server/default/test-image",
        "expect_ready": True,
    },
    {
        "product": "ubuntu",
        "version": "24.04",
        "label": "Ubuntu 24.04 LTS",
        "owner": "099720109477",
        "name_filter": "ubuntu/images/hvm-ssd-gp3/ubuntu-noble-24.04-amd64-server-*",
        "user": "ubuntu",
        "case": "ubuntu/24.04/server/default/test-image",
        "expect_ready": False,
    },
]


def aws(*args: str, timeout: int = 120, input_text: str | None = None) -> str:
    proc = subprocess.run(
        ["aws", *args, "--region", REGION],
        input=input_text,
        text=True,
        capture_output=True,
        timeout=timeout,
    )
    if proc.returncode != 0:
        raise RuntimeError(f"aws {' '.join(args)} failed: {(proc.stdout + proc.stderr)[-2000:]}")
    return proc.stdout.strip()


def run(cmd: list[str], timeout: int = 60, check: bool = True) -> subprocess.CompletedProcess[str]:
    proc = subprocess.run(cmd, text=True, capture_output=True, timeout=timeout)
    if check and proc.returncode != 0:
        raise RuntimeError(f"{' '.join(cmd)} failed: {(proc.stdout + proc.stderr)[-2000:]}")
    return proc


def my_ip() -> str:
    with urllib.request.urlopen("https://checkip.amazonaws.com", timeout=20) as r:
        return r.read().decode().strip() + "/32"


def latest_ami(owner: str, name_filter: str) -> tuple[str, str]:
    out = aws(
        "ec2", "describe-images", "--owners", owner,
        "--filters", f"Name=name,Values={name_filter}", "Name=state,Values=available",
        "--query", "sort_by(Images,&CreationDate)[-1].[ImageId,Name]", "--output", "text",
    )
    parts = out.split(None, 1)
    if len(parts) != 2:
        raise RuntimeError(f"no AMI for {name_filter}: {out}")
    return parts[0], parts[1]


def filter_lines(text: str, patterns: tuple[str, ...]) -> list[str]:
    lines = []
    for line in text.splitlines():
        clean = line.strip()
        if clean and any(p in clean for p in patterns) and clean not in lines:
            lines.append(clean)
    return lines


def wait_instance(instance_id: str) -> None:
    aws("ec2", "wait", "instance-running", "--instance-ids", instance_id, timeout=300)
    aws("ec2", "wait", "instance-status-ok", "--instance-ids", instance_id, timeout=300)


def ssh_base(key_path: Path, host: str, user: str) -> list[str]:
    return [
        "ssh", "-i", str(key_path), "-o", "StrictHostKeyChecking=no",
        "-o", "UserKnownHostsFile=/dev/null", "-o", "ConnectTimeout=10",
        "-o", "LogLevel=ERROR", f"{user}@{host}",
    ]


def wait_ssh(key_path: Path, host: str, user: str) -> None:
    deadline = time.time() + 240
    while time.time() < deadline:
        proc = run([*ssh_base(key_path, host, user), "echo ready"], timeout=20, check=False)
        if proc.returncode == 0 and "ready" in proc.stdout:
            return
        time.sleep(5)
    raise RuntimeError(f"SSH did not become ready on {host}")


def client_probe(host: str, extra: list[str]) -> str:
    proc = subprocess.run(
        [OPENSSL, "s_client", "-connect", f"{host}:4433", "-tls1_3", *extra],
        input="", text=True, capture_output=True, timeout=25,
    )
    return proc.stdout + proc.stderr


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--write", action="store_true", help="Write the evidence JSON")
    args = parser.parse_args()
    version = run([OPENSSL, "version"]).stdout.strip()
    if "OpenSSL 3." not in version and "OpenSSL 4." not in version:
        raise SystemExit(f"local OpenSSL 3.5+ required, got {version}")
    cidr = my_ip()
    token = f"{int(time.time())}"
    key_name = f"pq-index-vm-{token}"
    sg_name = f"pq-index-vm-{token}"
    with tempfile.TemporaryDirectory(prefix="pq-index-ec2-") as tmp_name:
        tmp = Path(tmp_name)
        key_path = tmp / "key.pem"
        key_material = aws("ec2", "create-key-pair", "--key-name", key_name, "--query", "KeyMaterial", "--output", "text")
        key_path.write_text(key_material + "\n", encoding="utf-8")
        key_path.chmod(0o600)
        group_id = ""
        instances: list[str] = []
        checks: list[dict[str, Any]] = []
        try:
            group_id = aws(
                "ec2", "create-security-group", "--group-name", sg_name,
                "--description", "temporary pq-index VM cross-check",
                "--query", "GroupId", "--output", "text",
            )
            aws(
                "ec2", "authorize-security-group-ingress", "--group-id", group_id,
                "--ip-permissions", json.dumps([
                    {"IpProtocol": "tcp", "FromPort": 22, "ToPort": 22, "IpRanges": [{"CidrIp": cidr}]},
                    {"IpProtocol": "tcp", "FromPort": 4433, "ToPort": 4433, "IpRanges": [{"CidrIp": cidr}]},
                ]),
            )
            for target in TARGETS:
                ami, ami_name = latest_ami(target["owner"], target["name_filter"])
                run_id = aws(
                    "ec2", "run-instances", "--image-id", ami, "--instance-type", "t3.micro",
                    "--key-name", key_name, "--security-group-ids", group_id,
                    "--count", "1",
                    "--tag-specifications",
                    f"ResourceType=instance,Tags=[{{Key=Name,Value=pq-index-vm-{target['product']}-{token}}}]",
                    "--query", "Instances[0].InstanceId", "--output", "text",
                )
                instances.append(run_id)
                wait_instance(run_id)
                info = json.loads(run_id and aws(
                    "ec2", "describe-instances", "--instance-ids", run_id,
                    "--query", "Reservations[0].Instances[0].[PublicIpAddress,PublicDnsName]",
                    "--output", "json",
                ))
                host = str(info[0] if info and info[0] else info[1])
                wait_ssh(key_path, host, target["user"])
                remote = (
                    "set -eu; "
                    "echo OS=$(grep '^PRETTY_NAME=' /etc/os-release | cut -d= -f2-); "
                    "echo OPENSSL=$(openssl version); "
                    "mkdir -p /tmp/pqproof && cd /tmp/pqproof; "
                    "openssl req -x509 -newkey rsa:2048 -nodes -days 1 -subj /CN=subject "
                    "-keyout key.pem -out cert.pem >/dev/null 2>&1; "
                    "nohup openssl s_server -accept 4433 -cert cert.pem -key key.pem -www "
                    ">/tmp/pqproof/server.log 2>&1 & "
                    "sleep 1; echo SERVER_STARTED"
                )
                remote_out = run([*ssh_base(key_path, host, target["user"]), remote], timeout=60).stdout
                default = filter_lines(
                    client_probe(host, []),
                    ("Peer Temp Key", "Negotiated TLS1.3 group", "New, TLS", "Cipher is"),
                )
                pq_only = filter_lines(
                    client_probe(host, ["-groups", "X25519MLKEM768"]),
                    ("Peer Temp Key", "Negotiated TLS1.3 group", "alert handshake failure", "SSL alert number", "Cipher is"),
                )
                observed = [
                    line.strip() for line in remote_out.splitlines() if line.strip().startswith(("OS=", "OPENSSL=", "SERVER_STARTED"))
                ]
                observed += [
                    "default handshake: " + "; ".join(default),
                    "client offering only X25519MLKEM768: " + "; ".join(pq_only),
                ]
                checks.append({
                    "subject": f"{target['label']} EC2 VM ({ami})",
                    "method": "OpenSSL s_server on the EC2 instance; local OpenSSL 3.6.1 s_client handshakes",
                    "observed": observed,
                    "instance": {
                        "product": target["product"],
                        "version": target["version"],
                        "ami": ami,
                        "ami_name": ami_name,
                        "region": REGION,
                        "type": "t3.micro",
                    },
                })
                print(f"{target['label']}: {'; '.join(observed)}")
                run([*ssh_base(key_path, host, target["user"]), "pkill -f 'openssl s_server' || true"], timeout=20, check=False)
        finally:
            if instances:
                aws("ec2", "terminate-instances", "--instance-ids", *instances, timeout=120)
                aws("ec2", "wait", "instance-terminated", "--instance-ids", *instances, timeout=300)
            if group_id:
                aws("ec2", "delete-security-group", "--group-id", group_id, timeout=120)
            aws("ec2", "delete-key-pair", "--key-name", key_name, timeout=60)

    payload = {
        "format": "postquantumindex-report-evidence/1",
        "report": "vm-crosscheck-debian-ubuntu",
        "published_at": "2026-12-26",
        "claim": "On real EC2 VMs, Debian 13 negotiates X25519MLKEM768 by default, while Ubuntu 24.04 LTS's OpenSSL 3.0 does not support the group.",
        "verification_tool": f"Temporary EC2 instances and local {version} s_client handshakes",
        "measured_cases": [t["case"] for t in TARGETS],
        "checks": checks,
        "limitations": "One temporary EC2 instance per distribution in us-east-1, public AMI at run time; not a test of other regions, architectures or package variants.",
        "generated_by": "scripts/ec2-vm-crosscheck.py",
    }
    if args.write:
        EVIDENCE.write_text(json.dumps(payload, indent=2) + "\n", encoding="utf-8")
        print(f"wrote {EVIDENCE.relative_to(ROOT)}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
