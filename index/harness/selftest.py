#!/usr/bin/env python3
"""Self tests for index harnesses: one known ready case and one known not-ready case.

Run with the released pq-doctor binary in PQ_DOCTOR_BIN (or dist/pq-doctor).
A harness that cannot tell these two apart fails the test.
"""

from __future__ import annotations

import argparse
import json
import os
import subprocess
import sys
import tempfile
from pathlib import Path

import yaml

ROOT = Path(__file__).resolve().parents[2]
RUNNER = ROOT / "index" / "harness" / "runner.py"


def run_case(product_file: Path, key: str, out_dir: Path, binary: Path) -> dict:
    cmd = [
        sys.executable,
        str(RUNNER),
        "--product-file",
        str(product_file),
        "--case-key",
        key,
        "--out-dir",
        str(out_dir),
        "--pq-doctor-bin",
        str(binary),
        "--pq-doctor-version",
        "selftest",
    ]
    proc = subprocess.run(cmd, text=True, capture_output=True)
    if proc.returncode != 0:
        raise SystemExit(
            f"runner failed for {key}\nstdout:\n{proc.stdout}\nstderr:\n{proc.stderr}"
        )
    result_path = out_dir / "result.json"
    if not result_path.exists():
        raise SystemExit(f"runner did not write {result_path}\n{proc.stderr}")
    return json.loads(result_path.read_text(encoding="utf-8"))


def product_yaml(identifier: str, name: str, cases: list[dict]) -> dict:
    return {
        "id": identifier,
        "name": name,
        "category": "crypto-libraries",
        "homepage": "https://example.invalid/",
        "security_contact": "security@example.invalid",
        "wave": 1,
        "summary": "Harness self test.",
        "cases": cases,
    }


def assert_verdict(result: dict, expected: str, label: str) -> None:
    got = result.get("verdict")
    if got != expected:
        raise SystemExit(
            f"selftest failed: {label} expected verdict {expected}, got {got}\n"
            f"detail: {result.get('detail')}\n"
            f"error: {result.get('error')}"
        )
    print(f"ok  {label}: {got} (key_exchange={result.get('key_exchange')})")


def selftest_host(binary: Path, tmp: Path) -> None:
    ubuntu = product_yaml(
        "ubuntu",
        "Ubuntu",
        [
            {
                "version": "24.04",
                "platform": "docker.io/library/ubuntu:24.04",
                "role": "server",
                "harness": "host",
                "check": "system-openssl",
                "config": "default",
            }
        ],
    )
    debian = product_yaml(
        "debian",
        "Debian",
        [
            {
                "version": "13",
                "platform": "docker.io/library/debian:13",
                "role": "server",
                "harness": "host",
                "check": "system-openssl",
                "config": "default",
            }
        ],
    )
    ubuntu_file = tmp / "ubuntu.yaml"
    debian_file = tmp / "debian.yaml"
    ubuntu_file.write_text(yaml.safe_dump(ubuntu, sort_keys=False), encoding="utf-8")
    debian_file.write_text(yaml.safe_dump(debian, sort_keys=False), encoding="utf-8")
    not_ready = run_case(ubuntu_file, "ubuntu/24.04/server/default/docker", tmp / "ubuntu-out", binary)
    assert_verdict(not_ready, "not_ready", "host Ubuntu 24.04 default")
    ready = run_case(debian_file, "debian/13/server/default/docker", tmp / "debian-out", binary)
    assert_verdict(ready, "ready", "host Debian 13 default")


def openssl_case(version: str, platform: str, role: str, harness: str) -> dict:
    base = {
        "version": version,
        "platform": platform,
        "role": role,
        "harness": harness,
        "config": "default",
    }
    if harness == "server-tls":
        base.update({"target": "tls://subject:4433", "check": "tls"})
    elif harness == "client-tls":
        base.update(
            {
                "target": "https://subject:8443/cdn-cgi/trace",
                "check": "outbound-tls",
                "client_file": "harness/clients/openssl/request.sh",
                "client_command": "sh /pq-index/clients/openssl/request.sh https://subject:8443/cdn-cgi/trace",
            }
        )
    return base


def selftest_server_tls(binary: Path, tmp: Path) -> None:
    ready_product = product_yaml(
        "openssl",
        "OpenSSL",
        [openssl_case("3.5", "docker.io/alpine/openssl:3.5.10", "server", "server-tls")],
    )
    not_ready_product = product_yaml(
        "openssl",
        "OpenSSL",
        [openssl_case("3.1", "docker.io/alpine/openssl:3.1.4", "server", "server-tls")],
    )
    ready_file = tmp / "openssl-ready.yaml"
    not_ready_file = tmp / "openssl-not-ready.yaml"
    ready_file.write_text(yaml.safe_dump(ready_product, sort_keys=False), encoding="utf-8")
    not_ready_file.write_text(yaml.safe_dump(not_ready_product, sort_keys=False), encoding="utf-8")
    result = run_case(
        ready_file, "openssl/3.5/server/default/docker", tmp / "ready", binary
    )
    assert_verdict(result, "ready", "server-tls OpenSSL 3.5.10")
    result = run_case(
        not_ready_file, "openssl/3.1/server/default/docker", tmp / "not-ready", binary
    )
    assert_verdict(result, "not_ready", "server-tls OpenSSL 3.1.4")


def selftest_client_tls(binary: Path, tmp: Path) -> None:
    ready_product = product_yaml(
        "openssl",
        "OpenSSL",
        [openssl_case("3.5", "docker.io/alpine/openssl:3.5.10", "client", "client-tls")],
    )
    not_ready_product = product_yaml(
        "openssl",
        "OpenSSL",
        [openssl_case("3.1", "docker.io/alpine/openssl:3.1.4", "client", "client-tls")],
    )
    ready_file = tmp / "openssl-ready.yaml"
    not_ready_file = tmp / "openssl-not-ready.yaml"
    ready_file.write_text(yaml.safe_dump(ready_product, sort_keys=False), encoding="utf-8")
    not_ready_file.write_text(yaml.safe_dump(not_ready_product, sort_keys=False), encoding="utf-8")
    result = run_case(
        ready_file, "openssl/3.5/client/default/docker", tmp / "ready", binary
    )
    assert_verdict(result, "ready", "client-tls OpenSSL 3.5.10")
    result = run_case(
        not_ready_file, "openssl/3.1/client/default/docker", tmp / "not-ready", binary
    )
    assert_verdict(result, "not_ready", "client-tls OpenSSL 3.1.4")


def selftest_server_ssh(binary: Path, tmp: Path) -> None:
    image = "pq-index-ssh-selftest"
    subprocess.run(
        [
            "docker",
            "build",
            "-f",
            str(ROOT / "index" / "harness" / "server-ssh" / "selftest.Dockerfile"),
            "-t",
            image,
            str(ROOT),
        ],
        check=True,
        stdout=subprocess.DEVNULL,
    )
    ready_product = product_yaml(
        "openssh",
        "OpenSSH",
        [
            {
                "version": "10.0",
                "platform": image,
                "platform_family": "docker",
                "role": "server",
                "harness": "server-ssh",
                "target": "ssh://subject:22",
                "check": "ssh",
                "config": "default",
            }
        ],
    )
    not_ready_product = product_yaml(
        "openssh",
        "OpenSSH",
        [
            {
                "version": "10.0",
                "platform": image,
                "platform_family": "docker",
                "role": "server",
                "harness": "server-ssh",
                "target": "ssh://subject:22",
                "check": "ssh",
                "config": "classical-kex",
                "config_label": "KexAlgorithms curve25519-sha256,diffie-hellman-group-exchange-sha256",
                "config_file": "harness/server-ssh/openssh/classical-kex.conf",
                "config_doc": "https://man.openbsd.org/sshd_config#KexAlgorithms",
            }
        ],
    )
    ready_file = tmp / "ssh-ready.yaml"
    not_ready_file = tmp / "ssh-not-ready.yaml"
    ready_file.write_text(yaml.safe_dump(ready_product, sort_keys=False), encoding="utf-8")
    not_ready_file.write_text(yaml.safe_dump(not_ready_product, sort_keys=False), encoding="utf-8")
    result = run_case(
        ready_file, "openssh/10.0/server/default/docker", tmp / "ready", binary
    )
    assert_verdict(result, "ready", "server-ssh OpenSSH default")
    result = run_case(
        not_ready_file,
        "openssh/10.0/server/classical-kex/docker",
        tmp / "not-ready",
        binary,
    )
    assert_verdict(result, "not_ready", "server-ssh OpenSSH classical-kex")


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--harness",
        choices=["host", "server-tls", "client-tls", "server-ssh"],
        required=True,
    )
    parser.add_argument(
        "--pq-doctor-bin",
        type=Path,
        default=Path(os.environ.get("PQ_DOCTOR_BIN", ROOT / "dist" / "pq-doctor")),
    )
    args = parser.parse_args()
    binary = args.pq_doctor_bin.resolve()
    if not binary.exists():
        raise SystemExit(f"pq-doctor binary not found: {binary}")
    with tempfile.TemporaryDirectory(prefix="pq-index-selftest-") as tmp_name:
        tmp = Path(tmp_name)
        if args.harness == "host":
            selftest_host(binary, tmp)
        elif args.harness == "server-tls":
            selftest_server_tls(binary, tmp)
        elif args.harness == "client-tls":
            selftest_client_tls(binary, tmp)
        elif args.harness == "server-ssh":
            selftest_server_ssh(binary, tmp)
    print(f"selftest ok: {args.harness}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
