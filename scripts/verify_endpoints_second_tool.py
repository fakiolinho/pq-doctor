#!/usr/bin/env python3
"""Second-tool check for negative public endpoints with OpenSSL s_client."""

from __future__ import annotations

import argparse
import json
import re
import subprocess
from datetime import datetime, timezone
from pathlib import Path

DEFAULT_HOSTS = ["github.com", "api.github.com", "acme-v02.api.letsencrypt.org", "ubuntu.com"]


def run(openssl: str, host: str, extra: list[str]) -> tuple[str, int, str]:
    cmd = [openssl, "s_client", "-connect", f"{host}:443", "-servername", host, "-tls1_3", *extra]
    proc = subprocess.run(cmd, input="", capture_output=True, text=True, timeout=30)
    out = proc.stdout + proc.stderr
    return " ".join(cmd), proc.returncode, out


def pick(output: str) -> list[str]:
    keys = ("Peer Temp Key", "Negotiated TLS1.3 group", "New, ", "Protocol:", "ssl/tls alert", "Cipher is")
    return [line.strip() for line in output.splitlines() if any(k in line for k in keys)]


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--openssl", default="openssl")
    parser.add_argument("--out", type=Path, default=Path("index/results/evidence/endpoints-second-tool.json"))
    parser.add_argument("--hosts", nargs="*", default=DEFAULT_HOSTS)
    args = parser.parse_args()
    version = subprocess.run([args.openssl, "version"], capture_output=True, text=True, check=True).stdout.strip()
    checks = []
    for host in args.hosts:
        default_cmd, default_rc, default_out = run(args.openssl, host, [])
        hybrid_cmd, hybrid_rc, hybrid_out = run(args.openssl, host, ["-groups", "X25519MLKEM768"])
        default_lines = pick(default_out)
        hybrid_lines = pick(hybrid_out)
        confirmed = (
            any("Peer Temp Key: X25519" in line for line in default_lines)
            and any("alert handshake failure" in line for line in hybrid_lines)
        )
        checks.append({
            "host": host,
            "port": 443,
            "default_command": default_cmd,
            "default_exit_code": default_rc,
            "default_observed": default_lines,
            "hybrid_only_command": hybrid_cmd,
            "hybrid_only_exit_code": hybrid_rc,
            "hybrid_only_observed": hybrid_lines,
            "confirmed_classical_x25519": confirmed,
        })
    doc = {
        "format": "postquantumindex-endpoint-second-tool/1",
        "checked_at": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "openssl_version": version,
        "claim": "The four negative public endpoints negotiate classical X25519 on TLS 1.3 and reject a client offering only X25519MLKEM768.",
        "checks": checks,
    }
    args.out.parent.mkdir(parents=True, exist_ok=True)
    args.out.write_text(json.dumps(doc, indent=2) + "\n", encoding="utf-8")
    for check in checks:
        print(check["host"], check["confirmed_classical_x25519"])
    return 0 if all(c["confirmed_classical_x25519"] for c in checks) else 1


if __name__ == "__main__":
    raise SystemExit(main())
