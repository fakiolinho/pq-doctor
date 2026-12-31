#!/usr/bin/env python3
"""Host self-probe: openssl s_client every 5 minutes for every hostname,
written to the status file behind GET /status. Uses no visitor data."""
from __future__ import annotations

import json
import os
import re
import subprocess
import sys
import tempfile
from datetime import datetime, timezone
from pathlib import Path

HOSTNAMES = Path(os.environ.get("PQ_LAB_HOSTNAMES", "/etc/pq-lab/hostnames.json"))
STATUS = Path(os.environ.get("PQ_LAB_STATUS", "/var/lib/pq-lab/status.json"))
ROOTS = Path(os.environ.get("PQ_LAB_ROOTS", "/etc/pq-lab/roots"))
PORT = int(os.environ.get("PQ_LAB_PORT", "443"))
OPENSSL = os.environ.get("PQ_LAB_OPENSSL", "openssl")
PUBLIC_CA = os.environ.get("PQ_LAB_PUBLIC_CA", "/etc/ssl/certs/ca-certificates.crt")


def groups_for(host: dict) -> str:
    if host["id"] == "mldsa87":
        return "SecP384r1MLKEM1024"
    if host["id"] == "classical":
        return "X25519"
    return "X25519MLKEM768"


def root_for(host: dict) -> str:
    if host["certificate"] == "public":
        return PUBLIC_CA
    name = "classical" if host["certificate"] == "mixed" else host["certificate"]
    return str(ROOTS / f"{name}.pem")


def probe(host: dict) -> tuple[bool, str]:
    cmd = [
        OPENSSL, "s_client", "-connect", f"127.0.0.1:{PORT}",
        "-servername", host["hostname"], "-CAfile", root_for(host),
        "-groups", groups_for(host), "-tls1_3",
    ]
    try:
        proc = subprocess.run(cmd, input=b"", capture_output=True, timeout=10)
    except Exception as e:  # noqa: BLE001
        return False, f"probe error: {e}"
    text = (proc.stdout + proc.stderr).decode("latin1", "replace")
    verify = re.search(r"Verify return code: (\d+) \(([^)]*)\)", text)
    group = re.search(r"Negotiated TLS1\.3 group:\s*(\S+)", text)
    sig = re.search(r"Peer signature type:\s*(\S+)", text)
    alert = re.search(r"alert ([a-z_ ]+)", text)
    if not verify or verify.group(1) != "0":
        why = alert.group(1).strip() if alert else (verify.group(2) if verify else "handshake failed")
        return False, f"handshake failed: {why}"
    parts = ["TLS 1.3"]
    if group:
        parts.append(group.group(1))
    if sig:
        parts.append(f"sig={sig.group(1)}")
    return True, " ".join(parts)


def main() -> int:
    shared = json.loads(HOSTNAMES.read_text(encoding="utf-8"))
    results = {}
    for host in shared["hostnames"]:
        ok, detail = probe(host)
        if host["id"] == "base":
            # The base host answers GET / with the landing page; /hello.json is
            # still the handshake JSON. The TLS probe already covers it.
            pass
        results[host["id"]] = {"ok": ok, "detail": detail}
    status = {
        "last_probe": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "results": results,
    }
    STATUS.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp = tempfile.mkstemp(prefix=".status.", dir=str(STATUS.parent))
    with os.fdopen(fd, "w", encoding="utf-8") as f:
        json.dump(status, f, indent=2, sort_keys=True)
        f.write("\n")
    os.replace(tmp, STATUS)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
