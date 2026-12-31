#!/usr/bin/env python3
"""Extract every command block from the rendered landing page and run it
against a local pq-lab instance on port 443.

Run as root in a throwaway Linux container: it maps the lab hostnames in
/etc/hosts and points the default trust store at the dev public root for this
test only. Each command runs in its own empty directory. ML-DSA and mixed
blocks must show two lines (download the root PEM from /roots/, then use it);
public-host blocks must not pass a private CA file.
"""
from __future__ import annotations

import argparse
import html
import os
import re
import shutil
import signal
import socket
import subprocess
import sys
import tempfile
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
HOSTS = [
    "lab.postquantumindex.org",
    "hello.lab.postquantumindex.org",
    "pq-only.lab.postquantumindex.org",
    "p384-only.lab.postquantumindex.org",
    "classical.lab.postquantumindex.org",
    "mldsa44.lab.postquantumindex.org",
    "mldsa65.lab.postquantumindex.org",
    "mldsa87.lab.postquantumindex.org",
    "mixed.lab.postquantumindex.org",
]
ROOT_FOR_HOST = {
    "mldsa44.lab.postquantumindex.org": "mldsa44.pem",
    "mldsa65.lab.postquantumindex.org": "mldsa65.pem",
    "mldsa87.lab.postquantumindex.org": "mldsa87.pem",
    "mixed.lab.postquantumindex.org": "classical.pem",
}


def parse_config(path: Path):
    text = path.read_text(encoding="utf-8")
    port = int(re.search(r'listen\s*=\s*"[^"]*:(\d+)"', text).group(1))
    roots = Path(re.search(r'roots_dir\s*=\s*"([^"]+)"', text).group(1))
    return text, port, roots


def fetch_landing(port: int, public_root: Path, openssl: str) -> str:
    cmd = [
        openssl, "s_client", "-connect", f"127.0.0.1:{port}",
        "-servername", "lab.postquantumindex.org", "-CAfile", str(public_root),
        "-groups", "X25519MLKEM768", "-tls1_3", "-quiet",
    ]
    req = b"GET / HTTP/1.1\r\nHost: lab.postquantumindex.org\r\nConnection: close\r\n\r\n"
    proc = subprocess.run(cmd, input=req, capture_output=True, timeout=15)
    out = proc.stdout
    i = out.find(b"\r\n\r\n")
    if i < 0:
        raise AssertionError(proc.stderr.decode("latin1", "replace")[-500:])
    return out[i + 4:].decode("utf-8")


def extract_host_blocks(page: str) -> list[tuple[str, list[str]]]:
    parts = page.split('<div class="host">')[1:]
    if len(parts) != len(HOSTS):
        raise AssertionError(f"expected {len(HOSTS)} host sections, found {len(parts)}")
    out = []
    for part in parts:
        m = re.search(r"<h3><code>([^<]+)</code></h3>", part)
        if not m:
            raise AssertionError("host section without hostname")
        hostname = html.unescape(m.group(1))
        blocks = [
            html.unescape(b)
            for b in re.findall(r"<pre><code[^>]*>(.*?)</code></pre>", part, re.S)
        ]
        if len(blocks) != 3:
            raise AssertionError(
                f"{hostname}: expected 3 command blocks (curl, openssl, pq-doctor), got {len(blocks)}"
            )
        out.append((hostname, blocks))
    names = [h for h, _ in out]
    if names != HOSTS:
        raise AssertionError(f"unexpected hostname order: {names}")
    return out


def check_command_shapes(hostname: str, blocks: list[str]) -> None:
    curl_cmd, openssl_cmd, doctor_cmd = blocks
    root_file = ROOT_FOR_HOST.get(hostname)
    if root_file is None:
        for label, cmd in (("curl", curl_cmd), ("openssl", openssl_cmd), ("pq-doctor", doctor_cmd)):
            if "-CAfile" in cmd or "--cacert" in cmd:
                raise AssertionError(f"{hostname} {label}: public host must use default trust store, got {cmd!r}")
            if "/roots/" in cmd:
                raise AssertionError(f"{hostname} {label}: public host must not download a test root")
        return
    download = f"curl -sS https://lab.postquantumindex.org/roots/{root_file} -o {root_file}"
    for label, cmd in (("curl", curl_cmd), ("openssl", openssl_cmd)):
        lines = cmd.splitlines()
        if len(lines) != 2:
            raise AssertionError(f"{hostname} {label}: expected two lines, got {cmd!r}")
        if lines[0] != download:
            raise AssertionError(f"{hostname} {label}: first line must download {root_file}, got {lines[0]!r}")
        if root_file not in lines[1]:
            raise AssertionError(f"{hostname} {label}: second line must use local {root_file}")
    if "--cacert" not in curl_cmd.splitlines()[1] or "-CAfile" not in openssl_cmd.splitlines()[1]:
        raise AssertionError(f"{hostname}: must verify the test chain with its downloaded root")
    if "-CAfile" in doctor_cmd or "--cacert" in doctor_cmd or "/roots/" in doctor_cmd:
        raise AssertionError(f"{hostname} pq-doctor: must be a single probe command using the signed test chain")
    if hostname == "mldsa87.lab.postquantumindex.org":
        if "--curves SecP384r1MLKEM1024" not in curl_cmd:
            raise AssertionError("mldsa87 curl command must force SecP384r1MLKEM1024")
        if "-groups SecP384r1MLKEM1024" not in openssl_cmd:
            raise AssertionError("mldsa87 openssl command must force SecP384r1MLKEM1024")
    if hostname == "mixed.lab.postquantumindex.org" and "/roots/classical.pem" not in curl_cmd:
        raise AssertionError("mixed host must use classical.pem root")


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--binary", default=str(ROOT / "target" / "debug" / "pq-lab"))
    ap.add_argument("--config", default=str(ROOT / "lab" / ".dev" / "config.toml"))
    ap.add_argument("--pq-doctor", default=str(ROOT / "target" / "debug" / "pq-doctor"))
    args = ap.parse_args()
    if os.geteuid() != 0:
        print(
            "error: test_page_commands.py must run as root (it edits /etc/hosts and binds 443)",
            file=sys.stderr,
        )
        return 2
    openssl = os.environ.get("OPENSSL_BIN", "openssl")
    config = Path(args.config)
    text, _old_port, roots = parse_config(config)
    public_root = roots / "public.pem"
    if not public_root.is_file():
        raise SystemExit(f"missing dev public root {public_root}")
    tmp = Path(tempfile.mkdtemp(prefix="pq-lab-pagecmd-"))
    new_config = tmp / "config.toml"
    state = tmp / "state"
    state.mkdir()
    new_text = re.sub(r'^listen\s*=.*$', 'listen = "0.0.0.0:443"', text, flags=re.M)
    new_text = re.sub(r'^metrics_listen\s*=.*$', 'metrics_listen = "127.0.0.1:9102"', new_text, flags=re.M)
    new_text = re.sub(r'^status_file\s*=.*$', f'status_file = "{state / "status.json"}"', new_text, flags=re.M)
    new_text = re.sub(r'^counters_file\s*=.*$', f'counters_file = "{state / "counters.json"}"', new_text, flags=re.M)
    new_config.write_text(new_text, encoding="utf-8")

    hosts_file = Path("/etc/hosts")
    hosts_backup = hosts_file.read_text(encoding="utf-8")
    added = "\n# pq-lab page command test (temporary)\n" + "\n".join(
        f"127.0.0.1 {h}" for h in HOSTS
    ) + "\n"
    proc = None
    log = None
    failures: list[str] = []
    try:
        hosts_file.write_text(hosts_backup + added, encoding="utf-8")
        log = open(tmp / "service.out", "w")
        proc = subprocess.Popen([args.binary, "--config", str(new_config)], stdout=log, stderr=log)
        for _ in range(100):
            try:
                with socket.create_connection(("127.0.0.1", 443), timeout=0.2):
                    break
            except OSError:
                time.sleep(0.1)
        else:
            raise SystemExit("local service did not start on port 443")

        page = fetch_landing(443, public_root, openssl)
        host_blocks = extract_host_blocks(page)
        for hostname, blocks in host_blocks:
            check_command_shapes(hostname, blocks)

        bin_dir = tmp / "bin"
        bin_dir.mkdir()
        openssl_path = Path(openssl)
        if openssl_path.name != "openssl" or not shutil.which("openssl"):
            os.symlink(openssl_path.resolve(), bin_dir / "openssl")
        env = dict(os.environ)
        env["SSL_CERT_FILE"] = str(public_root)
        env["CURL_CA_BUNDLE"] = str(public_root)
        doctor_src = Path(args.pq_doctor).resolve()
        if not doctor_src.is_file():
            raise AssertionError(f"pq-doctor binary not found: {doctor_src}")
        os.symlink(doctor_src, bin_dir / "pq-doctor")
        env["PATH"] = f"{bin_dir}:{env.get('PATH', '')}"

        ran = 0
        index = 0
        for hostname, blocks in host_blocks:
            for kind, command in zip(("curl", "openssl", "pq-doctor"), blocks):
                clean = tmp / f"clean-{index}"
                index += 1
                clean.mkdir()
                shell = "set -euo pipefail\n" + command
                r = subprocess.run(
                    ["bash", "-c", shell], cwd=clean, env=env, capture_output=True, text=True, timeout=60
                )
                if r.returncode != 0:
                    failures.append(f"{hostname} {kind}: exit {r.returncode}: {r.stderr.strip()[-300:]}")
                    continue
                if kind in ("curl", "openssl"):
                    if '"service":"pq-lab"' not in r.stdout and '"service": "pq-lab"' not in r.stdout:
                        failures.append(f"{hostname} {kind}: output is not handshake JSON: {r.stdout[:160]!r}")
                        continue
                elif '"findings"' not in r.stdout:
                    failures.append(f"{hostname} pq-doctor: output is not probe JSON: {r.stdout[:160]!r}")
                    continue
                ran += 1
                print(f"OK {hostname} {kind}")
        if ran != len(HOSTS) * 3:
            raise AssertionError(f"ran {ran}/{len(HOSTS) * 3} commands")
    except Exception as e:  # noqa: BLE001
        failures.append(str(e))
    finally:
        hosts_file.write_text(hosts_backup, encoding="utf-8")
        if proc is not None:
            proc.send_signal(signal.SIGTERM)
            try:
                proc.wait(timeout=8)
            except subprocess.TimeoutExpired:
                proc.kill()
        if log is not None:
            log.close()
        shutil.rmtree(tmp, ignore_errors=True)
    if failures:
        print("page command test FAILED:", file=sys.stderr)
        for f in failures:
            print("  - " + f, file=sys.stderr)
        return 1
    print(f"page command test passed: ran {len(HOSTS) * 3} commands from the rendered landing page")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
