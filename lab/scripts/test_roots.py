#!/usr/bin/env python3
"""Check that root SHA-256 values agree on the landing page, /roots/ JSON,
/roots/<file>, and the repository roots.json, are computed over DER, and
reproduce with the one-line command printed by the service.
"""
from __future__ import annotations

import argparse
import hashlib
import html
import json
import os
import re
import shutil
import signal
import socket
import subprocess
import tempfile
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]


def openssl_request(openssl: str, port: int, root: Path, path: str) -> bytes:
    req = f"GET {path} HTTP/1.1\r\nHost: lab.postquantumindex.org\r\nConnection: close\r\n\r\n".encode()
    proc = subprocess.run(
        [
            openssl, "s_client", "-connect", f"127.0.0.1:{port}",
            "-servername", "lab.postquantumindex.org", "-CAfile", str(root),
            "-groups", "X25519MLKEM768", "-tls1_3", "-quiet",
        ],
        input=req,
        capture_output=True,
        timeout=15,
    )
    out = proc.stdout
    i = out.find(b"\r\n\r\n")
    if i < 0:
        raise AssertionError(proc.stderr.decode("latin1", "replace")[-400:])
    return out[i + 4:]


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--binary", default=str(ROOT / "target" / "debug" / "pq-lab"))
    ap.add_argument("--config", default=str(ROOT / "lab" / ".dev" / "config.toml"))
    args = ap.parse_args()
    openssl = os.environ.get("OPENSSL_BIN", "openssl")
    config = Path(args.config)
    text = config.read_text(encoding="utf-8")
    roots = Path(re.search(r'roots_dir\s*=\s*"([^"]+)"', text).group(1))
    public_root = roots / "public.pem"
    prod_roots = ROOT / "lab" / "testca" / "roots"
    prod_manifest = ROOT / "lab" / "testca" / "roots.json"
    tmp = Path(tempfile.mkdtemp(prefix="pq-lab-roots-"))
    state = tmp / "state"
    state.mkdir()
    cfg = tmp / "config.toml"
    new_text = re.sub(r'^listen\s*=.*$', 'listen = "127.0.0.1:8444"', text, flags=re.M)
    new_text = re.sub(r'^metrics_listen\s*=.*$', 'metrics_listen = "127.0.0.1:9102"', new_text, flags=re.M)
    new_text = re.sub(r'^roots_dir\s*=.*$', f'roots_dir = "{prod_roots}"', new_text, flags=re.M)
    new_text = re.sub(r'^status_file\s*=.*$', f'status_file = "{state / "status.json"}"', new_text, flags=re.M)
    new_text = re.sub(r'^counters_file\s*=.*$', f'counters_file = "{state / "counters.json"}"', new_text, flags=re.M)
    cfg.write_text(new_text, encoding="utf-8")
    log = open(tmp / "service.out", "w")
    proc = subprocess.Popen([args.binary, "--config", str(cfg)], stdout=log, stderr=log)
    failures: list[str] = []
    try:
        for _ in range(100):
            try:
                with socket.create_connection(("127.0.0.1", 8444), timeout=0.2):
                    break
            except OSError:
                time.sleep(0.1)
        else:
            raise SystemExit("service did not start on 8444")
        landing = openssl_request(openssl, 8444, public_root, "/").decode("utf-8")
        roots_json = json.loads(openssl_request(openssl, 8444, public_root, "/roots/").decode("utf-8"))
        repo_manifest = json.loads(prod_manifest.read_text(encoding="utf-8"))
        repo_by_file = {r["file"]: r["sha256"] for r in repo_manifest["roots"]}
        api_by_file = {r["file"]: r["sha256"] for r in roots_json["roots"]}
        assert "DER-encoded certificate" in roots_json["sha256_over"], roots_json.get("sha256_over")
        assert "outform DER" in roots_json["reproduce"], roots_json.get("reproduce")
        assert "DER-encoded certificate" in landing
        assert "outform DER" in landing
        assert "openssl dgst -sha256" in landing or "sha256sum" in landing
        assert roots_json["reproduce"] in html.unescape(landing), "printed reproduction command missing from landing page"
        assert set(repo_by_file) == set(api_by_file), (set(repo_by_file), set(api_by_file))
        key_types = roots_json.get("key_types") or []
        by_role_name = {(r["role"], r["name"]): r["key_type"] for r in key_types}
        for role, name, expected in [
            ("root", "classical", "EC P-384 (secp384r1)"),
            ("root", "mldsa44", "ML-DSA-44"),
            ("root", "mldsa65", "ML-DSA-65"),
            ("root", "mldsa87", "ML-DSA-87"),
            ("intermediate", "classical-int", "EC P-384 (secp384r1)"),
            ("intermediate", "mldsa44-int", "ML-DSA-44"),
            ("intermediate", "mldsa65-int", "ML-DSA-65"),
            ("intermediate", "mldsa87-int", "ML-DSA-87"),
            ("leaf", "public", "EC P-384 (secp384r1)"),
            ("leaf", "mixed", "ML-DSA-65"),
        ]:
            if by_role_name.get((role, name)) != expected:
                failures.append(f"key_types {role}/{name}: got {by_role_name.get((role, name))!r}, want {expected!r}")
        for r in roots_json["roots"]:
            expected = by_role_name.get(("root", r["name"]))
            if r.get("key_type") != expected:
                failures.append(f"root {r['name']} key_type {r.get('key_type')!r} != table {expected!r}")
        readme = (ROOT / "lab" / "README.md").read_text(encoding="utf-8")
        for role, name, expected in [
            ("root", "classical", "EC P-384 (secp384r1)"),
            ("intermediate", "classical-int", "EC P-384 (secp384r1)"),
            ("leaf", "public", "EC P-384 (secp384r1)"),
        ]:
            if f"| {role} | `{name}` | {expected} |" not in readme:
                failures.append(f"README key table missing {role}/{name} {expected}")
        for pem in sorted(prod_roots.glob("*.pem")):
            name = pem.name
            # Run the exact one-line command printed by /roots/ with file substituted.
            cmd = roots_json["reproduce"].replace("<file>.pem", str(pem))
            out = subprocess.run(
                ["bash", "-c", cmd], capture_output=True, text=True, check=True
            ).stdout.split()[0].lower()
            repo_val = repo_by_file.get(name)
            api_val = api_by_file.get(name)
            if not (out == repo_val == api_val):
                failures.append(f"{name}: computed={out} repo={repo_val} api={api_val}")
            if repo_val and repo_val not in landing:
                failures.append(f"{name}: fingerprint {repo_val} missing from landing page")
            if f"/roots/{name}" not in landing:
                failures.append(f"{name}: direct /roots/{name} link missing from landing page")
            # Direct PEM download must equal the committed root verbatim.
            served = openssl_request(openssl, 8444, public_root, f"/roots/{name}")
            if served != pem.read_bytes():
                failures.append(f"{name}: /roots/{name} body differs from lab/testca/roots/{name}")
            api_pem = next(r["pem"] for r in roots_json["roots"] if r["file"] == name)
            if api_pem != pem.read_text(encoding="utf-8"):
                failures.append(f"{name}: /roots/ JSON PEM differs from committed root")
            # The JSON manifest's PEM also matches.
            repo_pem = next(r["pem"] for r in repo_manifest["roots"] if r["file"] == name)
            if repo_pem != pem.read_text(encoding="utf-8"):
                failures.append(f"{name}: lab/testca/roots.json PEM differs from committed root")
        # Verify DER really differs from SHA-256 over the PEM bytes for at least one root.
        pem = prod_roots / "mldsa65.pem"
        pem_hash = hashlib.sha256(pem.read_bytes()).hexdigest()
        if pem_hash == repo_by_file.get("mldsa65.pem"):
            failures.append("fingerprint appears to be over PEM bytes, not DER")
        if repo_by_file.get("classical.pem") == hashlib.sha256((prod_roots / "classical.pem").read_bytes()).hexdigest():
            failures.append("classical fingerprint appears to be over PEM bytes, not DER")
    except Exception as e:  # noqa: BLE001
        failures.append(str(e))
    finally:
        proc.send_signal(signal.SIGTERM)
        try:
            proc.wait(timeout=8)
        except subprocess.TimeoutExpired:
            proc.kill()
        log.close()
        shutil.rmtree(tmp, ignore_errors=True)
    if failures:
        print("root fingerprint test FAILED:", failures)
        return 1
    print(
        f"root fingerprint test passed: {len(list(prod_roots.glob('*.pem')))} roots agree on page, /roots/, /roots/<file>, repo and DER command"
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
