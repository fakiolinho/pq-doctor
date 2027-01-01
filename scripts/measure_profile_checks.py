#!/usr/bin/env python3
"""Measure K2, K3, A5 and A6 for one client-tls row with v2 controls.

Runs real Docker handshakes against two reference peers (OpenSSL and Go
crypto/tls), three repetitions each, after the B7 controls. Writes structured
results and raw client/server logs under
index/results/evidence/profile-checks-v2/<case-slug>/ without touching the
published 1.1.7 snapshot or package files.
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
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT / "scripts") not in sys.path:
    sys.path.insert(0, str(ROOT / "scripts"))
if str(ROOT / "index" / "harness") not in sys.path:
    sys.path.insert(0, str(ROOT / "index" / "harness"))

import index_lib as lib  # noqa: E402
import v2  # noqa: E402

OPENSSL_IMAGE = "alpine/openssl:3.5.10"
OPENSSL_STACK = "OpenSSL 3.5.10"
GO_BUILDER = "golang:1.27"
GO_RUNTIME = "golang:1.27"
GO_STACK = "Go 1.27.5 crypto/tls"
HRR_RANDOM = bytes.fromhex("cf21ad74e59a6111be1d8c021e65b891c2a211167abb8c5e079e09e2c8a8339c")
REPEATS = 3

GROUP_IDS = {
    0x0017: "SecP256r1",
    0x0018: "SecP384r1",
    0x0019: "SecP521r1",
    0x001D: "X25519",
    0x001E: "X448",
    0x0200: "MLKEM512",
    0x0201: "MLKEM768",
    0x0202: "MLKEM1024",
    0x11EB: "SecP256r1MLKEM768",
    0x11EC: "X25519MLKEM768",
    0x11ED: "SecP384r1MLKEM1024",
    0x6399: "X25519Kyber768Draft00",
}
CIPHER_IDS = {
    0x1301: "TLS_AES_128_GCM_SHA256",
    0x1302: "TLS_AES_256_GCM_SHA384",
    0x1303: "TLS_CHACHA20_POLY1305_SHA256",
    0x1304: "TLS_AES_128_CCM_SHA256",
    0x1305: "TLS_AES_128_CCM_8_SHA256",
}
VERSION_IDS = {
    0x0303: "TLS 1.2",
    0x0304: "TLS 1.3",
}
ALPN_IDS = {
    b"h2": "h2",
    b"http/1.1": "http/1.1",
}


def run(cmd: list[str], *, timeout: int = 180, check: bool = True) -> subprocess.CompletedProcess[str]:
    proc = subprocess.run(cmd, text=True, capture_output=True, timeout=timeout)
    if check and proc.returncode != 0:
        raise RuntimeError(f"command failed ({proc.returncode}): {' '.join(cmd)}\n{proc.stdout}\n{proc.stderr}")
    return proc


def sha256_file(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def ensure_image(image: str) -> str:
    """Return a local Docker image ref, building dockerfile:<path> refs once."""
    if image.startswith("dockerfile:"):
        dockerfile = ROOT / image.split(":", 1)[1]
        if not dockerfile.is_file():
            raise RuntimeError(f"Dockerfile not found: {dockerfile}")
        tag = "pq-profile-build-" + sha256_file(dockerfile)[:12]
        inspect = run(["docker", "image", "inspect", tag], check=False)
        if inspect.returncode == 0:
            return tag
        run(["docker", "build", "-f", str(dockerfile), "-t", tag, str(ROOT)], timeout=900)
        return tag
    inspect = run(["docker", "image", "inspect", image], check=False)
    if inspect.returncode != 0:
        run(["docker", "pull", image], timeout=600)
    return image


def rel(path: Path) -> str:
    try:
        return str(path.resolve().relative_to(ROOT))
    except ValueError:
        return str(path)


def group_name(value: int) -> str:
    return GROUP_IDS.get(value, f"0x{value:04x}")


def version_name(value: int) -> str:
    return VERSION_IDS.get(value, f"0x{value:04x}")


def cipher_name(value: int) -> str:
    return CIPHER_IDS.get(value, f"0x{value:04x}")


def _trace_payload(lines: list[str], start: int, declared_len: int) -> bytes:
    out: list[int] = []
    for line in lines[start + 1 :]:
        if not line.startswith("    "):
            break
        match = re.match(r"^\s+(?:[0-9a-fA-F]{4} - )?((?:[0-9a-fA-F]{2}[ -]*)+)(?:\s{2,}.*)?$", line)
        if not match:
            break
        out.extend(int(token, 16) for token in re.findall(r"[0-9a-fA-F]{2}", match.group(1)))
        if len(out) >= declared_len:
            break
    return bytes(out[:declared_len])


def _parse_extensions(data: bytes) -> dict[int, bytes]:
    exts: dict[int, bytes] = {}
    pos = 0
    while pos + 4 <= len(data):
        ext_type = int.from_bytes(data[pos : pos + 2], "big")
        ext_len = int.from_bytes(data[pos + 2 : pos + 4], "big")
        value = data[pos + 4 : pos + 4 + ext_len]
        exts[ext_type] = value
        pos += 4 + ext_len
    return exts


def _parse_supported_groups(value: bytes) -> list[str]:
    if len(value) < 2:
        return []
    length = int.from_bytes(value[:2], "big")
    payload = value[2 : 2 + length]
    groups: list[str] = []
    for pos in range(0, len(payload) - 1, 2):
        name = group_name(int.from_bytes(payload[pos : pos + 2], "big"))
        if name not in groups:
            groups.append(name)
    return groups


def _parse_key_share(value: bytes, *, server: bool) -> list[str]:
    if not value:
        return []
    if server:
        if len(value) < 2:
            return []
        return [group_name(int.from_bytes(value[:2], "big"))]
    if len(value) < 2:
        return []
    length = int.from_bytes(value[:2], "big")
    payload = value[2 : 2 + length]
    groups: list[str] = []
    pos = 0
    while pos + 4 <= len(payload):
        name = group_name(int.from_bytes(payload[pos : pos + 2], "big"))
        share_len = int.from_bytes(payload[pos + 2 : pos + 4], "big")
        pos += 4 + share_len
        if name not in groups:
            groups.append(name)
    return groups


def _parse_supported_versions(value: bytes, *, server: bool) -> list[str]:
    if not value:
        return []
    if server:
        if len(value) < 2:
            return []
        return [version_name(int.from_bytes(value[:2], "big"))]
    if len(value) < 1:
        return []
    length = value[0]
    payload = value[1 : 1 + length]
    versions: list[str] = []
    for pos in range(0, len(payload) - 1, 2):
        name = version_name(int.from_bytes(payload[pos : pos + 2], "big"))
        if name not in versions:
            versions.append(name)
    return versions


def _parse_alpn(value: bytes) -> list[str]:
    if len(value) < 2:
        return []
    length = int.from_bytes(value[:2], "big")
    payload = value[2 : 2 + length]
    out: list[str] = []
    pos = 0
    while pos < len(payload):
        item_len = payload[pos]
        raw = payload[pos + 1 : pos + 1 + item_len]
        pos += 1 + item_len
        out.append(ALPN_IDS.get(raw, raw.decode("ascii", "replace")))
    return out


def _parse_client_hello(body: bytes) -> dict[str, Any]:
    if len(body) < 39:
        return {}
    session_len = body[34]
    pos = 35 + session_len
    if pos + 2 > len(body):
        return {}
    cipher_len = int.from_bytes(body[pos : pos + 2], "big")
    pos += 2
    cipher_bytes = body[pos : pos + cipher_len]
    ciphers = [
        cipher_name(int.from_bytes(cipher_bytes[i : i + 2], "big"))
        for i in range(0, len(cipher_bytes) - 1, 2)
    ]
    pos += cipher_len
    if pos >= len(body):
        return {}
    comp_len = body[pos]
    pos += 1 + comp_len
    if pos + 2 > len(body):
        return {}
    ext_len = int.from_bytes(body[pos : pos + 2], "big")
    pos += 2
    exts = _parse_extensions(body[pos : pos + ext_len])
    supported_versions = _parse_supported_versions(exts.get(0x002B, b""), server=False)
    if not supported_versions:
        supported_versions = [version_name(int.from_bytes(body[:2], "big"))]
    return {
        "legacy_version": version_name(int.from_bytes(body[:2], "big")),
        "supported_versions": supported_versions,
        "cipher_suites": ciphers,
        "supported_groups": _parse_supported_groups(exts.get(0x000A, b"")),
        "key_share_groups": _parse_key_share(exts.get(0x0033, b""), server=False),
        "alpn": _parse_alpn(exts.get(0x0010, b"")),
    }


def _parse_server_hello(body: bytes) -> dict[str, Any]:
    if len(body) < 38:
        return {}
    random = body[2:34]
    session_len = body[34]
    pos = 35 + session_len
    if pos + 4 > len(body):
        return {}
    cipher = int.from_bytes(body[pos : pos + 2], "big")
    pos += 2
    pos += 1  # compression method
    if pos + 2 > len(body):
        return {}
    ext_len = int.from_bytes(body[pos : pos + 2], "big")
    pos += 2
    exts = _parse_extensions(body[pos : pos + ext_len])
    selected_group = ""
    shares = _parse_key_share(exts.get(0x0033, b""), server=True)
    if shares:
        selected_group = shares[0]
    versions = _parse_supported_versions(exts.get(0x002B, b""), server=True)
    return {
        "hello_retry_request": random == HRR_RANDOM,
        "selected_group": selected_group,
        "cipher_suite": cipher_name(cipher),
        "supported_version": versions[0] if versions else "",
        "alpn": _parse_alpn(exts.get(0x0010, b"")),
    }


def parse_openssl_trace(log_text: str) -> dict[str, Any]:
    """Parse raw OpenSSL s_server -trace handshake messages."""
    lines = str(log_text or "").splitlines()
    client_hellos: list[dict[str, Any]] = []
    server_hellos: list[dict[str, Any]] = []
    for index, line in enumerate(lines):
        match = re.match(
            r"^(<<<|>>>)\s+TLS [^,]+, Handshake \[length ([0-9a-fA-F]+)\], (\w+)",
            line,
        )
        if not match:
            continue
        direction, length_hex, label = match.groups()
        declared = int(length_hex, 16)
        raw = _trace_payload(lines, index, declared)
        if len(raw) < 4:
            continue
        msg_type = raw[0]
        msg_len = int.from_bytes(raw[1:4], "big")
        body = raw[4 : 4 + msg_len]
        if msg_type == 1 and label == "ClientHello":
            parsed = _parse_client_hello(body)
            parsed["direction"] = "received_by_server" if direction == "<<<" else "sent_by_server"
            client_hellos.append(parsed)
        elif msg_type == 2 and label == "ServerHello":
            parsed = _parse_server_hello(body)
            parsed["direction"] = "sent_by_server" if direction == ">>>" else "received_by_server"
            server_hellos.append(parsed)
    final_server_hello = next(
        (item for item in reversed(server_hellos) if not item.get("hello_retry_request")),
        server_hellos[-1] if server_hellos else {},
    )
    return {
        "client_hellos": client_hellos,
        "server_hellos": server_hellos,
        "hello_retry_request": any(item.get("hello_retry_request") for item in server_hellos),
        "selected_group": final_server_hello.get("selected_group", ""),
        "cipher_suite": final_server_hello.get("cipher_suite", ""),
        "supported_version": final_server_hello.get("supported_version", ""),
    }


CACHE_DIR = Path(os.environ.get("PQ_PROFILE_CACHE_DIR", str(Path(tempfile.gettempdir()) / "pq-profile-cache")))
_CONTROLS_CACHE: dict[str, Any] | None = None


def _cached_go_server() -> Path:
    src = ROOT / "index" / "harness" / "v2" / "reference_server.go"
    digest = sha256_file(src)[:16]
    CACHE_DIR.mkdir(parents=True, exist_ok=True)
    dest = CACHE_DIR / f"reference_server-{digest}"
    if dest.is_file():
        dest.chmod(0o755)
        return dest
    out = Path(tempfile.mkdtemp(prefix="pq-go-server-"))
    try:
        run([
            "docker", "run", "--rm", "--entrypoint", "sh",
            "-v", f"{src}:/src/reference_server.go:ro",
            "-v", f"{out}:/out",
            GO_BUILDER, "-c",
            "GO111MODULE=off CGO_ENABLED=0 go build -o /out/reference_server /src/reference_server.go",
        ], timeout=300)
        built = out / "reference_server"
        shutil.copy2(built, dest)
        dest.chmod(0o755)
        return dest
    finally:
        shutil.rmtree(out, ignore_errors=True)


def _cached_controls(out_dir: Path) -> dict[str, Any]:
    global _CONTROLS_CACHE
    if _CONTROLS_CACHE is None:
        _CONTROLS_CACHE = v2.run_controls(None)
    controls_dir = out_dir / "controls"
    controls_dir.mkdir(parents=True, exist_ok=True)
    (controls_dir / "controls.json").write_text(
        json.dumps(_CONTROLS_CACHE, indent=2, sort_keys=True) + "\n", encoding="utf-8"
    )
    return _CONTROLS_CACHE


class DockerLab:
    def __init__(self, out_dir: Path) -> None:
        self.out_dir = out_dir
        self.counter = 0
        self.network = f"pq-v2-{os.getpid()}"
        self.tmp = tempfile.TemporaryDirectory(prefix="pq-profile-v2-")
        self.tmp_path = Path(self.tmp.name)
        run(["docker", "network", "create", self.network], check=False)
        self.go_server = _cached_go_server()

    def next_name(self, prefix: str) -> str:
        self.counter += 1
        return f"pq-v2-{os.getpid()}-{prefix}-{self.counter}"

    def close(self) -> None:
        run(["docker", "network", "rm", "-f", self.network], check=False)
        self.tmp.cleanup()


def client_mount_dir(base: Path, ca: Path, client_cert: Path | None = None, client_key: Path | None = None) -> Path:
    base.mkdir(parents=True, exist_ok=True)
    shutil.copy2(ca, base / "tls.crt")
    shutil.copy2(ca, base / "ca.crt")
    if client_cert is not None:
        shutil.copy2(client_cert, base / "client.crt")
    if client_key is not None:
        shutil.copy2(client_key, base / "client.key")
    return base


def server_www(base: Path) -> Path:
    www = base / "www"
    (www / "cdn-cgi").mkdir(parents=True, exist_ok=True)
    (www / "cdn-cgi" / "trace").write_text("kex=reference\n", encoding="utf-8")
    return www


def wait_server_log(name: str, marker: str, timeout: float = 30.0) -> str:
    deadline = time.time() + timeout
    while time.time() < deadline:
        proc = run(["docker", "logs", name], check=False, timeout=20)
        text = (proc.stdout or "") + "\n" + (proc.stderr or "")
        if marker in text:
            return text
        time.sleep(0.2)
    proc = run(["docker", "logs", name], check=False, timeout=20)
    raise RuntimeError(f"server {name} did not show {marker!r}: {(proc.stdout + proc.stderr)[-1000:]}")


def start_openssl_server(
    lab: DockerLab,
    name: str,
    cert_dir: Path,
    www: Path,
    *,
    groups: str = "",
    mtls: bool = False,
    sigalgs: str = "",
) -> str:
    if mtls:
        args = [
            "s_server", "-accept", "8443", "-cert", "/tls/server.crt", "-key", "/tls/server.key",
            "-CAfile", "/tls/ca.crt", "-Verify", "2", "-verify_return_error",
            "-tls1_3", "-WWW", "-trace", "-msg",
        ]
    else:
        args = [
            "s_server", "-accept", "8443", "-cert", "/tls/leaf.crt", "-key", "/tls/leaf.key",
            "-tls1_3", "-WWW", "-trace", "-msg",
        ]
        if groups:
            args += ["-groups", groups]
        if sigalgs:
            args += ["-sigalgs", sigalgs]
    command = ["docker", "run", "-d", "--rm", "--name", name,
               "--network", lab.network, "--network-alias", "subject",
               "-v", f"{cert_dir.resolve()}:/tls:ro",
               "-v", f"{www.resolve()}:/www:ro",
               "--entrypoint", "sh", OPENSSL_IMAGE, "-c",
               "cd /www && exec openssl " + " ".join(args)]
    run(command)
    wait_server_log(name, "ACCEPT")
    return "openssl " + " ".join(args)


def start_go_server(
    lab: DockerLab,
    name: str,
    cert_dir: Path,
    cert_name: str,
    key_name: str,
    ca_name: str,
    mode: str,
) -> str:
    args = [
        f"/tls/{cert_name}", f"/tls/{key_name}", f"/tls/{ca_name}", mode,
    ]
    run([
        "docker", "run", "-d", "--rm", "--name", name,
        "--network", lab.network, "--network-alias", "subject",
        "-v", f"{lab.go_server}:/reference_server:ro",
        "-v", f"{cert_dir.resolve()}:/tls:ro",
        "--entrypoint", "/reference_server", GO_RUNTIME,
        *args,
    ])
    wait_server_log(name, "listening")
    return "/reference_server " + " ".join(args)


def run_client(lab: DockerLab, image: str, client_command: str, tls_mount: Path, extra_env: dict[str, str] | None = None) -> tuple[int, str, str]:
    env_args: list[str] = []
    for key, value in {"PQ_INDEX_CA": "/harness/tls/tls.crt", **(extra_env or {})}.items():
        env_args += ["-e", f"{key}={value}"]
    proc = run([
        "docker", "run", "--rm", "--network", lab.network,
        "-v", f"{tls_mount.resolve()}:/harness/tls:ro",
        "-v", f"{(ROOT / 'index' / 'harness' / 'clients').resolve()}:/harness/clients:ro",
        *env_args, "--entrypoint", "sh", image, "-c", client_command,
    ], timeout=90, check=False)
    return proc.returncode, proc.stdout, proc.stderr


def parse_go_group(log: str) -> str:
    match = re.search(r"request kex=([^\s]+)", log)
    return match.group(1) if match else ""


def convert_go_key(source: Path, dest: Path) -> Path:
    digest = sha256_file(source)[:16]
    cache_dir = CACHE_DIR / "go-keys"
    cache_dir.mkdir(parents=True, exist_ok=True)
    cached = cache_dir / f"{digest}-{source.name}"
    if not cached.is_file():
        tmp = Path(tempfile.mkdtemp(prefix="pq-go-key-"))
        try:
            src_dir = source.parent
            run([
                "docker", "run", "--rm", "--entrypoint", "sh",
                "-v", f"{src_dir.resolve()}:/in:ro",
                "-v", f"{tmp.resolve()}:/out",
                OPENSSL_IMAGE, "-c",
                f"openssl pkey -in /in/{source.name} -provparam ml-dsa.output_formats=seed-only -out /out/{source.name}",
            ])
            shutil.copy2(tmp / source.name, cached)
        finally:
            shutil.rmtree(tmp, ignore_errors=True)
    dest.parent.mkdir(parents=True, exist_ok=True)
    shutil.copy2(cached, dest)
    return dest


def certificate_fingerprint(path: Path) -> str:
    proc = subprocess.run(
        ["openssl", "x509", "-in", str(path), "-outform", "DER"],
        capture_output=True, check=True, timeout=20,
    )
    return hashlib.sha256(proc.stdout).hexdigest()


def certificate_record(leaf: Path, ca: Path, param_set: str) -> dict[str, Any]:
    chain = leaf.read_bytes() + ca.read_bytes()
    return {
        "param_set": param_set,
        "leaf_path": rel(leaf),
        "ca_path": rel(ca),
        "leaf_sha256": certificate_fingerprint(leaf),
        "ca_sha256": certificate_fingerprint(ca),
        "leaf_pem_sha256": sha256_file(leaf),
        "ca_pem_sha256": sha256_file(ca),
        "chain_pem_sha256": hashlib.sha256(chain).hexdigest(),
    }


def run_handshake(
    lab: DockerLab,
    *,
    check_id: str,
    peer: str,
    client_image: str,
    client_command: str,
    cert_dir: Path,
    ca: Path,
    mode: str,
    server_cert: str = "leaf.crt",
    server_key: str = "leaf.key",
    server_ca: str = "ca.crt",
    client_cert: Path | None = None,
    client_key: Path | None = None,
    groups: str = "",
    sigalgs: str = "",
) -> dict[str, Any]:
    slug = f"{check_id}-{peer}"
    check_dir = lab.out_dir / check_id
    check_dir.mkdir(parents=True, exist_ok=True)
    tls_mount = client_mount_dir(lab.tmp_path / f"client-{slug}", ca, client_cert, client_key)
    www = server_www(lab.tmp_path / f"www-{slug}")
    runs: list[dict[str, Any]] = []
    evidence: list[str] = []
    for attempt in range(1, REPEATS + 1):
        name = lab.next_name(slug)
        server_command = ""
        try:
            if peer == "openssl":
                server_command = start_openssl_server(
                    lab, name, cert_dir, www,
                    groups=groups,
                    mtls=check_id == "A5",
                    sigalgs=sigalgs,
                )
            else:
                server_command = start_go_server(
                    lab, name, cert_dir, server_cert, server_key, server_ca, mode,
                )
            extra_env: dict[str, str] = {}
            if client_cert is not None and client_key is not None:
                extra_env["PQ_CLIENT_CERT"] = "/harness/tls/client.crt"
                extra_env["PQ_CLIENT_KEY"] = "/harness/tls/client.key"
            rc, stdout, stderr = run_client(lab, client_image, client_command, tls_mount, extra_env)
            time.sleep(0.1)
            logs = run(["docker", "logs", name], check=False, timeout=20)
            server_log = (logs.stdout or "") + "\n" + (logs.stderr or "")
        finally:
            run(["docker", "rm", "-f", name], check=False)
        client_out = check_dir / f"{peer}-run{attempt}.stdout.txt"
        client_err = check_dir / f"{peer}-run{attempt}.stderr.txt"
        server_log_path = check_dir / f"{peer}-run{attempt}.server.log"
        client_out.write_text(stdout, encoding="utf-8")
        client_err.write_text(stderr, encoding="utf-8")
        server_log_path.write_text(server_log, encoding="utf-8")
        evidence.extend([rel(client_out), rel(client_err), rel(server_log_path)])
        # Some client fixtures pass -q / grep and print no body; exit 0 is the probe success signal.
        response_ok = rc == 0
        if peer == "openssl":
            trace = parse_openssl_trace(server_log)
            group = trace["selected_group"]
            detail: dict[str, Any] = {
                "group": group,
                "response_ok": response_ok,
                "handshake_capture": trace,
                "server_command": server_command,
                "client_command": client_command,
            }
            ok = response_ok and bool(group)
            if check_id == "K2":
                ok = ok and any(
                    item.get("selected_group") == "X25519MLKEM768"
                    for item in trace["server_hellos"]
                    if not item.get("hello_retry_request")
                )
            if check_id == "K3":
                first_hello = trace["client_hellos"][0] if trace["client_hellos"] else {}
                supported = list(first_hello.get("supported_groups") or [])
                shares = list(first_hello.get("key_share_groups") or [])
                hrr_ok = (
                    trace["hello_retry_request"]
                    and any(item.get("hello_retry_request") for item in trace["server_hellos"])
                    and "X25519MLKEM768" in supported
                    and "X25519MLKEM768" not in shares
                    and bool(shares)
                    and group == "X25519MLKEM768"
                )
                detail["retry_evidence"] = {
                    "supported_groups": supported,
                    "key_share_groups": shares,
                    "hello_retry_request": trace["hello_retry_request"],
                    "selected_group": group,
                }
                ok = ok and hrr_ok
            if check_id == "A5":
                client_cert_seen = bool(re.search(r"CN\s*=\s*pq-index-client", server_log))
                detail["client_certificate"] = client_cert_seen
                ok = ok and client_cert_seen
        else:
            group = parse_go_group(server_log)
            detail = {
                "group": group,
                "response_ok": response_ok,
                "server_command": server_command,
                "client_command": client_command,
            }
            ok = response_ok and bool(group)
            if check_id in ("K2", "K3"):
                ok = ok and group == "X25519MLKEM768"
            if check_id == "A5":
                client_cert_seen = "peer_cert=pq-index-client" in server_log
                detail["client_certificate"] = client_cert_seen
                ok = ok and client_cert_seen
        runs.append({
            "attempt": attempt,
            "passed": bool(ok),
            "client_exit_code": rc,
            "probe_output": {
                "stdout": rel(client_out),
                "stderr": rel(client_err),
                "server_log": rel(server_log_path),
            },
            **detail,
        })
    passed_flags = [bool(item["passed"]) for item in runs]
    if len(set(passed_flags)) > 1:
        result = "unstable"
    else:
        result = "pass" if all(passed_flags) else "fail"
    return {
        "peer": peer,
        "mode": mode,
        "result": result,
        "repeats": len(runs),
        "runs": runs,
        "evidence": evidence,
    }


def check_payload(rows: list[dict[str, Any]], extra: dict[str, Any] | None = None) -> dict[str, Any]:
    results = [row["result"] for row in rows]
    if "unstable" in results:
        result = "unstable"
    else:
        result = "pass" if all(value == "pass" for value in results) else "fail"
    payload: dict[str, Any] = {
        "result": result,
        "peers": [
            {
                "stack": OPENSSL_STACK if row["peer"] == "openssl" else GO_STACK,
                "result": row["result"],
                "evidence": row["evidence"],
            }
            for row in rows
        ],
        "repeats": min(int(row["repeats"]) for row in rows),
        "controls_passed": True,
        "evidence": [item for row in rows for item in row["evidence"]],
        "runs": {row["peer"]: row["runs"] for row in rows},
    }
    if extra:
        payload.update(extra)
    return payload


def measure_row(product: dict[str, Any], case: dict[str, Any], result: dict[str, Any], out_dir: Path) -> dict[str, Any]:
    if case.get("harness") != "client-tls" or case.get("role") != "client":
        raise SystemExit("measure_profile_checks currently supports client-tls client rows")
    image = str(case["platform"])
    if not image:
        raise SystemExit("case has no platform image")
    image = ensure_image(image)
    controls_dir = out_dir / "controls"
    controls = _cached_controls(out_dir)
    if not controls.get("passed"):
        raise SystemExit(f"B7 controls failed: {controls}")
    lab = DockerLab(out_dir)
    try:
        client_command = str(case["client_command"])
        mldsa_dir = ROOT / "index" / "harness" / "tls" / "mldsa"
        mtls_dir = ROOT / "index" / "harness" / "tls" / "mtls"

        k2_peers = [
            run_handshake(lab, check_id="K2", peer="openssl", client_image=image, client_command=client_command, cert_dir=mldsa_dir, ca=mldsa_dir / "ca.crt", mode="pqonly", groups="X25519MLKEM768"),
            run_handshake(lab, check_id="K2", peer="go", client_image=image, client_command=client_command, cert_dir=mldsa_dir, ca=mldsa_dir / "ca.crt", mode="pqonly"),
        ]
        k3_peers = [
            run_handshake(lab, check_id="K3", peer="openssl", client_image=image, client_command=client_command, cert_dir=mldsa_dir, ca=mldsa_dir / "ca.crt", mode="pqonly", groups="X25519MLKEM768"),
            run_handshake(lab, check_id="K3", peer="go", client_image=image, client_command=client_command, cert_dir=mldsa_dir, ca=mldsa_dir / "ca.crt", mode="pqonly"),
        ]
        a5_peers = [
            run_handshake(lab, check_id="A5", peer="openssl", client_image=image, client_command=client_command, cert_dir=mtls_dir, ca=mtls_dir / "ca.crt", mode="mtls", server_cert="server.crt", server_key="server.key", client_cert=mtls_dir / "client.crt", client_key=mtls_dir / "client.key"),
            run_handshake(lab, check_id="A5", peer="go", client_image=image, client_command=client_command, cert_dir=mtls_dir, ca=mtls_dir / "ca.crt", mode="mtls", server_cert="server.crt", server_key="server.key", client_cert=mtls_dir / "client.crt", client_key=mtls_dir / "client.key"),
        ]
        a6_cases: dict[str, Any] = {}
        for name, dirname, param_set in (
            ("all_mldsa_44", "mldsa44", "ML-DSA-44"),
            ("all_mldsa_65", "mldsa", "ML-DSA-65"),
            ("all_mldsa_87", "mldsa87", "ML-DSA-87"),
        ):
            cert_dir = ROOT / "index" / "harness" / "tls" / dirname
            go_dir = lab.tmp_path / f"go-{name}"
            go_dir.mkdir(parents=True, exist_ok=True)
            shutil.copy2(cert_dir / "leaf.crt", go_dir / "leaf.crt")
            shutil.copy2(cert_dir / "ca.crt", go_dir / "ca.crt")
            convert_go_key(cert_dir / "leaf.key", go_dir / "leaf.key")
            peers = [
                run_handshake(lab, check_id=f"A6-{name}", peer="openssl", client_image=image, client_command=client_command, cert_dir=cert_dir, ca=cert_dir / "ca.crt", mode="plain"),
                run_handshake(lab, check_id=f"A6-{name}", peer="go", client_image=image, client_command=client_command, cert_dir=go_dir, ca=go_dir / "ca.crt", mode="plain", groups=""),
            ]
            payload = check_payload(
                peers,
                {"certificate": certificate_record(cert_dir / "leaf.crt", cert_dir / "ca.crt", param_set)},
            )
            a6_cases[name] = payload
    finally:
        lab.close()

    k2 = check_payload(k2_peers)
    k3 = check_payload(k3_peers, {
        "retry_evidence": {
            "openssl": next((run_item.get("retry_evidence") for run_item in k3_peers[0]["runs"]), {}),
            "go": {
                "final_groups": [run_item.get("group", "") for run_item in k3_peers[1]["runs"]],
                "trace_scope": "final negotiated group only; HRR proven by OpenSSL peer trace",
            },
        },
    })
    a5_cert = certificate_record(mtls_dir / "client.crt", mtls_dir / "ca.crt", "ML-DSA-65 client certificate")
    a5_cert["server_certificate"] = certificate_record(mtls_dir / "server.crt", mtls_dir / "ca.crt", "RSA server certificate")
    a5 = check_payload(a5_peers, {"certificate": a5_cert})

    def attempt_summary(attempt: int) -> dict[str, bool]:
        summary: dict[str, bool] = {}

        def add(prefix: str, peers: list[dict[str, Any]]) -> None:
            for peer_row in peers:
                run_item = next(item for item in peer_row["runs"] if item["attempt"] == attempt)
                summary[f"{prefix}:{peer_row['peer']}"] = bool(run_item["passed"])

        add("K2", k2_peers)
        add("K3", k3_peers)
        add("A5", a5_peers)
        for name, dirname, _ in (
            ("all_mldsa_44", "mldsa44", "ML-DSA-44"),
            ("all_mldsa_65", "mldsa", "ML-DSA-65"),
            ("all_mldsa_87", "mldsa87", "ML-DSA-87"),
        ):
            peers_runs = a6_cases[name]["runs"]
            for peer_name, runs in peers_runs.items():
                run_item = next(item for item in runs if item["attempt"] == attempt)
                summary[f"A6-{name}:{peer_name}"] = bool(run_item["passed"])
        return summary

    repetitions = [
        {
            "attempt": attempt,
            "verdict": "pass" if all(attempt_summary(attempt).values()) else "fail",
            "cases": attempt_summary(attempt),
        }
        for attempt in range(1, REPEATS + 1)
    ]
    stable = len({json.dumps(item["cases"], sort_keys=True) for item in repetitions}) == 1

    pq_only_offer: bool | None = None
    for peer_row in k2_peers:
        if peer_row.get("peer") != "openssl":
            continue
        for run_item in peer_row.get("runs") or []:
            trace = run_item.get("handshake_capture") or {}
            hellos = trace.get("client_hellos") or []
            if hellos:
                groups = [str(g) for g in (hellos[0].get("supported_groups") or [])]
                if groups:
                    pq_only_offer = all(
                        any(token in g.upper() for token in ("MLKEM", "ML-KEM", "KYBER"))
                        for g in groups
                    )
                break
        if pq_only_offer is not None:
            break
    if pq_only_offer is not None:
        k2["pq_only_offer"] = pq_only_offer
    stored: dict[str, Any] = {
        "profile_checks_version": "v2",
        "case_key": str(result.get("key")),
        "measured_at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
        "pq_only_offer": pq_only_offer,
        "pq_only_handshake": k2,
        "retry_handshake": k3,
        "mtls_handshake": a5,
        "signature_cases": {
            **a6_cases,
            "mtls_peer_mldsa": {
                "result": a5["result"],
                "peers": a5["peers"],
                "repeats": a5["repeats"],
                "controls_passed": a5["controls_passed"],
                "evidence": a5["evidence"],
                "runs": a5["runs"],
                "certificate": a5["certificate"],
            },
        },
        "controls": {
            "positive_pq": {"passed": controls.get("positive_pq", {}).get("passed"), "evidence": rel(controls_dir / "controls.json")},
            "negative_classical": {"passed": controls.get("negative_classical", {}).get("passed"), "evidence": rel(controls_dir / "controls.json")},
            "mldsa": {"passed": controls.get("mldsa", {}).get("passed"), "evidence": rel(controls_dir / "controls.json")},
            "passed": True,
        },
        "reference_peers": {
            "primary": {
                "stack": OPENSSL_STACK,
                "evidence": [item for row in k2_peers if row["peer"] == "openssl" for item in row["evidence"]],
            },
            "secondary": {
                "stack": GO_STACK,
                "evidence": [item for row in k2_peers if row["peer"] == "go" for item in row["evidence"]],
            },
        },
        "repetitions": repetitions,
        "repetitions_stable": stable,
    }
    # Include hashes for every stored evidence file except the index itself.
    evidence_files: list[dict[str, Any]] = []
    for path in sorted(out_dir.rglob("*")):
        if not path.is_file() or path.name == "profile-checks.json":
            continue
        evidence_files.append({
            "path": rel(path),
            "sha256": sha256_file(path),
            "bytes": path.stat().st_size,
        })
    stored["evidence_files"] = evidence_files
    (out_dir / "profile-checks.json").write_text(json.dumps(stored, indent=2, sort_keys=False) + "\n", encoding="utf-8")
    return stored


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--case-key", required=True)
    parser.add_argument("--out-root", type=Path, default=ROOT / "index" / "results" / "evidence" / "profile-checks-v2")
    args = parser.parse_args()
    products = lib.load_products()
    product, case = lib.find_case(products, args.case_key)
    latest = lib.load_results()
    row = next((item for item in latest.get("results", []) if item.get("key") == args.case_key), None)
    if row is None:
        raise SystemExit(f"no existing result row for {args.case_key}")
    slug = args.case_key.replace("/", "-")
    out_dir = args.out_root / slug
    out_dir.mkdir(parents=True, exist_ok=True)
    stored = measure_row(product, case, row, out_dir)
    print(json.dumps({
        "case_key": args.case_key,
        "pq_only": stored["pq_only_handshake"]["result"],
        "retry": stored["retry_handshake"]["result"],
        "mtls": stored["mtls_handshake"]["result"],
        "all_mldsa": "/".join(
            stored["signature_cases"][name]["result"]
            for name in ("all_mldsa_44", "all_mldsa_65", "all_mldsa_87")
        ),
        "repetitions_stable": stored["repetitions_stable"],
        "evidence": rel(out_dir / "profile-checks.json"),
    }, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
