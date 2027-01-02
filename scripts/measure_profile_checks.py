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
import copy
import fcntl
import hashlib
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import threading
import time
import uuid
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
MLDSA_SIG_SCHEMES = {"0904": "ML-DSA-44", "0905": "ML-DSA-65", "0906": "ML-DSA-87"}
DSA_SIG_SCHEMES = {"0202", "0402", "0502", "0602"}
PQ_GROUP_NAMES = {
    "X25519MLKEM768", "SecP256r1MLKEM768", "SecP384r1MLKEM1024",
    "MLKEM512", "MLKEM768", "MLKEM1024",
}
OPENSSL_DEFAULT_GROUPS = [
    "X25519MLKEM768", "X25519", "SecP256r1", "SecP384r1", "SecP521r1",
    "X448", "ffdhe2048", "ffdhe3072",
]
GO_DEFAULT_GROUPS = [
    "X25519MLKEM768", "SecP256r1MLKEM768", "SecP384r1MLKEM1024", "MLKEM1024",
    "SecP384r1", "SecP521r1", "X25519", "SecP256r1",
]

# Timing instrumentation (thread-local so worker threads do not mix counters).
_TIMING_LOCAL = threading.local()


def _timing_state() -> dict[str, Any]:
    state = getattr(_TIMING_LOCAL, "state", None)
    if state is None:
        state = {"categories": {}, "by_check": {}, "events": []}
        _TIMING_LOCAL.state = state
    return state


def reset_timing() -> None:
    _TIMING_LOCAL.state = {"categories": {}, "by_check": {}, "events": []}


def add_timing(category: str, seconds: float, check_id: str = "") -> None:
    seconds = max(0.0, float(seconds))
    state = _timing_state()
    cats = state["categories"]
    cats[category] = cats.get(category, 0.0) + seconds
    if check_id:
        item = state["by_check"].setdefault(check_id, {"categories": {}, "total": 0.0})
        item["categories"][category] = item["categories"].get(category, 0.0) + seconds
        item["total"] += seconds
    state["events"].append({"category": category, "check_id": check_id, "seconds": round(seconds, 4)})


def timing_snapshot() -> dict[str, Any]:
    state = _timing_state()
    return {
        "categories": {k: round(v, 4) for k, v in sorted(state["categories"].items())},
        "by_check": {
            cid: {
                "categories": {k: round(v, 4) for k, v in sorted(item["categories"].items())},
                "total": round(item["total"], 4),
            }
            for cid, item in sorted(state["by_check"].items())
        },
        "event_count": len(state["events"]),
    }


class _ClientMountState(threading.local):
    mounts: list[tuple[Path, str]] | None = None

    def get(self) -> list[tuple[Path, str]] | None:
        return self.mounts

    def set(self, mounts: list[tuple[Path, str]] | None) -> None:
        self.mounts = mounts


CLIENT_EXTRA_MOUNTS = _ClientMountState()


class _ClientCommandState(threading.local):
    commands: dict[str, str] = {}

    def get(self, key: str) -> str:
        return (getattr(self, "commands", {}) or {}).get(key, "")

    def set(self, commands: dict[str, str]) -> None:
        self.commands = dict(commands or {})


CLIENT_COMMAND_OVERRIDES = _ClientCommandState()


def client_command_for(product: dict[str, Any], case: dict[str, Any], key: str = "") -> str:
    override = CLIENT_COMMAND_OVERRIDES.get(key)
    return override or str(case.get("client_command") or "")


class _PhaseState(threading.local):
    limits: dict[str, float] | None = None
    last: dict[str, Any] | None = None

    def set_limits(self, limits: dict[str, float] | None) -> None:
        self.limits = limits
        self.last = None

    def get_limits(self) -> dict[str, float] | None:
        return getattr(self, "limits", None)

    def set_last(self, value: dict[str, Any] | None) -> None:
        self.last = value

    def get_last(self) -> dict[str, Any]:
        return getattr(self, "last", None) or {}


CLIENT_PHASE = _PhaseState()


class _PersistentState(threading.local):
    enabled: bool = False

    def set(self, enabled: bool) -> None:
        self.enabled = bool(enabled)

    def get(self) -> bool:
        return bool(getattr(self, "enabled", False))


CLIENT_PERSISTENT = _PersistentState()


def dump_timing(path: Path, extra: dict[str, Any] | None = None) -> None:
    payload = timing_snapshot()
    if extra:
        payload.update(extra)
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(payload, indent=2, sort_keys=False) + "\n", encoding="utf-8")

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
CLASSICAL_REF_DIR = ROOT / "index" / "harness" / "tls" / "reference-classical-p384"
CLASSICAL_REF_CA = CLASSICAL_REF_DIR / "ca.crt"
P384_MIXED_DIR = ROOT / "index" / "harness" / "tls" / "mldsa-mixed-p384"
MTLS_DIR = ROOT / "index" / "harness" / "tls" / "mtls"
PROFILE_EVIDENCE_ROOT = ROOT / "index" / "results" / "evidence" / "profile-1.1"
PROFILE_CONTROLS_DEFAULT = PROFILE_EVIDENCE_ROOT / "controls" / "q2.json"

# One central trust-anchor environment used by every client check.
def client_trust_env(extra_env: dict[str, str] | None = None) -> dict[str, str]:
    ca = "/harness/tls/tls.crt"
    env = {
        "PQ_INDEX_CA": ca,
        "SSL_CERT_FILE": ca,
        "NODE_EXTRA_CA_CERTS": ca,
        "REQUESTS_CA_BUNDLE": ca,
        "CURL_CA_BUNDLE": ca,
        "GIT_SSL_CAINFO": ca,
        "DENO_CERT": ca,
    }
    if extra_env:
        env.update(extra_env)
    return env


TRUST_ERROR_PATTERNS = (
    "unable to get local issuer certificate",
    "unable to verify the first certificate",
    "self-signed certificate in certificate chain",
    "self signed certificate in certificate chain",
    "self-signed certificate",
    "certificate signed by unknown authority",
    "unknown authority",
    "unknown issuer",
    "issuer is unknown",
    "certificate verify failed",
    "certificate verification failed",
    "could not verify certificate",
    "certificate could not be verified",
    "unable to verify certificate",
    "unable to verify the first certificate",
    "unable to find the local issuer certificate",
    "untrustedroot",
    "path building failed",
    "certificate_verify_failed",
    "unable_to_verify_leaf_signature",
    "self_signed_cert_in_chain",
    "tls: failed to verify certificate",
    "x509: certificate signed by unknown authority",
)

CERTIFICATE_REQUIRED_PATTERNS = (
    "certificate required",
    "certificate_required",
    "didn't provide a certificate",
    "did not provide a certificate",
    "peer did not return a certificate",
    "no certificate was sent",
    "client certificate required",
)

# Errors emitted locally by a client runtime before it can put the ML-DSA
# client certificate on the wire.  These are runtime capability limits, not a
# failed handshake: A5 reports them as not_tested with the harness-gap reason.
RUNTIME_CLIENT_CERT_PATTERNS = (
    "failed to parse private key",
    "failed to load private key",
    "failed to load certificate",
    "could not load pem client certificate",
    "unable to load private key",
    "unable to load certificate",
    "unable to use certificate",
    "error setting certificate",
    "ssl_ctx_use_certificate",
    "useCertificateChainBytes".lower(),
    "unsupported_algorithm",
    "unsupported algorithm",
    "decoder routines::unsupported",
    "pem lib",
    "no key found",
    "wrong file format",
    "ssl_config",
    "function_clause",
    "group_pairs",
    "private key",
    "client certificate",
    "unable to set local cert chain file",
    "failed to enable crypto",
    "could not parse pkey",
    "digital envelope routines",
    "ee key too small",
)


def _first_line_matching(text: str, patterns: tuple[str, ...]) -> str:
    lines = [line.strip() for line in str(text or "").splitlines() if line.strip()]
    lowered_patterns = tuple(p.lower() for p in patterns)
    for line in lines:
        low = line.lower()
        if any(pattern in low for pattern in lowered_patterns):
            return line[:400]
    return ""


def trust_error_text(*texts: str) -> str:
    return _first_line_matching("\n".join(texts), TRUST_ERROR_PATTERNS)


def could_not_test_text(*texts: str) -> str:
    return _first_line_matching("\n".join(texts), TRUST_ERROR_PATTERNS + (
        "failedtoopensocket", "failed to open socket", "econnrefused", "econnreset",
        "connection refused", "connection reset", "enotfound", "eai_again",
        "getaddrinfo", "nodename nor servname", "name or service not known",
        "no such host", "dns", "socket", "timed out", "timeout",
    ))


def certificate_required_text(*texts: str) -> str:
    return _first_line_matching("\n".join(texts), CERTIFICATE_REQUIRED_PATTERNS)


def runtime_client_cert_error(stdout: str, stderr: str) -> str:
    """Return a client-side certificate/key loading error line, if any."""
    text = "\n".join((stdout or "", stderr or ""))
    lowered = tuple(p.lower() for p in RUNTIME_CLIENT_CERT_PATTERNS)
    for line in text.splitlines():
        line = line.strip()
        if line and any(pattern in line.lower() for pattern in lowered):
            return line[:400]
    return ""


def has_tls_alert(*texts: str) -> bool:
    text = "\n".join(str(t or "") for t in texts)
    if re.search(r"(?:fatal alert|tls alert|Alert \[length|handshake_failure|handshake failure|remote error: tls:|sslv3 alert|tlsv1[._0-9]* alert)", text, re.I):
        return True
    return bool(_first_line_matching(text, (
        "alert", "certificate required", "unknown ca", "bad certificate",
        "no suitable signature algorithm", "no shared cipher", "no shared signature algorithms",
        "insufficient security", "unexpected message", "protocol version", "decode error",
    )))


def client_error_line(stderr: str, stdout: str = "") -> str:
    for text in (stderr, stdout):
        for line in str(text or "").splitlines():
            line = line.strip()
            if line and not line.startswith(("Bun v", "Node.js v", "error: ", "attempt_id=")):
                return line[:400]
    return "client exited before completing a TLS handshake"


GROUP_CANONICAL = {
    "curvex25519": "X25519",
    "curvep256": "SecP256r1",
    "curvep384": "SecP384r1",
    "curvep521": "SecP521r1",
    "x25519mlkem768": "X25519MLKEM768",
    "secp256r1mlkem768": "SecP256r1MLKEM768",
    "secp384r1mlkem1024": "SecP384r1MLKEM1024",
    "mlkem768": "MLKEM768",
    "mlkem1024": "MLKEM1024",
    "x25519kyber768draft00": "X25519Kyber768Draft00",
}


def canonical_group(name: str) -> str:
    key = re.sub(r"[^a-z0-9]", "", str(name or "").lower())
    return GROUP_CANONICAL.get(key, str(name or ""))


A5_HARNESS_GAPS: dict[str, str] = {}
SEED_ONLY_CLIENT_KEY_PRODUCTS = {"go", "bun", "boringssl"}

A5_CLIENT_CAPABLE = {
    "openssl", "aws-lc", "curl", "libressl", "python", "node", "bun",
    "go", "ruby", "elixir", "erlang", "php", "perl", "wget", "dart",
}


def run(cmd: list[str], *, timeout: int = 180, check: bool = True) -> subprocess.CompletedProcess[str]:
    proc = subprocess.run(cmd, text=True, capture_output=True, timeout=timeout)
    if check and proc.returncode != 0:
        raise RuntimeError(f"command failed ({proc.returncode}): {' '.join(cmd)}\n{proc.stdout}\n{proc.stderr}")
    return proc


def sha256_file(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def evidence_commit() -> str:
    """Commit hash of the harness tree that produced the evidence."""
    try:
        proc = run(["git", "rev-parse", "--short", "HEAD"], timeout=30, check=False)
        return proc.stdout.strip() or "unknown"
    except Exception:  # noqa: BLE001
        return "unknown"


def ensure_image(image: str) -> str:
    """Return a local Docker image ref, building dockerfile:<path> refs once."""
    key = image
    with _READY_IMAGES_LOCK:
        if key in _READY_IMAGES:
            return image if not image.startswith("dockerfile:") else (
                "pq-profile-build-" + sha256_file(ROOT / image.split(":", 1)[1])[:12]
            )
    started = time.time()
    try:
        if image.startswith("dockerfile:"):
            dockerfile = ROOT / image.split(":", 1)[1]
            if not dockerfile.is_file():
                raise RuntimeError(f"Dockerfile not found: {dockerfile}")
            tag = "pq-profile-build-" + sha256_file(dockerfile)[:12]
            inspect = run(["docker", "image", "inspect", tag], check=False)
            if inspect.returncode == 0:
                with _READY_IMAGES_LOCK:
                    _READY_IMAGES.add(key)
                return tag
            run(["docker", "build", "-f", str(dockerfile), "-t", tag, str(ROOT)], timeout=900)
            with _READY_IMAGES_LOCK:
                _READY_IMAGES.add(key)
            return tag
        inspect = run(["docker", "image", "inspect", image], check=False)
        if inspect.returncode != 0:
            run(["docker", "pull", image], timeout=600)
        with _READY_IMAGES_LOCK:
            _READY_IMAGES.add(key)
        return image
    finally:
        add_timing("build_pull", time.time() - started)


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
_CONTROLS_LOCK = threading.Lock()
_READY_IMAGES: set[str] = set()
_READY_IMAGES_LOCK = threading.Lock()
_FILE_HASH_CACHE: dict[str, str] = {}
_FILE_HASH_LOCK = threading.Lock()
_CACHE_BUILD_LOCK = threading.RLock()


class _cache_build_guard:
    """Serialize cache-build writes across worker threads and processes."""
    def __enter__(self):
        CACHE_DIR.mkdir(parents=True, exist_ok=True)
        _CACHE_BUILD_LOCK.acquire()
        self._fh = open(CACHE_DIR / ".cache-build.lock", "a+")
        fcntl.flock(self._fh.fileno(), fcntl.LOCK_EX)
        return self

    def __exit__(self, exc_type, exc, tb):
        try:
            fcntl.flock(self._fh.fileno(), fcntl.LOCK_UN)
        finally:
            self._fh.close()
            _CACHE_BUILD_LOCK.release()
        return False


def _atomic_copy(src: Path, dest: Path) -> None:
    dest.parent.mkdir(parents=True, exist_ok=True)
    tmp = dest.with_name(dest.name + f".tmp-{os.getpid()}-{uuid.uuid4().hex[:8]}")
    shutil.copy2(src, tmp)
    os.chmod(tmp, 0o755)
    os.replace(tmp, dest)


def set_controls_cache(controls: dict[str, Any]) -> None:
    global _CONTROLS_CACHE
    with _CONTROLS_LOCK:
        _CONTROLS_CACHE = controls


def file_sha256(path: Path) -> str:
    key = str(path)
    with _FILE_HASH_LOCK:
        cached = _FILE_HASH_CACHE.get(key)
    if cached is not None:
        return cached
    digest = sha256_file(path)
    with _FILE_HASH_LOCK:
        _FILE_HASH_CACHE[key] = digest
    return digest


def tree_sha256(paths: list[Path]) -> str:
    h = hashlib.sha256()
    for path in sorted(paths, key=lambda p: str(p)):
        if path.is_file():
            h.update(str(path.name).encode())
            h.update(file_sha256(path).encode())
    return h.hexdigest()


GO_MODULE_GO_VERSION = "1.27"


def parse_go_version_m(text: str) -> dict[str, Any]:
    """Parse `go version -m` output into the build-info summary used in provenance."""
    lines = [line.rstrip("\n") for line in str(text or "").splitlines() if line.strip()]
    go_version = ""
    if lines:
        first = lines[0]
        go_version = first.split(": ", 1)[1].strip() if ": " in first else first.strip()
    default_godebug = "none"
    module_line = ""
    for line in lines:
        stripped = line.strip()
        if stripped.startswith("build\tDefaultGODEBUG="):
            default_godebug = stripped.split("=", 1)[1].strip()
        elif stripped.startswith("mod\t"):
            module_line = stripped
    return {
        "go_version": go_version,
        "default_godebug": default_godebug,
        "module_line": module_line,
        "go_version_m": text,
    }


def validate_go_module_build(
    binary: Path,
    version_m_text: str,
    *,
    module_go: str = GO_MODULE_GO_VERSION,
) -> dict[str, Any]:
    """Refuse module binaries with DefaultGODEBUG overrides or wrong Go/module version."""
    info = parse_go_version_m(version_m_text)
    errors: list[str] = []
    if "DefaultGODEBUG=" in str(version_m_text or ""):
        errors.append(f"binary has a DefaultGODEBUG line: {info.get('default_godebug')}")
    if not str(info.get("go_version") or "").startswith(f"go{module_go}"):
        errors.append(f"Go version is {info.get('go_version')!r}, expected go{module_go}.x")
    if not info.get("module_line"):
        errors.append("binary has no module build-info line (legacy/command-line-arguments build)")
    if module_go != GO_MODULE_GO_VERSION:
        errors.append(f"module go directive is {module_go!r}, expected {GO_MODULE_GO_VERSION!r}")
    if errors:
        raise RuntimeError(f"invalid Go module build {binary}: " + "; ".join(errors))
    info["module_go"] = module_go
    return info


def go_build_meta_path(binary: Path) -> Path:
    return Path(binary).with_name(Path(binary).name + ".meta.json")


def write_go_build_meta(binary: Path, info: dict[str, Any]) -> None:
    payload = {
        "go_version": info.get("go_version"),
        "module_go": info.get("module_go") or GO_MODULE_GO_VERSION,
        "default_godebug": info.get("default_godebug") or "none",
        "go_version_m": info.get("go_version_m") or "",
    }
    go_build_meta_path(binary).write_text(json.dumps(payload, indent=2, sort_keys=False) + "\n", encoding="utf-8")


def go_version_m_text(binary: Path) -> str:
    proc = run([
        "docker", "run", "--rm", "--network", "none",
        "--entrypoint", "go",
        "-v", f"{Path(binary).resolve()}:/binary:ro",
        GO_RUNTIME, "version", "-m", "/binary",
    ], timeout=60, check=False)
    if proc.returncode != 0:
        raise RuntimeError(f"go version -m failed for {binary}: {(proc.stderr or proc.stdout).strip()[:400]}")
    return (proc.stdout or "").strip()


def go_build_info(binary: Path) -> dict[str, Any]:
    """Return the build-info summary for a Go binary (cached in the sidecar when present)."""
    meta_path = go_build_meta_path(binary)
    if meta_path.is_file():
        try:
            data = json.loads(meta_path.read_text(encoding="utf-8"))
            if isinstance(data, dict) and data.get("go_version_m"):
                return data
        except (OSError, json.JSONDecodeError):
            pass
    text = go_version_m_text(binary)
    info = parse_go_version_m(text)
    info["module_go"] = "none" if not info.get("module_line") else "recorded"
    return info


def go_peer_build_summary() -> dict[str, Any]:
    binary = _cached_go_server()
    info = go_build_info(binary)
    go_version = str(info.get("go_version") or "unknown")
    module_go = str(info.get("module_go") or "unknown")
    default_godebug = str(info.get("default_godebug") or "none")
    if default_godebug != "none":
        raise RuntimeError(f"Go peer binary {binary} records DefaultGODEBUG={default_godebug}, expected none")
    if module_go != GO_MODULE_GO_VERSION:
        raise RuntimeError(f"Go peer binary {binary} module go is {module_go!r}, expected {GO_MODULE_GO_VERSION!r}")
    summary = {
        "binary": binary.name,
        "go_version": go_version,
        "module_go": module_go,
        "default_godebug": default_godebug,
        "summary": f"{go_version}; module go {module_go}; DefaultGODEBUG: {default_godebug}",
    }
    if info.get("go_version_m"):
        summary["go_version_m"] = info["go_version_m"]
    return summary


def _build_go_module(binary: str, src: Path, module_name: str, prefix: str) -> Path:
    digest = hashlib.sha256(
        src.read_bytes() + f"\nmodule={module_name}\ngo={GO_MODULE_GO_VERSION}\nbuild=module\n".encode()
    ).hexdigest()[:16]
    dest = CACHE_DIR / f"{binary}-{digest}"
    meta_path = go_build_meta_path(dest)
    if dest.is_file() and meta_path.is_file():
        dest.chmod(0o755)
        return dest
    with _cache_build_guard():
        if dest.is_file() and meta_path.is_file():
            dest.chmod(0o755)
            return dest
        out = Path(tempfile.mkdtemp(prefix=prefix))
        try:
            module_text = f"module {module_name}\\n\\ngo {GO_MODULE_GO_VERSION}\\n"
            command = (
                "mkdir -p /tmp/build && cp /src/source.go /tmp/build/main.go && cd /tmp/build && "
                f"printf '{module_text}' > go.mod && "
                f"CGO_ENABLED=0 go build -o /out/{binary} . && "
                f"go version -m /out/{binary} > /out/{binary}.versionm"
            )
            run([
                "docker", "run", "--rm", "--entrypoint", "sh",
                "-v", f"{src}:/src/source.go:ro",
                "-v", f"{out}:/out",
                GO_BUILDER, "-c", command,
            ], timeout=300)
            version_m = (out / f"{binary}.versionm").read_text(encoding="utf-8")
            info = validate_go_module_build(out / binary, version_m, module_go=GO_MODULE_GO_VERSION)
            _atomic_copy(out / binary, dest)
            write_go_build_meta(dest, info)
            return dest
        finally:
            shutil.rmtree(out, ignore_errors=True)


def _cached_go_server() -> Path:
    return _build_go_module(
        "reference_server",
        ROOT / "index" / "harness" / "v2" / "reference_server.go",
        "pq-reference-server",
        "pq-go-server-",
    )


def _cached_attempt_proxy() -> Path:
    return _build_go_module(
        "attempt_proxy",
        ROOT / "index" / "harness" / "v2" / "attempt_proxy.go",
        "pq-attempt-proxy",
        "pq-go-proxy-",
    )


def _cached_controls(out_dir: Path) -> dict[str, Any]:
    global _CONTROLS_CACHE
    with _CONTROLS_LOCK:
        if _CONTROLS_CACHE is None:
            started = time.time()
            _CONTROLS_CACHE = v2.run_controls(None)
            add_timing("controls", time.time() - started)
        controls = _CONTROLS_CACHE
    controls_dir = out_dir / "controls"
    controls_dir.mkdir(parents=True, exist_ok=True)
    (controls_dir / "controls.json").write_text(
        json.dumps(controls, indent=2, sort_keys=True) + "\n", encoding="utf-8"
    )
    return controls


class DockerLab:
    def __init__(
        self,
        out_dir: Path,
        *,
        worker_id: str | int | None = None,
        registry_path: Path | None = None,
    ) -> None:
        self.out_dir = out_dir
        self.counter = 0
        self.worker_id = str(worker_id) if worker_id is not None else None
        self.registry_path = registry_path
        self.current_cell = ""
        if self.worker_id is not None:
            self.network = f"pq-worker-{self.worker_id}"
            run(["docker", "network", "rm", "-f", self.network], check=False)
            # Remove any containers left by an interrupted run for this worker.
            stale = run(["docker", "ps", "-aq", "--filter", f"name=pq-worker{self.worker_id}-"], check=False)
            if stale.stdout.strip():
                run(["docker", "rm", "-f", *stale.stdout.split()], check=False)
        else:
            self.network = f"pq-v2-{os.getpid()}"
        self.tmp = tempfile.TemporaryDirectory(prefix="pq-profile-v2-")
        self.tmp_path = Path(self.tmp.name)
        self.log_dir = self.tmp_path / "server-logs"
        self.log_dir.mkdir(parents=True, exist_ok=True)
        self.servers: dict[str, dict[str, Any]] = {}
        self.client_container: dict[str, Any] | None = None
        self.proxy_name: str | None = None
        self.proxy_ip: str = ""
        self.proxy_dir: Path | None = None
        started = time.time()
        run(["docker", "network", "create", self.network], check=False)
        self.go_server = _cached_go_server()
        if self.worker_id is not None:
            proxy_bin = _cached_attempt_proxy()
            self.proxy_dir = self.tmp_path / "proxy"
            (self.proxy_dir / "attempts").mkdir(parents=True, exist_ok=True)
            self.proxy_name = self.next_name("proxy")
            run([
                "docker", "run", "-d", "--rm", "--name", self.proxy_name,
                "--network", self.network,
                "-v", f"{proxy_bin}:/attempt_proxy:ro",
                "-v", f"{self.proxy_dir.resolve()}:/config",
                "-e", "CONFIG_DIR=/config",
                "-e", "CONFIG_FILE=/tmp/pq-proxy/current.json",
                "-e", "ATTEMPTS_DIR=/config/attempts",
                "--entrypoint", "/attempt_proxy", "alpine:3.22",
            ], timeout=120)
            deadline = time.time() + 15
            while time.time() < deadline:
                if (self.proxy_dir / "ready").is_file():
                    break
                time.sleep(0.05)
            self.proxy_ip = container_ip(self.proxy_name)
        add_timing("setup", time.time() - started)

    def next_name(self, prefix: str) -> str:
        self.counter += 1
        if self.worker_id is not None:
            return f"pq-worker{self.worker_id}-{prefix}-{self.counter}"
        return f"pq-v2-{os.getpid()}-{prefix}-{self.counter}"

    def ensure_persistent_client(
        self,
        image: str,
        tls_mount: Path,
        extra_mounts: list[tuple[Path, str]] | None,
    ) -> dict[str, Any]:
        key = (image, tuple((str(Path(p).resolve()), c) for p, c in (extra_mounts or [])))
        current = self.client_container
        if current is not None and current.get("key") == key:
            inspect = run(["docker", "inspect", "-f", "{{.State.Running}}", current["name"]], check=False, timeout=20)
            if inspect.returncode == 0 and inspect.stdout.strip() == "true":
                return current
            self.stop_persistent_client()
        elif current is not None:
            self.stop_persistent_client()
        run_dir = self.tmp_path / "client-run"
        run_dir.mkdir(parents=True, exist_ok=True)
        name = self.next_name("client")
        started = time.time()
        args = [
            "docker", "run", "-d", "--rm", "--name", name,
            "--network", self.network,
            "-v", f"{(ROOT / 'index' / 'harness' / 'clients').resolve()}:/harness/clients:ro",
            "-v", f"{run_dir.resolve()}:/harness/run",
        ]
        if self.proxy_ip:
            args += ["--add-host", f"subject:{self.proxy_ip}"]
        for host_path, container_path in (extra_mounts or []):
            args += ["-v", f"{Path(host_path).resolve()}:{container_path}:ro"]
        args += ["--entrypoint", "sh", image, "-c", "while true; do sleep 3600; done"]
        run(args, timeout=120)
        add_timing("client_container_start", time.time() - started)
        deadline = time.time() + 15
        while time.time() < deadline:
            inspect = run(["docker", "inspect", "-f", "{{.State.Running}}", name], check=False, timeout=20)
            if inspect.returncode == 0 and inspect.stdout.strip() == "true":
                break
            time.sleep(0.05)
        # Prepare a container-local TLS directory; cert/key files are uploaded
        # with docker cp so host bind-mount propagation cannot corrupt reads.
        run(["docker", "exec", "-u", "0", name, "sh", "-c",
             "rm -rf /harness/tls && mkdir -p /harness/tls"], timeout=30)
        current = {"key": key, "name": name, "run_dir": run_dir, "tls_mount": tls_mount}
        self.client_container = current
        return current

    def upload_persistent_tls(self, tls_mount: Path) -> None:
        current = self.client_container
        if current is None:
            raise RuntimeError("persistent client container is not running")
        name = str(current["name"])
        last_detail = ""
        for _ in range(3):
            run(["docker", "exec", "-u", "0", name, "sh", "-c",
                 "rm -rf /harness/tls && mkdir -p /harness/tls"], timeout=30)
            run(["docker", "cp", f"{Path(tls_mount).resolve()}/.", f"{name}:/harness/tls"], timeout=30)
            check = run(["docker", "exec", name, "sh", "-c",
                         "test -s /harness/tls/tls.crt && test -s /harness/tls/ca.crt"], check=False, timeout=20)
            if check.returncode == 0:
                return
            last_detail = (check.stderr or check.stdout or "").strip()
        raise RuntimeError(f"TLS material upload verification failed in {name}: {last_detail}")

    def stop_persistent_client(self) -> None:
        current = self.client_container
        if current is None:
            return
        started = time.time()
        run(["docker", "rm", "-f", current["name"]], check=False, timeout=30)
        shutil.rmtree(Path(current.get("run_dir") or ""), ignore_errors=True)
        add_timing("client_container_stop", time.time() - started)
        self.client_container = None

    def close(self) -> None:
        started = time.time()
        self.stop_persistent_client()
        if self.proxy_name:
            run(["docker", "rm", "-f", self.proxy_name], check=False, timeout=30)
        for handle in list(self.servers.values()):
            run(["docker", "rm", "-f", handle["name"]], check=False)
        if self.registry_path is not None:
            try:
                self.registry_path.parent.mkdir(parents=True, exist_ok=True)
                payload = {
                    "worker": self.worker_id,
                    "network": self.network,
                    "servers": [
                        {
                            "config_hash": key,
                            "name": h.get("name"),
                            "peer": h.get("peer"),
                            "command": h.get("command"),
                            "config": h.get("config"),
                            "served": h.get("served") or [],
                            "started_at": h.get("started_at"),
                        }
                        for key, h in sorted(self.servers.items())
                    ],
                }
                self.registry_path.write_text(json.dumps(payload, indent=2, sort_keys=False) + "\n", encoding="utf-8")
            except OSError:
                pass
        run(["docker", "network", "rm", "-f", self.network], check=False)
        self.tmp.cleanup()
        add_timing("cleanup", time.time() - started)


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
        text = docker_logs_text(name)
        if marker in text:
            return text
        time.sleep(0.1)
    text = docker_logs_text(name)
    raise RuntimeError(f"server {name} did not show {marker!r}: {text[-1000:]}")


def wait_server_log_file(path: Path, marker: str, timeout: float = 30.0) -> str:
    deadline = time.time() + timeout
    while time.time() < deadline:
        try:
            text = path.read_text(encoding="utf-8", errors="replace")
        except OSError:
            text = ""
        if marker in text:
            return text
        time.sleep(0.05)
    try:
        text = path.read_text(encoding="utf-8", errors="replace")
    except OSError:
        text = ""
    raise RuntimeError(f"server log {path.name} did not show {marker!r}: {text[-1000:]}")


def docker_logs_text(name: str) -> str:
    proc = run(["docker", "logs", name], check=False, timeout=20)
    return (proc.stdout or "") + "\n" + (proc.stderr or "")


def container_ip(name: str) -> str:
    proc = run([
        "docker", "inspect", "-f",
        "{{range .NetworkSettings.Networks}}{{.IPAddress}} {{end}}", name,
    ], check=False, timeout=20)
    return (proc.stdout or "").strip().split()[0] if (proc.stdout or "").strip() else ""


def _server_config_hash(config: dict[str, Any]) -> str:
    return hashlib.sha256(json.dumps(config, sort_keys=True, separators=(",", ":")).encode()).hexdigest()[:24]


def start_openssl_server(
    lab: DockerLab,
    name: str,
    cert_dir: Path,
    www: Path,
    *,
    groups: str = "",
    mtls: bool = False,
    sigalgs: str = "",
    check_id: str = "",
) -> dict[str, Any]:
    cert_hash = tree_sha256([p for p in cert_dir.rglob("*") if p.is_file()])
    www_hash = tree_sha256([p for p in www.rglob("*") if p.is_file()])
    config = {
        "peer": "openssl",
        "cert_dir_hash": cert_hash,
        "www_hash": www_hash,
        "groups": groups,
        "mtls": mtls,
        "sigalgs": sigalgs,
        "tickets": "disabled",
        "session_cache": "disabled",
    }
    config_hash = _server_config_hash(config)
    handle = lab.servers.get(config_hash)
    if handle is not None:
        return handle
    if mtls:
        args = [
            "s_server", "-accept", "8443", "-cert", "/tls/server.crt", "-key", "/tls/server.key",
            "-CAfile", "/tls/ca.crt", "-Verify", "2", "-verify_return_error",
            "-tls1_3", "-WWW", "-trace", "-msg", "-no_ticket", "-no_cache",
        ]
    else:
        args = [
            "s_server", "-accept", "8443", "-cert", "/tls/leaf.crt", "-key", "/tls/leaf.key",
            "-tls1_3", "-WWW", "-trace", "-msg", "-no_ticket", "-no_cache",
        ]
        if groups:
            args += ["-groups", groups]
        if sigalgs:
            args += ["-sigalgs", sigalgs]
    command_text = "openssl " + " ".join(args)
    name = lab.next_name("srv-openssl")
    log_path = lab.log_dir / f"{name}.log"
    command = ["docker", "run", "-d", "--rm", "--name", name,
               "--network", lab.network,
               "-v", f"{cert_dir.resolve()}:/tls:ro",
               "-v", f"{www.resolve()}:/www:ro",
               "-v", f"{lab.log_dir.resolve()}:/logs",
               "--entrypoint", "sh", OPENSSL_IMAGE, "-c",
               f"cd /www && exec openssl {' '.join(args)} > /logs/{log_path.name} 2>&1"]
    started = time.time()
    run(command)
    add_timing("server_start", time.time() - started, check_id)
    started = time.time()
    wait_server_log_file(log_path, "ACCEPT")
    add_timing("wait", time.time() - started, check_id)
    ip = container_ip(name)
    handle = {
        "config_hash": config_hash,
        "peer": "openssl",
        "name": name,
        "ip": ip,
        "command": command_text,
        "config": config,
        "log_path": str(log_path),
        "log_offset": log_path.stat().st_size if log_path.exists() else 0,
        "served": [],
        "started_at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
        "reused_count": 0,
    }
    lab.servers[config_hash] = handle
    return handle

def start_go_server(
    lab: DockerLab,
    name: str,
    cert_dir: Path,
    cert_name: str,
    key_name: str,
    ca_name: str,
    mode: str,
    *,
    check_id: str = "",
) -> dict[str, Any]:
    cert_hash = tree_sha256([p for p in cert_dir.rglob("*") if p.is_file()])
    config = {
        "peer": "go",
        "cert_dir_hash": cert_hash,
        "cert_name": cert_name,
        "key_name": key_name,
        "ca_name": ca_name,
        "mode": mode,
        "server_binary": sha256_file(Path(lab.go_server)),
        "tickets": "disabled",
    }
    config_hash = _server_config_hash(config)
    handle = lab.servers.get(config_hash)
    if handle is not None:
        return handle
    args = [
        f"/tls/{cert_name}", f"/tls/{key_name}", f"/tls/{ca_name}", mode,
    ]
    command_text = "/reference_server " + " ".join(args)
    name = lab.next_name("srv-go")
    log_path = lab.log_dir / f"{name}.log"
    started = time.time()
    run([
        "docker", "run", "-d", "--rm", "--name", name,
        "--network", lab.network,
        "-v", f"{lab.go_server}:/reference_server:ro",
        "-v", f"{cert_dir.resolve()}:/tls:ro",
        "-v", f"{lab.log_dir.resolve()}:/logs",
        "--entrypoint", "sh", GO_RUNTIME, "-c",
        f"exec /reference_server {' '.join(args)} > /logs/{log_path.name} 2>&1",
    ])
    add_timing("server_start", time.time() - started, check_id)
    started = time.time()
    wait_server_log_file(log_path, "listening")
    add_timing("wait", time.time() - started, check_id)
    ip = container_ip(name)
    handle = {
        "config_hash": config_hash,
        "peer": "go",
        "name": name,
        "ip": ip,
        "command": command_text,
        "config": config,
        "log_path": str(log_path),
        "log_offset": log_path.stat().st_size if log_path.exists() else 0,
        "served": [],
        "started_at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
        "reused_count": 0,
    }
    lab.servers[config_hash] = handle
    return handle

def run_client(
    lab: DockerLab,
    image: str,
    client_command: str,
    tls_mount: Path,
    extra_env: dict[str, str] | None = None,
    *,
    trust: bool = True,
    timeout: int = 90,
    server_ip: str = "",
    extra_mounts: list[tuple[Path, str]] | None = None,
    server_log_path: Path | None = None,
    server_log_offset: int = 0,
    server_peer: str = "",
    attempt_id: str = "",
) -> tuple[int, str, str]:
    env_args: list[str] = []
    environment = client_trust_env(extra_env) if trust else dict(extra_env or {})
    for key, value in environment.items():
        env_args += ["-e", f"{key}={value}"]
    mount_args: list[str] = []
    for host_path, container_path in (extra_mounts or []):
        mount_args += ["-v", f"{Path(host_path).resolve()}:{container_path}:ro"]
    host_args = ["--add-host", f"subject:{server_ip}"] if server_ip else []
    limits = CLIENT_PHASE.get_limits()
    if not limits:
        CLIENT_PHASE.set_last({})
        try:
            proc = run([
                "docker", "run", "--rm", "--network", lab.network, *host_args,
                "-v", f"{tls_mount.resolve()}:/harness/tls:ro",
                "-v", f"{(ROOT / 'index' / 'harness' / 'clients').resolve()}:/harness/clients:ro",
                *mount_args, *env_args, "--entrypoint", "sh", image, "-c", client_command,
            ], timeout=timeout, check=False)
            return proc.returncode, proc.stdout, proc.stderr
        except subprocess.TimeoutExpired:
            return 124, "", f"reference handshake timed out after {timeout}s"

    # Phase-aware execution: container start/compile marker, TCP connect and TLS limits.
    persistent = CLIENT_PERSISTENT.get()
    if persistent:
        client_handle = lab.ensure_persistent_client(image, tls_mount, extra_mounts)
        run_dir = Path(client_handle["run_dir"])
        attempt_dir = run_dir
        start_marker = attempt_dir / f"start-{uuid.uuid4().hex}"
        script = (
            f"echo 'attempt_id={attempt_id}' >&2\n"
            + client_command + "\n"
        )
        stdout_path = attempt_dir / "stdout.txt"
        stderr_path = attempt_dir / "stderr.txt"
        docker_cmd = [
            "docker", "exec", *env_args, str(client_handle["name"]),
            "sh", "-c", script,
        ]
    else:
        import shlex
        attempt_dir = Path(tempfile.mkdtemp(prefix="pq-client-phase-", dir=str(lab.tmp_path)))
        start_marker = attempt_dir / "start"
        cmd_script = attempt_dir / "cmd.sh"
        wrapper = attempt_dir / "run.sh"
        cmd_script.write_text("#!/bin/sh\n" + client_command + "\n", encoding="utf-8")
        wrapper.write_text(
            "#!/bin/sh\n"
            f"echo 'attempt_id={attempt_id}' >&2\n"
            ": > /harness/run/start\nexec sh /harness/run/cmd.sh\n",
            encoding="utf-8",
        )
        stdout_path = attempt_dir / "stdout.txt"
        stderr_path = attempt_dir / "stderr.txt"
        docker_cmd = [
            "docker", "run", "--rm", "--network", lab.network, *host_args,
            "-v", f"{tls_mount.resolve()}:/harness/tls:ro",
            "-v", f"{(ROOT / 'index' / 'harness' / 'clients').resolve()}:/harness/clients:ro",
            "-v", f"{attempt_dir.resolve()}:/harness/run",
            *mount_args, *env_args, "--entrypoint", "sh", image, "/harness/run/run.sh",
        ]
    start_limit = float(limits.get("start", 30.0))
    connect_limit = float(limits.get("connect", 5.0))
    handshake_limit = float(limits.get("handshake", 15.0))
    phase: dict[str, Any] = {"limits": dict(limits)}
    failure_phase = ""
    reason = ""
    hello_marker = "tcp_accept" if server_peer == "go" else "ClientHello"
    log_pos = int(server_log_offset)
    hello_seen = False
    launch = time.time()
    with stdout_path.open("wb") as out_f, stderr_path.open("wb") as err_f:
        proc = subprocess.Popen(
            docker_cmd, cwd=str(ROOT), stdout=out_f, stderr=err_f,
        )
    try:
        start_time: float | None = None
        hello_time: float | None = None
        while True:
            rc_now = proc.poll()
            now = time.time()
            if start_time is None:
                try:
                    started_seen = stderr_path.exists() and stderr_path.stat().st_size > 0
                except OSError:
                    started_seen = False
                if started_seen:
                    start_time = now
                    phase["client_start_seconds"] = round(start_time - launch, 4)
                    add_timing("client_start", start_time - launch)
            if start_time is None and now - launch > start_limit:
                failure_phase = "client_start"
                reason = f"client start and compile timed out after {start_limit:.1f}s"
                proc.kill()
                break
            if start_time is not None and not hello_seen and server_log_path and server_log_path.is_file():
                try:
                    with server_log_path.open("rb") as fh:
                        fh.seek(log_pos)
                        chunk = fh.read()
                    if chunk:
                        log_pos += len(chunk)
                        if hello_marker.encode() in chunk:
                            hello_seen = True
                            hello_time = now
                            phase["tcp_connect_seconds"] = round(hello_time - start_time, 4)
                            add_timing("tcp_connect", hello_time - start_time)
                except OSError:
                    pass
            if start_time is not None and not hello_seen and hello_marker == "ClientHello" and now - start_time > connect_limit:
                failure_phase = "tcp_connect"
                reason = f"TCP connect timed out after {connect_limit:.1f}s"
                proc.kill()
                break
            if start_time is not None and hello_seen and hello_time is not None and now - hello_time > handshake_limit:
                failure_phase = "tls_handshake"
                reason = f"TLS handshake timed out after {handshake_limit:.1f}s from ClientHello"
                proc.kill()
                break
            if start_time is not None and not hello_seen and hello_marker == "tcp_accept" and now - start_time > connect_limit:
                failure_phase = "tcp_connect"
                reason = f"TCP connect timed out after {connect_limit:.1f}s"
                proc.kill()
                break
            if rc_now is not None:
                break
            time.sleep(0.01)
        if proc.poll() is None:
            proc.kill()
        proc.wait(timeout=15)
        end_time = time.time()
        if start_time is not None and phase.get("client_start_seconds") is not None and hello_time is None:
            # Fast/completed handshake might have finished between polls; read remaining log.
            if server_log_path and server_log_path.is_file():
                try:
                    with server_log_path.open("rb") as fh:
                        fh.seek(log_pos)
                        if hello_marker.encode() in fh.read():
                            hello_seen = True
                            hello_time = start_time
                            phase["tcp_connect_seconds"] = 0.0
                except OSError:
                    pass
        if hello_time is not None:
            phase["tls_handshake_seconds"] = round(end_time - hello_time, 4)
            add_timing("tls_handshake", end_time - hello_time)
        phase["total_seconds"] = round(end_time - launch, 4)
        if failure_phase:
            phase["failure_phase"] = failure_phase
        CLIENT_PHASE.set_last(phase)
        stdout = stdout_path.read_text(encoding="utf-8", errors="replace") if stdout_path.exists() else ""
        stderr = stderr_path.read_text(encoding="utf-8", errors="replace") if stderr_path.exists() else ""
        if failure_phase:
            return 124, stdout, (reason + "\n" + stderr).strip()
        return int(proc.returncode or 0), stdout, stderr
    finally:
        try:
            proc.wait(timeout=2)
        except Exception:
            pass
        CLIENT_PHASE.set_last(phase if not CLIENT_PHASE.get_last() else CLIENT_PHASE.get_last())
        if not persistent:
            shutil.rmtree(attempt_dir, ignore_errors=True)

def parse_go_group(log: str) -> str:
    match = re.search(r"request kex=([^\s]+)", log)
    return match.group(1) if match else ""


def convert_go_key(source: Path, dest: Path) -> Path:
    digest = sha256_file(source)[:16]
    cache_dir = CACHE_DIR / "go-keys"
    cache_dir.mkdir(parents=True, exist_ok=True)
    cached = cache_dir / f"{digest}-{source.name}"
    if not cached.is_file():
        with _cache_build_guard():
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
                    _atomic_copy(tmp / source.name, cached)
                finally:
                    shutil.rmtree(tmp, ignore_errors=True)
    dest.parent.mkdir(parents=True, exist_ok=True)
    shutil.copy2(cached, dest)
    return dest


TLS_ALERT_DESCRIPTIONS: dict[int, str] = {
    0: "close_notify",
    10: "unexpected_message",
    20: "bad_record_mac",
    21: "decryption_failed",
    22: "record_overflow",
    30: "decompression_failure",
    40: "handshake_failure",
    41: "no_certificate",
    42: "bad_certificate",
    43: "unsupported_certificate",
    44: "certificate_revoked",
    45: "certificate_expired",
    46: "certificate_unknown",
    47: "illegal_parameter",
    48: "unknown_ca",
    49: "access_denied",
    50: "decode_error",
    51: "decrypt_error",
    60: "export_restriction",
    70: "protocol_version",
    71: "insufficient_security",
    80: "internal_error",
    86: "inappropriate_fallback",
    90: "user_canceled",
    109: "missing_extension",
    110: "unsupported_extension",
    111: "certificate_unobtainable",
    112: "unrecognized_name",
    113: "bad_certificate_status_response",
    114: "bad_certificate_hash_value",
    115: "unknown_psk_identity",
    116: "certificate_required",
    120: "no_application_protocol",
}

# One table for every accepted log-text spelling and runtime error phrase.
# Keys are compact lowercase letters/digits (see _compact_alert_text).
TLS_ALERT_SPELLING_TABLE: dict[str, str] = {
    "handshakefailure": "handshake_failure",
    "handshakefailurein": "handshake_failure",
    "certificaterequired": "certificate_required",
    "certificateunknown": "certificate_unknown",
    "badcertificate": "bad_certificate",
    "unsupportedcertificate": "unsupported_certificate",
    "certificaterevoked": "certificate_revoked",
    "certificateexpired": "certificate_expired",
    "unknownca": "unknown_ca",
    "unknowncertificateauthority": "unknown_ca",
    "protocolversion": "protocol_version",
    "decodeerror": "decode_error",
    "unexpectedmessage": "unexpected_message",
    "insufficientsecurity": "insufficient_security",
    "internalerror": "internal_error",
    "unrecognizedname": "unrecognized_name",
    "badrecordmac": "bad_record_mac",
    "closenotify": "close_notify",
    "usercanceled": "user_canceled",
    "noapplicationprotocol": "no_application_protocol",
    "accessdenied": "access_denied",
    "decrypterror": "decrypt_error",
    "exportrestriction": "export_restriction",
    "recordoverflow": "record_overflow",
    "missingextension": "missing_extension",
    "unsupportedextension": "unsupported_extension",
    "nosuitablesignaturealgorithm": "no_suitable_signature_algorithm",
    "nosuitablesignaturealgorithms": "no_suitable_signature_algorithm",
    "nokeyexchangessupportedbybothclientandserver": "handshake_failure",
    "peerdoesntsupportanyofthecertificatessignaturealgorithms": "handshake_failure",
    "clientdidntprovideacertificate": "certificate_required",
    "nociphersuitesupportedbybothclientandserver": "handshake_failure",
    "nosupportedversionssatisfyminversionandmaxversion": "protocol_version",
    "failedtoverifycertificate": "bad_certificate",
    "peerdidnotreturnacertificate": "certificate_required",
    "sslv3alertbadcertificate": "bad_certificate",
}


def _compact_alert_text(text: str) -> str:
    return re.sub(r"[^a-z0-9]", "", str(text or "").lower())


def normalize_alert_name(raw: str) -> str:
    text = str(raw or "").strip().lower()
    text = text.replace("-", " ").replace("_", " ")
    text = re.sub(r"\s+", " ", text).strip(" .,:;()")
    for prefix in ("sslv3 alert ", "ssl/tls alert ", "ssl3 alert ", "tls alert ", "received fatal alert:", "received alert:", "alert "):
        if text.startswith(prefix):
            text = text[len(prefix):].strip()
    if text.startswith("sslv3 alert "):
        text = text[len("sslv3 alert "):].strip()
    compact = _compact_alert_text(text)
    return TLS_ALERT_SPELLING_TABLE.get(compact, text.replace(" ", "_"))


def alert_name_from_description(description: int) -> str:
    return TLS_ALERT_DESCRIPTIONS.get(int(description), f"alert_{int(description)}")


PROXY_ALERT_RE = re.compile(
    r"attempt_id=(\S+) proxy_alert direction=(\S+) level=(\d+) description=(\d+)"
)


def parse_proxy_plaintext_alerts(marker: str) -> list[dict[str, Any]]:
    """Parse plaintext TLS Alert records observed by the attempt proxy."""
    out: list[dict[str, Any]] = []
    for match in PROXY_ALERT_RE.finditer(str(marker or "")):
        direction = match.group(2)
        if direction == "client_to_server":
            sender = "subject"
        elif direction == "server_to_client":
            sender = "reference"
        else:
            sender = None
        description = int(match.group(4))
        out.append({
            "sender": sender,
            "name": alert_name_from_description(description),
            "direction": direction,
            "level": int(match.group(3)),
            "description": description,
        })
    return out


def parse_openssl_trace_alerts(text: str) -> list[tuple[str, str]]:
    out: list[tuple[str, str]] = []
    for line in str(text or "").splitlines():
        m = re.match(r"^(<<<|>>>)\s+TLS [^,]+, Alert(?: \[length [0-9a-fA-F]+\])?(?:,\s*(?:(?:fatal|warning)\s+)?([A-Za-z0-9_ -]+))?", line)
        if not m:
            continue
        name = normalize_alert_name(m.group(2) or "")
        if not name:
            continue
        out.append(("subject" if m.group(1) == "<<<" else "reference", name))
    return out


def _go_local_alert_name(detail: str) -> str:
    compact = _compact_alert_text(str(detail or ""))
    if not compact:
        return ""
    if compact in TLS_ALERT_SPELLING_TABLE:
        return TLS_ALERT_SPELLING_TABLE[compact]
    for spelling, mapped in sorted(TLS_ALERT_SPELLING_TABLE.items(), key=lambda item: len(item[0]), reverse=True):
        if len(spelling) >= 8 and spelling in compact:
            return mapped
    return ""


def parse_go_tls_alerts(text: str) -> list[tuple[str, str]]:
    out: list[tuple[str, str]] = []
    for line in str(text or "").splitlines():
        m = re.search(r"remote error: tls:\s*(.+)", line, re.I)
        if m:
            name = normalize_alert_name(m.group(1))
            if name:
                out.append(("subject", name))
            continue
        m = re.search(r"local error: tls:\s*(.+)", line, re.I)
        if m:
            mapped = _go_local_alert_name(m.group(1))
            if mapped:
                out.append(("reference", mapped))
            continue
        m = re.search(r"TLS handshake error(?: from \S+)?:\s*(?:tls:\s*)?(.+)", line, re.I)
        if m:
            mapped = _go_local_alert_name(m.group(1))
            if mapped:
                out.append(("reference", mapped))
    return out


def parse_client_alerts(text: str) -> list[tuple[str, str]]:
    out: list[tuple[str, str]] = []
    value = r"([A-Za-z0-9_-]+(?:\s+[A-Za-z0-9_-]+)*?)"
    stop = r"(?=\s+in\s|[.,:;)]|$)"
    patterns = (
        r"received fatal alert:\s*" + value + stop,
        r"(?:ssl/tls|sslv3|ssl3|tls) alert\s+" + value + stop,
        r"SSLV3_ALERT_" + value + stop,
        r"remote error: tls:\s*" + value + stop,
        r"\balert\s+([a-z][a-z0-9_-]+(?:\s+[a-z0-9_-]+){0,3})" + stop,
    )
    seen: set[str] = set()
    for pat in patterns:
        for m in re.finditer(pat, str(text or ""), re.I):
            name = normalize_alert_name(m.group(1))
            if name and name not in ("alert", "certificate") and name not in seen:
                seen.add(name)
                out.append(("reference", name))
    return out


def extract_alert_details(peer: str, server_log: str, stdout: str, stderr: str) -> tuple[str | None, str | None]:
    candidates: list[tuple[str, str]] = []
    if peer == "openssl":
        candidates.extend(parse_openssl_trace_alerts(server_log))
    else:
        candidates.extend(parse_go_tls_alerts(server_log))
    candidates.extend(parse_client_alerts((stderr or "") + "\n" + (stdout or "")))
    for sender, name in candidates:
        if name and name not in ("close_notify", "alert", "none"):
            return sender, name
    for sender, name in candidates:
        if name:
            return sender, name
    return None, None


def parse_proxy_client_hello(marker: str) -> tuple[list[str], list[str]]:
    m = re.search(r"client_supported_groups=(\S*) client_key_share_groups=(\S*)", str(marker or ""))
    if not m:
        return [], []
    def convert(value: str) -> list[str]:
        out: list[str] = []
        for token in value.split(","):
            token = token.strip()
            if not token:
                continue
            try:
                out.append(group_name(int(token, 16)))
            except ValueError:
                out.append(token)
        return out
    return convert(m.group(1)), convert(m.group(2))


def parse_proxy_signature_algorithms(marker: str) -> list[str]:
    m = re.search(r"client_signature_algorithms=(\S*)", str(marker or ""))
    if not m:
        return []
    return [token.strip().lower() for token in m.group(1).split(",") if token.strip()]


def parse_go_client_hello(text: str) -> tuple[list[str], bool]:
    supported: list[str] = []
    hrr = False
    for line in str(text or "").splitlines():
        m = re.search(r"client_hello supported_groups=(\S*) hello_retry_request=(true|false)", line)
        if not m:
            continue
        if not supported:
            supported = [canonical_group(item) for item in m.group(1).split(",") if item]
        if m.group(2) == "true":
            hrr = True
    return supported, hrr


def client_error_excerpt(stdout: str, stderr: str) -> str:
    for text in (stderr, stdout):
        for line in str(text or "").splitlines():
            line = line.strip()
            if not line:
                continue
            if line.startswith(("attempt_id=", "Bun v", "Node.js v")):
                continue
            if len(line) >= 3 and set(line) <= set("=-_*# "):
                continue
            return line[:400]
    return ""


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
    repeats: int = REPEATS,
    expected_group: str = "",
    mtls: bool | None = None,
    trust: bool = True,
    harness_gap_on_cert_required: bool = True,
    timeout: int = 90,
) -> dict[str, Any]:
    slug = f"{check_id}-{peer}"
    check_dir = lab.out_dir / check_id
    check_dir.mkdir(parents=True, exist_ok=True)
    if client_cert is not None and client_key is not None and client_command.startswith("deno run --allow-net "):
        if "--allow-env" not in client_command:
            client_command = client_command.replace("deno run --allow-net ", "deno run --allow-net --allow-env --allow-read ", 1)
    if CLIENT_PERSISTENT.get():
        tls_mount = client_mount_dir(lab.tmp_path / "client-tls", ca, client_cert, client_key)
    else:
        tls_mount = client_mount_dir(lab.tmp_path / f"client-{slug}", ca, client_cert, client_key)
    www = server_www(lab.tmp_path / f"www-{slug}")
    is_mtls = (check_id == "A5" or check_id.startswith("A5-")) if mtls is None else mtls
    runs: list[dict[str, Any]] = []
    evidence: list[str] = []
    first_reason = ""
    if peer == "openssl":
        server_handle = start_openssl_server(
            lab, slug, cert_dir, www,
            groups=groups,
            mtls=is_mtls,
            sigalgs=sigalgs,
            check_id=check_id,
        )
    else:
        server_handle = start_go_server(
            lab, slug, cert_dir, server_cert, server_key, server_ca, mode,
            check_id=check_id,
        )
    server_command = str(server_handle.get("command") or "")
    server_name = str(server_handle["name"])
    server_ip = str(server_handle.get("ip") or "")
    proxy_ip = str(getattr(lab, "proxy_ip", "") or "")
    proxy_dir = getattr(lab, "proxy_dir", None)
    connect_ip = proxy_ip or server_ip
    if CLIENT_PERSISTENT.get():
        lab.ensure_persistent_client(client_image, tls_mount, CLIENT_EXTRA_MOUNTS.get())
        lab.upload_persistent_tls(tls_mount)
    for attempt in range(1, repeats + 1):
        attempt_id = f"a-{uuid.uuid4().hex[:16]}"
        if proxy_dir is not None:
            payload = json.dumps({"attempt_id": attempt_id, "upstream": f"{server_ip}:8443"})
            # Write the per-attempt config inside the proxy container so no
            # host->container bind-mount update race can drop a connection.
            subprocess.run(
                [
                    "docker", "exec", "-i", str(getattr(lab, "proxy_name", "")),
                    "sh", "-c",
                    "cat > /tmp/pq-proxy/current.json.tmp && "
                    "mv /tmp/pq-proxy/current.json.tmp /tmp/pq-proxy/current.json",
                ],
                input=payload, text=True, capture_output=True, timeout=20, check=True,
            )
        log_start_offset = int(server_handle.get("log_offset") or 0)
        extra_env: dict[str, str] = {}
        if client_cert is not None and client_key is not None:
            extra_env["PQ_CLIENT_CERT"] = "/harness/tls/client.crt"
            extra_env["PQ_CLIENT_KEY"] = "/harness/tls/client.key"
        hs_started = time.time()
        rc, stdout, stderr = run_client(
            lab, client_image, client_command, tls_mount, extra_env,
            trust=trust, timeout=timeout, server_ip=connect_ip,
            extra_mounts=CLIENT_EXTRA_MOUNTS.get(),
            server_log_path=Path(str(server_handle.get("log_path") or "")),
            server_log_offset=log_start_offset,
            server_peer=peer,
            attempt_id=attempt_id,
        )
        phase_info = CLIENT_PHASE.get_last()
        add_timing("handshake", time.time() - hs_started, check_id)
        wait_started = time.time()
        time.sleep(0.05)
        add_timing("wait", time.time() - wait_started, check_id)
        logs_started = time.time()
        log_file = Path(str(server_handle.get("log_path") or ""))
        if log_file.is_file():
            with log_file.open("rb") as fh:
                fh.seek(log_start_offset)
                data = fh.read()
            server_log = data.decode("utf-8", errors="replace")
            server_handle["log_offset"] = log_start_offset + len(data)
        else:
            full_log = docker_logs_text(server_name)
            server_log = full_log[log_start_offset:]
            server_handle["log_offset"] = len(full_log)
        add_timing("server_logs", time.time() - logs_started, check_id)
        server_handle["reused_count"] = int(server_handle.get("reused_count") or 0) + 1
        server_handle.setdefault("served", []).append({
            "cell": str(getattr(lab, "current_cell", "") or ""),
            "check_id": check_id,
            "attempt": attempt,
            "attempt_id": attempt_id,
        })
        raw_server_log = server_log
        proxy_marker = ""
        if proxy_dir is not None:
            proxy_log = Path(proxy_dir) / "attempts" / f"{attempt_id}.log"
            deadline = time.time() + 2.0
            while time.time() < deadline:
                if proxy_log.is_file():
                    proxy_marker = proxy_log.read_text(encoding="utf-8", errors="replace")
                    if "proxy_close" in proxy_marker or "proxy_read_error" in proxy_marker or "proxy_connect_error" in proxy_marker:
                        break
                time.sleep(0.005)
            if proxy_log.is_file():
                proxy_marker = proxy_log.read_text(encoding="utf-8", errors="replace")
                try:
                    proxy_log.unlink()
                except OSError:
                    pass
        combined_server_log = proxy_marker
        if combined_server_log and not combined_server_log.endswith("\n"):
            combined_server_log += "\n"
        raw_part = raw_server_log
        if not raw_part.endswith("\n"):
            raw_part += "\n"
        combined_server_log += (
            f"attempt_id={attempt_id} raw_server_log_begin\n" + raw_part
            + f"attempt_id={attempt_id} raw_server_log_end\n"
        )
        client_out = check_dir / f"{peer}-run{attempt}.stdout.txt"
        client_err = check_dir / f"{peer}-run{attempt}.stderr.txt"
        server_log_path = check_dir / f"{peer}-run{attempt}.server.log"
        client_out.write_text(stdout, encoding="utf-8")
        client_err.write_text(stderr, encoding="utf-8")
        server_log_path.write_text(combined_server_log, encoding="utf-8")
        evidence.extend([rel(client_out), rel(client_err), rel(server_log_path)])
        response_ok = rc == 0
        all_text = "\n".join((stdout or "", stderr or "", server_log or ""))
        detail: dict[str, Any] = {}
        could_reason = ""
        capability_reason = ""
        fail_reason = ""
        trace: dict[str, Any] = {}
        if peer == "openssl":
            trace = parse_openssl_trace(server_log)
            group = trace["selected_group"]
            detail = {
                "group": group,
                "response_ok": response_ok,
                "handshake_capture": trace,
                "server_command": server_command,
                "client_command": client_command,
            }
            ok = response_ok and bool(group)
            if check_id in ("K2", "K3"):
                target = canonical_group(expected_group or "X25519MLKEM768")
                if check_id == "K2":
                    ok = ok and canonical_group(group) == target
                else:
                    first_hello = trace["client_hellos"][0] if trace["client_hellos"] else {}
                    supported = [canonical_group(g) for g in (first_hello.get("supported_groups") or [])]
                    shares = [canonical_group(g) for g in (first_hello.get("key_share_groups") or [])]
                    hrr_ok = (
                        trace["hello_retry_request"]
                        and any(item.get("hello_retry_request") for item in trace["server_hellos"])
                        and target in supported
                        and target not in shares
                        and bool(shares)
                        and canonical_group(group) == target
                    )
                    detail["retry_evidence"] = {
                        "supported_groups": supported,
                        "key_share_groups": shares,
                        "hello_retry_request": trace["hello_retry_request"],
                        "selected_group": canonical_group(group),
                        "expected_group": target,
                    }
                    ok = ok and hrr_ok
            if is_mtls:
                client_cert_seen = bool(re.search(r"CN\s*=\s*pq-index-client", server_log))
                detail["client_certificate"] = client_cert_seen
                if response_ok:
                    ok = client_cert_seen
                else:
                    ok = False
        else:
            group = canonical_group(parse_go_group(server_log))
            detail = {
                "group": group,
                "response_ok": response_ok,
                "server_command": server_command,
                "client_command": client_command,
            }
            ok = response_ok and bool(group)
            if check_id in ("K2", "K3"):
                target = canonical_group(expected_group or "X25519MLKEM768")
                ok = ok and group == target
            if is_mtls:
                client_cert_seen = "peer_cert=pq-index-client" in server_log
                detail["client_certificate"] = client_cert_seen
                if response_ok:
                    ok = client_cert_seen
                else:
                    ok = False
        detail["attempt_id"] = attempt_id
        detail["resumption_disabled"] = True
        detail["server_config_hash"] = server_handle.get("config_hash")
        if not ok:
            trust_line = trust_error_text(all_text) if not response_ok else ""
            cert_req_line = certificate_required_text(all_text) if not response_ok else ""
            timeout_line = _first_line_matching(all_text, ("timed out after", "timeout after"))
            socket_line = _first_line_matching(all_text, (
                "failedtoopensocket", "failed to open socket", "econnrefused", "econnreset",
                "connection refused", "connection reset", "enotfound", "eai_again",
                "getaddrinfo", "nodename nor servname", "name or service not known", "no such host",
            )) if not response_ok else ""
            trace_capture = trace if peer == "openssl" else {}
            has_hello = bool(
                (trace_capture.get("client_hellos") or trace_capture.get("server_hellos"))
                if peer == "openssl"
                else re.search(r"request kex=|TLS handshake error|ClientHello", server_log)
            )
            alert_seen = has_tls_alert(server_log, stdout, stderr)
            hello_lacks_algorithm = False
            if peer == "openssl" and trace_capture:
                first_hello = (trace_capture.get("client_hellos") or [{}])[0]
                if check_id in ("K2", "K3"):
                    target = canonical_group(expected_group or "X25519MLKEM768")
                    supported = [canonical_group(g) for g in (first_hello.get("supported_groups") or [])]
                    if supported and target not in supported:
                        hello_lacks_algorithm = True
            runtime_cert_line = runtime_client_cert_error(stdout, stderr) if is_mtls else ""
            if peer == "openssl":
                client_hello_seen = bool(trace_capture.get("client_hellos"))
            else:
                client_hello_seen = bool(re.search(r"request kex=", server_log))
            client_err_line = client_error_excerpt(stdout, stderr) or client_error_line(stderr, stdout)
            if trust_line:
                could_reason = f"certificate could not be verified: {trust_line}"
                detail["failure_classification"] = "trust_error"
            elif rc == 124 or timeout_line:
                could_reason = timeout_line or f"reference handshake timed out after {timeout}s"
                detail["failure_classification"] = "timeout"
            elif is_mtls and not response_ok and not has_hello:
                fail_reason = f"client error before TLS handshake: {client_err_line}"
                detail["failure_classification"] = "client_certificate_refused" if runtime_cert_line else "client_certificate_handshake_error"
                detail["runtime_error"] = runtime_cert_line or client_err_line
            elif check_id.startswith(("A2", "A6")) and not response_ok and not alert_seen and not has_hello:
                fail_reason = f"client error before TLS handshake: {client_err_line}"
                detail["failure_classification"] = "client_trust_anchor_error"
                detail["runtime_error"] = client_err_line
            elif socket_line:
                could_reason = f"client error before TLS handshake: {socket_line}"
                detail["failure_classification"] = "client_socket_error"
            elif is_mtls and cert_req_line:
                if client_cert is not None:
                    fail_reason = f"client could not present a usable client certificate: {client_err_line}"
                    detail["failure_classification"] = "client_certificate_not_used"
                    detail["runtime_error"] = client_err_line
                elif harness_gap_on_cert_required:
                    could_reason = f"server reported certificate required with no client certificate sent: {cert_req_line}"
                    detail["failure_classification"] = "harness_gap_client_certificate"
                else:
                    detail["failure_classification"] = "certificate_required"
            elif not response_ok and not alert_seen and not has_hello:
                could_reason = f"client error before TLS handshake: {client_err_line}"
                detail["failure_classification"] = "no_tls_handshake"
            elif response_ok and ok is False:
                detail["failure_classification"] = "handshake_algorithm_mismatch"
            elif hello_lacks_algorithm or alert_seen or has_hello:
                detail["failure_classification"] = "captured_tls_failure"
            else:
                could_reason = f"no captured TLS alert or hello: {client_err_line}"
                detail["failure_classification"] = "no_capture"
        outcome = "pass" if ok else ("not_tested" if capability_reason else ("could_not_test" if could_reason else "fail"))
        reason = capability_reason or could_reason or fail_reason
        # Per-attempt C4-required ClientHello/HRR/negotiated-group fields.
        wire_supported, wire_shares = parse_proxy_client_hello(proxy_marker)
        detail["wire_signature_algorithms"] = parse_proxy_signature_algorithms(proxy_marker)
        trace_supported: list[str] = []
        trace_shares: list[str] = []
        if peer == "openssl" and trace:
            first_hello = trace["client_hellos"][0] if trace.get("client_hellos") else {}
            trace_supported = [canonical_group(g) for g in (first_hello.get("supported_groups") or [])]
            trace_shares = [canonical_group(g) for g in (first_hello.get("key_share_groups") or [])]
        go_supported, go_hrr = parse_go_client_hello(server_log) if peer == "go" else ([], False)
        supported_groups = wire_supported or trace_supported or go_supported
        key_share_groups = wire_shares or trace_shares
        if peer == "openssl":
            hello_retry = bool(trace.get("hello_retry_request")) if trace else False
        else:
            hello_retry = go_hrr
        detail["supported_groups"] = supported_groups
        detail["key_share_groups"] = key_share_groups
        detail["hello_retry_request"] = hello_retry
        detail["negotiated_group"] = canonical_group(group)
        alert_sender, alert_name = None, None
        alert_source, alert_level, alert_description, alert_direction = None, None, None, None
        if not response_ok:
            wire_alerts = parse_proxy_plaintext_alerts(proxy_marker)
            wire_alert = next(
                (item for item in wire_alerts if item.get("name") not in ("close_notify", "alert", "none")),
                wire_alerts[0] if wire_alerts else None,
            )
            if wire_alert is not None:
                alert_sender = wire_alert["sender"]
                alert_name = wire_alert["name"]
                alert_source = "wire"
                alert_level = wire_alert["level"]
                alert_description = wire_alert["description"]
                alert_direction = wire_alert["direction"]
            else:
                alert_sender, alert_name = extract_alert_details(peer, server_log, stdout, stderr)
                alert_source = "log" if (alert_sender or alert_name) else "none"
        detail["alert_sender"] = alert_sender
        detail["alert_name"] = alert_name
        detail["alert_source"] = alert_source
        detail["alert_level"] = alert_level
        detail["alert_description"] = alert_description
        detail["alert_direction"] = alert_direction
        detail["error_text"] = client_error_excerpt(stdout, stderr) or (runtime_client_cert_error(stdout, stderr) if is_mtls else "")
        if phase_info:
            detail["phase_timing"] = phase_info
            if isinstance(phase_info, dict) and phase_info.get("total_seconds") is not None:
                detail["seconds_to_exit"] = phase_info.get("total_seconds")
        verify_lengths = [
            int(match.group(1), 16)
            for match in re.finditer(r"<<<\s+TLS [^\n]*, Handshake \[length ([0-9a-fA-F]+)\], CertificateVerify", server_log)
        ]
        if verify_lengths:
            detail["client_certificate_verify_bytes"] = verify_lengths
        if not reason and outcome in ("fail", "could_not_test"):
            capture_error = detail.get("error_text") or client_error_line(stderr, stdout)
            if alert_name:
                reason = f"{alert_sender or 'peer'} sent {alert_name} alert: {capture_error}"[:400]
            elif capture_error:
                reason = capture_error[:400]
            elif outcome == "could_not_test":
                reason = "could not complete handshake without captured alert or client error"
            else:
                reason = "handshake failed without captured alert or client error"
            detail["failure_classification"] = detail.get("failure_classification") or "fail_without_reason"
        if reason and not first_reason:
            first_reason = reason
        runs.append({
            "attempt": attempt,
            "passed": bool(ok),
            "outcome": outcome,
            "reason": reason,
            "client_exit_code": rc,
            "probe_output": {
                "stdout": rel(client_out),
                "stderr": rel(client_err),
                "server_log": rel(server_log_path),
            },
            **detail,
        })
    outcomes = [str(item.get("outcome") or ("pass" if item.get("passed") else "fail")) for item in runs]
    if not outcomes:
        result = "not_tested"
    elif "could_not_test" in outcomes:
        result = "could_not_test"
    elif "not_tested" in outcomes:
        result = "not_tested" if all(value == "not_tested" for value in outcomes) else "could_not_test"
    elif len(set(outcomes)) > 1:
        result = "unstable"
    elif all(value == "pass" for value in outcomes):
        result = "pass"
    else:
        result = "fail"
    out = {
        "peer": peer,
        "mode": mode,
        "result": result,
        "repeats": len(runs),
        "runs": runs,
        "evidence": evidence,
    }
    if first_reason and result in ("could_not_test", "not_tested"):
        out["reason"] = first_reason
    return out


def check_payload(rows: list[dict[str, Any]], extra: dict[str, Any] | None = None) -> dict[str, Any]:
    results = [row["result"] for row in rows]
    if not results:
        result = "not_tested"
    elif "unstable" in results:
        result = "unstable"
    elif "could_not_test" in results:
        result = "could_not_test"
    elif "not_tested" in results:
        result = "not_tested" if all(value == "not_tested" for value in results) else "could_not_test"
    elif all(value == "pass" for value in results):
        result = "pass"
    else:
        result = "fail"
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
        "repeats": min((int(row["repeats"]) for row in rows), default=0),
        "controls_passed": True,
        "evidence": [item for row in rows for item in row["evidence"]],
        "runs": {row["peer"]: row["runs"] for row in rows},
    }
    reasons = [str(row.get("reason")) for row in rows if row.get("reason")]
    if not reasons:
        for row in rows:
            runs_obj = row.get("runs")
            peer_lists = list(runs_obj.values()) if isinstance(runs_obj, dict) else (runs_obj if isinstance(runs_obj, list) else [])
            for peer_items in peer_lists:
                for run_item in (peer_items or []) if isinstance(peer_items, list) else [peer_items]:
                    if isinstance(run_item, dict) and run_item.get("reason"):
                        reasons.append(str(run_item.get("reason")))
                        break
                if reasons:
                    break
            if reasons:
                break
    if reasons and result in ("fail", "could_not_test", "not_tested"):
        payload["reason"] = reasons[0]
    if extra:
        payload.update(extra)
    return payload


def _set_peer_result(peer_row: dict[str, Any]) -> dict[str, Any]:
    outcomes = [str(item.get("outcome") or ("pass" if item.get("passed") else "fail")) for item in (peer_row.get("runs") or [])]
    if not outcomes:
        peer_row["result"] = "not_tested"
    elif "could_not_test" in outcomes:
        peer_row["result"] = "could_not_test"
    elif "not_tested" in outcomes:
        peer_row["result"] = "not_tested" if all(value == "not_tested" for value in outcomes) else "could_not_test"
    elif len(set(outcomes)) > 1:
        peer_row["result"] = "unstable"
    elif all(value == "pass" for value in outcomes):
        peer_row["result"] = "pass"
    else:
        peer_row["result"] = "fail"
    return peer_row


def evaluate_k1_peers(peers: list[dict[str, Any]]) -> dict[str, Any]:
    for peer_row in peers:
        for run_item in peer_row.get("runs") or []:
            prior = str(run_item.get("outcome") or "")
            group = canonical_group(str(run_item.get("negotiated_group") or run_item.get("group") or ""))
            run_item["negotiated_group"] = group
            if prior == "could_not_test":
                run_item["passed"] = False
                continue
            ok = bool(run_item.get("response_ok")) and group in PQ_GROUP_NAMES
            run_item["passed"] = ok
            run_item["outcome"] = "pass" if ok else "fail"
            if not ok and not run_item.get("reason"):
                run_item["reason"] = f"default handshake negotiated {group or 'no group'}, not hybrid/pure ML-KEM"[:400]
        _set_peer_result(peer_row)
    per_peer = {
        str(peer_row.get("peer")): [
            canonical_group(str(item.get("negotiated_group") or item.get("group") or ""))
            for item in (peer_row.get("runs") or [])
        ]
        for peer_row in peers
    }
    all_groups = [group for groups in per_peer.values() for group in groups if group]
    return check_payload(peers, {
        "negotiated_group": all_groups[0] if all_groups else "",
        "selected_groups": all_groups,
        "peer_selected_groups": per_peer,
        "server_groups": {"openssl": list(OPENSSL_DEFAULT_GROUPS), "go": list(GO_DEFAULT_GROUPS)},
        "group_restriction": "none (reference servers use default groups)",
        "wire_source": "server_side_and_proxy_wire",
    })


def evaluate_a1_peers(peers: list[dict[str, Any]]) -> dict[str, Any]:
    all_sigs: list[str] = []
    all_mldsa: list[str] = []
    for peer_row in peers:
        for run_item in peer_row.get("runs") or []:
            prior = str(run_item.get("outcome") or "")
            if prior == "could_not_test":
                run_item["passed"] = False
                continue
            sigs = [str(s).lower() for s in (run_item.get("wire_signature_algorithms") or [])]
            if not sigs:
                run_item["passed"] = False
                run_item["outcome"] = "could_not_test"
                run_item["reason"] = "proxy ClientHello signature_algorithms not captured"
                continue
            mldsa = [MLDSA_SIG_SCHEMES[s] for s in sigs if s in MLDSA_SIG_SCHEMES]
            for sig in sigs:
                if sig not in all_sigs:
                    all_sigs.append(sig)
            for name in mldsa:
                if name not in all_mldsa:
                    all_mldsa.append(name)
            ok = bool(mldsa)
            run_item["passed"] = ok
            run_item["outcome"] = "pass" if ok else "fail"
            run_item["signature_algorithms_source"] = "proxy_wire_clienthello"
            if not ok:
                run_item["reason"] = "no ML-DSA signature algorithm offered in ClientHello (proxy capture)"
        _set_peer_result(peer_row)
    payload = check_payload(peers, {
        "signature_algorithms": all_sigs,
        "mldsa_signature_algorithms": all_mldsa,
        "signature_algorithms_source": "proxy_wire_clienthello",
        "derived_from": "K1",
    })
    if payload.get("result") == "fail" and not payload.get("reason"):
        payload["reason"] = "no ML-DSA signature algorithm offered in ClientHello (proxy capture)"
    return payload


def evaluate_c1_from_k1(peers: list[dict[str, Any]]) -> dict[str, Any]:
    import profile_1_1_overlay as overlay

    as_of = os.environ.get("PQ_PROFILE_AS_OF") or time.strftime("%Y-%m-%d", time.gmtime())
    per_peer_groups: dict[str, list[str]] = {}
    for peer_row in peers:
        groups: list[str] = []
        for run_item in peer_row.get("runs") or []:
            if str(run_item.get("outcome") or "") in ("could_not_test", "not_tested"):
                continue
            group = canonical_group(str(run_item.get("negotiated_group") or run_item.get("group") or ""))
            if group:
                groups.append(group)
        per_peer_groups[str(peer_row.get("peer"))] = groups
    all_groups = [group for groups in per_peer_groups.values() for group in groups]
    evidence = [item for peer_row in peers for item in (peer_row.get("evidence") or [])]
    repeats = min((int(peer_row.get("repeats") or 0) for peer_row in peers), default=0)
    payload: dict[str, Any] = {
        "result": "not_tested",
        "evidence": evidence,
        "peers": [
            {
                "stack": OPENSSL_STACK if peer_row.get("peer") == "openssl" else GO_STACK,
                "result": "not_tested",
                "evidence": peer_row.get("evidence") or [],
            }
            for peer_row in peers
        ],
        "repeats": repeats,
        "controls_passed": True,
        "runs": {str(peer_row.get("peer")): peer_row.get("runs") or [] for peer_row in peers},
        "derived_from": "K1",
        "source_check": "K1",
        "as_of": as_of,
        "catalog_version": "0.1.0",
        "peer_selected_groups": per_peer_groups,
        "selected_groups": all_groups,
        "negotiated_group": all_groups[0] if all_groups else "",
        "server_groups": {"openssl": list(OPENSSL_DEFAULT_GROUPS), "go": list(GO_DEFAULT_GROUPS)},
        "group_restriction": "none (reference servers use default groups)",
    }
    empty = [peer for peer, groups in per_peer_groups.items() if not groups]
    if empty:
        payload["result"] = "could_not_test"
        payload["reason"] = f"no negotiated group captured on default handshake for peer(s): {', '.join(empty)}"
        return payload
    unique_per_peer = {peer: sorted(set(groups)) for peer, groups in per_peer_groups.items()}
    if any(len(groups) > 1 for groups in unique_per_peer.values()) or len({tuple(groups) for groups in unique_per_peer.values()}) > 1:
        payload["result"] = "interop_gap"
        payload["reason"] = "peers disagree on default negotiated group: " + json.dumps(unique_per_peer, sort_keys=True)
        for peer_item in payload["peers"]:
            peer_item["result"] = "interop_gap"
        return payload
    group = next(iter(next(iter(unique_per_peer.values()))))
    resolver = overlay.TierResolver(as_of)
    idx = resolver.add(overlay.NIST_NAMESPACE_TLS, group, use="ke-initiate")
    results, catalog_version = resolver.run()
    tier = results[idx] if 0 <= idx < len(results) else None
    result, extra = overlay.tier_result(tier)
    payload["result"] = result
    payload["catalog_version"] = catalog_version
    for key, value in extra.items():
        if value is not None:
            payload[key] = value
    for peer_item in payload["peers"]:
        peer_item["result"] = result
    return payload


def evaluate_c5_peers(peers: list[dict[str, Any]]) -> dict[str, Any]:
    all_sigs: list[str] = []
    all_groups: list[str] = []
    for peer_row in peers:
        for run_item in peer_row.get("runs") or []:
            prior = str(run_item.get("outcome") or "")
            if prior == "could_not_test":
                run_item["passed"] = False
                continue
            sigs = [str(s).lower() for s in (run_item.get("wire_signature_algorithms") or [])]
            groups = [canonical_group(str(g)) for g in (run_item.get("supported_groups") or [])]
            for sig in sigs:
                if sig not in all_sigs:
                    all_sigs.append(sig)
            for group in groups:
                if group not in all_groups:
                    all_groups.append(group)
            dsa = sorted(sig for sig in sigs if sig in DSA_SIG_SCHEMES)
            weak_groups = [
                group for group in groups
                if any(token in group.lower() for token in ("ffdhe1024", "ffdhe1536", "modp1024", "modp1536"))
            ]
            if dsa:
                run_item["passed"] = False
                run_item["outcome"] = "fail"
                run_item["reason"] = "DSA offered or accepted"
            elif weak_groups:
                run_item["passed"] = False
                run_item["outcome"] = "fail"
                run_item["reason"] = "weak group offered or accepted: " + ", ".join(weak_groups)
            else:
                run_item["passed"] = False
                run_item["outcome"] = "not_tested"
                run_item["reason"] = "TLS 1.2 or IKE evidence not recorded (ClientHello shows no DSA or weak finite-field offer)"
        _set_peer_result(peer_row)
    outcomes = [str(peer_row.get("result") or "") for peer_row in peers]
    if "fail" in outcomes:
        result = "fail"
    elif "could_not_test" in outcomes:
        result = "could_not_test"
    elif outcomes and all(value == "not_tested" for value in outcomes):
        result = "not_tested"
    elif outcomes and all(value == "pass" for value in outcomes):
        result = "pass"
    else:
        result = "could_not_test"
    reason = ""
    if result == "fail":
        reason = next(
            (
                str(run_item.get("reason"))
                for peer_row in peers
                for run_item in (peer_row.get("runs") or [])
                if run_item.get("outcome") == "fail" and run_item.get("reason")
            ),
            "weak algorithm offered or accepted",
        )
    elif result == "not_tested":
        reason = "TLS 1.2 or IKE evidence not recorded (ClientHello shows no DSA or weak finite-field offer)"
    return check_payload(peers, {
        "result": result,
        "reason": reason,
        "clienthello_measured": {
            "signature_algorithms": all_sigs,
            "supported_groups": all_groups,
            "dsa_offered": any(sig in DSA_SIG_SCHEMES for sig in all_sigs),
        },
        "unmeasured_part": "TLS 1.2 handshake and IKE evidence are not measured by the fast pass",
        "derived_from": "K1",
    })


def _pre_clienthello_trust_failure(payload: dict[str, Any]) -> bool:
    runs_obj = payload.get("runs") if isinstance(payload.get("runs"), dict) else {}
    for items in runs_obj.values():
        for run_item in items or []:
            if isinstance(run_item, dict) and run_item.get("failure_classification") == "client_trust_anchor_error":
                return True
    return False


def apply_classical_ca_control(payload: dict[str, Any], control_payload: dict[str, Any]) -> dict[str, Any]:
    """Broken mount vs product trust-anchor limitation: control passes keeps fail; control fails -> could_not_test."""
    if not isinstance(payload, dict):
        return payload
    if payload.get("result") != "fail" or not _pre_clienthello_trust_failure(payload):
        return payload
    payload["classical_ca_control"] = control_payload
    if str(control_payload.get("result") or "") != "pass":
        reason = str(control_payload.get("reason") or "classical CA control did not pass")
        payload["result"] = "could_not_test"
        payload["reason"] = f"classical CA control also failed: {reason}"[:400]
    return payload


def evaluate_a2_peers(peers: list[dict[str, Any]], certificate: dict[str, Any] | None = None) -> dict[str, Any]:
    for peer_row in peers:
        for run_item in peer_row.get("runs") or []:
            prior = str(run_item.get("outcome") or "")
            if prior == "could_not_test":
                run_item["passed"] = False
                continue
            group = canonical_group(str(run_item.get("negotiated_group") or run_item.get("group") or ""))
            ok = bool(run_item.get("response_ok")) and bool(group)
            run_item["passed"] = ok
            run_item["outcome"] = "pass" if ok else "fail"
            if not ok and not run_item.get("reason"):
                run_item["reason"] = "all-ML-DSA chain handshake did not complete"
        _set_peer_result(peer_row)
    peer_results = [str(peer_row.get("result") or "") for peer_row in peers]
    if peer_results and all(value == "pass" for value in peer_results):
        result = "pass"
    elif peer_results and all(value == "fail" for value in peer_results):
        result = "fail"
    elif any(value == "pass" for value in peer_results) and any(value == "fail" for value in peer_results):
        result = "interop_gap"
    elif any(value == "could_not_test" for value in peer_results):
        result = "could_not_test"
    else:
        result = "fail"
    reason = ""
    if result == "interop_gap":
        reason = "peers disagree on all-ML-DSA chain completion: " + ", ".join(
            f"{peer_row.get('peer')}={peer_row.get('result')}" for peer_row in peers
        )
    elif result in ("fail", "could_not_test"):
        reason = next(
            (
                str(run_item.get("reason"))
                for peer_row in peers
                for run_item in (peer_row.get("runs") or [])
                if run_item.get("reason")
            ),
            "all-ML-DSA chain handshake failed",
        )
    extra: dict[str, Any] = {
        "result": result,
        "reason": reason,
        "peers_disagree": result == "interop_gap",
    }
    if certificate:
        extra["certificate"] = certificate
    return check_payload(peers, extra)


def profile_control_file() -> Path:
    override = os.environ.get("PQ_PROFILE_CONTROL_FILE")
    if override:
        return Path(override)
    root = os.environ.get("PQ_PROFILE_CONTROLS_ROOT")
    if root:
        return Path(root) / "q2.json"
    return PROFILE_CONTROLS_DEFAULT


def profile_control_failure(check_id: str, path: Path | None = None) -> str:
    path = path or profile_control_file()
    if not path.is_file():
        return ""
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError):
        return f"profile control file unreadable: {rel(path)}"
    entry = (data.get("checks") or {}).get(check_id)
    if not isinstance(entry, dict) or entry.get("passed") is True:
        return ""
    positive = entry.get("positive") if isinstance(entry.get("positive"), dict) else {}
    negative = entry.get("negative") if isinstance(entry.get("negative"), dict) else {}
    return (
        f"{check_id} control failed: positive expected {positive.get('expected')} got {positive.get('result')}; "
        f"negative expected {negative.get('expected')} got {negative.get('result')}"
    )


def control_failure_payload(reason: str, row: dict[str, Any], path: Path | None = None) -> dict[str, Any]:
    control_path = path or profile_control_file()
    return {
        "result": "could_not_test",
        "evidence": [rel(control_path)] if control_path.is_file() else [],
        "peers": [{"stack": "profile control", "result": "could_not_test", "reason": reason}],
        "repeats": 0,
        "controls_passed": False,
        "reason": reason,
    }


def _group_from_preflight(peer_row: dict[str, Any]) -> tuple[list[str], list[str]]:
    for run_item in peer_row.get("runs") or []:
        trace = run_item.get("handshake_capture") or {}
        hellos = trace.get("client_hellos") or []
        if hellos:
            hello = hellos[0]
            supported = [canonical_group(g) for g in (hello.get("supported_groups") or [])]
            shares = [canonical_group(g) for g in (hello.get("key_share_groups") or [])]
            return supported, shares
    return [], []


HYBRID_GROUPS = ("X25519MLKEM768", "SecP256r1MLKEM768", "SecP384r1MLKEM1024")
GO_HYBRID_MODES = {
    "X25519MLKEM768": "group:x25519mlkem768",
    "SecP256r1MLKEM768": "group:secp256r1mlkem768",
    "SecP384r1MLKEM1024": "group:secp384r1mlkem1024",
}


def measure_row(
    product: dict[str, Any],
    case: dict[str, Any],
    result: dict[str, Any],
    out_dir: Path,
    *,
    checks: list[str] | None = None,
    repeats: int = REPEATS,
    lab: DockerLab | None = None,
) -> dict[str, Any]:
    if case.get("harness") != "client-tls" or case.get("role") != "client":
        raise SystemExit("measure_profile_checks currently supports client-tls client rows")
    selected = [str(c).lower() for c in (checks or ["k1", "k2", "k3", "a5", "a6", "a1", "a2", "c1", "c5"])]
    image = str(case["platform"])
    if not image:
        raise SystemExit("case has no platform image")
    image = ensure_image(image)
    controls_dir = out_dir / "controls"
    controls = _cached_controls(out_dir)
    if not controls.get("passed"):
        raise SystemExit(f"B7 controls failed: {controls}")
    existing_path = out_dir / "profile-checks.json"
    existing = json.loads(existing_path.read_text(encoding="utf-8")) if existing_path.is_file() else {}
    owns_lab = lab is None
    if lab is None:
        lab = DockerLab(out_dir)
    else:
        lab.out_dir = out_dir
        lab.current_cell = str(result.get("key") or "")
    try:
        client_command = client_command_for(product, case, str(result.get("key") or ""))
        mtls_dir = MTLS_DIR
        client_key_override: Path | None = None
        if str(product.get("id") or "") in SEED_ONLY_CLIENT_KEY_PRODUCTS:
            client_key_override = lab.tmp_path / "a5-client-seed-only.key"
            convert_go_key(mtls_dir / "client.key", client_key_override)
        k2_peers: list[dict[str, Any]] = []
        k3_peers: list[dict[str, Any]] = []
        a5_peers: list[dict[str, Any]] = []
        a6_cases: dict[str, Any] = {}
        default_peers: list[dict[str, Any]] = []
        a2_peers: list[dict[str, Any]] = []
        k2 = existing.get("pq_only_handshake") if isinstance(existing.get("pq_only_handshake"), dict) else None
        k3 = existing.get("retry_handshake") if isinstance(existing.get("retry_handshake"), dict) else None
        a5 = existing.get("mtls_handshake") if isinstance(existing.get("mtls_handshake"), dict) else None
        k1 = existing.get("default_handshake") if isinstance(existing.get("default_handshake"), dict) else None
        a1 = existing.get("client_signature_algorithms") if isinstance(existing.get("client_signature_algorithms"), dict) else None
        a2 = existing.get("mldsa_chain_handshake") if isinstance(existing.get("mldsa_chain_handshake"), dict) else None
        c1 = existing.get("classical_tier") if isinstance(existing.get("classical_tier"), dict) else None
        c5 = existing.get("mitigate_now") if isinstance(existing.get("mitigate_now"), dict) else None
        k2_override = profile_control_failure("K2") if "k2" in selected else ""
        k3_override = profile_control_failure("K3") if "k3" in selected else ""
        a5_override = profile_control_failure("A5") if "a5" in selected else ""
        k1_override = profile_control_failure("K1") if "k1" in selected else ""
        a1_override = profile_control_failure("A1") if "a1" in selected else ""
        a2_override = profile_control_failure("A2") if "a2" in selected else ""
        c1_override = profile_control_failure("C1") if "c1" in selected else ""
        c5_override = profile_control_failure("C5") if "c5" in selected else ""
        if any(c in selected for c in ("k1", "a1", "c1", "c5")):
            # K1/A1/C1/C5 share the default handshake against unrestricted reference servers.
            default_peers = [
                run_handshake(
                    lab, check_id="K1", peer="openssl", client_image=image,
                    client_command=client_command, cert_dir=CLASSICAL_REF_DIR,
                    ca=CLASSICAL_REF_CA, mode="plain", repeats=repeats,
                ),
                run_handshake(
                    lab, check_id="K1", peer="go", client_image=image,
                    client_command=client_command, cert_dir=CLASSICAL_REF_DIR,
                    ca=CLASSICAL_REF_CA, mode="plain", repeats=repeats,
                ),
            ]
            if "k1" in selected:
                k1 = control_failure_payload(k1_override, result) if k1_override else evaluate_k1_peers(copy.deepcopy(default_peers))
            if "a1" in selected:
                a1 = control_failure_payload(a1_override, result) if a1_override else evaluate_a1_peers(copy.deepcopy(default_peers))
            if "c1" in selected:
                c1 = control_failure_payload(c1_override, result) if c1_override else evaluate_c1_from_k1(copy.deepcopy(default_peers))
            if "c5" in selected:
                c5 = control_failure_payload(c5_override, result) if c5_override else evaluate_c5_peers(copy.deepcopy(default_peers))
        if "a2" in selected:
            if a2_override:
                a2 = control_failure_payload(a2_override, result)
            else:
                cert_dir = ROOT / "index" / "harness" / "tls" / "mldsa"
                go_dir = lab.tmp_path / "a2-go"
                go_dir.mkdir(parents=True, exist_ok=True)
                shutil.copy2(cert_dir / "leaf.crt", go_dir / "leaf.crt")
                shutil.copy2(cert_dir / "ca.crt", go_dir / "ca.crt")
                convert_go_key(cert_dir / "leaf.key", go_dir / "leaf.key")
                a2_peers = [
                    run_handshake(
                        lab, check_id="A2", peer="openssl", client_image=image,
                        client_command=client_command, cert_dir=cert_dir,
                        ca=cert_dir / "ca.crt", mode="plain", repeats=repeats,
                    ),
                    run_handshake(
                        lab, check_id="A2", peer="go", client_image=image,
                        client_command=client_command, cert_dir=go_dir,
                        ca=go_dir / "ca.crt", mode="plain", repeats=repeats,
                    ),
                ]
                a2 = evaluate_a2_peers(
                    a2_peers,
                    certificate_record(cert_dir / "leaf.crt", cert_dir / "ca.crt", "ML-DSA-65 all-ML-DSA chain"),
                )
                if _pre_clienthello_trust_failure(a2):
                    control_peer = run_handshake(
                        lab, check_id="A2-classical-ca-control", peer="openssl",
                        client_image=image, client_command=client_command,
                        cert_dir=CLASSICAL_REF_DIR, ca=CLASSICAL_REF_CA,
                        mode="plain", repeats=1,
                    )
                    apply_classical_ca_control(a2, check_payload([control_peer]))
        if "k2" in selected:
            if k2_override:
                k2 = control_failure_payload(k2_override, result)
            else:
                k2_peers = [
                    run_handshake(
                        lab, check_id="K2", peer="openssl", client_image=image,
                        client_command=client_command, cert_dir=CLASSICAL_REF_DIR,
                        ca=CLASSICAL_REF_CA, mode="pqonly", groups="X25519MLKEM768",
                        repeats=repeats, expected_group="X25519MLKEM768",
                    ),
                    run_handshake(
                        lab, check_id="K2", peer="go", client_image=image,
                        client_command=client_command, cert_dir=CLASSICAL_REF_DIR,
                        ca=CLASSICAL_REF_CA, mode="pqonly",
                        repeats=repeats, expected_group="X25519MLKEM768",
                    ),
                ]
                k2 = check_payload(k2_peers)
        if "k3" in selected:
            if k3_override:
                k3 = control_failure_payload(k3_override, result)
            else:
                preflight = run_handshake(
                    lab, check_id="K3-preflight", peer="openssl", client_image=image,
                    client_command=client_command, cert_dir=CLASSICAL_REF_DIR,
                    ca=CLASSICAL_REF_CA, mode="plain", repeats=1,
                )
                supported, shares = _group_from_preflight(preflight)
                candidate = next(
                    (g for g in supported if g in HYBRID_GROUPS and g not in shares),
                    "",
                )
                if not supported:
                    preflight_reason = ""
                    for run_item in preflight.get("runs") or []:
                        if run_item.get("reason"):
                            preflight_reason = str(run_item["reason"])
                            break
                    if preflight["result"] == "could_not_test" and preflight_reason:
                        k3 = check_payload([preflight], {"reason": preflight_reason})
                    else:
                        k3 = {
                            "result": "not_tested",
                            "evidence": preflight.get("evidence") or [],
                            "peers": [{"stack": OPENSSL_STACK, "result": "not_tested"}],
                            "repeats": 0,
                            "controls_passed": True,
                            "reason": "no ClientHello captured for K3",
                        }
                elif not candidate:
                    k3 = {
                        "result": "not_tested",
                        "evidence": preflight.get("evidence") or [],
                        "peers": [{"stack": OPENSSL_STACK, "result": "not_tested"}],
                        "repeats": 0,
                        "controls_passed": True,
                        "reason": "client offers no hybrid without a key share, retry cannot be triggered",
                        "retry_evidence": {
                            "supported_groups": supported,
                            "key_share_groups": shares,
                            "hello_retry_request": False,
                            "expected_group": "",
                        },
                    }
                else:
                    k3_peers = [
                        run_handshake(
                            lab, check_id="K3", peer="openssl", client_image=image,
                            client_command=client_command, cert_dir=CLASSICAL_REF_DIR,
                            ca=CLASSICAL_REF_CA, mode="plain", groups=candidate,
                            repeats=repeats, expected_group=candidate,
                        ),
                        run_handshake(
                            lab, check_id="K3", peer="go", client_image=image,
                            client_command=client_command, cert_dir=CLASSICAL_REF_DIR,
                            ca=CLASSICAL_REF_CA, mode=GO_HYBRID_MODES[candidate],
                            repeats=repeats, expected_group=candidate,
                        ),
                    ]
                    k3 = check_payload(k3_peers, {
                        "retry_evidence": {
                            "chosen_group": candidate,
                            "supported_groups": supported,
                            "key_share_groups": shares,
                            "openssl": next(
                                (run_item.get("retry_evidence") for run_item in k3_peers[0]["runs"]), {}
                            ),
                            "go": {
                                "final_groups": [run_item.get("group", "") for run_item in k3_peers[1]["runs"]],
                                "trace_scope": "final negotiated group only; HRR proven by OpenSSL peer trace",
                            },
                        },
                        "preflight_runs": preflight.get("runs") or {},
                    })
                    preflight_evidence = list(preflight.get("evidence") or [])
                    k3["evidence"] = list(dict.fromkeys(list(k3.get("evidence") or []) + preflight_evidence))
        if "a5" in selected:
            if a5_override:
                a5 = control_failure_payload(a5_override, result)
            elif str(product.get("id") or "") in A5_HARNESS_GAPS:
                a5 = {
                    "result": "not_tested",
                    "evidence": [],
                    "peers": [],
                    "repeats": 0,
                    "controls_passed": None,
                    "reason": A5_HARNESS_GAPS[str(product.get("id") or "")],
                }
            else:
                a5_peers = [
                    run_handshake(
                        lab, check_id="A5", peer="openssl", client_image=image,
                        client_command=client_command, cert_dir=mtls_dir,
                        ca=mtls_dir / "ca.crt", mode="mtls", server_cert="server.crt",
                        server_key="server.key", client_cert=mtls_dir / "client.crt",
                        client_key=client_key_override or (mtls_dir / "client.key"), repeats=repeats,
                    ),
                    run_handshake(
                        lab, check_id="A5", peer="go", client_image=image,
                        client_command=client_command, cert_dir=mtls_dir,
                        ca=mtls_dir / "ca.crt", mode="mtls", server_cert="server.crt",
                        server_key="server.key", client_cert=mtls_dir / "client.crt",
                        client_key=client_key_override or (mtls_dir / "client.key"), repeats=repeats,
                    ),
                ]
                a5_cert = certificate_record(mtls_dir / "client.crt", mtls_dir / "ca.crt", "ML-DSA-65 client certificate")
                a5_cert["server_certificate"] = certificate_record(mtls_dir / "server.crt", mtls_dir / "ca.crt", "RSA server certificate")
                control_peers = [
                    run_handshake(
                        lab, check_id="A5-control", peer="openssl", client_image=image,
                        client_command=client_command, cert_dir=mtls_dir,
                        ca=mtls_dir / "ca.crt", mode="mtls", server_cert="server.crt",
                        server_key="server.key", client_cert=mtls_dir / "client-classical.crt",
                        client_key=mtls_dir / "client-classical.key", repeats=1,
                    ),
                ]
                control_cert = certificate_record(
                    mtls_dir / "client-classical.crt", mtls_dir / "ca.crt",
                    "P-384 classical control client certificate",
                )
                classical_control = check_payload(control_peers, {"certificate": control_cert})
                a5 = check_payload(a5_peers, {"certificate": a5_cert, "classical_control": classical_control})
                if a5.get("result") == "fail" and classical_control.get("result") != "pass":
                    control_reason = str(classical_control.get("reason") or "").strip() or "classical P-384 control did not pass"
                    a5["result"] = "could_not_test"
                    a5["reason"] = f"classical P-384 mTLS control also failed: {control_reason}"[:400]
                elif a5.get("result") == "fail" and not str(a5.get("reason") or "").strip():
                    fail_detail = next(
                        (
                            str(run_item.get("reason") or "")
                            for peer_row in a5_peers
                            for run_item in (peer_row.get("runs") or [])
                            if run_item.get("outcome") == "fail" and run_item.get("reason")
                        ),
                        "",
                    )
                    if fail_detail:
                        a5["reason"] = fail_detail
                    else:
                        a5["reason"] = "ML-DSA mutual-TLS handshake failed; see captured client refusal"
        a6_override = profile_control_failure("A6") if "a6" in selected else ""
        if "a6" in selected and a6_override:
            base = control_failure_payload(a6_override, result)
            for name in ("all_mldsa_44", "all_mldsa_65", "all_mldsa_87"):
                a6_cases[name] = {
                    "result": "could_not_test",
                    "evidence": base.get("evidence") or [],
                    "peers": base.get("peers") or [],
                    "repeats": 0,
                    "controls_passed": False,
                    "reason": a6_override,
                }
        elif "a6" in selected:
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
                    run_handshake(
                        lab, check_id=f"A6-{name}", peer="openssl", client_image=image,
                        client_command=client_command, cert_dir=cert_dir,
                        ca=cert_dir / "ca.crt", mode="plain", repeats=repeats,
                    ),
                    run_handshake(
                        lab, check_id=f"A6-{name}", peer="go", client_image=image,
                        client_command=client_command, cert_dir=go_dir,
                        ca=go_dir / "ca.crt", mode="plain", repeats=repeats,
                    ),
                ]
                a6_cases[name] = check_payload(
                    peers,
                    {"certificate": certificate_record(cert_dir / "leaf.crt", cert_dir / "ca.crt", param_set)},
                )
            if any(_pre_clienthello_trust_failure(case_data) for case_data in a6_cases.values() if isinstance(case_data, dict)):
                control_peer = run_handshake(
                    lab, check_id="A6-classical-ca-control", peer="openssl",
                    client_image=image, client_command=client_command,
                    cert_dir=CLASSICAL_REF_DIR, ca=CLASSICAL_REF_CA,
                    mode="plain", repeats=1,
                )
                control_payload = check_payload([control_peer])
                for case_data in a6_cases.values():
                    apply_classical_ca_control(case_data, control_payload)
        else:
            a6_cases = {
                name: case_data
                for name, case_data in (existing.get("signature_cases") or {}).items()
                if name in ("all_mldsa_44", "all_mldsa_65", "all_mldsa_87")
            }
    finally:
        if owns_lab:
            lab.close()

    commit = evidence_commit()
    for payload in (k1, k2, k3, a5, a1, a2, c1, c5):
        if isinstance(payload, dict):
            payload.setdefault("evidence_commit", commit)
    if "a6" in selected:
        for name, payload in a6_cases.items():
            if isinstance(payload, dict):
                payload["a6_measured"] = True
                payload.setdefault("evidence_commit", commit)
    signature_cases = dict(a6_cases)
    old_mtls = (existing.get("signature_cases") or {}).get("mtls_peer_mldsa")
    if isinstance(old_mtls, dict):
        signature_cases.setdefault("mtls_peer_mldsa", old_mtls)
    if a5 is not None:
        signature_cases["mtls_peer_mldsa"] = {
            "result": a5["result"],
            "peers": a5["peers"],
            "repeats": a5["repeats"],
            "controls_passed": a5["controls_passed"],
            "evidence": a5["evidence"],
            **({"runs": a5["runs"]} if "runs" in a5 else {}),
            **({"certificate": a5["certificate"]} if "certificate" in a5 else {}),
            **({"reason": a5["reason"]} if a5.get("reason") else {}),
        }

    def attempt_summary(attempt: int) -> dict[str, bool]:
        summary: dict[str, bool] = {}

        def add(prefix: str, peers: list[dict[str, Any]]) -> None:
            for peer_row in peers:
                run_item = next((item for item in peer_row["runs"] if item["attempt"] == attempt), None)
                if run_item is not None:
                    summary[f"{prefix}:{peer_row['peer']}"] = bool(run_item.get("passed"))

        add("K2", k2_peers)
        add("K3", k3_peers)
        add("A5", a5_peers)
        add("K1", default_peers)
        add("A2", a2_peers)
        for name in ("all_mldsa_44", "all_mldsa_65", "all_mldsa_87"):
            peers_runs = (a6_cases.get(name) or {}).get("runs") or {}
            for peer_name, runs in peers_runs.items():
                run_item = next((item for item in runs if item.get("attempt") == attempt), None)
                if run_item is not None:
                    summary[f"A6-{name}:{peer_name}"] = bool(run_item.get("passed"))
        return summary
    if any((k2_peers, k3_peers, a5_peers, a6_cases, default_peers, a2_peers)):
        repetitions = [
            {
                "attempt": attempt,
                "verdict": "pass" if all(attempt_summary(attempt).values()) else "fail",
                "cases": attempt_summary(attempt),
            }
            for attempt in range(1, repeats + 1)
        ]
        stable = len({json.dumps(item["cases"], sort_keys=True) for item in repetitions}) == 1
    else:
        repetitions = existing.get("repetitions") if isinstance(existing.get("repetitions"), list) else []
        stable = bool(existing.get("repetitions_stable", True))

    pq_only_offer: bool | None = existing.get("pq_only_offer")
    if "k2" in selected:
        pq_only_offer = None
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
    if isinstance(k2, dict) and pq_only_offer is not None:
        k2["pq_only_offer"] = pq_only_offer
    stored: dict[str, Any] = {
        "profile_checks_version": "v2",
        "case_key": str(result.get("key")),
        "measured_at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
        "pq_only_offer": pq_only_offer,
        "default_handshake": k1,
        "pq_only_handshake": k2,
        "retry_handshake": k3,
        "mtls_handshake": a5,
        "client_signature_algorithms": a1,
        "mldsa_chain_handshake": a2,
        "classical_tier": c1,
        "mitigate_now": c5,
        "signature_cases": signature_cases,
        "controls": {
            "positive_pq": {"passed": controls.get("positive_pq", {}).get("passed"), "evidence": rel(controls_dir / "controls.json")},
            "negative_classical": {"passed": controls.get("negative_classical", {}).get("passed"), "evidence": rel(controls_dir / "controls.json")},
            "mldsa": {"passed": controls.get("mldsa", {}).get("passed"), "evidence": rel(controls_dir / "controls.json")},
            "passed": True,
        },
        "reference_peers": {
            "primary": {
                "stack": OPENSSL_STACK,
                "evidence": [item for row in (k2_peers or []) if row["peer"] == "openssl" for item in row["evidence"]],
            },
            "secondary": {
                "stack": GO_STACK,
                "evidence": [item for row in (k2_peers or []) if row["peer"] == "go" for item in row["evidence"]],
            },
        },
        "repetitions": repetitions,
        "repetitions_stable": stable,
    }
    if isinstance(existing.get("reference_peers"), dict) and not k2_peers:
        stored["reference_peers"] = existing["reference_peers"]
    profile_controls = profile_control_file()
    if profile_controls.is_file():
        stored["profile_controls"] = {
            "evidence": rel(profile_controls),
            "failed_checks": [
                cid for cid in ("K1", "K2", "K3", "A5", "A6", "A1", "A2", "C1", "C5") if profile_control_failure(cid)
            ],
        }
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
    existing_path.write_text(json.dumps(stored, indent=2, sort_keys=False) + "\n", encoding="utf-8")
    return stored


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--case-key", required=True)
    parser.add_argument("--out-root", type=Path, default=ROOT / "index" / "results" / "evidence" / "profile-checks-v2")
    parser.add_argument("--checks", default="k1,k2,k3,a5,a6,a1,a2,c1,c5")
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
    checks = [item.strip().lower() for item in args.checks.split(",") if item.strip()]
    stored = measure_row(product, case, row, out_dir, checks=checks)
    dump_timing(out_dir / "timing.json", {"case_key": args.case_key, "checks": checks})
    signature_cases = stored.get("signature_cases") or {}
    print(json.dumps({
        "case_key": args.case_key,
        "pq_only": (stored.get("pq_only_handshake") or {}).get("result"),
        "retry": (stored.get("retry_handshake") or {}).get("result"),
        "mtls": (stored.get("mtls_handshake") or {}).get("result"),
        "all_mldsa": "/".join(
            (signature_cases.get(name) or {}).get("result", "not_tested")
            for name in ("all_mldsa_44", "all_mldsa_65", "all_mldsa_87")
        ),
        "repetitions_stable": stored["repetitions_stable"],
        "evidence": rel(out_dir / "profile-checks.json"),
    }, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
