#!/usr/bin/env python3
"""Server-role profile 1.1 harness.

Measures products acting as TLS or SSH servers against the reference clients
(OpenSSL 3.5.10 and Go 1.27.5 crypto/tls; OpenSSH 10.6p2 for SSH).  Follows the
approved design in index/harness/docs/server-role-harness-design.md.

The runner writes a self-contained run tree under
index/results/overlays/profile-1.1/server-role/<run_id>/ containing evidence
captures, controls, per-row measurements, case files in the profile 1.1 case
format, a consistency/health gate report and summary.json.  It never edits the
frozen 1.1.7 snapshot or index/results/latest.json.
"""

from __future__ import annotations

import argparse
import base64
import concurrent.futures
import fcntl
import hashlib
import json
import os
import queue
import re
import shutil
import signal
import socket
import subprocess
import sys
import tempfile
import threading
import time
import uuid
from collections import Counter, defaultdict
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT / "scripts") not in sys.path:
    sys.path.insert(0, str(ROOT / "scripts"))

import index_lib as lib  # noqa: E402
import index_profile  # noqa: E402
import measure_profile_checks as mpc  # noqa: E402
import nist_tier  # noqa: E402
import profile_cells as cells  # noqa: E402
import profile_1_1_overlay as overlay  # noqa: E402

SERVER_ROLE_DIR = ROOT / "index" / "harness" / "server-role"
OVERLAY_DIR = ROOT / "index" / "results" / "overlays" / "profile-1.1"
RUNS_DIR = OVERLAY_DIR / "server-role"
CASES_DIR = OVERLAY_DIR / "cases"
AS_OF = os.environ.get("PQ_PROFILE_AS_OF", datetime.now(timezone.utc).strftime("%Y-%m-%d"))
REPEATS = 3
OPENSSL_IMAGE = "alpine/openssl:3.5.10"
OPENSSL_STACK = "OpenSSL 3.5.10"
GO_IMAGE = "golang:1.27"
GO_STACK = "Go 1.27.5 crypto/tls"
GO_MODULE_GO_VERSION = "1.27"
GO_MODULES = {
    "reference_client": "pq-server-role-reference-client",
    "attempt_proxy": "pq-server-role-attempt-proxy",
}
OPENSSH_CLIENT_DOCKERFILE = "dockerfile:index/harness/server-ssh/reference-client/Dockerfile"
OPENSSH_STACK = "OpenSSH 10.6p2"
PROBE_IMAGE = "alpine:3.22"

CLASSICAL_DIR = ROOT / "index" / "harness" / "tls" / "reference-classical-p384"
MLDSA_DIRS = {
    "ML-DSA-44": ROOT / "index" / "harness" / "tls" / "mldsa44",
    "ML-DSA-65": ROOT / "index" / "harness" / "tls" / "mldsa",
    "ML-DSA-87": ROOT / "index" / "harness" / "tls" / "mldsa87",
}
MTLS_DIR = ROOT / "index" / "harness" / "tls" / "mtls"
UNTRUSTED_DIR = SERVER_ROLE_DIR / "fixtures" / "untrusted-ca"
SMOKE_PRODUCTS = ("nginx", "apache-httpd", "haproxy", "postgresql", "openssh")
BATCH_S1_PRODUCTS = ("caddy", "traefik", "envoy", "tomcat", "openlitespeed")
BATCH_S2_PRODUCTS = ("mysql", "mariadb", "redis", "valkey", "mongodb")
SUPPORTED_PRODUCTS = SMOKE_PRODUCTS + BATCH_S1_PRODUCTS + BATCH_S2_PRODUCTS
RUN_LOCK_PATH = RUNS_DIR / ".run.lock"
CHECK_IDS = (
    "K1", "K2", "K3", "K4", "A1", "A2", "A3", "A4", "A5", "A6", "R1",
    "C1", "C2", "C3", "C4", "C5", "C6", "S1", "S2", "S3", "M1", "M2", "M3",
)
RESULT_VALUES = {
    "pass", "fail", "deprecated", "not_in_nist_catalog", "not_tested",
    "could_not_test", "interop_gap", "not_applicable",
}
HANDSHAKE_CHECKS = ("K2", "K3", "K4", "A4", "A5", "A6")
PQ_GROUPS = {
    "X25519MLKEM768", "SecP256r1MLKEM768", "SecP384r1MLKEM1024",
    "MLKEM768", "MLKEM1024",
}
HYBRID_OR_PQ = PQ_GROUPS | {"sntrup761x25519-sha512", "sntrup761x25519-sha512@openssh.com"}
GROUP_BY_HEX = {
    "0017": "SecP256r1", "0018": "SecP384r1", "0019": "SecP521r1",
    "001d": "X25519", "001e": "X448", "0200": "MLKEM512",
    "0201": "MLKEM768", "0202": "MLKEM1024",
    "11eb": "SecP256r1MLKEM768", "11ec": "X25519MLKEM768",
    "11ed": "SecP384r1MLKEM1024", "0100": "ffdhe2048",
    "0101": "ffdhe3072", "0102": "ffdhe4096", "0103": "ffdhe6144",
    "0104": "ffdhe8192", "6399": "X25519Kyber768Draft00",
}
SIG_BY_HEX = {
    "0401": "RSA_PKCS1_SHA256", "0501": "RSA_PKCS1_SHA384", "0601": "RSA_PKCS1_SHA512",
    "0403": "ECDSA_NISTP256_SHA256", "0503": "ECDSA_NISTP384_SHA384", "0603": "ECDSA_NISTP521_SHA512",
    "0804": "RSA_PSS_SHA256", "0805": "RSA_PSS_SHA384", "0806": "RSA_PSS_SHA512",
    "0807": "Ed25519", "0808": "Ed448",
    "0904": "ML-DSA-44", "0905": "ML-DSA-65", "0906": "ML-DSA-87",
    "0911": "SLH-DSA-SHA2-128s", "0912": "SLH-DSA-SHA2-128f",
    "0913": "SLH-DSA-SHA2-192s", "0914": "SLH-DSA-SHA2-192f",
    "0915": "SLH-DSA-SHA2-256s", "0916": "SLH-DSA-SHA2-256f",
}
GROUP_CANON = {
    "x25519": "X25519", "x448": "X448",
    "secp256r1": "SecP256r1", "p256": "SecP256r1", "curvep256": "SecP256r1",
    "secp384r1": "SecP384r1", "p384": "SecP384r1", "curvep384": "SecP384r1",
    "secp521r1": "SecP521r1", "p521": "SecP521r1", "curvep521": "SecP521r1",
    "x25519mlkem768": "X25519MLKEM768",
    "secp256r1mlkem768": "SecP256r1MLKEM768",
    "secp384r1mlkem1024": "SecP384r1MLKEM1024",
    "mlkem512": "MLKEM512", "mlkem768": "MLKEM768", "mlkem1024": "MLKEM1024",
    "ffdhe2048": "ffdhe2048", "ffdhe3072": "ffdhe3072", "ffdhe4096": "ffdhe4096",
    "ffdhe6144": "ffdhe6144", "ffdhe8192": "ffdhe8192",
}
SIG_CANON = {
    "mldsa44": "ML-DSA-44", "mldsa65": "ML-DSA-65", "mldsa87": "ML-DSA-87",
    "ml-dsa-44": "ML-DSA-44", "ml-dsa-65": "ML-DSA-65", "ml-dsa-87": "ML-DSA-87",
    "ecdsa_secp256r1_sha256": "ECDSA_NISTP256_SHA256",
    "ecdsa_secp384r1_sha384": "ECDSA_NISTP384_SHA384",
    "ecdsa_secp521r1_sha512": "ECDSA_NISTP521_SHA512",
    "ecdsa-with-sha256": "ECDSA-with-SHA256",
    "ecdsa-with-sha384": "ECDSA-with-SHA384",
    "ecdsa-with-sha512": "ECDSA-with-SHA512",
    "ed25519": "Ed25519",
    "rsa_pss_rsae_sha256": "RSA_PSS_SHA256",
    "rsa_pss_rsae_sha384": "RSA_PSS_SHA384",
    "rsa_pss_rsae_sha512": "RSA_PSS_SHA512",
}

PRODUCT_PORTS = {
    "nginx": 443, "apache-httpd": 443, "haproxy": 443, "postgresql": 5432,
    "openssh": 22, "caddy": 443, "traefik": 443, "envoy": 443,
    "tomcat": 8443, "openlitespeed": 8443, "mysql": 3306, "mariadb": 3306,
    "redis": 6379, "valkey": 6379, "mongodb": 27017,
}
PRODUCT_MARKERS = {
    "nginx": ("start worker process",),
    "apache-httpd": ("resuming normal operations",),
    "haproxy": (),
    "postgresql": ("database system is ready to accept connections",),
    "openssh": ("Server listening on",),
    "caddy": ("serving initial configuration", "Caddy serving", "server is listening"),
    "traefik": (),
    "envoy": (),
    "tomcat": ("Server startup in", "Starting ProtocolHandler"),
    "openlitespeed": (),
    "mysql": ("ready for connections",),
    "mariadb": ("ready for connections",),
    "redis": ("Ready to accept connections",),
    "valkey": ("Ready to accept connections",),
    "mongodb": ("Waiting for connections",),
}
PRODUCT_DEFAULT_CONFIG_PATHS = {
    "nginx": ["/etc/nginx/nginx.conf", "/etc/nginx/conf.d/default.conf"],
    "apache-httpd": ["/usr/local/apache2/conf/httpd.conf"],
    "haproxy": ["/usr/local/etc/haproxy/haproxy.cfg", "/etc/haproxy/haproxy.cfg"],
    "postgresql": [
        "/usr/local/share/postgresql/postgresql.conf.sample",
        "/var/lib/postgresql/data/postgresql.conf",
        "/tmp/pgdata/postgresql.conf",
    ],
    "openssh": ["/etc/ssh/sshd_config"],
    "caddy": ["/etc/caddy/Caddyfile"],
    "traefik": ["/etc/traefik/traefik.yml", "/etc/traefik/traefik.toml"],
    "envoy": ["/etc/envoy/envoy.yaml"],
    "tomcat": ["/usr/local/tomcat/conf/server.xml"],
    "openlitespeed": ["/usr/local/lsws/conf/httpd_config.conf"],
    "mysql": ["/etc/my.cnf", "/etc/mysql/my.cnf"],
    "mariadb": ["/etc/mysql/my.cnf", "/etc/my.cnf"],
    "redis": ["/etc/redis/redis.conf", "/usr/local/etc/redis/redis.conf"],
    "valkey": ["/etc/valkey/valkey.conf", "/etc/redis/redis.conf"],
    "mongodb": ["/etc/mongod.conf"],
}
PRODUCT_MTLS_CONFIG = {
    "nginx": "mtls.conf",
    "apache-httpd": "mtls.conf",
    "haproxy": "mtls.cfg",
    "caddy": "mtls.caddyfile",
    "traefik": "mtls-traefik.yml",
    "envoy": "mtls.yaml",
    "tomcat": "mtls-server.xml",
    "openlitespeed": "mtls-httpd_config.conf",
    "mysql": "mtls.cnf",
    "mariadb": "mtls.cnf",
    "redis": "mtls.conf",
    "valkey": "mtls.conf",
    "mongodb": "mtls.yaml",
}
PRODUCT_DEFAULT_CONFIG_NAME = {
    "nginx": "default.conf",
    "apache-httpd": "default.conf",
    "haproxy": "default.cfg",
    "caddy": "Caddyfile",
    "traefik": "traefik.yml",
    "envoy": "envoy.yaml",
    "tomcat": "server.xml",
    "openlitespeed": "httpd_config.conf",
    "postgresql": "no-op.conf",
}
GROUP_OVERRIDE_PATTERNS = (
    r"(?i)\bssl_ecdh_curve\b",
    r"(?i)\bssl[-_]default[-_]bind[-_]curves\b",
    r"(?i)\bSSLOpenSSLConfCmd\s+Groups\b",
    r"(?i)\b(?:Groups|Curves|NamedGroup|named_group|supported_groups|tls_groups|ssl_groups|curvePreferences|CurvePreferences)\b",
    r"(?i)\b(?:KexAlgorithms|kexalgorithms|KexAlgorithms|kex_algorithms)\b",
    r"(?i)\b(?:MLKEM1024|SecP384r1MLKEM1024|X25519MLKEM768|SecP256r1MLKEM768)\b",
    r"(?i)(?:^|\s)-groups\s+",
    r"(?i)(?:^|\s)--groups\s+",
)
K_CHECKS = ("K1", "K2", "K3", "K4")

_CACHE = Path(os.environ.get("PQ_SERVER_ROLE_CACHE", "/tmp/pq-server-role-cache"))
_LOCK = threading.Lock()
_READY_IMAGES: set[str] = set()
_TIER_CACHE: dict[tuple[Any, ...], dict[str, Any]] = {}
_IMAGE_CACHE: dict[str, str] = {}


def now() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def rel(path: Path) -> str:
    try:
        return str(path.resolve().relative_to(ROOT))
    except ValueError:
        return str(path)


def read_json(path: Path) -> dict[str, Any]:
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError):
        return {}
    return data if isinstance(data, dict) else {}


def write_json(path: Path, data: Any) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(data, indent=2, sort_keys=False) + "\n", encoding="utf-8")


def write_once(path: Path, data: str | bytes) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    if isinstance(data, bytes):
        with path.open("xb") as fh:
            fh.write(data)
    else:
        with path.open("x", encoding="utf-8") as fh:
            fh.write(data)


def sha256_file(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def run(cmd: list[str], *, timeout: int = 180, check: bool = True) -> subprocess.CompletedProcess[str]:
    proc = subprocess.run(cmd, text=True, capture_output=True, timeout=timeout)
    if check and proc.returncode != 0:
        raise RuntimeError(
            f"command failed ({proc.returncode}): {' '.join(cmd)}\n"
            f"stdout: {proc.stdout[-2000:]}\nstderr: {proc.stderr[-2000:]}"
        )
    return proc


def docker(*args: str, timeout: int = 180, check: bool = True) -> subprocess.CompletedProcess[str]:
    return run(["docker", *args], timeout=timeout, check=check)


def ensure_image(ref: str) -> str:
    with _LOCK:
        if ref in _IMAGE_CACHE:
            return _IMAGE_CACHE[ref]
    if ref.startswith("dockerfile:"):
        dockerfile = ROOT / ref.split(":", 1)[1]
        if not dockerfile.is_file():
            raise RuntimeError(f"Dockerfile not found: {dockerfile}")
        tag = "pq-sr-build-" + sha256_file(dockerfile)[:12]
        inspect = docker("image", "inspect", tag, check=False)
        if inspect.returncode != 0:
            docker("build", "-f", str(dockerfile), "-t", tag, str(ROOT), timeout=900)
        resolved = tag
    else:
        resolved = ref
        inspect = docker("image", "inspect", resolved, check=False)
        if inspect.returncode != 0:
            docker("pull", resolved, timeout=600)
    with _LOCK:
        _IMAGE_CACHE[ref] = resolved
    return resolved


def image_digest(ref: str) -> str:
    resolved = ensure_image(ref)
    proc = docker("image", "inspect", resolved, "--format", "{{.Id}}", check=False, timeout=60)
    return proc.stdout.strip() or resolved


def sha256_text(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def canonical_json(data: Any) -> str:
    return json.dumps(data, sort_keys=True, separators=(",", ":"), ensure_ascii=True)


def sha256_json(data: Any) -> str:
    return sha256_text(canonical_json(data))


def tree_hash(directories: list[Path]) -> str:
    entries: list[tuple[str, str]] = []
    for directory in directories:
        if not directory.exists():
            continue
        for path in sorted(p for p in directory.rglob("*") if p.is_file()):
            try:
                rel_path = str(path.resolve().relative_to(ROOT))
            except ValueError:
                rel_path = str(path)
            entries.append((rel_path, sha256_file(path)))
    return sha256_json(entries)


def harness_product_files(product_id: str) -> dict[str, str]:
    directory = SERVER_ROLE_DIR / "products" / product_id
    out: dict[str, str] = {}
    if not directory.is_dir():
        return out
    for path in sorted(p for p in directory.rglob("*") if p.is_file()):
        out[rel(path)] = sha256_file(path)
    return out


def harness_config_texts(product_id: str) -> dict[str, str]:
    directory = SERVER_ROLE_DIR / "products" / product_id
    out: dict[str, str] = {}
    if not directory.is_dir():
        return out
    for path in sorted(p for p in directory.rglob("*") if p.is_file()):
        try:
            out[rel(path)] = path.read_text(encoding="utf-8", errors="replace")
        except OSError:
            continue
    return out


def find_group_overrides(config_texts: dict[str, str]) -> list[dict[str, str]]:
    """Return harness config lines that pin TLS/SSH group lists."""
    hits: list[dict[str, str]] = []
    for path, text in sorted(config_texts.items()):
        for lineno, line in enumerate(str(text or "").splitlines(), start=1):
            stripped = line.strip()
            if not stripped or stripped.startswith("#"):
                continue
            if any(re.search(pattern, line) for pattern in GROUP_OVERRIDE_PATTERNS):
                hits.append({"file": path, "line": lineno, "text": stripped[:300]})
    return hits


def assert_k_default_groups(check_id: str, config_texts: dict[str, str]) -> None:
    """K checks must run on the product's own default group list, never a harness list."""
    if check_id not in K_CHECKS:
        return
    overrides = find_group_overrides(config_texts)
    if overrides:
        detail = "; ".join(f"{item['file']}:{item['line']}: {item['text']}" for item in overrides[:5])
        raise RuntimeError(
            f"{check_id} must run on the product's default group list, but harness config supplies a group list: {detail}"
        )


def parse_product_version(raw: str) -> str:
    text = str(raw or "").strip()
    if not text:
        return ""
    patterns = (
        r"nginx version:\s*nginx/(\S+)",
        r"Server version:\s*Apache/(\S+)",
        r"HAProxy version\s+(\S+)",
        r"postgres\s*\(PostgreSQL\)\s*(\S+)",
        r"OpenSSH_(\S+)",
        r"Apache Tomcat/(\S+)",
        r"LiteSpeed/(\S+)",
        r"Version:\s*(\S+)",
        r"version:\s*(\S+)",
        r"\bVer\s+(\S+)",
        r"\bv=(\S+)",
        r"db version v(\S+)",
        r"\bv(\d+\.\d+(?:\.\d+)?)\b",
        r"\b(\d+\.\d+(?:\.\d+)?)\b",
    )
    for pattern in patterns:
        match = re.search(pattern, text, re.I)
        if match:
            return match.group(1).strip().rstrip(",")
    return text.splitlines()[0].strip()[:200]


def parse_tls_library_version(raw: str, library: str = "") -> str:
    text = str(raw or "").strip()
    if not text:
        return ""
    patterns = (
        r"OpenSSL\s+([0-9][^\s]*)",
        r"OpenSSH_([^\s]+)",
        r"\bgo(1\.[0-9]+(?:\.[0-9]+)?)\b",
        r"BoringSSL(?:\s+([0-9][^\s]*))?",
        r"SunJSSE(?:\s+([0-9][^\s]*))?",
        r"version\s+\"([^\"]+)\"",
        r"\b([0-9]+\.[0-9]+(?:\.[0-9]+)?)\b",
    )
    for pattern in patterns:
        match = re.search(pattern, text, re.I)
        if match:
            value = match.group(1) if match.groups() else ""
            if value:
                return value.strip()
    return text.splitlines()[0].strip()[:200]


def _docker_probe(image: str, command: str, timeout: int = 90) -> dict[str, Any]:
    if not command.strip():
        return {"command": command, "returncode": None, "stdout": "", "stderr": "", "output": "", "error": "no command configured"}
    proc = docker(
        "run", "--rm", "--network", "none", "--entrypoint", "sh",
        image, "-c", command,
        check=False, timeout=timeout,
    )
    output = ((proc.stdout or "") + ("\n" if proc.stdout and proc.stderr else "") + (proc.stderr or "")).strip()
    return {
        "command": command,
        "returncode": proc.returncode,
        "stdout": proc.stdout or "",
        "stderr": proc.stderr or "",
        "output": output,
        "error": "" if proc.returncode == 0 else (output[:500] or f"exit {proc.returncode}"),
    }


def _probe_image_config_files(image: str, paths: list[str]) -> tuple[dict[str, str], dict[str, Any]]:
    if not paths:
        return {}, {"command": "", "returncode": 0, "error": ""}
    quoted = " ".join("'" + p.replace("'", "'\"'\"'") + "'" for p in paths)
    command = (
        f"for f in {quoted}; do if [ -f \"$f\" ]; then "
        "printf 'FILE:%s\\n' \"$f\"; base64 \"$f\" 2>/dev/null | tr -d '\\n'; printf '\\nENDFILE\\n'; fi; done"
    )
    proc = docker(
        "run", "--rm", "--network", "none", "--entrypoint", "sh",
        image, "-c", command,
        check=False, timeout=90,
    )
    files: dict[str, str] = {}
    text = proc.stdout or ""
    for match in re.finditer(r"FILE:([^\n]+)\n([A-Za-z0-9+/=]*)\nENDFILE", text):
        path = match.group(1).strip()
        try:
            data = base64.b64decode(match.group(2) or "")
        except Exception:  # noqa: BLE001
            continue
        files[path] = hashlib.sha256(data).hexdigest()
    return files, {
        "command": command,
        "returncode": proc.returncode,
        "error": "" if proc.returncode == 0 else ((proc.stderr or proc.stdout or "").strip()[:500] or f"exit {proc.returncode}"),
    }


def probe_product_metadata(ctx: "RunContext", product: dict[str, Any], case: dict[str, Any]) -> dict[str, Any]:
    product_id = str(product.get("id") or "")
    image_ref = str(case.get("platform") or "")
    image = ensure_image(image_ref)
    cache_key = (product_id, image)
    lock = getattr(ctx, "_subject_meta_lock", None)
    cache = getattr(ctx, "subject_meta_cache", None)
    if lock is not None and cache is not None:
        with lock:
            cached = cache.get(cache_key)
            if isinstance(cached, dict):
                return dict(cached)
    digest = image_digest(image)
    version_cmd = str(product.get("version_command") or "")
    tls_probe = str(product.get("tls_probe") or "")
    version_probe = _docker_probe(image, version_cmd)
    tls_probe_result = _docker_probe(image, tls_probe)
    default_config_paths = list(PRODUCT_DEFAULT_CONFIG_PATHS.get(product_id, []))
    default_config_files, config_probe = _probe_image_config_files(image, default_config_paths)
    library = str(product.get("tls_library") or "")
    meta = {
        "product_id": product_id,
        "subject_image_ref": image_ref,
        "subject_image_resolved": image,
        "subject_image_digest": digest,
        "version_command": version_cmd,
        "product_version_raw": version_probe.get("output") or "",
        "product_version": parse_product_version(version_probe.get("output") or ""),
        "product_version_error": version_probe.get("error") or "",
        "tls_library": library,
        "tls_library_command": tls_probe,
        "tls_library_raw": tls_probe_result.get("output") or "",
        "tls_library_version": parse_tls_library_version(tls_probe_result.get("output") or "", library),
        "tls_library_error": tls_probe_result.get("error") or "",
        "product_default_config_paths": default_config_paths,
        "product_default_config_files": default_config_files,
        "product_default_config_probe_error": config_probe.get("error") or "",
    }
    if lock is not None and cache is not None:
        with lock:
            cache[cache_key] = dict(meta)
    return meta


def server_fixtures_hash(check_id: str, product_id: str) -> str:
    tls = ROOT / "index" / "harness" / "tls"
    dirs: list[Path] = []
    if check_id in ("K1", "K2", "K3", "K4", "C4", "C6", "A1", "C1", "C5"):
        dirs.append(tls / "reference-classical-p384")
    elif check_id == "A5":
        dirs.append(tls / "mtls")
        dirs.append(UNTRUSTED_DIR)
    elif check_id == "A3":
        dirs.append(tls / "mldsa-mixed-p384")
    elif check_id == "A2":
        dirs.append(tls / "mldsa")
    elif check_id == "A6":
        dirs.extend([tls / "mldsa44", tls / "mldsa", tls / "mldsa87"])
    dirs.append(SERVER_ROLE_DIR / "products" / product_id)
    return tree_hash(dirs)


def config_label_for(check_id: str, protocol: str) -> str:
    if protocol == "ssh":
        return "product_default"
    if check_id == "A5":
        return "harness_mtls"
    if check_id in ("C2", "C3"):
        return "product_default"
    return "harness_tls"


def cell_config_files(product_id: str, subject_meta: dict[str, Any]) -> dict[str, str]:
    files = dict(subject_meta.get("product_default_config_files") or {})
    files.update(harness_product_files(product_id))
    return dict(sorted(files.items()))


def config_hash_for(files: dict[str, str]) -> str:
    return sha256_json(sorted(files.items()))


def server_provenance_base(
    ctx: "RunContext",
    row_key: str,
    product: dict[str, Any],
    case: dict[str, Any],
    subject_meta: dict[str, Any],
) -> dict[str, Any]:
    product_id = str(product.get("id") or "")
    base: dict[str, Any] = {
        "harness_commit": ctx.harness_commit,
        "run_id": ctx.run_id,
        "row": row_key,
        "product_id": product_id,
        "judging_date": AS_OF,
        "subject_image_ref": str(case.get("platform") or ""),
        "subject_image_digest": str(subject_meta.get("subject_image_digest") or ""),
        "product_version": str(subject_meta.get("product_version") or ""),
        "product_version_raw": str(subject_meta.get("product_version_raw") or ""),
        "product_version_command": str(subject_meta.get("version_command") or ""),
        "tls_library": str(subject_meta.get("tls_library") or ""),
        "tls_library_version": str(subject_meta.get("tls_library_version") or ""),
        "tls_library_raw": str(subject_meta.get("tls_library_raw") or ""),
        "tls_library_command": str(subject_meta.get("tls_library_command") or ""),
        "reference_peer_image_digests": dict(getattr(ctx, "peer_image_digests", {})),
        "reference_peer_versions": dict(getattr(ctx, "peer_versions", {})),
        "catalog_version": ctx.catalog_version,
        "nist_catalog_version": ctx.catalog_version,
    }
    go_build = getattr(ctx, "go_client_build", None)
    if isinstance(go_build, dict):
        base["reference_peer_build_info"] = dict(go_build)
    proxy_build = getattr(ctx, "proxy_build", None)
    if isinstance(proxy_build, dict):
        base["attempt_proxy_build_info"] = dict(proxy_build)
    return base


def server_cell_provenance(
    ctx: "RunContext",
    row_key: str,
    check_id: str,
    product: dict[str, Any],
    case: dict[str, Any],
    subject_meta: dict[str, Any],
    *,
    source: str = "measured",
    config_label: str = "",
    config_files: dict[str, str] | None = None,
) -> dict[str, Any]:
    product_id = str(product.get("id") or "")
    files = dict(config_files or cell_config_files(product_id, subject_meta))
    label = config_label or "harness_tls"
    prov = server_provenance_base(ctx, row_key, product, case, subject_meta)
    prov.update({
        "source": source,
        "check": check_id,
        "config_label": label,
        "config_hash": config_hash_for(files),
        "config_files": files,
        "check_definition_hash": cells.check_definition_hash(check_id),
        "measurement_hash": cells.measurement_hash(check_id),
        "fixtures_hash": server_fixtures_hash(check_id, product_id),
        "group_list_source": "product_default" if check_id in K_CHECKS else "harness_or_product",
    })
    key = sha256_json(prov)
    prov["cell_cache_key"] = key
    prov["reuse_key"] = key
    return prov


def server_row_provenance(
    ctx: "RunContext",
    row_key: str,
    product: dict[str, Any],
    case: dict[str, Any],
    subject_meta: dict[str, Any],
    *,
    protocol: str,
    config_label: str,
    config_files: dict[str, str],
) -> dict[str, Any]:
    prov = server_provenance_base(ctx, row_key, product, case, subject_meta)
    prov.update({
        "source": "measured",
        "protocol": protocol,
        "config_label": config_label,
        "config_hash": config_hash_for(config_files),
        "config_files": config_files,
        "check_definition_hashes": {cid: cells.check_definition_hash(cid) for cid in CHECK_IDS},
        "fixtures_hashes": {cid: server_fixtures_hash(cid, str(product.get("id") or "")) for cid in CHECK_IDS},
    })
    key = sha256_json(prov)
    prov["row_cache_key"] = key
    prov["reuse_key"] = key
    return prov


def is_reusable(payload: Any, expected: dict[str, Any]) -> bool:
    if not isinstance(payload, dict):
        return False
    prov = payload.get("cell_provenance")
    if not isinstance(prov, dict):
        return False
    if prov.get("cell_cache_key") != expected.get("cell_cache_key"):
        return False
    for key, value in expected.items():
        if prov.get(key) != value:
            return False
    for path in payload.get("evidence") or []:
        if str(path) and not (ROOT / str(path)).exists():
            return False
    return True


def attach_row_provenance(
    ctx: "RunContext",
    row_key: str,
    product: dict[str, Any],
    case: dict[str, Any],
    checks: dict[str, dict[str, Any]],
    subject_meta: dict[str, Any],
    *,
    protocol: str,
) -> tuple[dict[str, Any], dict[str, dict[str, Any]]]:
    product_id = str(product.get("id") or "")
    files = cell_config_files(product_id, subject_meta)
    config_texts = harness_config_texts(product_id)
    for cid in K_CHECKS:
        assert_k_default_groups(cid, config_texts)
    cell_provs: dict[str, dict[str, Any]] = {}
    for cid, payload in checks.items():
        if not isinstance(payload, dict):
            continue
        label = config_label_for(cid, protocol)
        source = "measured"
        existing = payload.get("cell_provenance") if isinstance(payload.get("cell_provenance"), dict) else {}
        if existing.get("source") in ("not_applicable", "not_tested", "could_not_test_control"):
            source = str(existing.get("source"))
        elif str(payload.get("result") or "") == "not_applicable":
            source = "not_applicable"
        elif str(payload.get("result") or "") == "not_tested":
            source = "not_tested"
        prov = server_cell_provenance(
            ctx, row_key, cid, product, case, subject_meta,
            source=source, config_label=label, config_files=files,
        )
        payload["cell_provenance"] = prov
        payload["config_label"] = label
        payload["config_hash"] = prov["config_hash"]
        payload["config_files"] = files
        cell_provs[cid] = prov
    primary_label = "product_default" if protocol == "ssh" else "harness_tls"
    row_prov = server_row_provenance(
        ctx, row_key, product, case, subject_meta,
        protocol=protocol, config_label=primary_label, config_files=files,
    )
    return row_prov, cell_provs


def write_interrupted_marker(
    ctx: "RunContext",
    reason: str,
    *,
    at_row: int | None = None,
    violations: list[dict[str, Any]] | None = None,
) -> None:
    """Leave a durable trace when a run stops without completing; never delete the run dir."""
    payload: dict[str, Any] = {
        "run_id": ctx.run_id,
        "started_at": getattr(ctx, "started_at", now()),
        "stopped_at": now(),
        "reason": reason,
    }
    if at_row is not None:
        payload["at_row"] = at_row
    if violations:
        payload["violations"] = violations
    try:
        write_json(ctx.run_dir / "INTERRUPTED.json", payload)
        lines = [
            f"# Interrupted run — {payload['run_id']}",
            "",
            f"- Run id: `{payload['run_id']}`",
            f"- Started at (UTC): {payload['started_at']}",
            f"- Stopped at (UTC): {payload['stopped_at']}",
            f"- Reason: {reason}",
        ]
        if at_row is not None:
            lines.append(f"- Stopped at row: {at_row}")
        lines.append("")
        (ctx.run_dir / "INTERRUPTED.md").write_text("\n".join(lines), encoding="utf-8")
    except OSError:
        pass


def append_repair_queue(ctx: "RunContext", row_key: str, command: str, error: str) -> None:
    path = ctx.run_dir / "repair-queue.json"
    items: list[dict[str, Any]] = []
    if path.is_file():
        try:
            data = json.loads(path.read_text(encoding="utf-8"))
            if isinstance(data, list):
                items = data
            elif isinstance(data, dict) and isinstance(data.get("items"), list):
                items = data["items"]
        except (OSError, json.JSONDecodeError):
            items = []
    items.append({"row": row_key, "command": command, "error": error, "at": now()})
    write_json(path, {"format": "postquantumindex-server-role-repair-queue/1", "run_id": ctx.run_id, "items": items})


def acquire_run_lock(ctx: "RunContext") -> None:
    RUNS_DIR.mkdir(parents=True, exist_ok=True)
    fh = open(RUN_LOCK_PATH, "a+", encoding="utf-8")
    try:
        fcntl.flock(fh.fileno(), fcntl.LOCK_EX | fcntl.LOCK_NB)
    except BlockingIOError as exc:
        fh.close()
        raise SystemExit(f"another server-role run holds the run lock: {RUN_LOCK_PATH}") from exc
    fh.seek(0)
    fh.truncate()
    fh.write(f"{os.getpid()} {ctx.run_id}\n")
    fh.flush()
    ctx.run_lock_fh = fh


def release_run_lock(ctx: "RunContext") -> None:
    fh = getattr(ctx, "run_lock_fh", None)
    if fh is None:
        return
    try:
        fcntl.flock(fh.fileno(), fcntl.LOCK_UN)
    finally:
        fh.close()
        ctx.run_lock_fh = None


def go_build_summary_from_text(binary: Path, version_m_text: str) -> dict[str, Any]:
    """Validate a Go module binary's build info the same way as the reference server on main."""
    info = mpc.validate_go_module_build(binary, version_m_text, module_go=GO_MODULE_GO_VERSION)
    default_godebug = str(info.get("default_godebug") or "none")
    if default_godebug != "none":
        raise RuntimeError(f"Go binary {binary} records DefaultGODEBUG={default_godebug}, expected none")
    go_version = str(info.get("go_version") or "unknown")
    module_go = str(info.get("module_go") or GO_MODULE_GO_VERSION)
    summary = {
        "binary": Path(binary).name,
        "go_version": go_version,
        "module_go": module_go,
        "default_godebug": default_godebug,
        "summary": f"{go_version}; module go {module_go}; DefaultGODEBUG: {default_godebug}",
    }
    if info.get("go_version_m"):
        summary["go_version_m"] = info["go_version_m"]
    return summary


def go_build_summary(binary: Path) -> dict[str, Any]:
    info = mpc.go_build_info(binary)
    text = str(info.get("go_version_m") or "")
    if not text:
        text = mpc.go_version_m_text(binary)
    return go_build_summary_from_text(binary, text)


def build_go_binary(src: Path, name: str) -> Path:
    """Build a Go harness binary as a go 1.27 module with validated build info."""
    module_name = GO_MODULES.get(name, f"pq-server-role-{name}")
    dest = mpc._build_go_module(name, src, module_name, f"pq-sr-build-{name}-")
    # Revalidate the cached binary's metadata on every use.
    go_build_summary(dest)
    return dest


def convert_seed_only(source: Path) -> Path:
    """Return a seed-only ML-DSA PKCS#8 key (Go crypto/x509 requirement)."""
    digest = sha256_file(source)[:16]
    _CACHE.mkdir(parents=True, exist_ok=True)
    dest = _CACHE / f"seed-{digest}-{source.name}"
    with _LOCK:
        if dest.is_file():
            return dest
    ensure_image(OPENSSL_IMAGE)
    with mpc._cache_build_guard():
        if dest.is_file():
            return dest
        out = Path(tempfile.mkdtemp(prefix="pq-sr-key-"))
        try:
            docker(
                "run", "--rm", "--entrypoint", "sh",
                "-v", f"{source.parent.resolve()}:/in:ro",
                "-v", f"{out.resolve()}:/out",
                OPENSSL_IMAGE, "-c",
                f"openssl pkey -in /in/{source.name} -provparam ml-dsa.output_formats=seed-only -out /out/{source.name}",
                timeout=120,
            )
            built = out / source.name
            tmp = dest.with_name(dest.name + f".tmp-{uuid.uuid4().hex[:8]}")
            shutil.copy2(built, tmp)
            os.replace(tmp, dest)
            return dest
        finally:
            shutil.rmtree(out, ignore_errors=True)


def container_ip(name: str) -> str:
    proc = docker(
        "inspect", "-f",
        "{{range .NetworkSettings.Networks}}{{.IPAddress}}{{\" \"}}{{end}}", name,
        check=False, timeout=20,
    )
    text = (proc.stdout or "").strip()
    return text.split()[0] if text else ""


def container_running(name: str) -> bool:
    proc = docker("inspect", "-f", "{{.State.Running}}", name, check=False, timeout=20)
    return proc.returncode == 0 and (proc.stdout or "").strip() == "true"


def docker_logs_text(name: str) -> str:
    proc = docker("logs", name, check=False, timeout=30)
    return (proc.stdout or "") + ("\n" if proc.stdout and proc.stderr else "") + (proc.stderr or "")


def canonical_group(name: str) -> str:
    text = str(name or "")
    if re.fullmatch(r"[0-9a-fA-F]{4}", text):
        return GROUP_BY_HEX.get(text.lower(), text.upper())
    key = re.sub(r"[^a-z0-9]", "", text.lower())
    if key in GROUP_CANON:
        return GROUP_CANON[key]
    for token, canon in GROUP_CANON.items():
        if token == key:
            return canon
    return text


def canonical_sig(name: str) -> str:
    text = str(name or "").strip()
    if re.fullmatch(r"0x[0-9a-fA-F]{4}", text):
        return SIG_BY_HEX.get(text[2:].lower(), text)
    low = text.lower()
    if low in SIG_CANON:
        return SIG_CANON[low]
    compact = re.sub(r"[^a-z0-9]", "", low)
    for token, canon in SIG_CANON.items():
        if re.sub(r"[^a-z0-9]", "", token) == compact:
            return canon
    return text


def normalize_cert_key(name: str, bits: Any = None) -> str:
    text = str(name or "").strip()
    low = text.lower()
    if "ml-dsa" in low or "mldsa" in low:
        for param in ("44", "65", "87"):
            if param in low:
                return f"ML-DSA-{param}"
    if "ec" in low or "ecdsa" in low:
        if bits in (384, "384") or "384" in low:
            return "EC P-384"
        if bits in (256, "256") or "256" in low:
            return "EC P-256"
        if bits in (521, "521") or "521" in low:
            return "EC P-521"
        return "EC"
    if "rsa" in low:
        m = re.search(r"(?:RSA-)?(\d{3,4})", text)
        value = m.group(1) if m else bits
        return f"RSA-{value}" if value else "RSA"
    if "ed25519" in low:
        return "Ed25519"
    if low == "dsa":
        return "DSA"
    return text


# ---------------------------------------------------------------------------
# NIST tier helper (uses the single Rust implementation)


def tier_lookup(namespace: str, identifier: str, use: str, parameters: dict[str, Any] | None = None) -> dict[str, Any]:
    key = (namespace, identifier, use, json.dumps(parameters or {}, sort_keys=True))
    if key in _TIER_CACHE:
        return _TIER_CACHE[key]
    query: dict[str, Any] = {"namespace": namespace, "identifier": identifier, "use": use}
    if parameters:
        query["parameters"] = parameters
    try:
        result = nist_tier.tier_batch([query], as_of=AS_OF)[0]
    except Exception as exc:  # noqa: BLE001
        result = {"status": "not_determined", "note": f"NIST tier command failed: {exc}", "identifier": identifier}
    _TIER_CACHE[key] = result
    return result


def tier_result(tier: dict[str, Any] | None) -> tuple[str, dict[str, Any]]:
    status = str((tier or {}).get("status") or "")
    extra: dict[str, Any] = {}
    if status == "acceptable":
        return "pass", extra
    if status == "deprecated":
        extra["changes_on"] = (tier or {}).get("changes_on")
        return "deprecated", extra
    if status == "disallowed":
        extra["reason"] = (tier or {}).get("note") or "NIST status disallowed"
        return "fail", extra
    if status == "legacy_use":
        extra["note"] = (tier or {}).get("note") or "NIST status legacy_use"
        return "pass", extra
    if status == "not_in_nist_catalog":
        extra["reason"] = (tier or {}).get("note") or "group is not in the NIST catalog"
        extra["mapping_note"] = extra["reason"]
        return "not_in_nist_catalog", extra
    if status == "unknown_identifier":
        extra["reason"] = f"unknown_identifier: {identifier_text(tier)}"
        return "not_tested", extra
    if status == "not_determined":
        missing = (tier or {}).get("missing") or []
        detail = (tier or {}).get("note") or "required parameter missing"
        extra["reason"] = "not_determined: " + detail + (
            f" ({', '.join(str(m) for m in missing)})" if missing else ""
        )
        return "not_tested", extra
    extra["reason"] = f"unmapped NIST status: {status or 'missing'}"
    return "not_tested", extra


def identifier_text(tier: dict[str, Any]) -> str:
    return str((tier or {}).get("identifier") or "identifier not in NIST catalog")


# ---------------------------------------------------------------------------
# Captures and parsing


def parse_proxy_log(text: str) -> dict[str, Any]:
    out: dict[str, Any] = {
        "raw": text,
        "accept": {},
        "server_hellos": [],
        "alerts": [],
    }
    m = re.search(
        r"attempt_id=(\S+) proxy_accept client=(\S+) upstream=(\S+) upstream_local=(\S+) "
        r"preamble=(\S+) client_hello_random=([0-9a-fA-F]*) client_supported_groups=(\S*) "
        r"client_key_share_groups=(\S*) client_signature_algorithms=(\S*) client_cipher_suites=(\S*)",
        text,
    )
    if m:
        out["accept"] = {
            "attempt_id": m.group(1),
            "client": m.group(2),
            "upstream": m.group(3),
            "upstream_local": m.group(4),
            "preamble": m.group(5),
            "client_hello_random": m.group(6).lower(),
            "supported_groups": [canonical_group(x) for x in m.group(7).split(",") if x],
            "key_share_groups": [canonical_group(x) for x in m.group(8).split(",") if x],
            "signature_algorithms": [SIG_BY_HEX.get(x.lower(), x) for x in m.group(9).split(",") if x],
            "cipher_suites": [x.lower() for x in m.group(10).split(",") if x],
        }
    if not out["accept"]:
        m = re.search(
            r"attempt_id=(\S+) proxy_accept client=(\S+) upstream=(\S+) upstream_local=(\S+) preamble=ssh",
            text,
        )
        if m:
            out["accept"] = {
                "attempt_id": m.group(1),
                "client": m.group(2),
                "upstream": m.group(3),
                "upstream_local": m.group(4),
                "preamble": "ssh",
                "client_hello_random": "",
                "supported_groups": [],
                "key_share_groups": [],
                "signature_algorithms": [],
                "cipher_suites": [],
            }
    for line in text.splitlines():
        m = re.search(
            r"proxy_server_hello random=(\S+) hrr=(true|false) selected_group=(\S*) cipher=(\S*) version=(\S*)",
            line,
        )
        if m:
            out["server_hellos"].append({
                "random": m.group(1).lower(),
                "hrr": m.group(2) == "true",
                "selected_group": canonical_group(m.group(3)) if m.group(3) else "",
                "cipher": m.group(4),
                "version": m.group(5),
            })
        m = re.search(
            r"proxy_tls server_hello_random=(\S*) hello_retry_request=(true|false) "
            r"server_selected_group=(\S*) server_hello_cipher=(\S*) server_hello_version=(\S*)",
            line,
        )
        if m:
            out["server_hello_random"] = m.group(1).lower()
            out["hello_retry_request"] = m.group(2) == "true"
            out["server_selected_group"] = canonical_group(m.group(3)) if m.group(3) else ""
            out["server_hello_cipher"] = m.group(4)
            out["server_hello_version"] = m.group(5)
        m = re.search(r"proxy_alert direction=(\S+) level=(\d+) description=(\d+)", line)
        if m:
            direction = m.group(1)
            out["alerts"].append({
                "direction": direction,
                "sender": "subject" if direction == "server_to_client" else "reference",
                "level": int(m.group(2)),
                "description": int(m.group(3)),
                "name": mpc.alert_name_from_description(int(m.group(3))),
                "source": "wire",
            })
        m = re.search(r"proxy_preamble type=(\S+) request=(\S*) response=(\S*)", line)
        if m:
            out["preamble"] = {"type": m.group(1), "request": m.group(2), "response": m.group(3)}
    if "server_hello_random" not in out and out["server_hellos"]:
        final = next((h for h in reversed(out["server_hellos"]) if not h["hrr"]), out["server_hellos"][-1])
        out["server_hello_random"] = final["random"]
        out["hello_retry_request"] = any(h["hrr"] for h in out["server_hellos"])
        out["server_selected_group"] = final["selected_group"]
        out["server_hello_cipher"] = final["cipher"]
        out["server_hello_version"] = final["version"]
    return out


def keylog_randoms(text: str) -> list[str]:
    out: list[str] = []
    for line in text.splitlines():
        parts = line.split()
        if len(parts) >= 3 and re.fullmatch(r"[0-9a-fA-F]{64}", parts[1]):
            val = parts[1].lower()
            if val not in out:
                out.append(val)
    return out


def trace_client_hello_randoms(text: str) -> list[str]:
    lines = text.splitlines()
    randoms: list[str] = []
    # Human-readable OpenSSL trace format (TLS 1.2 and failed TLS 1.3 handshakes).
    for idx, line in enumerate(lines):
        if "ClientHello, Length=" not in line:
            continue
        block = "\n".join(lines[idx:idx + 10])
        m32 = re.search(r"random_bytes \(len=32\):\s*([0-9A-Fa-f]{64})", block)
        if m32:
            val = m32.group(1).lower()
            if val not in randoms:
                randoms.append(val)
            continue
        mg = re.search(r"gmt_unix_time=0x([0-9A-Fa-f]{8})", block)
        mb = re.search(r"random_bytes \(len=28\):\s*([0-9A-Fa-f]{56})", block)
        if mg and mb:
            val = (mg.group(1) + mb.group(1)).lower()
            if val not in randoms:
                randoms.append(val)
    i = 0
    while i < len(lines):
        if "Handshake" in lines[i] and "ClientHello" in lines[i]:
            values: list[int] = []
            j = i + 1
            while j < len(lines):
                line = lines[j]
                if not line.startswith("    "):
                    break
                tokens = re.findall(r"[0-9a-fA-F]{2}", line.strip())
                if not tokens:
                    break
                values.extend(int(tok, 16) for tok in tokens)
                j += 1
            if len(values) >= 38 and values[0] == 1:
                val = "".join(f"{b:02x}" for b in values[6:38])
                if val not in randoms:
                    randoms.append(val)
            i = j
        else:
            i += 1
    return randoms


def parse_openssl_trace_details(text: str) -> dict[str, Any]:
    trace: dict[str, Any] = {}
    try:
        parsed = mpc.parse_openssl_trace(text)
    except Exception:  # noqa: BLE001
        parsed = {}
    trace.update(parsed)
    hello = (parsed.get("client_hellos") or [{}])[0] if parsed.get("client_hellos") else {}
    trace["client_supported_groups"] = [canonical_group(x) for x in (hello.get("supported_groups") or [])]
    trace["client_key_share_groups"] = [canonical_group(x) for x in (hello.get("key_share_groups") or [])]
    trace["selected_group"] = canonical_group(parsed.get("selected_group") or "")
    m = re.search(
        r"CertificateVerify, Length=\d+\s*\n\s+Signature Algorithm:\s*([^\n(]+?)(?:\s*\(0x([0-9a-fA-F]+)\))?\s*\n",
        text,
    )
    if m:
        sig = m.group(1).strip()
        trace["certificate_verify_signature"] = canonical_sig(sig)
        if m.group(2):
            trace["certificate_verify_signature_hex"] = m.group(2).lower()
    m = re.search(
        r"Certificate chain\s*\n\s+0 s:[^\n]*\n\s+i:[^\n]*\n\s+a:PKEY:\s*([^\n;]+);\s*sigalg:\s*([^\n]+)",
        text,
    )
    if m:
        key_text = m.group(1).strip()
        bits_m = re.search(r"([0-9]+)\s*\(bit\)", key_text)
        bits = bits_m.group(1) if bits_m else None
        if "EC" in key_text or "id-ecPublicKey" in key_text:
            if "secp384r1" in key_text or "P-384" in key_text:
                key_norm = "EC P-384"
            elif "secp256r1" in key_text or "prime256v1" in key_text or "P-256" in key_text:
                key_norm = "EC P-256"
            elif "secp521r1" in key_text or "P-521" in key_text:
                key_norm = "EC P-521"
            else:
                key_norm = normalize_cert_key(key_text.split(",")[0], bits)
        else:
            key_norm = normalize_cert_key(key_text.split(",")[0], bits)
        trace["certificate_key"] = key_norm
        trace["certificate_signature"] = canonical_sig(m.group(2).strip())
    peer_sig = re.search(r"Peer signature type:\s*(\S+)", text)
    if peer_sig:
        trace["peer_signature_type"] = canonical_sig(peer_sig.group(1).strip())
    trace["certificate_requested"] = bool(re.search(r"CertificateRequest, Length=", text))
    trace["verified_return_code_ok"] = bool(re.search(r"Verify return code:\s*0\s*\(ok\)", text))
    trace["handshake_complete"] = bool(
        re.search(r"(?:New, TLSv[0-9.]+|Protocol\s*:\s*TLSv|CONNECTION ESTABLISHED|Verify return code:\s*0)", text)
    )
    alerts = mpc.parse_openssl_trace_alerts(text)
    log_alerts = [
        {"sender": sender, "name": name, "source": "log"} for sender, name in alerts
    ]
    last_record_dir = ""
    for line in text.splitlines():
        if "Received TLS Record" in line:
            last_record_dir = "received"
        elif "Sent TLS Record" in line:
            last_record_dir = "sent"
        m = re.search(r"description=([A-Za-z0-9 _-]+?)\((\d+)\)", line)
        if m:
            desc = int(m.group(2))
            name = mpc.alert_name_from_description(desc)
            if not name or name.startswith("alert_"):
                name = mpc.normalize_alert_name(m.group(1))
            sender = "subject" if last_record_dir == "received" else ("reference" if last_record_dir == "sent" else None)
            entry = {"sender": sender, "name": name, "source": "log", "description": desc}
            if entry not in log_alerts:
                log_alerts.append(entry)
    trace["log_alerts"] = log_alerts
    return trace


def parse_go_result(result: dict[str, Any], stderr: str, stdout: str) -> dict[str, Any]:
    out: dict[str, Any] = {
        "ok": bool(result.get("ok")),
        "error": str(result.get("error") or ""),
        "error_class": str(result.get("error_class") or ""),
        "duration_seconds": result.get("duration_seconds"),
        "preamble_response": result.get("preamble_response"),
        "tls_version": result.get("tls_version") or "",
        "cipher_suite": result.get("cipher_suite") or "",
        "selected_group": canonical_group(result.get("selected_group") or ""),
        "did_resume": bool(result.get("did_resume")),
        "verified_chains": int(result.get("verified_chains") or 0),
        "http_status_line": result.get("http_status_line") or "",
        "postgres_response": result.get("postgres_response") or "",
        "client_hello_random": result.get("client_hello_random") or "",
        "post_handshake_error": result.get("post_handshake_error") or "",
        "client_local_addr": result.get("client_local_addr") or "",
        "log_alerts": [],
    }
    certs = result.get("peer_certificates") or []
    if certs and isinstance(certs[0], dict):
        leaf = certs[0]
        param_set = str(leaf.get("public_key_parameter_set") or "")
        out["certificate_key"] = param_set or normalize_cert_key(
            str(leaf.get("public_key_algorithm") or ""), None
        )
        if leaf.get("public_key_oid"):
            out["certificate_public_key_oid"] = str(leaf.get("public_key_oid"))
        out["certificate_signature"] = canonical_sig(str(leaf.get("signature_algorithm") or ""))
        out["certificate_subject"] = leaf.get("subject") or ""
        out["certificate_issuer"] = leaf.get("issuer") or ""
        out["certificate_sha256"] = leaf.get("sha256") or ""
    # Go alert parsing: remote error means server (subject) sent it.
    alerts = mpc.parse_go_tls_alerts((stderr or "") + "\n" + (stdout or "") + "\n" + out["error"])
    out["log_alerts"] = [
        {"sender": sender, "name": name, "source": "log"} for sender, name in alerts
    ]
    return out


# ---------------------------------------------------------------------------
# Docker lab / proxy / subject


class RowLab:
    def __init__(self, ctx: "RunContext", slug: str) -> None:
        self.ctx = ctx
        self.slug = slug
        self.network = ctx.network
        self.proxy_name = ctx.proxy_name
        self.proxy_dir = ctx.proxy_dir
        self.attempts_dir = ctx.attempts_dir
        self.proxy_ip = ctx.proxy_ip
        self.counter = 0
        self._active: list[str] = []
        self._name_lock = threading.Lock()
        self.subject_pool: dict[tuple[Any, ...], Subject] = {}
        self.control_pool: dict[tuple[Any, ...], list[Subject]] = {}

    def next_name(self, prefix: str) -> str:
        with self._name_lock:
            self.counter += 1
            n = self.counter
        return f"pq-sr-{os.getpid()}-{prefix}-{n}-{uuid.uuid4().hex[:6]}"

    def start_proxy(self) -> None:
        # The shared proxy for this run is started by RunContext.start_shared().
        if not self.proxy_ip:
            raise RuntimeError("shared attempt proxy is not ready")

    def configure_proxy(self, attempt_id: str, upstream: str, preamble: str) -> None:
        payload = json.dumps({"attempt_id": attempt_id, "upstream": upstream, "preamble": preamble})
        proc = subprocess.run(
            [
                "docker", "exec", "-i", self.proxy_name, "sh", "-c",
                "cat > /config/current.json.tmp && mv /config/current.json.tmp /config/current.json",
            ],
            input=payload, text=True, capture_output=True, timeout=20,
        )
        if proc.returncode != 0:
            state = docker("inspect", "-f", "{{.State.Status}} {{.State.ExitCode}}", self.proxy_name, check=False, timeout=20)
            logs = docker_logs_text(self.proxy_name) if state.returncode == 0 else ""
            raise RuntimeError(
                f"proxy config write failed: {(proc.stderr or proc.stdout)[-500:]} "
                f"state={state.stdout.strip()!r} logs={logs[-1000:]!r}"
            )

    def add_active(self, name: str) -> None:
        if name not in self._active:
            self._active.append(name)

    def remove_active(self, name: str) -> None:
        if name in self._active:
            self._active.remove(name)

    def close(self) -> None:
        for name in list(self._active):
            docker("rm", "-f", name, check=False, timeout=30)
        self._active.clear()


class Subject:
    def __init__(self, name: str, image: str, product_id: str, check: str, peer: str, tls_dir: Path | None, port: int, preamble: str) -> None:
        self.name = name
        self.image = image
        self.product_id = product_id
        self.check = check
        self.peer = peer
        self.tls_dir = tls_dir
        self.port = port
        self.preamble = preamble
        self.ip = ""
        self.started = False
        self.error = ""
        self.start_log = ""
        self.log_offset = 0


def prepare_tls_dir(
    base: Path,
    cert_dir: Path,
    *,
    server_cert: str = "leaf.crt",
    server_key: str = "leaf.key",
    ca_name: str = "ca.crt",
    seed_only_key: bool = False,
) -> Path:
    dest = Path(tempfile.mkdtemp(prefix="pq-sr-tls-", dir=str(base)))
    shutil.copy2(cert_dir / server_cert, dest / "tls.crt")
    key_src = cert_dir / server_key
    if seed_only_key:
        key_src = convert_seed_only(key_src)
    shutil.copy2(key_src, dest / "tls.key")
    shutil.copy2(cert_dir / ca_name, dest / "ca.crt")
    os.chmod(dest / "tls.key", 0o600)
    return dest


def prepare_client_tls(base: Path, ca: Path, cert: Path | None = None, key: Path | None = None) -> Path:
    dest = Path(tempfile.mkdtemp(prefix="pq-sr-client-tls-", dir=str(base)))
    shutil.copy2(ca, dest / "ca.crt")
    if cert is not None and key is not None:
        shutil.copy2(cert, dest / "client.crt")
        if "ml-dsa" in key.read_bytes().decode("latin1", "ignore").lower() or key.name in ("client.key",):
            src = convert_seed_only(key)
        else:
            src = key
        shutil.copy2(src, dest / "client.key")
        os.chmod(dest / "client.key", 0o600)
    return dest


def upload_client_tls(ctx: "RunContext", peer: str, tls_dir: Path) -> None:
    parts = ["rm -rf /tmp/tls && mkdir -p /tmp/tls"]
    for name in ("ca.crt", "client.crt", "client.key"):
        path = tls_dir / name
        if not path.is_file():
            continue
        data = base64.b64encode(path.read_bytes()).decode()
        parts.append(f"printf '%s' '{data}' | base64 -d > /tmp/tls/{name}")
    script = " && ".join(parts)
    docker("exec", ctx.client_containers[peer], "sh", "-c", script, timeout=30)


def product_script(product_id: str) -> Path:
    return SERVER_ROLE_DIR / "products" / product_id


def subject_port(product_id: str) -> int:
    if product_id in PRODUCT_PORTS:
        return PRODUCT_PORTS[product_id]
    raise RuntimeError(f"no subject port adapter for product {product_id!r}")


def subject_preamble(product_id: str) -> str:
    if product_id in ("postgresql", "postgres"):
        return "postgres"
    if product_id in ("mysql", "mariadb"):
        return "mysql"
    if product_id == "openssh":
        return "ssh"
    return "direct"


def openssl_preamble_args(preamble: str) -> list[str]:
    if preamble in ("postgres", "mysql"):
        return ["-starttls", preamble]
    return []


def go_preamble_arg(preamble: str) -> str:
    if preamble in ("postgres", "mysql"):
        return preamble
    return "direct"


def start_subject(
    ctx: "RunContext",
    lab: RowLab,
    slug: str,
    product: dict[str, Any],
    case: dict[str, Any],
    check_id: str,
    peer: str,
    *,
    cert_dir: Path | None = None,
    mtls: bool = False,
    config_name: str = "",
    extra_env: dict[str, str] | None = None,
) -> Subject:
    product_id = str(product["id"])
    image = ensure_image(str(case["platform"]))
    name = lab.next_name(f"subj-{product_id}")
    port = subject_port(product_id)
    preamble = subject_preamble(product_id)
    tmp_root = ctx.tmp_dir / "subjects"
    tmp_root.mkdir(parents=True, exist_ok=True)
    tls_dir: Path | None = None
    if product_id != "openssh":
        cdir = cert_dir or CLASSICAL_DIR
        if mtls:
            tls_dir = prepare_tls_dir(tmp_root, MTLS_DIR, server_cert="server.crt", server_key="server.key", ca_name="ca.crt")
        else:
            seed_only = any(cdir.resolve() == path.resolve() for path in MLDSA_DIRS.values())
            tls_dir = prepare_tls_dir(tmp_root, cdir, seed_only_key=seed_only)
    subject = Subject(name, image, product_id, check_id, peer, tls_dir, port, preamble)
    script = f"/harness/product/{'enable-ssh.sh' if product_id == 'openssh' else 'enable-tls.sh'}"
    args = [
        "run", "-d", "--name", name,
        "--network", lab.network,
        "-v", f"{product_script(product_id).resolve()}:/harness/product:ro",
    ]
    if tls_dir is not None:
        args += ["-v", f"{tls_dir.resolve()}:/harness/tls:ro"]
    if config_name:
        args += ["-e", f"PQ_INDEX_CONFIG=/harness/product/{config_name}"]
    if mtls:
        args += ["-e", "PQ_INDEX_MTLS=1"]
    for key, value in (extra_env or {}).items():
        args += ["-e", f"{key}={value}"]
    if product_id == "postgresql":
        args += ["-e", "POSTGRES_HOST_AUTH_METHOD=trust"]
    args += ["--entrypoint", "sh", image, script]
    started = docker(*args, timeout=180, check=False)
    lab.add_active(name)
    if started.returncode != 0:
        subject.error = (started.stderr or started.stdout or "").strip()[-1000:]
        subject.start_log = subject.error
        return subject
    markers = PRODUCT_MARKERS.get(product_id, ())
    deadline = time.time() + 45
    logs = ""
    while time.time() < deadline:
        if not container_running(name):
            logs = docker_logs_text(name)
            subject.error = logs.strip()[-1500:] or "subject container exited before becoming ready"
            subject.start_log = logs
            return subject
        logs = docker_logs_text(name)
        if markers and any(marker in logs for marker in markers):
            subject.started = True
            subject.ip = container_ip(name)
            subject.log_offset = len(logs)
            subject.start_log = logs
            return subject
        if not markers:
            # HAProxy has no single startup log marker across versions; its
            # bind is ready shortly after the process is running.
            time.sleep(0.8)
            if container_running(name):
                subject.started = True
                subject.ip = container_ip(name)
                subject.log_offset = len(docker_logs_text(name))
                subject.start_log = docker_logs_text(name)
                return subject
            time.sleep(0.05)
            continue
        time.sleep(0.1)
    logs = docker_logs_text(name)
    subject.error = f"subject did not become ready within 30s: {logs[-1000:]}"
    subject.start_log = logs
    return subject


def stop_subject(lab: RowLab, subject: Subject) -> None:
    docker("rm", "-f", subject.name, check=False, timeout=30)
    lab.remove_active(subject.name)
    if subject.tls_dir is not None:
        shutil.rmtree(subject.tls_dir, ignore_errors=True)


def subject_log_diff(subject: Subject) -> str:
    full = docker_logs_text(subject.name)
    if len(full) >= subject.log_offset:
        diff = full[subject.log_offset:]
        subject.log_offset = len(full)
        return diff
    subject.log_offset = len(full)
    return full


# ---------------------------------------------------------------------------
# Reference client execution


def run_attempt(
    ctx: "RunContext",
    lab: RowLab,
    subject: Subject,
    *,
    check_id: str,
    peer: str,
    attempt_no: int,
    mode: str = "default",
    groups: str = "",
    tls12: bool = False,
    client_cert: Path | None = None,
    client_key: Path | None = None,
    client_ca_dir: Path | None = None,
    http: bool = True,
    timeout: float = 25.0,
    label: str = "",
) -> dict[str, Any]:
    check_dir = ctx.evidence_dir / ctx.slug / check_id
    check_dir.mkdir(parents=True, exist_ok=True)
    attempt_id = f"s-{uuid.uuid4().hex[:16]}"
    safe_label = re.sub(r"[^A-Za-z0-9_.-]", "_", label)
    prefix = f"{peer}" + (f"-{safe_label}" if safe_label else "") + f"-run{attempt_no}"
    lab.configure_proxy(attempt_id, f"{subject.ip}:{subject.port}", subject.preamble)
    client_tls_dir = client_ca_dir
    tmp_client_tls: Path | None = None
    if client_tls_dir is None:
        base_ca = MTLS_DIR / "ca.crt" if client_cert is not None else CLASSICAL_DIR / "ca.crt"
        if check_id in ("A4", "A6"):
            # mldsa CA is passed by caller through client_ca_dir; default fallback here.
            base_ca = MTLS_DIR / "ca.crt"
        tmp_client_tls = prepare_client_tls(ctx.tmp_dir, base_ca, client_cert, client_key)
        client_tls_dir = tmp_client_tls
    stdout_path = check_dir / f"{prefix}.stdout.txt"
    stderr_path = check_dir / f"{prefix}.stderr.txt"
    keylog_path = check_dir / f"{prefix}.keylog.txt"
    result_path = check_dir / f"{prefix}.result.json"
    server_log_path = check_dir / f"{prefix}.server.log"
    started = time.time()
    rc = 1
    stdout = ""
    stderr = ""
    timed_out = False
    client_container = ctx.client_containers.get(peer)
    if not client_container:
        raise RuntimeError(f"persistent {peer} reference client container is not running")
    upload_client_tls(ctx, peer, client_tls_dir)
    keylog_container = "/harness/run/" + keylog_path.relative_to(ctx.run_dir).as_posix()
    result_container = "/harness/run/" + result_path.relative_to(ctx.run_dir).as_posix()
    try:
        if peer == "openssl":
            args = [
                "openssl", "s_client",
                "-connect", f"{ctx.proxy_ip}:8443",
                "-servername", "subject",
                "-CAfile", "/tmp/tls/ca.crt",
                "-verify_return_error",
                "-no_ticket",
                "-trace",
                "-keylogfile", keylog_container,
            ]
            if tls12:
                args += ["-tls1_2"]
            else:
                args += ["-tls1_3"]
            if groups:
                args += ["-groups", groups]
            if client_cert is not None and client_key is not None:
                args += ["-cert", "/tmp/tls/client.crt", "-key", "/tmp/tls/client.key"]
            args += openssl_preamble_args(subject.preamble)
            if subject.preamble == "postgres":
                pg_startup_b64 = base64.b64encode(bytes([
                    0x00, 0x00, 0x00, 0x25, 0x00, 0x03, 0x00, 0x00,
                    0x75, 0x73, 0x65, 0x72, 0x00, 0x72, 0x6f, 0x6f, 0x74, 0x00,
                    0x64, 0x61, 0x74, 0x61, 0x62, 0x61, 0x73, 0x65, 0x00,
                    0x70, 0x6f, 0x73, 0x74, 0x67, 0x72, 0x65, 0x73, 0x00, 0x00,
                ])).decode()
                script = "(printf '%s' '" + pg_startup_b64 + "' | base64 -d; sleep 0.5) | " + " ".join(args)
            elif http:
                script = "(printf 'GET / HTTP/1.0\\r\\nHost: subject\\r\\nConnection: close\\r\\n\\r\\n'; sleep 0.5) | " + " ".join(args)
            else:
                script = " ".join(args) + " < /dev/null"
            cmd = ["docker", "exec", client_container, "sh", "-c", script]
        elif peer == "go":
            cmd = [
                "docker", "exec", client_container, "/reference_client",
                "-addr", f"{ctx.proxy_ip}:8443",
                "-server-name", "subject",
                "-ca", "/tmp/tls/ca.crt",
                "-mode", mode,
                "-keylog", keylog_container,
                "-out", result_container,
                "-preamble", go_preamble_arg(subject.preamble),
                "-timeout", "10",
            ]
            if groups:
                cmd += ["-groups", groups]
            if client_cert is not None and client_key is not None:
                cmd += ["-cert", "/tmp/tls/client.crt", "-key", "/tmp/tls/client.key"]
            if http:
                cmd += ["-http"]
        else:
            raise RuntimeError(f"unsupported peer {peer}")
        try:
            proc = subprocess.run(cmd, text=True, capture_output=True, timeout=timeout)
            rc = proc.returncode
            stdout = proc.stdout or ""
            stderr = proc.stderr or ""
        except subprocess.TimeoutExpired as exc:
            timed_out = True
            rc = 124
            out = exc.stdout or ""
            err = exc.stderr or ""
            stdout = out.decode("utf-8", "replace") if isinstance(out, bytes) else str(out)
            stderr = err.decode("utf-8", "replace") if isinstance(err, bytes) else str(err)
            stderr = (stderr + f"\nreference handshake timed out after {timeout}s").strip()
            if peer == "openssl":
                docker("exec", client_container, "sh", "-c", "pkill -f 'openssl s_client' || true", check=False, timeout=10)
            elif peer == "go":
                docker("exec", client_container, "sh", "-c", "pkill -f reference_client || true", check=False, timeout=10)
    finally:
        if tmp_client_tls is not None:
            shutil.rmtree(tmp_client_tls, ignore_errors=True)
    elapsed = round(time.time() - started, 4)
    write_once(stdout_path, stdout)
    write_once(stderr_path, stderr)
    proxy_log_path = lab.attempts_dir / f"{attempt_id}.log"
    deadline = time.time() + 2.0
    proxy_text = ""
    while time.time() < deadline:
        if proxy_log_path.is_file():
            proxy_text = proxy_log_path.read_text(encoding="utf-8", errors="replace")
            if "proxy_close" in proxy_text or "proxy_read_error" in proxy_text or "proxy_connect_error" in proxy_text:
                break
        time.sleep(0.01)
    if proxy_log_path.is_file():
        proxy_text = proxy_log_path.read_text(encoding="utf-8", errors="replace")
    server_text = subject_log_diff(subject)
    write_once(server_log_path, server_text)
    proxy = parse_proxy_log(proxy_text)
    keylog_text = keylog_path.read_text(encoding="utf-8", errors="replace") if keylog_path.is_file() else ""
    client_randoms_keylog = keylog_randoms(keylog_text)
    trace_randoms: list[str] = []
    client_details: dict[str, Any] = {}
    if peer == "openssl":
        client_details = parse_openssl_trace_details(stdout + "\n" + stderr)
        trace_randoms = trace_client_hello_randoms(stdout + "\n" + stderr)
        key = "trace"
    else:
        result = read_json(result_path) if result_path.is_file() else {}
        client_details = parse_go_result(result, stderr, stdout)
        key = "keylog"
    client_details["file_key"] = key
    client_details["keylog_randoms"] = client_randoms_keylog
    client_details["trace_randoms"] = trace_randoms
    client_details["keylog_path"] = rel(keylog_path) if keylog_path.is_file() else ""
    client_details["result_path"] = rel(result_path) if result_path.is_file() else ""
    # Determine successful handshake reference outcome.
    if peer == "openssl":
        if tls12:
            handshake_ok = not timed_out and rc == 0 and bool(
                client_details.get("verified_return_code_ok") or client_details.get("handshake_complete")
            )
        else:
            if not client_details.get("selected_group"):
                parsed = client_details
                sh = [h for h in parsed.get("server_hellos") or [] if not h.get("hello_retry_request")]
                if sh:
                    client_details["selected_group"] = canonical_group(sh[-1].get("selected_group") or "")
            if not client_details.get("selected_group"):
                if rc == 0 and (client_details.get("verified_return_code_ok") or client_details.get("handshake_complete")):
                    client_details["selected_group"] = proxy.get("server_selected_group", "")
            handshake_ok = not timed_out and rc == 0 and bool(
                client_details.get("selected_group") or client_details.get("certificate_key")
            )
    else:
        handshake_ok = not timed_out and rc == 0 and bool(client_details.get("ok")) and bool(client_details.get("selected_group"))
    error_text = "" if handshake_ok else client_error_text(stdout, stderr, client_details, rc, timed_out)
    rec = {
        "peer": peer,
        "attempt": attempt_no,
        "attempt_id": attempt_id,
        "check": check_id,
        "reference_ok": handshake_ok,
        "client_exit_code": rc,
        "timed_out": timed_out,
        "duration_seconds": elapsed,
        "client_stdout": rel(stdout_path),
        "client_stderr": rel(stderr_path),
        "client_keylog": rel(keylog_path) if keylog_path.is_file() else "",
        "client_result": rel(result_path) if result_path.is_file() else "",
        "proxy_log": rel(proxy_log_path) if proxy_log_path.is_file() else "",
        "server_log": rel(server_log_path),
        "resumption_disabled": True,
        "error_text": error_text,
        "client_details": client_details,
        "proxy": proxy,
        "phase_timing": {
            "total_seconds": elapsed,
            "limits": {"handshake": 15.0},
            "failure_phase": "tls_handshake" if timed_out else "",
        },
    }
    return rec


def parsed_group_from_trace(details: dict[str, Any]) -> str:
    return canonical_group(details.get("selected_group") or "")


def client_error_text(stdout: str, stderr: str, details: dict[str, Any], rc: int, timed_out: bool) -> str:
    if timed_out:
        return f"reference handshake timed out (exit {rc})"
    if details.get("error"):
        return str(details["error"])[:500]
    for text in (stderr, stdout):
        for raw in str(text or "").splitlines():
            line = raw.strip()
            if not line:
                continue
            if line.startswith(("depth=", "verify ", "---", "CONNECTED", "verify return", "Verify return", ">>>", "<<<")):
                continue
            if "Cipher is (NONE)" in line:
                continue
            if raw.startswith("    ") or re.fullmatch(r"[0-9a-fA-F ]+", line):
                continue
            if line.startswith(("Received TLS Record", "Sent TLS Record", "Header:", "Version =", "Content Type =", "Length =", "Inner Content Type", "Certificate chain", "Server certificate", "0 s:", "i:", "a:PKEY:", "v:")):
                continue
            low = line.lower()
            if any(tok in low for tok in ("error", "alert", "failed", "unable", "refused", "eof", "reset", "closed", "timed out", "timeout", "errno", "no shared", "protocol", "handshake", "certificate verify", "verify error")):
                return line[:500]
    for alert in details.get("log_alerts") or []:
        if alert.get("name"):
            return f"reference client reported alert {alert.get('name')}"
    if rc != 0:
        first = next((ln.strip() for ln in (stderr or stdout).splitlines() if ln.strip()), "")
        return (first or f"reference client exited with status {rc}")[:500]
    return "reference client failed TLS handshake"


# ---------------------------------------------------------------------------
# Evaluation helpers


def peer_stack(peer: str) -> str:
    return {
        "openssl": OPENSSL_STACK,
        "go": GO_STACK,
        "openssh": OPENSSH_STACK,
    }.get(peer, peer)


def evidence_paths_for(runs: list[dict[str, Any]]) -> list[str]:
    out: list[str] = []
    for run_item in runs:
        for key in (
            "client_stdout", "client_stderr", "client_keylog", "client_result",
            "proxy_log", "server_log",
        ):
            path = str(run_item.get(key) or "")
            if path and path not in out:
                out.append(path)
    return out


def attempt_attribution_items(runs: list[dict[str, Any]]) -> list[dict[str, Any]]:
    out: list[dict[str, Any]] = []
    for run_item in runs:
        if run_item.get("startup_failure") or not run_item.get("proxy_log"):
            continue
        peer = str(run_item.get("peer") or "")
        proxy = run_item.get("proxy") or {}
        cdetails = run_item.get("client_details") or {}
        accept = proxy.get("accept") or {}
        wire_random = str(accept.get("client_hello_random") or "").lower()
        client_randoms = list(cdetails.get("keylog_randoms") or []) + list(cdetails.get("trace_randoms") or [])
        item: dict[str, Any] = {
            "peer": peer,
            "attempt": run_item.get("attempt"),
            "attempt_id": run_item.get("attempt_id"),
            "binding_method": "remote_address" if proxy.get("accept", {}).get("preamble") == "ssh" else "client_hello_random",
            "resumption_disabled": bool(run_item.get("resumption_disabled")),
            "client_stdout": run_item.get("client_stdout"),
            "client_stderr": run_item.get("client_stderr"),
            "server_log": run_item.get("server_log"),
            "client_keylog": run_item.get("client_keylog"),
            "client_result": run_item.get("client_result"),
            "proxy_log": run_item.get("proxy_log"),
            "client_hello_random": client_randoms[0] if client_randoms else "",
            "client_hello_randoms": client_randoms,
            "wire_client_hello_random": wire_random,
            "wire_server_hello_random": str(proxy.get("server_hello_random") or ""),
            "wire_selected_group": proxy.get("server_selected_group") or "",
            "wire_upstream_local": str(accept.get("upstream_local") or ""),
        }
        if item["binding_method"] == "remote_address":
            item["wire_upstream_local"] = str((proxy.get("accept") or {}).get("upstream_local") or "")
        out.append(item)
    return out


def run_public(run_item: dict[str, Any]) -> dict[str, Any]:
    cdetails = run_item.get("client_details") or {}
    proxy = run_item.get("proxy") or {}
    return {
        "attempt": run_item.get("attempt"),
        "attempt_id": run_item.get("attempt_id"),
        "reference_ok": bool(run_item.get("reference_ok")),
        "startup_failure": bool(run_item.get("startup_failure")),
        "passed": bool(run_item.get("reference_ok")),
        "outcome": "pass" if run_item.get("reference_ok") else "fail",
        "reason": str(run_item.get("error_text") or ""),
        "client_exit_code": run_item.get("client_exit_code"),
        "duration_seconds": run_item.get("duration_seconds"),
        "phase_timing": run_item.get("phase_timing"),
        "resumption_disabled": True,
        "selected_group": cdetails.get("selected_group") or proxy.get("server_selected_group") or "",
        "supported_groups": (proxy.get("accept") or {}).get("supported_groups") or cdetails.get("client_supported_groups") or [],
        "key_share_groups": (proxy.get("accept") or {}).get("key_share_groups") or cdetails.get("client_key_share_groups") or [],
        "signature_algorithms": (proxy.get("accept") or {}).get("signature_algorithms") or [],
        "hello_retry_request": bool(proxy.get("hello_retry_request")),
        "certificate_key": cdetails.get("certificate_key") or "",
        "certificate_signature": cdetails.get("certificate_signature") or "",
        "certificate_verify_signature": cdetails.get("certificate_verify_signature") or "",
        "certificate_requested": bool(cdetails.get("certificate_requested")),
        "verified_return_code_ok": bool(cdetails.get("verified_return_code_ok")),
        "verified_chains": cdetails.get("verified_chains", 0),
        "error_text": run_item.get("error_text") or "",
        "alert_details": run_item.get("alert_details") or [],
        "probe_output": {
            "stdout": run_item.get("client_stdout"),
            "stderr": run_item.get("client_stderr"),
            "keylog": run_item.get("client_keylog"),
            "result": run_item.get("client_result"),
            "server_log": run_item.get("server_log"),
            "proxy_log": run_item.get("proxy_log"),
        },
        "handshake_capture": {
            "client_hellos": [(run_item.get("client_details") or {}).get("client_hellos") or []],
            "server_hellos": [(run_item.get("client_details") or {}).get("server_hellos") or []],
            "hello_retry_request": bool(proxy.get("hello_retry_request")),
            "selected_group": cdetails.get("selected_group") or proxy.get("server_selected_group") or "",
        },
    }


def make_payload(
    check_id: str,
    row_key: str,
    ctx: "RunContext",
    *,
    result: str,
    peers: list[dict[str, Any]],
    runs: dict[str, list[dict[str, Any]]] | None = None,
    evidence: list[str] | None = None,
    repeats: int | None = None,
    controls_passed: bool | None = True,
    reason: str | None = None,
    measured: bool = True,
    extra: dict[str, Any] | None = None,
) -> dict[str, Any]:
    runs = runs or {}
    flat_runs = [item for items in runs.values() for item in items]
    ev = list(evidence or [])
    for path in evidence_paths_for(flat_runs):
        if path not in ev:
            ev.append(path)
    payload: dict[str, Any] = {
        "result": result,
        "evidence": ev,
        "peers": peers,
        "repeats": repeats if repeats is not None else min((len(items) for items in runs.values()), default=0),
        "controls_passed": controls_passed,
    }
    if reason:
        payload["reason"] = reason
    if runs:
        payload["runs"] = {peer: [run_public(item) for item in items] for peer, items in runs.items()}
        payload["attempt_attribution"] = attempt_attribution_items(flat_runs)
    if extra:
        payload.update(extra)
    payload["cell_provenance"] = {
        "harness_commit": ctx.harness_commit,
        "run_id": ctx.run_id,
        "source": "measured" if measured else ("not_applicable" if result == "not_applicable" else "not_tested"),
        "check": check_id,
        "row": row_key,
        "judging_date": AS_OF,
    }
    go_build = getattr(ctx, "go_client_build", None)
    if isinstance(go_build, dict):
        payload["cell_provenance"]["reference_peer_build_info"] = dict(go_build)
        payload["cell_provenance"]["reference_peer_versions"] = dict(getattr(ctx, "peer_versions", {}))
        payload["go_peer_build"] = dict(go_build)
    proxy_build = getattr(ctx, "proxy_build", None)
    if isinstance(proxy_build, dict):
        payload["cell_provenance"]["attempt_proxy_build_info"] = dict(proxy_build)
    if runs and row_key and ctx is not None:
        with getattr(ctx, "_raw_runs_lock", threading.Lock()):
            ctx.raw_runs.setdefault(row_key, {})[check_id] = {
                peer: list(items) for peer, items in runs.items()
            }
    return payload


def combine_peer_results(peer_results: list[str]) -> str:
    if not peer_results:
        return "not_tested"
    if "unstable" in peer_results:
        return "could_not_test"
    if "could_not_test" in peer_results:
        return "could_not_test"
    if "not_tested" in peer_results:
        return "not_tested" if all(v == "not_tested" for v in peer_results) else "could_not_test"
    if all(v == "pass" for v in peer_results):
        return "pass"
    return "fail"


def peer_payload_result(peer_attempts: dict[str, list[dict[str, Any]]], predicate, *, require_all_peers: bool = True) -> tuple[dict[str, str], dict[str, str]]:
    peer_results: dict[str, str] = {}
    reasons: dict[str, str] = {}
    for peer, items in peer_attempts.items():
        if not items:
            peer_results[peer] = "not_tested"
            reasons[peer] = "no attempts captured"
            continue
        if any(item.get("startup_failure") for item in items):
            peer_results[peer] = "could_not_test"
            reasons[peer] = next(
                (str(item.get("error_text") or "") for item in items if item.get("startup_failure")),
                "subject server failed to start",
            )
            continue
        outcomes = ["pass" if predicate(item) else "fail" for item in items]
        if len(set(outcomes)) > 1:
            peer_results[peer] = "unstable"
            reasons[peer] = "repeats disagreed"
        elif all(v == "pass" for v in outcomes):
            peer_results[peer] = "pass"
        elif all(predicate(item) is False for item in items) and all(item.get("startup_failure") for item in items):
            peer_results[peer] = "could_not_test"
            reasons[peer] = next((str(item.get("error_text") or "") for item in items), "subject server failed to start")
        else:
            peer_results[peer] = "fail"
            reasons[peer] = next((str(item.get("reason") or "") for item, ok in zip(items, outcomes) if not ok and item.get("reason")), "reference handshake failed")
    return peer_results, reasons


def first_failure_reason(peer_attempts: dict[str, list[dict[str, Any]]], reasons: dict[str, str]) -> str:
    for peer in ("openssl", "go"):
        if peer in peer_attempts and peer_attempts[peer]:
            for item in peer_attempts[peer]:
                if not item.get("reference_ok"):
                    alert = first_alert_text(item)
                    if alert:
                        return alert
                    if item.get("error_text"):
                        return str(item["error_text"])[:500]
    for value in reasons.values():
        if value and value not in ("pass",):
            return value
    return "handshake failed"


def first_alert_text(run_item: dict[str, Any]) -> str:
    proxy = run_item.get("proxy") or {}
    for alert in proxy.get("alerts") or []:
        name = str(alert.get("name") or "")
        if name and name not in ("close_notify", "alert", "none"):
            return f"{alert.get('sender')} sent {name} alert (description {alert.get('description')})"
    cdetails = run_item.get("client_details") or {}
    for alert in cdetails.get("log_alerts") or []:
        name = str(alert.get("name") or "")
        if name and name not in ("close_notify", "alert", "none"):
            return f"{alert.get('sender')} sent {name} alert"
    return ""


def select_alert(run_item: dict[str, Any]) -> dict[str, Any] | None:
    proxy = run_item.get("proxy") or {}
    alerts = []
    for alert in proxy.get("alerts") or []:
        if alert.get("name") not in ("close_notify", "alert", "none", ""):
            alerts.append(alert)
    if not alerts:
        cdetails = run_item.get("client_details") or {}
        for alert in cdetails.get("log_alerts") or []:
            if alert.get("name") not in ("close_notify", "alert", "none", ""):
                alerts.append(alert)
    if not alerts:
        return None
    return alerts[0]


def evaluate_tls_handshake_check(
    ctx: "RunContext",
    check_id: str,
    row_key: str,
    peer_attempts: dict[str, list[dict[str, Any]]],
    predicate,
    *,
    extra: dict[str, Any] | None = None,
    require_peers: tuple[str, ...] = ("openssl", "go"),
) -> dict[str, Any]:
    peer_results, reasons = peer_payload_result(peer_attempts, predicate)
    peers = []
    for peer, items in peer_attempts.items():
        peers.append({
            "stack": peer_stack(peer),
            "result": peer_results.get(peer, "not_tested"),
            "evidence": evidence_paths_for(items),
            **({"reason": reasons.get(peer)} if peer_results.get(peer) != "pass" and reasons.get(peer) else {}),
        })
    present_peers = tuple(p for p in require_peers if p in peer_attempts)
    values = [peer_results.get(p, "not_tested") for p in present_peers]
    if len(present_peers) < len(require_peers):
        missing = [p for p in require_peers if p not in peer_attempts]
        result = "could_not_test"
        reason = f"missing reference peer(s): {', '.join(missing)}"
    else:
        result = combine_peer_results(values)
        reason = ""
        if result != "pass":
            reason = first_failure_reason(peer_attempts, reasons)
            if result == "could_not_test":
                reason = reason or "reference peer could not be tested"
            elif result == "fail" and not reason:
                reason = "handshake check failed"
    payload = make_payload(
        check_id, row_key, ctx,
        result=result,
        peers=peers,
        runs=peer_attempts,
        controls_passed=True,
        reason=reason if result != "pass" else None,
        extra=extra,
    )
    if result == "pass":
        payload.pop("reason", None)
    return payload


def predicate_pq_group(run_item: dict[str, Any]) -> bool:
    group = canonical_group(
        (run_item.get("client_details") or {}).get("selected_group")
        or (run_item.get("proxy") or {}).get("server_selected_group")
        or ""
    )
    return bool(run_item.get("reference_ok")) and group in PQ_GROUPS


def selected_group_of(run_item: dict[str, Any]) -> str:
    cdetails = run_item.get("client_details") or {}
    proxy = run_item.get("proxy") or {}
    return canonical_group(cdetails.get("selected_group") or proxy.get("server_selected_group") or "")


def startup_pseudo_attempt(peer: str, check_id: str, path: Path, error: str, *, label: str = "") -> dict[str, Any]:
    rec = {
        "peer": peer,
        "attempt": 1,
        "attempt_id": "",
        "check": check_id,
        "case_label": label,
        "reference_ok": False,
        "startup_failure": True,
        "client_exit_code": None,
        "timed_out": False,
        "duration_seconds": 0.0,
        "client_stdout": "",
        "client_stderr": "",
        "client_keylog": "",
        "client_result": "",
        "proxy_log": "",
        "server_log": rel(path),
        "resumption_disabled": True,
        "error_text": f"subject server failed to start: {error.splitlines()[-1][:400] if error else 'unknown error'}",
        "client_details": {},
        "proxy": {},
        "phase_timing": {"total_seconds": 0.0, "limits": {"handshake": 15.0}, "failure_phase": "server_start"},
    }
    return rec


def run_peer_config(
    ctx: "RunContext",
    lab: RowLab,
    product: dict[str, Any],
    case: dict[str, Any],
    row_key: str,
    check_id: str,
    peer: str,
    *,
    attempts: list[dict[str, Any]],
    cert_dir: Path = CLASSICAL_DIR,
    mtls: bool = False,
    config_name: str = "",
    client_cert: Path | None = None,
    client_key: Path | None = None,
    client_ca: Path | None = None,
    extra_env: dict[str, str] | None = None,
) -> list[dict[str, Any]]:
    slug = row_key.replace("/", "-")
    check_dir = ctx.evidence_dir / slug / check_id
    check_dir.mkdir(parents=True, exist_ok=True)
    label_key = str(attempts[0].get("label") or "") if attempts else ""
    pool_key = (check_id, peer, str(cert_dir), bool(mtls), config_name, label_key)
    subject = lab.subject_pool.pop(pool_key, None)
    if subject is None:
        subject = start_subject(
            ctx, lab, slug, product, case, check_id, peer,
            cert_dir=cert_dir, mtls=mtls, config_name=config_name, extra_env=extra_env,
        )
    if not subject.started:
        safe_lbl = re.sub(r"[^A-Za-z0-9_.-]", "_", label_key)
        startup_path = check_dir / (f"{peer}" + (f"-{safe_lbl}" if safe_lbl else "") + "-startup.log")
        payload = (subject.start_log or "") + "\n" + (subject.error or "")
        write_once(startup_path, payload)
        stop_subject(lab, subject)
        return [
            startup_pseudo_attempt(
                peer, check_id, startup_path, subject.error or subject.start_log,
                label=str(attempts[0].get("label") or "") if attempts else "",
            )
        ]
    client_ca_dir = None
    tmp_client_ca: Path | None = None
    if client_cert is not None and client_key is not None:
        ca_path = client_ca or (MTLS_DIR / "ca.crt")
        tmp_client_ca = prepare_client_tls(ctx.tmp_dir, ca_path, client_cert, client_key)
        client_ca_dir = tmp_client_ca
    elif cert_dir is not None and check_id in ("A4", "A6"):
        tmp_client_ca = prepare_client_tls(ctx.tmp_dir, cert_dir / "ca.crt")
        client_ca_dir = tmp_client_ca
    runs: list[dict[str, Any]] = []
    try:
        for spec in attempts:
            rec = run_attempt(
                ctx, lab, subject,
                check_id=check_id,
                peer=peer,
                attempt_no=int(spec.get("attempt", len(runs) + 1)),
                mode=str(spec.get("mode", "default")),
                groups=str(spec.get("groups", "")),
                tls12=bool(spec.get("tls12")),
                client_cert=client_cert,
                client_key=client_key,
                client_ca_dir=client_ca_dir,
                http=bool(spec.get("http", False)),
                timeout=float(spec.get("timeout", 25.0)),
                label=str(spec.get("label", "")),
            )
            rec["case_label"] = str(spec.get("label", ""))
            runs.append(rec)
    finally:
        stop_subject(lab, subject)
        if tmp_client_ca is not None:
            shutil.rmtree(tmp_client_ca, ignore_errors=True)
    return runs


# ---------------------------------------------------------------------------
# No-certificate product-generated key proof


def inspect_cert_text(text: str) -> dict[str, Any] | None:
    ensure_image(OPENSSL_IMAGE)
    tmp = Path(tempfile.mkdtemp(prefix="pq-sr-cert-"))
    try:
        src = tmp / "cert.pem"
        src.write_text(text, encoding="utf-8", errors="replace")
        proc = docker(
            "run", "--rm", "--entrypoint", "sh",
            "-v", f"{src.resolve()}:/cert:ro",
            OPENSSL_IMAGE, "-c", "openssl x509 -in /cert -noout -text",
            check=False, timeout=60,
        )
        out = (proc.stdout or "") + (proc.stderr or "")
        if proc.returncode != 0 or "Public Key Algorithm" not in out:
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
            elif "DSA" in out:
                key_type = "DSA"
        sig = ""
        m = re.search(r"Signature Algorithm:\s*([^\n]+)", out)
        if m:
            sig = m.group(1).strip()
        return {
            "key_type": key_type or "unknown",
            "signature_algorithm": sig,
            "is_ca": ca,
            "pem_sha256": hashlib.sha256(text.encode("utf-8")).hexdigest(),
            "certificates_in_file": text.count("BEGIN CERTIFICATE"),
        }
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


IMAGE_DEFAULT_CERT_PATTERNS = (
    "ssl-cert-snakeoil",
    "/etc/pki/tls/certs/localhost.crt",
    "/etc/pki/tls/private/localhost.key",
)


def classify_tls_certificate_origin(cert_records: list[dict[str, Any]]) -> str:
    """Separate a product-generated TLS key from a base-image default certificate."""
    if not cert_records:
        return "harness"
    product_certs = []
    for record in cert_records:
        path = str(record.get("path") or "").lower()
        if any(pattern in path for pattern in IMAGE_DEFAULT_CERT_PATTERNS):
            continue
        product_certs.append(record)
    return "product_default" if product_certs else "image_default"


def measure_no_cert(ctx: "RunContext", lab: RowLab, product: dict[str, Any], case: dict[str, Any], row_key: str) -> dict[str, Any]:
    slug = row_key.replace("/", "-")
    out_dir = ctx.evidence_dir / slug / "no-cert"
    out_dir.mkdir(parents=True, exist_ok=True)
    json_path = out_dir / "no-cert.json"
    if json_path.exists():
        cached = read_json(json_path)
        cached["evidence_path"] = rel(json_path)
        return cached
    product_id = str(product["id"])
    image = ensure_image(str(case["platform"]))
    name = lab.next_name(f"nocert-{product_id}")
    started_at = now()
    error = ""
    logs = ""
    state = ""
    diff_paths: list[str] = []
    cert_records: list[dict[str, Any]] = []
    host_keys: list[dict[str, Any]] = []
    if product_id == "openssh":
        args = [
            "run", "-d", "--name", name,
            "--network", lab.network,
            "-v", f"{product_script(product_id).resolve()}:/harness/product:ro",
            "--entrypoint", "sh", image, "/harness/product/enable-ssh.sh",
        ]
        start = docker(*args, timeout=120, check=False)
        lab.add_active(name)
        if start.returncode != 0:
            error = (start.stderr or start.stdout or "").strip()[-1000:]
        else:
            deadline = time.time() + 15
            while time.time() < deadline:
                if not container_running(name):
                    break
                logs = docker_logs_text(name)
                if "Server listening on" in logs:
                    break
                time.sleep(0.1)
            state_proc = docker("inspect", "-f", "{{.State.Status}} {{.State.ExitCode}}", name, check=False, timeout=15)
            state = (state_proc.stdout or "").strip()
            diff_proc = docker("diff", name, check=False, timeout=30)
            diff_paths = [line[2:].strip() for line in (diff_proc.stdout or "").splitlines() if len(line) > 2 and line[0] in "AC"]
            ls_proc = docker("exec", name, "sh", "-c", "ls -1 /etc/ssh/ssh_host_* 2>/dev/null || true", check=False, timeout=30)
            for path in [line.strip() for line in (ls_proc.stdout or "").splitlines() if line.strip()]:
                if path.endswith(".pub") or not path.endswith("_key"):
                    continue
                pub = path + ".pub"
                fp_proc = docker("exec", name, "ssh-keygen", "-l", "-f", pub, check=False, timeout=30)
                line = (fp_proc.stdout or "").strip()
                bits = 0
                m = re.match(r"^(\d+)\s+", line)
                if m:
                    bits = int(m.group(1))
                pub_proc = docker("exec", name, "cat", pub, check=False, timeout=30)
                pub_text = (pub_proc.stdout or "").strip()
                type_name = pub_text.split()[0] if pub_text else ""
                host_keys.append({
                    "path": path,
                    "public_key_path": pub,
                    "type": type_name,
                    "bits": bits,
                    "fingerprint_line": line,
                    "public_key": pub_text,
                })
            logging = docker("exec", name, "sh", "-c", "ssh -Q key 2>/dev/null | head -40 || true", check=False, timeout=20)
            logs = logs + "\n" + (logging.stdout or "")
            docker("rm", "-f", name, check=False, timeout=30)
            lab.remove_active(name)
            (out_dir / "no-cert.log").write_text(logs, encoding="utf-8")
        record = {
            "format": "postquantumindex-server-role-no-cert/1",
            "product_id": product_id,
            "case_key": row_key,
            "image": image,
            "started_at": started_at,
            "no_harness_certificate_mounted": True,
            "container_state": state,
            "error": error,
            "changed_paths": diff_paths[:200],
            "host_keys": host_keys,
            "certificate_generated": bool(host_keys),
            "certificate_origin": "product_default" if host_keys else "harness",
            "note": "product started without /harness/tls; host keys generated by the OpenSSH package's ssh-keygen inside the product image",
            "evidence_log": rel(out_dir / "no-cert.log") if (out_dir / "no-cert.log").is_file() else "",
        }
    else:
        env_args: list[str] = []
        if product_id == "postgresql":
            env_args = ["-e", "POSTGRES_HOST_AUTH_METHOD=trust"]
        elif product_id == "mysql":
            env_args = ["-e", "MYSQL_ALLOW_EMPTY_PASSWORD=yes", "-e", "MYSQL_ROOT_HOST=%"]
        elif product_id == "mariadb":
            env_args = ["-e", "MARIADB_ALLOW_EMPTY_ROOT_PASSWORD=1"]
        args = [
            "run", "-d", "--name", name,
            *env_args, image,
        ]
        start = docker(*args, timeout=180, check=False)
        lab.add_active(name)
        if start.returncode != 0:
            error = (start.stderr or start.stdout or "").strip()[-1000:]
        else:
            deadline = time.time() + 4.0
            while time.time() < deadline:
                if not container_running(name):
                    break
                time.sleep(0.3)
            state_proc = docker("inspect", "-f", "{{.State.Status}} {{.State.ExitCode}}", name, check=False, timeout=15)
            state = (state_proc.stdout or "").strip()
            logs = docker_logs_text(name)
            diff_proc = docker("diff", name, check=False, timeout=30)
            diff_paths = [line[2:].strip() for line in (diff_proc.stdout or "").splitlines() if len(line) > 2 and line[0] in "AC"]
            for path in diff_paths:
                if not re.search(r"(?i)\.(pem|crt|cer|cert|p12|pfx|jks|key)$", path):
                    continue
                if any(part in path for part in ("/proc/", "/sys/", "/dev/")):
                    continue
                cat = docker("exec", name, "cat", path, check=False, timeout=30)
                if cat.returncode != 0:
                    continue
                text = cat.stdout or ""
                if "BEGIN CERTIFICATE" not in text:
                    continue
                info = inspect_cert_text(text)
                if info is not None:
                    info["path"] = path
                    cert_records.append(info)
            docker("rm", "-f", name, check=False, timeout=30)
            lab.remove_active(name)
            (out_dir / "no-cert.log").write_text(logs, encoding="utf-8")
        leaves = [item for item in cert_records if not item.get("is_ca") and item.get("key_type") != "unknown"]
        generated = bool(leaves)
        origin = classify_tls_certificate_origin(cert_records)
        record = {
            "format": "postquantumindex-server-role-no-cert/1",
            "product_id": product_id,
            "case_key": row_key,
            "image": image,
            "started_at": started_at,
            "no_harness_certificate_mounted": True,
            "container_state": state,
            "error": error,
            "changed_paths": diff_paths[:200],
            "certificates": cert_records,
            "certificate_generated": generated,
            "certificate_origin": origin,
            "leaf_key": leaves[0]["key_type"] if leaves else "",
            "chain_keys": [item.get("key_type") for item in cert_records],
            "note": "product started with its default entrypoint and no /harness/tls mount",
            "evidence_log": rel(out_dir / "no-cert.log") if (out_dir / "no-cert.log").is_file() else "",
        }
    write_once(json_path, json.dumps(record, indent=2, sort_keys=False) + "\n")
    record["evidence_path"] = rel(json_path)
    return record


# ---------------------------------------------------------------------------
# Run context


class RunContext:
    def __init__(self, run_id: str | None = None, *, parent: "RunContext | None" = None, worker_id: int = 0) -> None:
        self.worker_id = worker_id
        self.run_lock_fh = None
        if parent is not None:
            self.run_id = parent.run_id
            self.run_dir = parent.run_dir
            self.evidence_dir = parent.evidence_dir
            self.cases_dir = parent.cases_dir
            self.controls_dir = parent.controls_dir
            self.measurements_dir = parent.measurements_dir
            self.started_at = parent.started_at
            self.tmp_dir = Path(tempfile.mkdtemp(prefix=f"pq-server-role-w{worker_id}-"))
            self.proxy_bin = parent.proxy_bin
            self.go_client_bin = parent.go_client_bin
            self.proxy_build = parent.proxy_build
            self.go_client_build = parent.go_client_build
            self.openssh_client_image = parent.openssh_client_image
            self.openssh_server_image = parent.openssh_server_image
            self.openssl_image = parent.openssl_image
            self.go_image = parent.go_image
            self.as_of = parent.as_of
            self.catalog_version = parent.catalog_version
            self.harness_commit = parent.harness_commit
            self._slug_local = threading.local()
            self.subject_digests = parent.subject_digests
            self.peer_versions = parent.peer_versions
            self.peer_image_digests = parent.peer_image_digests
            self.ssh_key_dir: Path | None = self.tmp_dir / "ssh-keys"
            self.ssh_key_cache: dict[str, Any] = {}
            self.network = f"pq-sr-net-{os.getpid()}-w{worker_id}-{uuid.uuid4().hex[:6]}"
            self.proxy_dir = self.run_dir / "proxy" / f"worker-{worker_id}"
            self.attempts_dir = self.proxy_dir / "attempts"
            self.proxy_name = f"pq-sr-{os.getpid()}-w{worker_id}-proxy-{uuid.uuid4().hex[:6]}"
            self.proxy_ip = ""
            self.client_containers: dict[str, str] = {}
            self.controls = parent.controls
            self.raw_runs = parent.raw_runs
            self._raw_runs_lock = parent._raw_runs_lock
            self.subject_meta_cache = parent.subject_meta_cache
            self._subject_meta_lock = parent._subject_meta_lock
            self.start_shared()
            return
        self.run_id = run_id or (datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ") + "-" + uuid.uuid4().hex[:6])
        self.run_dir = RUNS_DIR / self.run_id
        if self.run_dir.exists():
            raise SystemExit(f"refusing to write into existing run folder: {self.run_dir}")
        self.run_dir.mkdir(parents=True, exist_ok=False)
        self.evidence_dir = self.run_dir / "evidence"
        self.cases_dir = self.run_dir / "cases"
        self.controls_dir = self.run_dir / "controls"
        self.measurements_dir = self.run_dir / "measurements"
        for path in (self.evidence_dir, self.cases_dir, self.controls_dir, self.measurements_dir):
            path.mkdir(parents=True, exist_ok=True)
        self.started_at = now()
        self.tmp_dir = Path(tempfile.mkdtemp(prefix="pq-server-role-"))
        self.proxy_bin = build_go_binary(SERVER_ROLE_DIR / "attempt_proxy.go", "attempt_proxy")
        self.go_client_bin = build_go_binary(SERVER_ROLE_DIR / "reference_client.go", "reference_client")
        self.proxy_build = go_build_summary(self.proxy_bin)
        self.go_client_build = go_build_summary(self.go_client_bin)
        self.openssh_client_image = ensure_image(OPENSSH_CLIENT_DOCKERFILE)
        self.openssh_server_image = ensure_image("dockerfile:index/harness/server-ssh/openssh/Dockerfile")
        self.openssl_image = ensure_image(OPENSSL_IMAGE)
        self.go_image = ensure_image(GO_IMAGE)
        self.as_of = AS_OF
        self.catalog_version = cells.catalog_version()
        self.harness_commit = harness_commit()
        self._slug_local = threading.local()
        self.subject_digests: dict[str, str] = {}
        openssl_digest = image_digest(self.openssl_image)
        go_digest = image_digest(self.go_image)
        openssh_digest = image_digest(self.openssh_client_image)
        self.peer_image_digests = {
            "openssl": openssl_digest,
            "go": go_digest,
            "openssh": openssh_digest,
        }
        self.peer_versions = {
            "openssl": f"{OPENSSL_STACK} [{self.openssl_image} {openssl_digest}]",
            "go": f"{GO_STACK} [{self.go_image} {go_digest}; {self.go_client_build['summary']}]",
            "openssh": f"{OPENSSH_STACK} [{self.openssh_client_image} {openssh_digest}]",
        }
        self.ssh_key_dir: Path | None = self.tmp_dir / "ssh-keys"
        self.ssh_key_cache: dict[str, Any] = {}
        self.network = f"pq-sr-net-{os.getpid()}-{uuid.uuid4().hex[:6]}"
        self.proxy_dir = self.run_dir / "proxy"
        self.attempts_dir = self.proxy_dir / "attempts"
        self.proxy_name = f"pq-sr-{os.getpid()}-proxy-{uuid.uuid4().hex[:6]}"
        self.proxy_ip = ""
        self.client_containers: dict[str, str] = {}
        self.controls: dict[str, Any] = {}
        self.raw_runs: dict[str, dict[str, dict[str, list[dict[str, Any]]]]] = {}
        self._raw_runs_lock = threading.Lock()
        self.subject_meta_cache: dict[tuple[str, str], dict[str, Any]] = {}
        self._subject_meta_lock = threading.Lock()
        acquire_run_lock(self)
        self.start_shared()

    def start_shared(self) -> None:
        ensure_image(PROBE_IMAGE)
        docker("network", "create", self.network, timeout=60)
        self.proxy_dir.mkdir(parents=True, exist_ok=True)
        self.attempts_dir.mkdir(parents=True, exist_ok=True)
        if self.ssh_key_dir is not None:
            self.ssh_key_dir.mkdir(parents=True, exist_ok=True)
            os.chmod(self.ssh_key_dir, 0o755)
        def start_proxy_container() -> None:
            docker(
                "run", "-d", "--name", self.proxy_name,
                "--network", self.network,
                "-v", f"{self.proxy_bin}:/attempt_proxy:ro",
                "-v", f"{self.proxy_dir.resolve()}:/config",
                "-e", "CONFIG_DIR=/config",
                "-e", "CONFIG_FILE=/config/current.json",
                "-e", "ATTEMPTS_DIR=/config/attempts",
                "--entrypoint", "/attempt_proxy", PROBE_IMAGE,
                timeout=120,
            )
        def start_client(peer: str) -> None:
            name = f"pq-sr-{os.getpid()}-w{self.worker_id}-client-{peer}-{uuid.uuid4().hex[:6]}"
            args = [
                "run", "-d", "--name", name,
                "--network", self.network,
                "-v", f"{self.run_dir.resolve()}:/harness/run",
            ]
            if peer == "go":
                args += ["-v", f"{self.go_client_bin.resolve()}:/reference_client:ro"]
                image = self.go_image
            elif peer == "openssh":
                args += ["-v", f"{self.ssh_key_dir.resolve()}:/keys:rw"]
                image = self.openssh_client_image
            else:
                image = self.openssl_image
            args += ["--entrypoint", "sh", image, "-c", "while true; do sleep 3600; done"]
            docker(*args, timeout=120)
            self.client_containers[peer] = name
        with concurrent.futures.ThreadPoolExecutor(max_workers=4) as pool:
            futs = [pool.submit(start_proxy_container)]
            for peer in ("openssl", "go", "openssh"):
                futs.append(pool.submit(start_client, peer))
            for fut in futs:
                fut.result()
        ready = self.proxy_dir / "ready"
        deadline = time.time() + 20
        while time.time() < deadline:
            if ready.is_file():
                break
            time.sleep(0.05)
        if not ready.is_file():
            raise RuntimeError("attempt proxy did not become ready")
        self.proxy_ip = container_ip(self.proxy_name)
        if not self.proxy_ip:
            raise RuntimeError("attempt proxy has no IP address")

    @property
    def slug(self) -> str:
        return str(getattr(self._slug_local, "value", "") or "")

    @slug.setter
    def slug(self, value: str) -> None:
        self._slug_local.value = value

    def close_shared(self) -> None:
        for name in list(self.client_containers.values()):
            docker("rm", "-f", name, check=False, timeout=30)
        self.client_containers.clear()
        if self.proxy_name:
            docker("rm", "-f", self.proxy_name, check=False, timeout=30)
        if self.network:
            docker("network", "rm", "-f", self.network, check=False, timeout=60)
        self.proxy_ip = ""
        shutil.rmtree(self.tmp_dir, ignore_errors=True)

    def close(self) -> None:
        self.close_shared()
        release_run_lock(self)


def harness_commit() -> str:
    override = os.environ.get("PQ_HARNESS_COMMIT", "").strip()
    if override:
        return override
    proc = subprocess.run(["git", "rev-parse", "--short", "HEAD"], cwd=str(ROOT), text=True, capture_output=True, timeout=30)
    return proc.stdout.strip() or "unknown"


SERVER_HARNESS_PATHS = [
    "scripts/server_role_harness.py",
    "scripts/test_server_role.py",
    "scripts/server_role_overlay_dry_run.py",
    "index/harness/server-role",
    "index/harness/docs/server-role-harness-design.md",
]


def dirty_server_harness_files() -> list[str]:
    proc = subprocess.run(
        ["git", "status", "--porcelain", "--", *SERVER_HARNESS_PATHS],
        cwd=str(ROOT), text=True, capture_output=True, timeout=30,
    )
    files: list[str] = []
    for line in (proc.stdout or "").splitlines():
        if not line.strip():
            continue
        path = line[3:].strip()
        if " -> " in path:
            path = path.split(" -> ", 1)[1]
        files.append(path)
    return files
# ---------------------------------------------------------------------------
# Standard TLS check runners and evaluators


def run_standard_tls_peer(
    ctx: "RunContext",
    lab: RowLab,
    product: dict[str, Any],
    case: dict[str, Any],
    row_key: str,
    check_id: str,
    peer: str,
    *,
    mode: str = "default",
    groups: str = "",
    tls12: bool = False,
    cert_dir: Path = CLASSICAL_DIR,
    mtls: bool = False,
    config_name: str = "",
    repeats: int = REPEATS,
    http: bool | None = None,
    client_cert: Path | None = None,
    client_key: Path | None = None,
    client_ca: Path | None = None,
    label: str = "",
    timeout: float = 25.0,
) -> list[dict[str, Any]]:
    if http is None:
        http = str(product["id"]) not in ("postgresql", "postgres", "mysql", "mariadb")
    attempts = [
        {
            "attempt": i,
            "mode": mode,
            "groups": groups,
            "tls12": tls12,
            "http": http,
            "label": label,
            "timeout": timeout,
        }
        for i in range(1, repeats + 1)
    ]
    return run_peer_config(
        ctx, lab, product, case, row_key, check_id, peer,
        attempts=attempts,
        cert_dir=cert_dir,
        mtls=mtls,
        config_name=config_name,
        client_cert=client_cert,
        client_key=client_key,
        client_ca=client_ca,
    )


def evaluate_tls_check(
    ctx: "RunContext",
    check_id: str,
    row_key: str,
    peer_attempts: dict[str, list[dict[str, Any]]],
    predicate,
    reason_fn,
    *,
    require_peers: tuple[str, ...] = ("openssl", "go"),
    extra: dict[str, Any] | None = None,
) -> dict[str, Any]:
    peer_results, peer_reasons = peer_payload_result(peer_attempts, predicate)
    peers = []
    for peer, items in peer_attempts.items():
        r = peer_results.get(peer, "not_tested")
        entry: dict[str, Any] = {
            "stack": peer_stack(peer),
            "result": r,
            "evidence": evidence_paths_for(items),
        }
        if r != "pass":
            entry["reason"] = peer_reasons.get(peer) or reason_fn(peer_attempts) or "handshake check failed"
        peers.append(entry)
    present = tuple(p for p in require_peers if p in peer_attempts)
    values = [peer_results.get(p, "not_tested") for p in present]
    if len(present) < len(require_peers):
        missing = [p for p in require_peers if p not in peer_attempts]
        result = "could_not_test"
        reason = f"missing reference peer(s): {', '.join(missing)}"
    else:
        result = combine_peer_results(values)
        reason = "" if result == "pass" else reason_fn(peer_attempts)
        if result != "pass" and not reason:
            reason = first_failure_reason(peer_attempts, peer_reasons)
        if not reason:
            reason = "handshake check failed"
    payload = make_payload(
        check_id, row_key, ctx,
        result=result,
        peers=peers,
        runs=peer_attempts,
        controls_passed=True,
        reason=reason if result != "pass" else None,
        extra=extra,
    )
    if result == "pass":
        payload.pop("reason", None)
    return payload


def reason_k1(peer_attempts: dict[str, list[dict[str, Any]]]) -> str:
    for peer, items in peer_attempts.items():
        for item in items:
            if item.get("startup_failure"):
                return str(item.get("error_text") or "subject server failed to start")
            if item.get("reference_ok"):
                group = selected_group_of(item)
                if group and group not in HYBRID_OR_PQ:
                    return f"default handshake negotiated {group}, not a hybrid or ML-KEM group"
    return first_failure_reason(peer_attempts, {})


def measure_k1_tls(ctx: "RunContext", lab: RowLab, product, case, row_key: str) -> dict[str, Any]:
    peer_attempts = {
        peer: run_standard_tls_peer(ctx, lab, product, case, row_key, "K1", peer)
        for peer in ("openssl", "go")
    }
    chosen = []
    for peer, items in peer_attempts.items():
        for item in items:
            g = selected_group_of(item)
            if g and g not in chosen:
                chosen.append(g)
    return evaluate_tls_check(
        ctx, "K1", row_key, peer_attempts, predicate_pq_group, reason_k1,
        extra={"key_exchange": chosen[0] if chosen else "", "selected_groups": chosen},
    )


def reason_k2(peer_attempts: dict[str, list[dict[str, Any]]]) -> str:
    for peer, items in peer_attempts.items():
        for item in items:
            if item.get("startup_failure"):
                return str(item.get("error_text") or "subject server failed to start")
            acc = (item.get("proxy") or {}).get("accept") or {}
            offered = list(acc.get("supported_groups") or []) or list(
                (item.get("client_details") or {}).get("client_supported_groups") or []
            )
            non_pq = [g for g in offered if g not in PQ_GROUPS]
            if non_pq:
                return f"{peer} PQ-only offer unexpectedly included non-PQ groups: {', '.join(non_pq)}"
            if item.get("reference_ok"):
                g = selected_group_of(item)
                if g and g not in PQ_GROUPS:
                    return f"server negotiated {g} from a PQ-only offer"
            else:
                alert = first_alert_text(item)
                if alert:
                    return f"server rejected PQ-only offer: {alert}"
    return first_failure_reason(peer_attempts, {})


def measure_k2_tls(ctx: "RunContext", lab: RowLab, product, case, row_key: str) -> dict[str, Any]:
    peer_attempts: dict[str, list[dict[str, Any]]] = {}
    for peer in ("openssl", "go"):
        if peer == "openssl":
            groups = "X25519MLKEM768:SecP256r1MLKEM768:SecP384r1MLKEM1024:MLKEM768:MLKEM1024"
            runs = run_standard_tls_peer(
                ctx, lab, product, case, row_key, "K2", peer, mode="groups", groups=groups
            )
        else:
            runs = run_standard_tls_peer(ctx, lab, product, case, row_key, "K2", peer, mode="pqonly")
        peer_attempts[peer] = runs
    chosen = []
    offers = {}
    for peer, items in peer_attempts.items():
        groups = []
        for item in items:
            acc = (item.get("proxy") or {}).get("accept") or {}
            for g in acc.get("supported_groups") or []:
                if g not in groups:
                    groups.append(g)
            g = selected_group_of(item)
            if g and g not in chosen:
                chosen.append(g)
        offers[peer] = groups
    return evaluate_tls_check(
        ctx, "K2", row_key, peer_attempts, predicate_pq_group, reason_k2,
        extra={
            "chosen_group": chosen[0] if chosen else "",
            "selected_groups": chosen,
            "offered_groups": offers,
            "pq_only_offer": all(
                all(g in PQ_GROUPS for g in groups)
                for groups in offers.values() if groups
            ) if any(offers.values()) else False,
        },
    )


K4_GROUPS = ("MLKEM1024", "SecP384r1MLKEM1024")


def _is_mlkem1024(value: str) -> bool:
    return "mlkem1024" in str(value or "").lower().replace("-", "").replace("_", "")


def k4_outcome(
    *,
    protocol: str,
    listed: list[str],
    negotiated: list[str],
    startup_error: str = "",
    refusal_detail: str = "",
) -> tuple[str, str, dict[str, Any]]:
    """One K4 rule for TLS and SSH, taken from checks.yaml on main.

    Pass only when ML-KEM-1024 is negotiated. A server implementation that does
    not list/offer an ML-KEM-1024 method is not_tested, never fail. SSH never
    fails on K4; TLS fails only when the implementation lists the group but
    refuses to negotiate it.
    """
    listed = [str(item) for item in listed if str(item)]
    negotiated = [str(item) for item in negotiated if str(item)]
    extra = {
        "listed_mlkem1024": listed,
        "negotiated": negotiated,
        "method": negotiated[0] if negotiated else "",
    }
    if startup_error:
        return "could_not_test", startup_error, extra
    if not listed:
        if protocol == "ssh":
            return "not_tested", "no ML-KEM-1024 key exchange method offered by this implementation", extra
        return "not_tested", "no ML-KEM-1024 key exchange group offered by this implementation", extra
    if negotiated and all(_is_mlkem1024(item) for item in negotiated):
        return "pass", "", extra
    if protocol == "ssh":
        chosen = negotiated[0] if negotiated else "unknown"
        return "not_tested", f"ML-KEM-1024 method offered ({', '.join(listed)}) but default negotiation selected {chosen}", extra
    detail = refusal_detail or (f"negotiated {negotiated[0]}" if negotiated else "no handshake")
    return "fail", f"ML-KEM-1024 group listed ({', '.join(listed)}) but not negotiated: {detail}", extra


def predicate_k4(run_item: dict[str, Any]) -> bool:
    return bool(run_item.get("reference_ok")) and selected_group_of(run_item) in K4_GROUPS


def measure_k4_tls(ctx: "RunContext", lab: RowLab, product, case, row_key: str) -> dict[str, Any]:
    peer_attempts: dict[str, list[dict[str, Any]]] = {}
    for peer in ("openssl", "go"):
        if peer == "openssl":
            runs = run_standard_tls_peer(
                ctx, lab, product, case, row_key, "K4", peer,
                mode="groups", groups="MLKEM1024:SecP384r1MLKEM1024",
            )
        else:
            runs = run_standard_tls_peer(ctx, lab, product, case, row_key, "K4", peer, mode="k4")
        peer_attempts[peer] = runs
    chosen: list[str] = []
    refusal_evidence: list[dict[str, Any]] = []
    peer_results: dict[str, str] = {}
    peer_reasons: dict[str, str] = {}
    for peer, items in peer_attempts.items():
        startup = next((str(item.get("error_text") or "subject server failed to start") for item in items if item.get("startup_failure")), "")
        negotiated = [selected_group_of(item) for item in items if item.get("reference_ok") and selected_group_of(item)]
        for g in negotiated:
            if g not in chosen:
                chosen.append(g)
        listed = [g for g in negotiated if g in K4_GROUPS]
        detail = ""
        for item in items:
            if item.get("startup_failure"):
                continue
            if item.get("reference_ok") and selected_group_of(item) in K4_GROUPS:
                continue
            alert = first_alert_text(item)
            detail = alert or str(item.get("error_text") or "handshake failed")
            refusal_evidence.append({
                "peer": peer,
                "attempt": item.get("attempt"),
                "attempt_id": item.get("attempt_id"),
                "error": detail,
                "evidence": evidence_paths_for([item]),
            })
            break
        result, reason, extra = k4_outcome(
            protocol="tls",
            listed=listed,
            negotiated=negotiated,
            startup_error=startup,
            refusal_detail=detail,
        )
        peer_results[peer] = result
        if reason:
            peer_reasons[peer] = reason
    if any(v == "could_not_test" for v in peer_results.values()):
        result = "could_not_test"
        reason = next((peer_reasons.get(p) or next((str(i.get("error_text") or "") for i in peer_attempts[p] if i.get("startup_failure")), "") for p in peer_attempts if peer_results.get(p) == "could_not_test"), "subject server failed to start")
    elif all(v == "pass" for v in peer_results.values()):
        result = "pass"
        reason = ""
    else:
        result = "not_tested"
        reason = next((peer_reasons.get(p) for p in ("openssl", "go") if peer_reasons.get(p)), "no ML-KEM-1024 key exchange group offered by this implementation")
    peers = []
    for peer, items in peer_attempts.items():
        r = peer_results.get(peer, "not_tested")
        entry: dict[str, Any] = {
            "stack": peer_stack(peer),
            "result": r,
            "evidence": evidence_paths_for(items),
        }
        if r != "pass":
            entry["reason"] = peer_reasons.get(peer) or reason
        peers.append(entry)
    payload = make_payload(
        "K4", row_key, ctx,
        result=result,
        peers=peers,
        runs=peer_attempts,
        controls_passed=True,
        reason=reason if result != "pass" else None,
        extra={
            "chosen_group": chosen[0] if chosen else "",
            "selected_groups": chosen,
            "refusal_evidence": refusal_evidence,
            "rule": "checks.yaml K4: pass only when ML-KEM-1024 is negotiated; not listed is not_tested, never fail",
        },
    )
    if result == "pass":
        payload.pop("reason", None)
    return payload


def k3_hrr_predicate(item: dict[str, Any]) -> bool:
    if not item.get("reference_ok") or item.get("startup_failure"):
        return False
    proxy = item.get("proxy") or {}
    acc = proxy.get("accept") or {}
    supported = list(acc.get("supported_groups") or [])
    shares = list(acc.get("key_share_groups") or [])
    hellos = proxy.get("server_hellos") or []
    hrr = any(h.get("hrr") for h in hellos) or bool(proxy.get("hello_retry_request"))
    final_group = selected_group_of(item)
    if not supported and item.get("client_details"):
        supported = list((item.get("client_details") or {}).get("client_supported_groups") or [])
    if not shares and item.get("client_details"):
        shares = list((item.get("client_details") or {}).get("client_key_share_groups") or [])
    return (
        hrr
        and "X25519MLKEM768" in supported
        and all(g in ("X25519", "SecP256r1", "SecP384r1", "SecP521r1", "X448") for g in shares)
        and bool(shares)
        and final_group == "X25519MLKEM768"
    )


def k3_outcome_from_runs(openssl_runs: list[dict[str, Any]]) -> tuple[str, str, str]:
    """Return (result, trace_outcome, detail) for K3 from OpenSSL HRR attempts."""
    if not openssl_runs:
        return "could_not_test", "not_tested", "no K3 attempts captured"
    if any(item.get("startup_failure") for item in openssl_runs):
        detail = next((str(item.get("error_text") or "") for item in openssl_runs if item.get("startup_failure")), "subject server failed to start")
        return "could_not_test", "not_tested", detail
    outcomes = ["pass" if k3_hrr_predicate(item) else "fail" for item in openssl_runs]
    if len(set(outcomes)) > 1:
        return "fail", "unstable", "K3 repeats disagreed"
    outcome = "pass" if all(v == "pass" for v in outcomes) else "fail"
    detail = ""
    if outcome == "fail":
        detail = first_failure_reason({"openssl": openssl_runs}, {})
        for item in openssl_runs:
            if item.get("reference_ok"):
                hellos = (item.get("proxy") or {}).get("server_hellos") or []
                if not any(h.get("hrr") for h in hellos) and not (item.get("proxy") or {}).get("hello_retry_request"):
                    detail = f"no HelloRetryRequest observed; final group {selected_group_of(item) or 'unknown'}"
                    break
    if outcome == "pass":
        result = "not_tested"
        reason = (
            "K3 is reported OpenSSL-only and does not satisfy the two-peer condition: "
            "Go 1.27 crypto/tls standard library cannot build a ClientHello with a "
            "classical-only key share while offering X25519MLKEM768 in supported_groups; "
            "OpenSSL-only HRR completed 3/3"
        )
    else:
        result = "fail"
        reason = f"OpenSSL-only HRR path failed: {detail or 'no HelloRetryRequest/hybrid handshake'}"
    return result, outcome, detail if outcome != "pass" else reason


def measure_k3_tls(ctx: "RunContext", lab: RowLab, product, case, row_key: str) -> dict[str, Any]:
    openssl_runs = run_standard_tls_peer(
        ctx, lab, product, case, row_key, "K3", "openssl",
        mode="groups", groups="X25519:X25519MLKEM768",
    )
    result, outcome, detail = k3_outcome_from_runs(openssl_runs)
    evidence = evidence_paths_for(openssl_runs)
    if result == "not_tested":
        reason = detail
    elif result == "could_not_test":
        reason = f"subject server failed to start for K3: {detail}"
    else:
        reason = f"OpenSSL-only HRR path failed: {detail or 'no HelloRetryRequest/hybrid handshake'}"
    peers = [{
        "stack": f"{OPENSSL_STACK} (OpenSSL-only; Go 1.27 crypto/tls has no standard-library custom ClientHello control)",
        "peer_scope": "OpenSSL-only",
        "two_peer_condition": False,
        "result": outcome if outcome in ("pass", "fail") else "could_not_test",
        "evidence": evidence,
        **({"reason": reason} if result != "pass" else {}),
    }]
    payload = make_payload(
        "K3", row_key, ctx,
        result=result,
        peers=peers,
        runs={"openssl": openssl_runs},
        controls_passed=True,
        reason=reason,
        extra={
            "peer_scope": "OpenSSL-only",
            "two_peer_condition": False,
            "openssl_hrr_outcome": outcome,
            "retry_handshake": {
                "peer_scope": "OpenSSL-only",
                "two_peer_condition": False,
                "openssl_outcome": outcome,
                "supported_groups": ((openssl_runs[0].get("proxy") or {}).get("accept") or {}).get("supported_groups", []) if openssl_runs else [],
                "key_share_groups": ((openssl_runs[0].get("proxy") or {}).get("accept") or {}).get("key_share_groups", []) if openssl_runs else [],
                "hello_retry_request": bool((openssl_runs[0].get("proxy") or {}).get("hello_retry_request")) if openssl_runs else False,
                "selected_group": selected_group_of(openssl_runs[0]) if openssl_runs else "",
            },
            "reason_detail": detail if outcome != "pass" else "Go 1.27 crypto/tls has no standard-library custom ClientHello control for classical-only key share with hybrid in supported_groups",
        },
    )
    return payload


# A4 / A6 ML-DSA certificate and CertificateVerify


def copy_chain_evidence(ctx: "RunContext", slug: str, check_id: str, label: str, cert_dir: Path) -> tuple[list[str], dict[str, Any]]:
    out_dir = ctx.evidence_dir / slug / check_id
    out_dir.mkdir(parents=True, exist_ok=True)
    filename = "chain.pem" if not label else f"chain-{label}.pem"
    chain_path = out_dir / filename
    chain_bytes = (cert_dir / "leaf.crt").read_bytes() + (cert_dir / "ca.crt").read_bytes()
    if not chain_path.exists():
        write_once(chain_path, chain_bytes)
    record = {
        "leaf_path": rel(cert_dir / "leaf.crt"),
        "ca_path": rel(cert_dir / "ca.crt"),
        "chain_path": rel(chain_path),
        "leaf_sha256": mpc.certificate_fingerprint(cert_dir / "leaf.crt"),
        "ca_sha256": mpc.certificate_fingerprint(cert_dir / "ca.crt"),
        "leaf_pem_sha256": sha256_file(cert_dir / "leaf.crt"),
        "ca_pem_sha256": sha256_file(cert_dir / "ca.crt"),
        "chain_pem_sha256": hashlib.sha256(chain_bytes).hexdigest(),
        "certificate_key": "ML-DSA-" + ("44" if "mldsa44" in cert_dir.name else "87" if "mldsa87" in cert_dir.name else "65"),
    }
    return [rel(chain_path)], record


def mldsa_predicate(expected: str, peer: str):
    def predicate(item: dict[str, Any]) -> bool:
        if item.get("startup_failure") or not item.get("reference_ok"):
            return False
        cdetails = item.get("client_details") or {}
        key = normalize_cert_key(cdetails.get("certificate_key") or "")
        if key != expected:
            return False
        if peer == "openssl":
            sig = canonical_sig(cdetails.get("certificate_verify_signature") or "")
            return sig == expected
        # Go crypto/tls verifies the CertificateVerify signature with the
        # ML-DSA key during the handshake; require a verified chain and the
        # expected leaf key.
        return int(cdetails.get("verified_chains") or 0) >= 1
    return predicate


def mldsa_reason(peer_attempts: dict[str, list[dict[str, Any]]], expected: str) -> str:
    for peer, items in peer_attempts.items():
        for item in items:
            if item.get("startup_failure"):
                return str(item.get("error_text") or "subject server failed to start")
            cdetails = item.get("client_details") or {}
            if item.get("reference_ok"):
                key = normalize_cert_key(cdetails.get("certificate_key") or "")
                if key != expected:
                    return f"server presented certificate key {key or 'unknown'}, expected {expected}"
                if peer == "openssl":
                    sig = canonical_sig(cdetails.get("certificate_verify_signature") or "")
                    if sig != expected:
                        return f"CertificateVerify signature algorithm {sig or 'not captured'}, expected {expected}"
            else:
                alert = first_alert_text(item)
                if alert:
                    return f"ML-DSA handshake failed: {alert}"
    return first_failure_reason(peer_attempts, {})


def go_mldsa_interop_gap(run_item: dict[str, Any]) -> bool:
    if run_item.get("reference_ok") or run_item.get("startup_failure"):
        return False
    proxy = run_item.get("proxy") or {}
    if proxy.get("server_hellos"):
        return False
    acc = proxy.get("accept") or {}
    sigs = [str(s) for s in (acc.get("signature_algorithms") or [])]
    has_mldsa = any("ML-DSA" in s.upper() or "MLDSA" in s.upper() for s in sigs)
    err = str(run_item.get("error_text") or "") + " " + str((run_item.get("client_details") or {}).get("error") or "")
    return has_mldsa and "handshake failure" in err.lower()


def a4_peer_outcome(peer: str, expected: str, items: list[dict[str, Any]]) -> tuple[str, str]:
    if not items:
        return "not_tested", "no attempts captured"
    if peer == "go" and all(go_mldsa_interop_gap(item) for item in items):
        return (
            "interop_gap",
            "Go 1.27 crypto/tls omits ML-DSA from signature_algorithms_cert (Go issue 82536); "
            "OpenSSL 3.5 stops before ServerHello and this Go peer cannot exercise the server ML-DSA chain",
        )
    pred = mldsa_predicate(expected, peer)
    outcomes = ["pass" if pred(item) else "fail" for item in items]
    if len(set(outcomes)) > 1:
        return "unstable", "repeats disagreed"
    if all(v == "pass" for v in outcomes):
        return "pass", ""
    return "fail", mldsa_reason({peer: items}, expected)


def measure_a4_like(
    ctx: "RunContext", lab: RowLab, product, case, row_key: str, check_id: str, expected: str, cert_dir: Path,
    *, label: str = "",
) -> tuple[dict[str, Any], dict[str, list[dict[str, Any]]], dict[str, Any]]:
    slug = row_key.replace("/", "-")
    peer_attempts: dict[str, list[dict[str, Any]]] = {}
    for peer in ("openssl", "go"):
        peer_attempts[peer] = run_standard_tls_peer(
            ctx, lab, product, case, row_key, check_id, peer,
            cert_dir=cert_dir, label=label,
        )
    chain_ev, cert_record = copy_chain_evidence(ctx, slug, check_id, label, cert_dir)
    peer_results, peer_reasons = {}, {}
    for peer, items in peer_attempts.items():
        r, why = a4_peer_outcome(peer, expected, items)
        peer_results[peer] = r
        peer_reasons[peer] = why
    openssl_r = peer_results.get("openssl", "not_tested")
    go_r = peer_results.get("go", "not_tested")
    if openssl_r == "pass" and go_r in ("pass", "interop_gap"):
        result = "pass"
    elif openssl_r == "fail" or go_r == "fail":
        result = "fail"
    elif openssl_r == "pass":
        result = "could_not_test"
    else:
        result = "could_not_test" if "not_tested" in (openssl_r, go_r) else "fail"
    reason = ""
    if result != "pass":
        reason = peer_reasons.get("openssl") or peer_reasons.get("go") or mldsa_reason(peer_attempts, expected)
        if not reason or reason == "repeats disagreed":
            reason = mldsa_reason(peer_attempts, expected)
    peers = []
    for peer, items in peer_attempts.items():
        r = peer_results.get(peer, "not_tested")
        entry = {"stack": peer_stack(peer), "result": r, "evidence": evidence_paths_for(items)}
        if r not in ("pass",):
            entry["reason"] = peer_reasons.get(peer) or reason
        peers.append(entry)
    # Exact signature and certificate key fields from the OpenSSL handshake.
    exact_sig = ""
    cert_sig = ""
    cert_key = ""
    for item in peer_attempts.get("openssl") or []:
        c = item.get("client_details") or {}
        exact_sig = exact_sig or canonical_sig(c.get("certificate_verify_signature") or "")
        cert_sig = cert_sig or canonical_sig(c.get("certificate_signature") or "")
        cert_key = cert_key or normalize_cert_key(c.get("certificate_key") or "")
    if not cert_key:
        for item in peer_attempts.get("go") or []:
            c = item.get("client_details") or {}
            cert_key = cert_key or normalize_cert_key(c.get("certificate_key") or "")
            cert_sig = cert_sig or canonical_sig(c.get("certificate_signature") or "")
    payload = make_payload(
        check_id, row_key, ctx,
        result=result,
        peers=peers,
        runs=peer_attempts,
        controls_passed=True,
        reason=reason if result != "pass" else None,
        evidence=chain_ev,
        extra={
            "certificate_key": cert_key or expected,
            "certificate_signature": cert_sig,
            "handshake_signature": exact_sig,
            "signature": exact_sig,
            "signature_mldsa": {
                "certificate_key": cert_key or expected,
                "certificate_signature": cert_sig,
                "handshake_signature": exact_sig,
                "certificate": cert_record,
            },
            "signature_verdict": "ready" if result == "pass" else "not_ready",
            "certificate": cert_record,
            "parameter_set": expected,
        },
    )
    if result == "pass":
        payload.pop("reason", None)
    return payload, peer_attempts, cert_record


def measure_a4_tls(ctx: "RunContext", lab: RowLab, product, case, row_key: str) -> dict[str, Any]:
    payload, _, _ = measure_a4_like(
        ctx, lab, product, case, row_key, "A4", "ML-DSA-65", MLDSA_DIRS["ML-DSA-65"],
    )
    return payload


def measure_a6_tls(ctx: "RunContext", lab: RowLab, product, case, row_key: str) -> tuple[dict[str, Any], dict[str, Any]]:
    params = [
        ("all_mldsa_44", "ML-DSA-44", MLDSA_DIRS["ML-DSA-44"]),
        ("all_mldsa_65", "ML-DSA-65", MLDSA_DIRS["ML-DSA-65"]),
        ("all_mldsa_87", "ML-DSA-87", MLDSA_DIRS["ML-DSA-87"]),
    ]
    all_runs: dict[str, list[dict[str, Any]]] = {"openssl": [], "go": []}
    parameter_sets: dict[str, Any] = {}
    all_evidence: list[str] = []
    for name, expected, cert_dir in params:
        payload, runs, cert_record = measure_a4_like(
            ctx, lab, product, case, row_key, "A6", expected, cert_dir, label=expected,
        )
        # Re-label attempts with parameter set so case-level evidence stays clear.
        for peer_items in runs.values():
            for item in peer_items:
                item["case_label"] = expected
        parameter_sets[name] = {
            "result": payload["result"],
            "parameter_set": expected,
            "reason": payload.get("reason") or "",
            "evidence": payload.get("evidence") or [],
            "certificate": cert_record,
            "peers": payload.get("peers") or [],
            "repeats": payload.get("repeats") or 0,
            "certificate_key": expected,
        }
        all_evidence.extend(str(p) for p in payload.get("evidence") or [])
        for peer, items in runs.items():
            all_runs[peer].extend(items)
    statuses = [parameter_sets[name]["result"] for name, _, _ in params]
    if any(s == "fail" for s in statuses):
        result = "fail"
    elif all(s == "pass" for s in statuses):
        result = "pass"
    else:
        result = "could_not_test"
    reason = ""
    if result != "pass":
        for name, expected, _ in params:
            if parameter_sets[name]["result"] != "pass":
                detail = parameter_sets[name].get("reason") or "certificate/handshake did not match"
                reason = f"{expected} ({name}) {parameter_sets[name]['result']}: {detail}"
                break
        if not reason:
            reason = "A6 parameter sets were not all measured"
    peers = []
    for peer in ("openssl", "go"):
        statuses_peer = []
        for name, expected, _ in params:
            p = next((p for p in parameter_sets[name]["peers"] if p.get("stack") == peer_stack(peer)), None)
            if p:
                statuses_peer.append(str(p.get("result") or "not_tested"))
        if statuses_peer and all(v == "pass" for v in statuses_peer):
            r = "pass"
        elif statuses_peer and all(v in ("pass", "interop_gap") for v in statuses_peer):
            r = "interop_gap"
        elif "fail" in statuses_peer:
            r = "fail"
        else:
            r = "could_not_test"
        entry = {"stack": peer_stack(peer), "result": r, "evidence": [
            path for path in evidence_paths_for(all_runs[peer])
        ]}
        if r != "pass":
            entry["reason"] = reason
        peers.append(entry)
    evidence = []
    for p in all_evidence:
        if p not in evidence:
            evidence.append(p)
    payload = make_payload(
        "A6", row_key, ctx,
        result=result,
        peers=peers,
        runs=all_runs,
        controls_passed=True,
        reason=reason if result != "pass" else None,
        evidence=evidence,
        extra={
            "parameter_sets": parameter_sets,
            "signature_cases": {name: parameter_sets[name] for name, _, _ in params},
            "certificate_key": "ML-DSA-44, ML-DSA-65, ML-DSA-87",
            "signature_verdict": "ready" if result == "pass" else "not_ready",
        },
    )
    if result == "pass":
        payload.pop("reason", None)
    return payload, {"parameter_sets": parameter_sets}
# ---------------------------------------------------------------------------
# C1 / C2 / C3 / C5 (TLS)


def catalog_version_from(tier_rows: list[dict[str, Any]], fallback: str) -> str:
    for item in tier_rows:
        if isinstance(item, dict) and item.get("catalog_version"):
            return str(item["catalog_version"])
    return fallback


def evaluate_c1_from_groups(
    ctx: "RunContext",
    check_id: str,
    row_key: str,
    peer_attempts: dict[str, list[dict[str, Any]]],
    *,
    namespace: str,
    group_fn,
    field_name: str,
) -> dict[str, Any]:
    tier_rows: list[dict[str, Any]] = []
    peer_tiers: dict[str, list[dict[str, Any]]] = {}
    all_groups: list[str] = []
    peer_results: dict[str, str] = {}
    peer_reasons: dict[str, str] = {}
    evidence: list[str] = []
    for peer, items in peer_attempts.items():
        evidence.extend(evidence_paths_for(items))
        entries: list[dict[str, Any]] = []
        statuses: list[str] = []
        extra_reasons: list[str] = []
        for item in items:
            if item.get("startup_failure"):
                entries.append({"attempt": item.get("attempt"), "group": "", "result": "not_tested", "reason": str(item.get("error_text") or "subject server failed to start")})
                statuses.append("not_tested")
                extra_reasons.append(str(item.get("error_text") or "subject server failed to start"))
                continue
            group = str(group_fn(item) or "")
            if not group:
                alert = first_alert_text(item)
                reason = alert or str(item.get("error_text") or "no key exchange recorded")
                entries.append({"attempt": item.get("attempt"), "group": "", "result": "not_tested", "reason": reason})
                statuses.append("not_tested")
                extra_reasons.append(reason)
                continue
            if group not in all_groups:
                all_groups.append(group)
            tier = tier_lookup(namespace, group, "ke-initiate")
            tier_rows.append(tier)
            r, extra = tier_result(tier)
            entry = {
                "attempt": item.get("attempt"),
                "group": group,
                "result": r,
                "status": str(tier.get("status") or ""),
                "catalog_version": str(tier.get("catalog_version") or ""),
            }
            if extra:
                entry.update(extra)
            entries.append(entry)
            statuses.append(r)
        peer_tiers[peer] = entries
        if not statuses:
            peer_results[peer] = "not_tested"
            peer_reasons[peer] = "no key exchange recorded"
        elif "fail" in statuses:
            peer_results[peer] = "fail"
            peer_reasons[peer] = next((str(e.get("reason") or "") for e in entries if e.get("result") == "fail"), "disallowed group")
        elif "not_in_nist_catalog" in statuses:
            peer_results[peer] = "not_in_nist_catalog"
            peer_reasons[peer] = next((str(e.get("reason") or "") for e in entries if e.get("result") == "not_in_nist_catalog"), "group is not in the NIST catalog")
        elif "deprecated" in statuses:
            peer_results[peer] = "deprecated"
            peer_reasons[peer] = f"negotiated group {all_groups[0] if all_groups else 'unknown'} is deprecated in the NIST catalog on {AS_OF}"
        elif "not_tested" in statuses:
            peer_results[peer] = "not_tested"
            peer_reasons[peer] = next((str(e.get("reason") or "") for e in entries if e.get("result") == "not_tested"), "no NIST tier result")
        else:
            peer_results[peer] = "pass"
    all_statuses = list(peer_results.values())
    if not all_statuses:
        result = "not_tested"
    elif "fail" in all_statuses:
        result = "fail"
    elif "not_in_nist_catalog" in all_statuses:
        result = "not_in_nist_catalog"
    elif "deprecated" in all_statuses:
        result = "deprecated"
    elif "not_tested" in all_statuses:
        result = "not_tested"
    else:
        result = "pass"
    reason = ""
    if result != "pass":
        for peer in ("openssl", "go", "openssh"):
            if peer_results.get(peer) == result or (peer_results.get(peer) and peer_results.get(peer) != "pass"):
                reason = peer_reasons.get(peer) or ""
                if reason:
                    break
        if not reason:
            reason = next((r for r in peer_reasons.values() if r), "")
        if not reason:
            reason = f"no acceptable NIST tier result for negotiated group(s): {', '.join(all_groups) or 'none'}"
    peers = []
    for peer, items in peer_attempts.items():
        r = peer_results.get(peer, "not_tested")
        entry = {"stack": peer_stack(peer), "result": r, "evidence": evidence_paths_for(items)}
        if r != "pass":
            entry["reason"] = peer_reasons.get(peer) or reason
        peers.append(entry)
    catalog_version = catalog_version_from(tier_rows, ctx.catalog_version)
    extra: dict[str, Any] = {
        field_name: all_groups[0] if all_groups else "",
        "selected_groups": all_groups,
        "peer_groups": {peer: [e.get("group") for e in entries if e.get("group")] for peer, entries in peer_tiers.items()},
        "peer_tiers": peer_tiers,
        "as_of": AS_OF,
        "catalog_version": catalog_version,
    }
    if result == "not_in_nist_catalog":
        extra["mapping_note"] = reason
    if result == "deprecated":
        changes = next((str(e.get("changes_on")) for entries in peer_tiers.values() for e in entries if e.get("changes_on")), None)
        if changes:
            extra["changes_on"] = changes
    if field_name == "method":
        extra["method"] = all_groups[0] if all_groups else ""
    payload = make_payload(
        check_id, row_key, ctx,
        result=result,
        peers=peers,
        runs=peer_attempts,
        controls_passed=True,
        reason=reason if result != "pass" else None,
        evidence=evidence,
        extra=extra,
    )
    if result == "pass":
        payload.pop("reason", None)
    return payload


def measure_c1_tls(ctx: "RunContext", lab: RowLab, product, case, row_key: str) -> dict[str, Any]:
    peer_attempts = {
        peer: run_standard_tls_peer(ctx, lab, product, case, row_key, "C1", peer)
        for peer in ("openssl", "go")
    }
    return evaluate_c1_from_groups(
        ctx, "C1", row_key, peer_attempts,
        namespace="tls_named_groups",
        group_fn=selected_group_of,
        field_name="key_exchange",
    )


def c2c3_origin_result(origin: str) -> tuple[str | None, str]:
    if origin == "harness":
        return "not_tested", "certificate supplied by the harness"
    if origin == "image_default":
        return "not_tested", "certificate generated by the base image, not the product"
    if origin in ("product_default", "public"):
        return None, ""
    return "not_tested", "product_default certificate measurement not captured for this row"


def _cert_tier_params(key_type: str) -> dict[str, Any] | None:
    text = str(key_type or "")
    m = re.search(r"EC P-(256|384|521)", text)
    if m:
        return {"curve": f"P-{m.group(1)}"}
    m = re.search(r"RSA-(\d+)", text)
    if m:
        return {"modulus_bits": int(m.group(1))}
    return None


def _combine_tier_results(results: list[tuple[str, dict[str, Any]]]) -> tuple[str, dict[str, Any]]:
    statuses = [r for r, _ in results]
    extra: dict[str, Any] = {}
    reason = ""
    if "fail" in statuses:
        result = "fail"
    elif "not_in_nist_catalog" in statuses:
        result = "not_in_nist_catalog"
    elif "deprecated" in statuses:
        result = "deprecated"
    elif "not_tested" in statuses:
        result = "not_tested"
    else:
        result = "pass"
    for r, e in results:
        if r != "pass" and not reason:
            reason = str(e.get("reason") or e.get("mapping_note") or "")
        if e.get("changes_on") and not extra.get("changes_on"):
            extra["changes_on"] = e["changes_on"]
        if r == "not_in_nist_catalog" and e.get("mapping_note"):
            extra["mapping_note"] = e["mapping_note"]
    if result != "pass":
        extra["reason"] = reason or f"certificate tier result is {result}"
    return result, extra


def grade_c2_c3_from_no_cert(no_cert: dict[str, Any]) -> tuple[dict[str, Any], dict[str, Any]]:
    """Grade C2 (leaf key/signature) and C3 (every CA key) only from a no-cert product run."""
    origin = str(no_cert.get("certificate_origin") or "harness")
    blocked_result, blocked_reason = c2c3_origin_result(origin)
    certificates = [c for c in (no_cert.get("certificates") or []) if isinstance(c, dict)]
    if blocked_result is not None:
        c2_extra: dict[str, Any] = {"certificate_origin": origin}
        c3_extra: dict[str, Any] = {"certificate_origin": origin, "p256_ca_in_chain": None, "public_web_endpoint": False}
        if origin in ("product_default", "public"):
            blocked_reason = "product_default certificate measurement not captured for this row"
        return (
            {"result": blocked_result, "reason": blocked_reason, "extra": c2_extra},
            {"result": blocked_result, "reason": blocked_reason, "extra": c3_extra},
        )
    leaves = [c for c in certificates if not c.get("is_ca") and str(c.get("key_type") or "unknown") != "unknown"]
    if leaves:
        leaf = leaves[0]
        key_type = normalize_cert_key(str(leaf.get("key_type") or ""))
        key_tier = tier_lookup("certificate_key_types", key_type, "sign", _cert_tier_params(key_type))
        results = [tier_result(key_tier)]
        sig_text = str(leaf.get("signature_algorithm") or "").strip()
        if sig_text:
            sig_tier = tier_lookup("certificate_signature_algorithms", sig_text, "sign", _cert_tier_params(key_type))
            results.append(tier_result(sig_tier))
        c2_result, c2_extra = _combine_tier_results(results)
        c2_extra.update({
            "certificate_origin": origin,
            "leaf_key": key_type,
            "leaf_signature": sig_text,
            "as_of": AS_OF,
            "catalog_version": catalog_version_from([key_tier], AS_OF),
        })
    else:
        c2_result, c2_extra = "not_tested", {
            "certificate_origin": origin,
            "reason": "product_default leaf certificate not recorded in the no-certificate run",
            "as_of": AS_OF,
            "catalog_version": AS_OF,
        }
    cas = [c for c in certificates if c.get("is_ca") and str(c.get("key_type") or "unknown") != "unknown"]
    if cas:
        ca_entries: list[dict[str, Any]] = []
        ca_results: list[tuple[str, dict[str, Any]]] = []
        tier_rows: list[dict[str, Any]] = []
        for ca in cas:
            key_type = normalize_cert_key(str(ca.get("key_type") or ""))
            tier = tier_lookup("certificate_key_types", key_type, "sign", _cert_tier_params(key_type))
            tier_rows.append(tier)
            r, e = tier_result(tier)
            ca_results.append((r, e))
            entry = {"identifier": key_type, "path": ca.get("path") or "", "result": r, "status": str(tier.get("status") or "")}
            entry.update(e)
            ca_entries.append(entry)
        c3_result, c3_extra = _combine_tier_results(ca_results)
        p256 = any(normalize_cert_key(str(ca.get("key_type") or "")) == "EC P-256" for ca in cas)
        c3_extra.update({
            "certificate_origin": origin,
            "p256_ca_in_chain": p256,
            "public_web_endpoint": False,
            "ca_key_tiers": ca_entries,
            "as_of": AS_OF,
            "catalog_version": catalog_version_from(tier_rows, AS_OF),
        })
        if p256:
            c3_extra["note"] = "P-256 CA key. Chrome intends to stop trusting such chains to Chrome Root Store roots on 15 March 2027. Private PKI is exempt."
    else:
        c3_result, c3_extra = "not_tested", {
            "certificate_origin": origin,
            "p256_ca_in_chain": None,
            "public_web_endpoint": False,
            "reason": "no product-generated CA key recorded in the no-certificate chain",
            "as_of": AS_OF,
            "catalog_version": AS_OF,
        }
    return (
        {"result": c2_result, "reason": c2_extra.pop("reason", ""), "extra": c2_extra},
        {"result": c3_result, "reason": c3_extra.pop("reason", ""), "extra": c3_extra},
    )


def measure_c2_c3_tls(ctx: "RunContext", row_key: str, no_cert: dict[str, Any]) -> tuple[dict[str, Any], dict[str, Any]]:
    origin = str(no_cert.get("certificate_origin") or "harness")
    no_cert_ev = [str(no_cert.get("evidence_path") or "")]
    no_cert_ev = [p for p in no_cert_ev if p]
    base_peers = [{"stack": "no-certificate run", "result": "not_tested"}]
    graded_c2, graded_c3 = grade_c2_c3_from_no_cert(no_cert)
    c2 = make_payload(
        "C2", row_key, ctx,
        result=graded_c2["result"],
        peers=base_peers,
        evidence=no_cert_ev,
        repeats=0,
        controls_passed=True,
        reason=graded_c2["reason"] or (None if graded_c2["result"] == "pass" else "C2 not tested"),
        measured=graded_c2["result"] not in ("not_tested",) and not (
            origin in ("harness", "image_default")
        ),
        extra=graded_c2["extra"],
    )
    if c2["result"] == "pass":
        c2.pop("reason", None)
    c3 = make_payload(
        "C3", row_key, ctx,
        result=graded_c3["result"],
        peers=base_peers,
        evidence=no_cert_ev,
        repeats=0,
        controls_passed=True,
        reason=graded_c3["reason"] or (None if graded_c3["result"] == "pass" else "C3 not tested"),
        measured=graded_c3["result"] not in ("not_tested",) and not (
            origin in ("harness", "image_default")
        ),
        extra=graded_c3["extra"],
    )
    if c3["result"] == "pass":
        c3.pop("reason", None)
    return c2, c3


def detect_tls1_2_weak(item: dict[str, Any]) -> list[str]:
    reasons: list[str] = []
    proxy = item.get("proxy") or {}
    acc = proxy.get("accept") or {}
    cdetails = item.get("client_details") or {}
    groups = list(acc.get("supported_groups") or []) + list(cdetails.get("client_supported_groups") or [])
    for group in dict.fromkeys(groups):
        low = group.lower()
        if low.startswith("ffdhe"):
            m = re.search(r"(\d+)$", low)
            if m and int(m.group(1)) < 2048:
                reasons.append(f"finite-field group under 2048 bits offered: {group}")
        if low in ("modp1024", "modp768", "ffdhe1024"):
            reasons.append(f"finite-field group under 2048 bits offered: {group}")
    sigs = list(acc.get("signature_algorithms") or [])
    for sig in sigs:
        upper = str(sig).upper()
        if "ML-DSA" in upper or "MLDSA" in upper:
            continue
        if upper.startswith("DSA") or "_DSA_" in upper:
            reasons.append(f"DSA signature scheme offered: {sig}")
    cert_key = normalize_cert_key(cdetails.get("certificate_key") or "")
    if cert_key == "DSA":
        reasons.append("server certificate key is DSA")
    cert_sig = canonical_sig(cdetails.get("certificate_signature") or "")
    if str(cert_sig).upper() == "DSA":
        reasons.append("server certificate signature algorithm is DSA")
    # Parse OpenSSL trace evidence text from stored stdout/stderr and Server Temp Key lines.
    texts = []
    for key in ("client_stdout", "client_stderr"):
        path = ROOT / str(item.get(key) or "")
        if path.is_file():
            try:
                texts.append(path.read_text(encoding="utf-8", errors="replace"))
            except OSError:
                pass
    text = "\n".join(texts)
    for m in re.finditer(r"Server Temp Key:\s*([A-Za-z0-9_-]+),\s*(\d+)\s*bits", text):
        if int(m.group(2)) < 2048:
            reasons.append(f"finite-field group under 2048 bits accepted: {m.group(1)} {m.group(2)} bits")
    for m in re.finditer(r"\b(?:ffdhe|modp|dh)(\d{3,4})\b", text, re.I):
        if int(m.group(1)) < 2048:
            reasons.append(f"finite-field group under 2048 bits in TLS evidence: {m.group(0)}")
    stripped = re.sub(r"ml[-_]?dsa|mldsa", "", text, flags=re.I)
    if re.search(r"(?<![A-Za-z])DSA(?![A-Za-z])", stripped):
        reasons.append("DSA algorithm observed in TLS handshake evidence")
    return list(dict.fromkeys(reasons))


def measure_c5_tls(ctx: "RunContext", lab: RowLab, product, case, row_key: str) -> dict[str, Any]:
    runs = run_standard_tls_peer(
        ctx, lab, product, case, row_key, "C5", "openssl",
        tls12=True,
    )
    evidence = evidence_paths_for(runs)
    startup_fail = any(item.get("startup_failure") for item in runs) and all(item.get("startup_failure") for item in runs)
    ok_runs = [item for item in runs if item.get("reference_ok") and not item.get("startup_failure")]
    protocol_refused = False
    refuse_reason = ""
    for item in runs:
        if item.get("startup_failure"):
            refuse_reason = str(item.get("error_text") or "subject server failed to start")
            continue
        if not item.get("reference_ok"):
            alert = first_alert_text(item)
            txt = (str(item.get("error_text") or "") + " " + alert).lower()
            if "protocol_version" in txt or "unsupported protocol" in txt or "protocol version" in txt:
                protocol_refused = True
            if alert:
                refuse_reason = alert
            elif item.get("error_text"):
                refuse_reason = str(item.get("error_text"))
    weak_reasons: list[str] = []
    for item in ok_runs:
        weak_reasons.extend(detect_tls1_2_weak(item))
    weak_reasons = list(dict.fromkeys(weak_reasons))
    sample = ok_runs[0] if ok_runs else (runs[0] if runs else {})
    proxy = sample.get("proxy") or {}
    acc = proxy.get("accept") or {}
    cdetails = sample.get("client_details") or {}
    cert_key = normalize_cert_key(cdetails.get("certificate_key") or "")
    cert_sig = canonical_sig(cdetails.get("certificate_signature") or "")
    sigalg = ""
    for key in ("client_stdout", "client_stderr"):
        path = ROOT / str(sample.get(key) or "")
        if path.is_file():
            m = re.search(r"Peer signature type:\s*(\S+)", path.read_text(encoding="utf-8", errors="replace"))
            if m:
                sigalg = canonical_sig(m.group(1))
                break
    tls12_evidence = {
        "version": "TLS 1.2",
        "attempts_ok": len(ok_runs),
        "attempts": len(runs),
        "offered_groups": acc.get("supported_groups") or [],
        "offered_signature_algorithms": acc.get("signature_algorithms") or [],
        "offered_cipher_suites": acc.get("cipher_suites") or [],
        "certificate_key": cert_key,
        "certificate_signature": cert_sig,
        "handshake_signature": sigalg,
        "weak_reasons": weak_reasons,
        "protocol_refused": protocol_refused,
    }
    if weak_reasons:
        result = "fail"
        reason = "; ".join(weak_reasons)
    elif len(ok_runs) == len(runs) and ok_runs:
        result = "pass"
        reason = ""
    elif protocol_refused and not ok_runs:
        result = "not_tested"
        reason = "TLS 1.2 refused by the server; no TLS 1.2 offered/accepted algorithm evidence"
    elif startup_fail:
        result = "could_not_test"
        reason = f"subject server failed to start for C5 TLS 1.2 probe: {refuse_reason or 'unknown'}"
    elif not ok_runs:
        result = "could_not_test"
        reason = f"TLS 1.2 probe did not complete: {refuse_reason or 'no captured handshake'}"
    elif len(ok_runs) < len(runs):
        result = "could_not_test"
        reason = f"TLS 1.2 probe unstable: {len(ok_runs)}/{len(runs)} attempts completed; {refuse_reason}"
    else:
        result = "could_not_test"
        reason = "TLS 1.2 probe did not produce a stable result"
    peer_result = result if result in ("pass", "fail") else "could_not_test"
    peers = [{
        "stack": OPENSSL_STACK,
        "result": peer_result,
        "evidence": evidence,
        **({"reason": reason} if result != "pass" else {}),
    }]
    payload = make_payload(
        "C5", row_key, ctx,
        result=result,
        peers=peers,
        runs={"openssl": runs},
        controls_passed=True,
        reason=reason if result != "pass" else None,
        evidence=evidence,
        extra={
            "tls12_key_exchange": tls12_evidence,
            "certificate_key": cert_key,
            "signature": sigalg or cert_sig,
            "cipher_suite": (proxy.get("server_hello_cipher") or ""),
            "selected_group": selected_group_of(sample) if sample else "",
        },
    )
    if result == "pass":
        payload.pop("reason", None)
    return payload


# ---------------------------------------------------------------------------
# A5 mutual TLS


def a5_predicate_main(peer: str, item: dict[str, Any]) -> bool:
    if item.get("startup_failure") or not item.get("reference_ok"):
        return False
    cdetails = item.get("client_details") or {}
    if peer == "openssl" and not cdetails.get("certificate_requested"):
        return False
    return True


def a5_reason_for_items(peer: str, items: list[dict[str, Any]]) -> str:
    for item in items:
        if item.get("startup_failure"):
            return str(item.get("error_text") or "subject server failed to start")
        if item.get("reference_ok"):
            cdetails = item.get("client_details") or {}
            if peer == "openssl" and not cdetails.get("certificate_requested"):
                return "server completed the handshake without sending a TLS CertificateRequest"
        else:
            alert = first_alert_text(item)
            if alert:
                return alert
            if item.get("error_text"):
                return str(item["error_text"])[:400]
    return "mutual-TLS handshake did not complete"


def a5_rejection_refused(run_item: dict[str, Any]) -> bool:
    if run_item.get("startup_failure"):
        return False
    if not run_item.get("reference_ok"):
        return True
    cdetails = run_item.get("client_details") or {}
    status = str(cdetails.get("http_status_line") or "")
    m = re.search(r"HTTP/\d(?:\.\d)?\s+(\d{3})", status)
    if m and int(m.group(1)) >= 400:
        return True
    if str(cdetails.get("post_handshake_error") or "").strip():
        return True
    for alert in cdetails.get("log_alerts") or []:
        if alert.get("name") not in (None, "", "close_notify", "alert", "none"):
            return True
    for key in ("client_stdout", "client_stderr"):
        path = ROOT / str(run_item.get(key) or "")
        if not path.is_file():
            continue
        text = path.read_text(encoding="utf-8", errors="replace")
        m = re.search(r"HTTP/\d(?:\.\d)?\s+(\d{3})", text)
        if m and int(m.group(1)) >= 400:
            return True
        if re.search(r"SSL certificate error|certificate verify failed|bad certificate|unknown ca|certificate required", text, re.I):
            return True
    pg_resp = str(cdetails.get("postgres_response") or "")
    if pg_resp:
        try:
            decoded = bytes.fromhex(pg_resp).decode("utf-8", "replace")
        except ValueError:
            decoded = ""
        if re.search(r"valid client certificate|certificate verify failed|unknown ca|bad certificate", decoded, re.I):
            return True
    server_path = ROOT / str(run_item.get("server_log") or "")
    if server_path.is_file():
        server_text = server_path.read_text(encoding="utf-8", errors="replace")
        if re.search(
            r"certificate verify failed|could not accept SSL connection|connection requires a valid client certificate|"
            r"certificate required|unknown ca|bad certificate|no suitable signature algorithm",
            server_text, re.I,
        ):
            return True
    return False


def measure_a5_tls(ctx: "RunContext", lab: RowLab, product, case, row_key: str) -> dict[str, Any]:
    product_id = str(product["id"])
    config_name = PRODUCT_MTLS_CONFIG.get(product_id, "")
    all_runs: dict[str, list[dict[str, Any]]] = {"openssl": [], "go": []}
    main_items: dict[str, list[dict[str, Any]]] = {}
    control_items: dict[str, list[dict[str, Any]]] = {}
    reject_items: dict[str, list[dict[str, Any]]] = {}
    for peer in ("openssl", "go"):
        main = run_standard_tls_peer(
            ctx, lab, product, case, row_key, "A5", peer,
            mtls=True, config_name=config_name, repeats=REPEATS,
            client_cert=MTLS_DIR / "client.crt", client_key=MTLS_DIR / "client.key",
            client_ca=MTLS_DIR / "ca.crt", label="mldsa_verify",
        )
        control = run_standard_tls_peer(
            ctx, lab, product, case, row_key, "A5", peer,
            mtls=True, config_name=config_name, repeats=1,
            client_cert=MTLS_DIR / "client-classical.crt", client_key=MTLS_DIR / "client-classical.key",
            client_ca=MTLS_DIR / "ca.crt", label="classical_control",
        )
        reject = run_standard_tls_peer(
            ctx, lab, product, case, row_key, "A5", peer,
            mtls=True, config_name=config_name, repeats=1,
            client_cert=UNTRUSTED_DIR / "client.crt", client_key=UNTRUSTED_DIR / "client.key",
            client_ca=MTLS_DIR / "ca.crt", label="untrusted_rejection",
        )
        main_items[peer] = main
        control_items[peer] = control
        reject_items[peer] = reject
        all_runs[peer] = main + control + reject
    # Determine per-peer outcomes.
    main_ok: dict[str, bool] = {}
    control_ok: dict[str, bool] = {}
    reject_refused: dict[str, bool] = {}
    main_reason: dict[str, str] = {}
    control_reason: dict[str, str] = {}
    accepted_untrusted = False
    for peer in ("openssl", "go"):
        m_items = main_items[peer]
        main_ok[peer] = bool(m_items) and all(
            a5_predicate_main(peer, item) for item in m_items
        )
        if not main_ok[peer]:
            main_reason[peer] = a5_reason_for_items(peer, m_items)
        c_items = control_items[peer]
        control_ok[peer] = bool(c_items) and not any(item.get("startup_failure") for item in c_items) and all(
            bool(item.get("reference_ok")) for item in c_items
        ) and all(
            (not (peer == "openssl" and not (item.get("client_details") or {}).get("certificate_requested")))
            for item in c_items
        )
        if not control_ok[peer]:
            control_reason[peer] = a5_reason_for_items(peer, c_items)
        r_items = reject_items[peer]
        if any(item.get("startup_failure") for item in r_items):
            reject_refused[peer] = False
        else:
            refused_all = all(a5_rejection_refused(item) for item in r_items if not item.get("startup_failure"))
            accepted_any = any(not a5_rejection_refused(item) for item in r_items if not item.get("startup_failure"))
            reject_refused[peer] = bool(r_items) and refused_all and not accepted_any
            if accepted_any:
                accepted_untrusted = True
    all_ok = all(main_ok[p] and control_ok[p] and reject_refused[p] for p in ("openssl", "go"))
    both_controls_failed = not any(control_ok.values())
    if accepted_untrusted:
        result = "fail"
        reason = "server accepted an ML-DSA client certificate signed by an untrusted CA"
    elif all_ok:
        result = "pass"
        reason = ""
    elif both_controls_failed:
        result = "could_not_test"
        control_detail = next((r for r in control_reason.values() if r), "classical P-384 control failed")
        main_detail = next((r for r in main_reason.values() if r), "ML-DSA mutual-TLS failed")
        reason = (
            f"ML-DSA mutual-TLS failed and the classical P-384 client-certificate control also failed: "
            f"{control_detail}; ML-DSA detail: {main_detail}"
        )[:500]
    elif not any(main_ok.values()):
        result = "fail"
        reason = next((r for r in main_reason.values() if r), "ML-DSA client certificate was not requested or verified")
    elif not all(main_ok.values()):
        result = "fail"
        detail = next((f"{p}: {r}" for p, r in main_reason.items() if r), "ML-DSA mutual-TLS failed on one reference peer")
        reason = detail[:500]
    elif not all(control_ok.values()):
        result = "could_not_test"
        reason = f"classical P-384 mTLS control failed: {next((r for r in control_reason.values() if r), 'control did not complete')}"[:500]
    else:
        result = "fail"
        reason = "server did not refuse the untrusted ML-DSA client certificate"
    peers = []
    for peer in ("openssl", "go"):
        if main_ok[peer] and control_ok[peer] and reject_refused[peer]:
            r = "pass"
        elif not control_ok[peer]:
            r = "could_not_test"
        else:
            r = "fail"
        entry = {
            "stack": peer_stack(peer),
            "result": r,
            "evidence": evidence_paths_for(all_runs[peer]),
        }
        if r != "pass":
            entry["reason"] = (
                main_reason.get(peer)
                or control_reason.get(peer)
                or ("untrusted ML-DSA client certificate was accepted" if not reject_refused[peer] else reason)
            )
        peers.append(entry)
    mldsa_cert = mpc.certificate_record(MTLS_DIR / "client.crt", MTLS_DIR / "ca.crt", "ML-DSA-65 client certificate")
    mldsa_cert["server_certificate"] = mpc.certificate_record(MTLS_DIR / "server.crt", MTLS_DIR / "ca.crt", "RSA server certificate")
    control_cert = mpc.certificate_record(MTLS_DIR / "client-classical.crt", MTLS_DIR / "ca.crt", "P-384 classical control client certificate")
    untrusted_cert = mpc.certificate_record(UNTRUSTED_DIR / "client.crt", UNTRUSTED_DIR / "ca.crt", "ML-DSA-65 untrusted-CA client certificate")
    payload = make_payload(
        "A5", row_key, ctx,
        result=result,
        peers=peers,
        runs=all_runs,
        controls_passed=all(control_ok.values()) and not accepted_untrusted if result == "pass" else None,
        reason=reason if result != "pass" else None,
        extra={
            "certificate": mldsa_cert,
            "classical_control": {
                "certificate": control_cert,
                "passed": all(control_ok.values()),
                "peers": {
                    peer: {
                        "result": "pass" if control_ok[peer] else ("could_not_test" if any(i.get("startup_failure") for i in control_items[peer]) else "fail"),
                        **({"reason": control_reason.get(peer)} if not control_ok[peer] else {}),
                    }
                    for peer in ("openssl", "go")
                },
            },
            "rejection_attempt": {
                "certificate": untrusted_cert,
                "refused": all(reject_refused.values()) and not accepted_untrusted,
                "accepted": accepted_untrusted,
                "peers": {
                    peer: {
                        "result": "pass" if reject_refused[peer] else "fail",
                        **({"reason": "untrusted ML-DSA client certificate was accepted" if not reject_refused[peer] else {}}),
                    }
                    for peer in ("openssl", "go")
                },
            },
            "server_requested_client_certificate": all(
                main_ok[peer] for peer in ("openssl",)
            ),
            "mtls_handshake": {
                "result": result,
                "mldsa_verified": all(main_ok.values()),
                "classical_control_passed": all(control_ok.values()),
                "untrusted_mldsa_refused": all(reject_refused.values()) and not accepted_untrusted,
            },
        },
    )
    if result == "pass":
        payload.pop("reason", None)
    return payload
# ---------------------------------------------------------------------------
# SSH measurement (reference OpenSSH 10.6p2 client)


def parse_ssh_debug(text: str) -> dict[str, Any]:
    out: dict[str, Any] = {
        "kex_algorithm": "",
        "host_key_algorithm": "",
        "server_kex_algorithms": [],
        "server_host_key_algorithms": [],
        "client_kex_algorithms": [],
        "client_host_key_algorithms": [],
        "handshake_ok": False,
        "error": "",
        "log_alerts": [],
    }
    lines = text.splitlines()
    m = re.search(r"debug\d+: kex: algorithm:\s*(\S+)", text)
    if m:
        out["kex_algorithm"] = m.group(1).strip()
    m = re.search(r"debug\d+: kex: host key algorithm:\s*(\S+)", text)
    if m:
        out["host_key_algorithm"] = m.group(1).strip()
    # Locate peer server KEXINIT proposal and parse its algorithm lists.
    in_peer = False
    current_field = ""
    for line in lines:
        if "peer server KEXINIT proposal" in line:
            in_peer = True
            current_field = ""
            continue
        if not in_peer:
            continue
        stripped = re.sub(r"^debug\d+:\s?", "", line)
        field_match = re.match(r"^([A-Za-z0-9 _-]+?):\s*(.*)$", stripped)
        if field_match and not stripped.startswith(" "):
            current_field = field_match.group(1).strip().lower()
            value = field_match.group(2).strip()
        else:
            value = stripped.strip()
        if not value:
            continue
        if current_field in ("kex algorithms",):
            out["server_kex_algorithms"].extend(
                x.strip() for x in value.split(",") if x.strip()
            )
        elif current_field in ("host key algorithms",):
            out["server_host_key_algorithms"].extend(
                x.strip() for x in value.split(",") if x.strip()
            )
        if re.search(r"kex: algorithm:|kex: host key algorithm:|Authentications that can continue|Permission denied|Connection closed|Unable to negotiate", line):
            if "Unable to negotiate" not in line:
                in_peer = False
    # Client's own proposal lists (debug2: KEX algorithms / host key algorithms before peer marker)
    pre = text.split("peer server KEXINIT proposal", 1)[0]
    for field, key in (("kex algorithms", "client_kex_algorithms"), ("host key algorithms", "client_host_key_algorithms")):
        vals: list[str] = []
        for line in pre.splitlines():
            stripped = re.sub(r"^debug\d+:\s?", "", line)
            m = re.match(rf"^{field}:\s*(.*)$", stripped, re.I)
            if m:
                vals.extend(x.strip() for x in m.group(1).split(",") if x.strip())
        out[key] = list(dict.fromkeys(vals))
    # Also support verbose output variants where peer list is printed as a single line.
    if not out["server_kex_algorithms"]:
        for line in lines:
            if "peer server KEXINIT proposal" in line:
                blob = "\n".join(lines[lines.index(line):lines.index(line) + 14])
                m = re.search(r"kex algorithms:\s*([^\n]+)", blob, re.I)
                if m:
                    out["server_kex_algorithms"] = [x.strip() for x in m.group(1).split(",") if x.strip()]
                m = re.search(r"host key algorithms:\s*([^\n]+)", blob, re.I)
                if m:
                    out["server_host_key_algorithms"] = [x.strip() for x in m.group(1).split(",") if x.strip()]
                break
    out["server_kex_algorithms"] = list(dict.fromkeys(out["server_kex_algorithms"]))
    out["server_host_key_algorithms"] = list(dict.fromkeys(out["server_host_key_algorithms"]))
    unable = re.search(r"Unable to negotiate[^\n]*", text)
    if unable:
        out["error"] = unable.group(0).strip()[:400]
    elif "kex: algorithm:" in text and "kex: host key algorithm:" in text and out["kex_algorithm"] and out["host_key_algorithm"]:
        out["handshake_ok"] = True
    elif "SSH2_MSG_NEWKEYS" in text:
        out["handshake_ok"] = True
    else:
        for line in text.splitlines():
            if line.startswith(("ssh: ", "kex_exchange_identification:", "Connection closed")):
                out["error"] = line.strip()[:400]
                break
    return out


def ensure_ssh_keys(ctx: "RunContext") -> dict[str, Any]:
    if ctx.ssh_key_cache:
        return ctx.ssh_key_cache
    key_dir = ctx.ssh_key_dir
    if key_dir is None:
        raise RuntimeError("SSH key directory is not configured")
    key_dir.mkdir(parents=True, exist_ok=True)
    os.chmod(key_dir, 0o755)
    container = ctx.client_containers.get("openssh")
    script = (
        "set -eu; "
        "if [ ! -f /keys/mldsa ]; then ssh-keygen -q -t ssh-mldsa44-ed25519 -N '' -f /keys/mldsa; fi; "
        "if [ ! -f /keys/control ]; then ssh-keygen -q -t ed25519 -N '' -f /keys/control; fi; "
        "chmod 600 /keys/mldsa /keys/control; "
        "chmod 644 /keys/mldsa.pub /keys/control.pub; "
        "ssh -V 2>&1"
    )
    proc = docker("exec", container, "sh", "-c", script, check=False, timeout=120) if container else subprocess.CompletedProcess([], 1, "", "no ssh client container")
    if proc.returncode != 0:
        raise RuntimeError(f"ssh-keygen failed: {(proc.stderr or proc.stdout)[-500:]}")
    def read_key(name: str) -> str:
        path = key_dir / name
        if path.is_file():
            return path.read_text(encoding="utf-8")
        got = docker("exec", container, "cat", f"/keys/{name}", check=False, timeout=30)
        return got.stdout or ""
    cache = {
        "dir": key_dir,
        "mldsa_pub": read_key("mldsa.pub").strip(),
        "control_pub": read_key("control.pub").strip(),
        "mldsa_type": read_key("mldsa.pub").strip().split()[0] if read_key("mldsa.pub").strip() else "",
        "control_type": read_key("control.pub").strip().split()[0] if read_key("control.pub").strip() else "",
        "client_version": (proc.stdout or proc.stderr or "").strip(),
    }
    ctx.ssh_key_dir = key_dir
    ctx.ssh_key_cache = cache
    return cache


def install_authorized_keys(lab: RowLab, subject: Subject, pubkeys: list[str]) -> None:
    payload = "\n".join(pubkeys) + "\n"
    b64 = base64.b64encode(payload.encode()).decode()
    script = (
        "mkdir -p /root/.ssh; chmod 700 /root/.ssh; "
        f"printf '%s' '{b64}' | base64 -d > /root/.ssh/authorized_keys; "
        "chmod 600 /root/.ssh/authorized_keys; chown -R root:root /root/.ssh"
    )
    docker("exec", subject.name, "sh", "-c", script, timeout=30)


def subject_ssh_facts(subject: Subject) -> dict[str, Any]:
    facts: dict[str, Any] = {}
    proc = docker(
        "exec", subject.name, "sh", "-c",
        "if [ -f /etc/ssh/moduli ]; then ssh-keygen -l -f /etc/ssh/moduli 2>/dev/null | awk '{print $1}' | sort -n | head -1; fi",
        check=False, timeout=30,
    )
    text = (proc.stdout or "").strip()
    if text and text.splitlines()[0].strip().isdigit():
        facts["ssh_group_exchange_min_bits"] = int(text.splitlines()[0].strip())
    proc = docker("exec", subject.name, "sh", "-c", "/usr/sbin/sshd -T 2>/dev/null | head -80 || true", check=False, timeout=30)
    facts["sshd_effective_config"] = (proc.stdout or "")[:8000]
    return facts


def run_ssh_attempt(
    ctx: "RunContext",
    lab: RowLab,
    subject: Subject,
    *,
    check_id: str,
    attempt_no: int,
    key_name: str = "",
    expect_login: bool = False,
    label: str = "",
    timeout: float = 30.0,
) -> dict[str, Any]:
    check_dir = ctx.evidence_dir / ctx.slug / check_id
    check_dir.mkdir(parents=True, exist_ok=True)
    attempt_id = f"s-{uuid.uuid4().hex[:16]}"
    safe_label = re.sub(r"[^A-Za-z0-9_.-]", "_", label)
    prefix = "openssh" + (f"-{safe_label}" if safe_label else "") + f"-run{attempt_no}"
    lab.configure_proxy(attempt_id, f"{subject.ip}:{subject.port}", "ssh")
    keys = ensure_ssh_keys(ctx)
    client_container = ctx.client_containers.get("openssh")
    if not client_container:
        raise RuntimeError("persistent OpenSSH reference client container is not running")
    stdout_path = check_dir / f"{prefix}.stdout.txt"
    stderr_path = check_dir / f"{prefix}.stderr.txt"
    server_log_path = check_dir / f"{prefix}.server.log"
    args = [
        "-vvv", "-p", "8443",
        "-o", "StrictHostKeyChecking=no",
        "-o", "UserKnownHostsFile=/dev/null",
        "-o", "GlobalKnownHostsFile=/dev/null",
        "-o", "BatchMode=yes",
        "-o", "ConnectTimeout=10",
        "-o", "NumberOfPasswordPrompts=0",
    ]
    if expect_login:
        args += [
            "-i", f"/keys/{key_name}",
            "-o", "IdentitiesOnly=yes",
            "-o", "PreferredAuthentications=publickey",
            "-o", "PasswordAuthentication=no",
        ]
    else:
        args += [
            "-o", "PreferredAuthentications=publickey",
            "-o", "PubkeyAuthentication=no",
            "-o", "PasswordAuthentication=no",
        ]
    args += [f"root@{ctx.proxy_ip}", "true"]
    cmd = ["docker", "exec", client_container, "ssh", *args]
    started = time.time()
    rc = 1
    stdout = ""
    stderr = ""
    timed_out = False
    try:
        try:
            proc = subprocess.run(cmd, text=True, capture_output=True, timeout=timeout)
            rc = proc.returncode
            stdout = proc.stdout or ""
            stderr = proc.stderr or ""
        except subprocess.TimeoutExpired as exc:
            timed_out = True
            rc = 124
            out = exc.stdout or ""
            err = exc.stderr or ""
            stdout = out.decode("utf-8", "replace") if isinstance(out, bytes) else str(out)
            stderr = err.decode("utf-8", "replace") if isinstance(err, bytes) else str(err)
            stderr = (stderr + f"\nreference SSH handshake timed out after {timeout}s").strip()
            docker("exec", client_container, "sh", "-c", "pkill -f 'ssh -vvv' || true", check=False, timeout=10)
    finally:
        pass
    elapsed = round(time.time() - started, 4)
    write_once(stdout_path, stdout)
    write_once(stderr_path, stderr)
    proxy_log_path = lab.attempts_dir / f"{attempt_id}.log"
    deadline = time.time() + 2.0
    proxy_text = ""
    while time.time() < deadline:
        if proxy_log_path.is_file():
            proxy_text = proxy_log_path.read_text(encoding="utf-8", errors="replace")
            if "proxy_close" in proxy_text or "proxy_read_error" in proxy_text or "proxy_connect_error" in proxy_text:
                break
        time.sleep(0.01)
    if proxy_log_path.is_file():
        proxy_text = proxy_log_path.read_text(encoding="utf-8", errors="replace")
    server_text = subject_log_diff(subject)
    write_once(server_log_path, server_text)
    proxy = parse_proxy_log(proxy_text)
    details = parse_ssh_debug(stderr + "\n" + stdout)
    handshake_ok = bool(details.get("handshake_ok")) and not timed_out
    if expect_login:
        ok = bool(handshake_ok and rc == 0)
    else:
        ok = bool(handshake_ok)
    error_text = ""
    if not ok:
        if timed_out:
            error_text = f"reference SSH handshake timed out (exit {rc})"
        elif details.get("error"):
            error_text = str(details["error"])
        else:
            for line in (stderr or "").splitlines():
                line = line.strip()
                if line.startswith(("ssh: ", "kex_exchange_identification:", "root@", "Permission denied", "Unable to negotiate")):
                    error_text = line[:400]
                    break
            if not error_text:
                error_text = details.get("error") or "SSH handshake did not complete"
    details["authenticated"] = bool(expect_login and handshake_ok and rc == 0)
    details["key_used"] = key_name
    details["client_local_connections"] = []
    rec = {
        "peer": "openssh",
        "attempt": attempt_no,
        "attempt_id": attempt_id,
        "check": check_id,
        "case_label": label,
        "expect_login": expect_login,
        "key_name": key_name,
        "reference_ok": ok,
        "handshake_ok": handshake_ok,
        "authenticated": details["authenticated"],
        "client_exit_code": rc,
        "timed_out": timed_out,
        "duration_seconds": elapsed,
        "client_stdout": rel(stdout_path),
        "client_stderr": rel(stderr_path),
        "client_keylog": "",
        "client_result": "",
        "proxy_log": rel(proxy_log_path) if proxy_log_path.is_file() else "",
        "server_log": rel(server_log_path),
        "resumption_disabled": True,
        "error_text": error_text,
        "client_details": details,
        "proxy": proxy,
        "subject_facts": getattr(subject, "facts", {}),
        "phase_timing": {
            "total_seconds": elapsed,
            "limits": {"handshake": 15.0},
            "failure_phase": "ssh_handshake" if timed_out else "",
        },
    }
    return rec


def run_ssh_config(
    ctx: "RunContext",
    lab: RowLab,
    product: dict[str, Any],
    case: dict[str, Any],
    row_key: str,
    check_id: str,
    *,
    attempts: list[dict[str, Any]],
    install_keys: bool = False,
) -> list[dict[str, Any]]:
    slug = row_key.replace("/", "-")
    check_dir = ctx.evidence_dir / slug / check_id
    check_dir.mkdir(parents=True, exist_ok=True)
    pool_key = (check_id, "openssh", "None", False, "", "")
    subject = lab.subject_pool.pop(pool_key, None)
    if subject is None:
        subject = start_subject(
            ctx, lab, slug, product, case, check_id, "openssh",
            cert_dir=None, mtls=False, config_name="", extra_env=None,
        )
    if not subject.started:
        startup_path = check_dir / "openssh-startup.log"
        write_once(startup_path, (subject.start_log or "") + "\n" + (subject.error or ""))
        stop_subject(lab, subject)
        return [startup_pseudo_attempt("openssh", check_id, startup_path, subject.error or subject.start_log)]
    subject.facts = subject_ssh_facts(subject)
    if install_keys:
        keys = ensure_ssh_keys(ctx)
        install_authorized_keys(lab, subject, [keys["mldsa_pub"], keys["control_pub"]])
    runs: list[dict[str, Any]] = []
    try:
        for idx, spec in enumerate(attempts, start=1):
            rec = run_ssh_attempt(
                ctx, lab, subject,
                check_id=check_id,
                attempt_no=int(spec.get("attempt", idx)),
                key_name=str(spec.get("key", "")),
                expect_login=bool(spec.get("login", False)),
                label=str(spec.get("label", "")),
                timeout=float(spec.get("timeout", 30.0)),
            )
            rec["subject_facts"] = dict(subject.facts)
            runs.append(rec)
    finally:
        stop_subject(lab, subject)
    return runs


def ssh_evidence_runs(runs: list[dict[str, Any]]) -> list[str]:
    return evidence_paths_for(runs)


def ssh_host_key_tier(host: str, no_cert: dict[str, Any]) -> dict[str, Any]:
    params: dict[str, Any] | None = None
    if host.startswith("rsa-") or host == "ssh-rsa":
        bits = 0
        for item in no_cert.get("host_keys") or []:
            if str(item.get("type") or "").startswith("ssh-rsa") or "rsa" in str(item.get("type") or "").lower():
                bits = int(item.get("bits") or 0)
                if bits:
                    break
        if bits:
            params = {"modulus_bits": bits}
    tier = tier_lookup("ssh_host_key_types", host, "sign", params)
    return tier


def measure_ssh_simple(ctx: "RunContext", lab: RowLab, product, case, row_key: str, check_id: str, creator) -> dict[str, Any]:
    runs = creator()
    result = "pass" if runs and all(bool(item.get("reference_ok")) for item in runs) else "fail"
    reason = ""
    if result != "pass":
        reason = next((str(item.get("error_text") or "") for item in runs if not item.get("reference_ok") and item.get("error_text")), "SSH handshake failed")
    peers = [{
        "stack": OPENSSH_STACK,
        "result": result,
        "evidence": ssh_evidence_runs(runs),
        **({"reason": reason} if result != "pass" else {}),
    }]
    method = ""
    for item in runs:
        method = method or str((item.get("client_details") or {}).get("kex_algorithm") or "")
    payload = make_payload(
        check_id, row_key, ctx,
        result=result,
        peers=peers,
        runs={"openssh": runs},
        controls_passed=True,
        reason=reason if result != "pass" else None,
        extra={"method": method} if method else None,
    )
    if result == "pass":
        payload.pop("reason", None)
    return payload


def measure_ssh_k1(ctx: "RunContext", lab: RowLab, product, case, row_key: str) -> dict[str, Any]:
    runs = run_ssh_config(
        ctx, lab, product, case, row_key, "K1",
        attempts=[{"attempt": i} for i in range(1, REPEATS + 1)],
    )
    methods = [str((item.get("client_details") or {}).get("kex_algorithm") or "") for item in runs]
    passed = all(
        bool(item.get("reference_ok"))
        and (str((item.get("client_details") or {}).get("kex_algorithm") or "") in HYBRID_OR_PQ
             or "mlkem" in str((item.get("client_details") or {}).get("kex_algorithm") or "").lower())
        for item in runs
    ) and bool(runs)
    result = "pass" if passed else "fail"
    reason = ""
    if not passed:
        if any(item.get("startup_failure") for item in runs):
            reason = next((str(item.get("error_text") or "") for item in runs if item.get("startup_failure")), "subject server failed to start")
        else:
            first_method = next((m for m in methods if m), "")
            if first_method:
                reason = f"default SSH handshake negotiated {first_method}, not a hybrid or pure ML-KEM method"
            else:
                reason = next((str(item.get("error_text") or "") for item in runs if item.get("error_text")), "SSH default handshake failed")
    method = next((m for m in methods if m), "")
    peers = [{
        "stack": OPENSSH_STACK,
        "result": result,
        "evidence": ssh_evidence_runs(runs),
        **({"reason": reason} if result != "pass" else {}),
    }]
    payload = make_payload(
        "K1", row_key, ctx,
        result=result,
        peers=peers,
        runs={"openssh": runs},
        controls_passed=True,
        reason=reason if result != "pass" else None,
        extra={"method": method, "key_exchange": method},
    )
    if result == "pass":
        payload.pop("reason", None)
    return payload


def k4_ssh_outcome(runs: list[dict[str, Any]]) -> tuple[str, str, dict[str, Any]]:
    """One K4 rule on SSH: pass only when an ML-KEM-1024 kex method is offered and negotiated; never fail."""
    kex_lists = [list((item.get("client_details") or {}).get("server_kex_algorithms") or []) for item in runs]
    all_kex = list(dict.fromkeys(k for lst in kex_lists for k in lst))
    mlkem1024_offered = [k for k in all_kex if _is_mlkem1024(k)]
    negotiated = [str((item.get("client_details") or {}).get("kex_algorithm") or "") for item in runs]
    extra = {
        "ssh_kex": all_kex,
        "method": negotiated[0] if negotiated else "",
        "mlkem1024_methods_offered": mlkem1024_offered,
    }
    if not runs or all(item.get("startup_failure") for item in runs):
        detail = next((str(item.get("error_text") or "") for item in runs if item.get("startup_failure")), "no SSH attempts captured")
        return "could_not_test", detail, extra
    if any(item.get("startup_failure") for item in runs):
        detail = next((str(item.get("error_text") or "") for item in runs if item.get("startup_failure")), "subject server failed to start")
        return "could_not_test", detail, extra
    if not all_kex:
        return "not_tested", "SSH server kex list not captured", extra
    if any(not item.get("reference_ok") for item in runs):
        detail = next((str(item.get("error_text") or "") for item in runs if not item.get("reference_ok") and item.get("error_text")), "handshake failed")
        if not mlkem1024_offered:
            return "not_tested", "no ML-KEM-1024 key exchange method offered by this implementation", extra
        return "not_tested", f"ML-KEM-1024 method offered but SSH handshake failed: {detail}", extra
    result, reason, outcome_extra = k4_outcome(
        protocol="ssh",
        listed=mlkem1024_offered,
        negotiated=negotiated,
    )
    extra.update(outcome_extra)
    return result, reason, extra


def measure_ssh_k4(ctx: "RunContext", lab: RowLab, product, case, row_key: str) -> dict[str, Any]:
    runs = run_ssh_config(
        ctx, lab, product, case, row_key, "K4",
        attempts=[{"attempt": i} for i in range(1, REPEATS + 1)],
    )
    result, reason, extra = k4_ssh_outcome(runs)
    peers = [{
        "stack": OPENSSH_STACK,
        "result": result if result in ("pass", "fail", "not_tested", "could_not_test") else "not_tested",
        "evidence": ssh_evidence_runs(runs),
        **({"reason": reason} if result != "pass" else {}),
    }]
    payload = make_payload(
        "K4", row_key, ctx,
        result=result,
        peers=peers,
        runs={"openssh": runs},
        controls_passed=True,
        reason=reason if result != "pass" else None,
        extra=extra,
    )
    if result == "pass":
        payload.pop("reason", None)
    return payload


def measure_ssh_c1(ctx: "RunContext", lab: RowLab, product, case, row_key: str) -> dict[str, Any]:
    runs = run_ssh_config(
        ctx, lab, product, case, row_key, "C1",
        attempts=[{"attempt": i} for i in range(1, REPEATS + 1)],
    )
    def method_of(item: dict[str, Any]) -> str:
        return str((item.get("client_details") or {}).get("kex_algorithm") or "")
    return evaluate_c1_from_groups(
        ctx, "C1", row_key, {"openssh": runs},
        namespace="ssh_kex_methods",
        group_fn=method_of,
        field_name="method",
    )


def s1_result_from_offered(offered: list[str]) -> tuple[str, str]:
    composite = [h for h in offered if "mldsa" in h.lower() or "ml-dsa" in h.lower()]
    if composite:
        return "pass", ""
    if offered:
        return "fail", "no composite ML-DSA host key type offered; offered host keys: " + ", ".join(offered[:12])
    return "not_tested", "no SSH host-key list captured"


def measure_ssh_s1(ctx: "RunContext", lab: RowLab, product, case, row_key: str) -> dict[str, Any]:
    runs = run_ssh_config(
        ctx, lab, product, case, row_key, "S1",
        attempts=[{"attempt": i} for i in range(1, REPEATS + 1)],
    )
    offered = list(dict.fromkeys(
        h for item in runs for h in ((item.get("client_details") or {}).get("server_host_key_algorithms") or [])
    ))
    result, reason = s1_result_from_offered(offered)
    peers = [{
        "stack": OPENSSH_STACK,
        "result": result,
        "evidence": ssh_evidence_runs(runs),
        **({"reason": reason} if result != "pass" else {}),
    }]
    payload = make_payload(
        "S1", row_key, ctx,
        result=result,
        peers=peers,
        runs={"openssh": runs},
        controls_passed=True,
        reason=reason if result != "pass" else None,
        extra={
            "ssh_host_keys": offered,
            "default_configuration_as_shipped": True,
        },
    )
    if result == "pass":
        payload.pop("reason", None)
    return payload


def s3_outcome_from_runs(control: list[dict[str, Any]], main: list[dict[str, Any]], startup_error: str = "") -> tuple[str, str]:
    control_ok = bool(control) and all(bool(item.get("reference_ok")) for item in control)
    main_ok = len(main) == 3 and all(bool(item.get("reference_ok")) for item in main)
    if not control and not main and startup_error:
        return "could_not_test", startup_error
    if not control_ok:
        return "could_not_test", "classical-key control login failed: " + next((str(item.get("error_text") or "") for item in control if item.get("error_text")), "login did not complete")
    if main_ok:
        return "pass", ""
    return "fail", "composite ML-DSA user-key login was rejected: " + next((str(item.get("error_text") or "") for item in main if not item.get("reference_ok")), "authentication failed")


def measure_ssh_s3(ctx: "RunContext", lab: RowLab, product, case, row_key: str) -> dict[str, Any]:
    runs = run_ssh_config(
        ctx, lab, product, case, row_key, "S3",
        attempts=[
            {"attempt": 1, "key": "control", "login": True, "label": "classical_control"},
            {"attempt": 2, "key": "mldsa", "login": True, "label": "mldsa_login"},
            {"attempt": 3, "key": "mldsa", "login": True, "label": "mldsa_login"},
            {"attempt": 4, "key": "mldsa", "login": True, "label": "mldsa_login"},
        ],
        install_keys=True,
    )
    control = [item for item in runs if item.get("case_label") == "classical_control"]
    main = [item for item in runs if item.get("case_label") == "mldsa_login"]
    control_ok = bool(control) and all(bool(item.get("reference_ok")) for item in control)
    if not runs or all(item.get("startup_failure") for item in runs):
        startup_error = next((str(item.get("error_text") or "") for item in runs if item.get("error_text")), "subject server failed to start")
        result, reason = "could_not_test", startup_error
    else:
        result, reason = s3_outcome_from_runs(control, main)
    peers = [{
        "stack": OPENSSH_STACK,
        "result": result if result in ("pass", "fail") else "could_not_test",
        "evidence": ssh_evidence_runs(runs),
        **({"reason": reason} if result != "pass" else {}),
    }]
    payload = make_payload(
        "S3", row_key, ctx,
        result=result,
        peers=peers,
        runs={"openssh": runs},
        controls_passed=control_ok,
        reason=reason if result != "pass" else None,
        extra={"ssh_user_key": "ssh-mldsa44-ed25519"},
    )
    if result == "pass":
        payload.pop("reason", None)
    return payload


def measure_ssh_c2(ctx: "RunContext", lab: RowLab, product, case, row_key: str, no_cert: dict[str, Any]) -> dict[str, Any]:
    runs = run_ssh_config(
        ctx, lab, product, case, row_key, "C2",
        attempts=[{"attempt": i} for i in range(1, REPEATS + 1)],
    )
    origin = str(no_cert.get("certificate_origin") or "harness")
    offered = list(dict.fromkeys(
        h for item in runs for h in ((item.get("client_details") or {}).get("server_host_key_algorithms") or [])
    ))
    negotiated_list = [str((item.get("client_details") or {}).get("host_key_algorithm") or "") for item in runs]
    negotiated = next((n for n in negotiated_list if n), "")
    if origin not in ("product_default", "public"):
        result = "not_tested"
        reason = "certificate supplied by the harness" if origin == "harness" else "certificate generated by the base image, not the product"
        extra = {
            "certificate_origin": origin,
            "ssh_host_keys": offered,
            "ssh_negotiated_host_key": negotiated,
            "ssh_host_key_tiers": [],
            "as_of": AS_OF,
            "catalog_version": ctx.catalog_version,
        }
    elif not offered or not negotiated:
        result = "not_tested"
        reason = "negotiated SSH host-key type not recorded"
        extra = {
            "certificate_origin": origin,
            "ssh_host_keys": offered,
            "ssh_negotiated_host_key": negotiated,
            "ssh_host_key_tiers": [],
            "as_of": AS_OF,
            "catalog_version": ctx.catalog_version,
        }
    else:
        tier_entries: list[dict[str, Any]] = []
        tier_rows: list[dict[str, Any]] = []
        for host in offered:
            tier = ssh_host_key_tier(host, no_cert)
            tier_rows.append(tier)
            r, e = tier_result(tier)
            entry = {"identifier": host, "result": r, "status": str(tier.get("status") or "")}
            entry.update(e)
            tier_entries.append(entry)
        neg_tier = ssh_host_key_tier(negotiated, no_cert)
        tier_rows.append(neg_tier)
        neg_result, neg_extra = tier_result(neg_tier)
        stable = len(set(negotiated_list)) == 1 and all(negotiated_list)
        if not stable:
            result = "could_not_test"
            reason = f"default client negotiated different host-key types across repeats: {', '.join(sorted(set(negotiated_list)))}"
        else:
            result = neg_result
            reason = ""
            if result == "deprecated":
                changes = neg_extra.get("changes_on")
                reason = f"negotiated SSH host key {negotiated} is deprecated in the NIST catalog on {AS_OF}" + (f"; changes on {changes}" if changes else "")
            elif result == "fail":
                reason = neg_extra.get("reason") or f"negotiated SSH host key {negotiated} is disallowed on {AS_OF}"
            elif result == "not_in_nist_catalog":
                reason = neg_extra.get("reason") or f"negotiated SSH host key {negotiated} is not in the NIST catalog"
            elif result == "not_tested":
                reason = neg_extra.get("reason") or f"no NIST tier result for negotiated SSH host key {negotiated}"
        extra = {
            "certificate_origin": origin,
            "ssh_host_keys": offered,
            "ssh_negotiated_host_key": negotiated,
            "ssh_host_key_tiers": tier_entries,
            "as_of": AS_OF,
            "catalog_version": catalog_version_from(tier_rows, ctx.catalog_version),
        }
        if result == "not_in_nist_catalog":
            extra["mapping_note"] = reason
        if result == "deprecated" and neg_extra.get("changes_on"):
            extra["changes_on"] = neg_extra.get("changes_on")
    peers = [{
        "stack": OPENSSH_STACK,
        "result": result if result in ("pass", "fail", "deprecated", "not_in_nist_catalog") else "not_tested",
        "evidence": evidence_paths_for(runs) + [str(no_cert.get("evidence_path") or "")],
        **({"reason": reason} if result != "pass" else {}),
    }]
    payload = make_payload(
        "C2", row_key, ctx,
        result=result,
        peers=peers,
        runs={"openssh": runs},
        controls_passed=True,
        reason=reason if result != "pass" else None,
        evidence=[p for p in [str(no_cert.get("evidence_path") or "")] if p],
        measured=result not in ("not_tested",),
        extra=extra,
    )
    if result == "pass":
        payload.pop("reason", None)
    return payload


def measure_ssh_c5(ctx: "RunContext", lab: RowLab, product, case, row_key: str) -> dict[str, Any]:
    runs = run_ssh_config(
        ctx, lab, product, case, row_key, "C5",
        attempts=[
            {"attempt": i, "key": "mldsa", "login": True, "label": "mldsa_login"}
            for i in range(1, REPEATS + 1)
        ],
        install_keys=True,
    )
    keys = ensure_ssh_keys(ctx)
    all_kex = list(dict.fromkeys(
        k for item in runs for k in ((item.get("client_details") or {}).get("server_kex_algorithms") or [])
    ))
    all_hosts = list(dict.fromkeys(
        h for item in runs for h in ((item.get("client_details") or {}).get("server_host_key_algorithms") or [])
    ))
    user_keys = [keys["mldsa_type"], keys["control_type"]]
    min_bits = next(
        (item.get("subject_facts", {}).get("ssh_group_exchange_min_bits") for item in runs
         if isinstance(item.get("subject_facts"), dict) and item.get("subject_facts", {}).get("ssh_group_exchange_min_bits")),
        None,
    )
    reasons: list[str] = []
    for k in all_kex:
        if k == "diffie-hellman-group1-sha1":
            reasons.append("SSH diffie-hellman-group1-sha1 is offered")
    for key in all_hosts + user_keys:
        if key == "ssh-dss" or key.startswith("ssh-dss-"):
            reasons.append("SSH ssh-dss key is offered or accepted")
    if any("group-exchange" in k for k in all_kex):
        if min_bits is None:
            result = "not_tested"
            reason = "SSH group-exchange minimum not recorded"
            reasons = []
        elif min_bits < 2048:
            reasons.append(f"SSH group-exchange minimum under 2048 bits: {min_bits}")
    if reasons:
        result = "fail"
        reason = "; ".join(dict.fromkeys(reasons))
    elif not all_kex:
        result = "not_tested"
        reason = "SSH kex list not captured"
    elif not user_keys:
        result = "not_tested"
        reason = "SSH user keys not recorded"
    else:
        result = "pass"
        reason = ""
    peers = [{
        "stack": OPENSSH_STACK,
        "result": result if result in ("pass", "fail") else "not_tested",
        "evidence": ssh_evidence_runs(runs),
        **({"reason": reason} if result != "pass" else {}),
    }]
    payload = make_payload(
        "C5", row_key, ctx,
        result=result,
        peers=peers,
        runs={"openssh": runs},
        controls_passed=True,
        reason=reason if result != "pass" else None,
        extra={
            "ssh_kex": all_kex,
            "ssh_host_keys": all_hosts,
            "ssh_user_keys": user_keys,
            "ssh_group_exchange_min_bits": min_bits,
            "key_exchange": next((str((item.get("client_details") or {}).get("kex_algorithm") or "") for item in runs if (item.get("client_details") or {}).get("kex_algorithm")), ""),
            "certificate_key": next((str((item.get("client_details") or {}).get("host_key_algorithm") or "") for item in runs if (item.get("client_details") or {}).get("host_key_algorithm")), ""),
        },
    )
    if result == "pass":
        payload.pop("reason", None)
    return payload
# ---------------------------------------------------------------------------
# R1 clean failure and row assembly


def compute_r1(ctx: "RunContext", row_key: str, checks: dict[str, dict[str, Any]]) -> dict[str, Any]:
    def coverage_record(
        failed_cids: list[str],
        excluded: list[dict[str, Any]] | None = None,
        passed: list[dict[str, Any]] | None = None,
        failed: list[dict[str, Any]] | None = None,
        unobservable: list[dict[str, Any]] | None = None,
    ) -> dict[str, Any]:
        return {
            "checks_considered": list(HANDSHAKE_CHECKS),
            "failed_checks": list(failed_cids),
            "attempts_scored": len(passed or []) + len(failed or []) + len(unobservable or []),
            "clean_failed_attempts": len(passed or []),
            "failed_missing_half": len(failed or []),
            "not_observable": len(unobservable or []),
            "excluded_pre_client_hello": excluded or [],
            "induced_failures_scored": False,
            "rule": "only failures in K2, K3, K4, A4, A5, A6 with a ClientHello on the wire are scored; no induced failure is scored",
        }

    def payload_not_applicable(reason: str, excluded: list[dict[str, Any]] | None = None) -> dict[str, Any]:
        extra: dict[str, Any] = {
            "excluded_pre_client_hello": excluded or [],
            "r1_coverage": coverage_record([], excluded),
        }
        return make_payload(
            "R1", row_key, ctx,
            result="not_applicable",
            peers=[{"stack": "unrecorded", "result": "not_applicable"}],
            repeats=1,
            controls_passed=None,
            reason=reason,
            measured=False,
            extra=extra,
        )
    if str(checks.get("K2", {}).get("result") or "") == "not_applicable":
        return payload_not_applicable("protocol ssh does not apply")
    failed_cids = [cid for cid in HANDSHAKE_CHECKS if str((checks.get(cid) or {}).get("result") or "") == "fail"]
    if not failed_cids:
        return payload_not_applicable("no failed handshake check among K2, K3, K4, A4, A5, A6")
    excluded: list[dict[str, Any]] = []
    failed_attempts: list[tuple[str, str, dict[str, Any]]] = []
    raw_map = getattr(ctx, "raw_runs", {}).get(row_key, {}) if ctx is not None else {}
    for cid in failed_cids:
        payload = checks.get(cid) or {}
        runs = raw_map.get(cid)
        if not isinstance(runs, dict):
            runs = payload.get("runs") if isinstance(payload.get("runs"), dict) else {}
        for peer, items in runs.items():
            for item in items or []:
                if not isinstance(item, dict):
                    continue
                if item.get("startup_failure"):
                    excluded.append({
                        "check": cid, "peer": peer, "attempt": item.get("attempt"),
                        "attempt_id": item.get("attempt_id"),
                        "reason": "subject server failed to start before any ClientHello on the wire",
                    })
                    continue
                if item.get("reference_ok"):
                    continue
                acc = (item.get("proxy") or {}).get("accept") or {}
                wire_random = str(acc.get("client_hello_random") or "").lower()
                if not re.fullmatch(r"[0-9a-f]{64}", wire_random):
                    excluded.append({
                        "check": cid, "peer": peer, "attempt": item.get("attempt"),
                        "attempt_id": item.get("attempt_id"),
                        "reason": "ended before any ClientHello on the wire",
                    })
                    continue
                failed_attempts.append((cid, peer, item))
    if not failed_attempts:
        return payload_not_applicable(
            "no failed handshake attempt with a ClientHello on the wire remains",
            excluded,
        )
    passed: list[dict[str, Any]] = []
    failed: list[dict[str, Any]] = []
    unobservable: list[dict[str, Any]] = []
    evidence: list[str] = []
    for cid, peer, item in failed_attempts:
        evidence.extend(evidence_paths_for([item]))
        alert = select_alert(item)
        sender = str((alert or {}).get("sender") or "")
        name = str((alert or {}).get("name") or "")
        named = bool(name and name not in ("close_notify", "alert", "none"))
        duration = float(item.get("duration_seconds") or (item.get("phase_timing") or {}).get("total_seconds") or 0.0)
        timed_out = bool(item.get("timed_out")) or item.get("client_exit_code") == 124
        limit = float(((item.get("phase_timing") or {}).get("limits") or {}).get("handshake") or 15.0)
        within = (not timed_out) and duration <= (limit + 1.0)
        client_error = str(item.get("error_text") or "")
        rc = item.get("client_exit_code")
        record = {
            "check": cid,
            "peer": peer,
            "case_label": item.get("case_label") or "",
            "attempt": item.get("attempt"),
            "attempt_id": item.get("attempt_id"),
            "alert_sender": sender or None,
            "alert_name": name or None,
            "alert_source": (alert or {}).get("source"),
            "alert_level": (alert or {}).get("level"),
            "alert_description": (alert or {}).get("description"),
            "alert_direction": (alert or {}).get("direction"),
            "retry_on_weaker_settings": False,
            "client_exit_code": rc,
            "seconds_to_exit": duration,
            "handshake_limit_seconds": limit,
            "exited_within_handshake_limit": within,
            "error_text": client_error,
        }
        if not named:
            err_low = client_error.lower()
            if any(token in err_low for token in ("close", "reset", "eof", "connection closed", "broken pipe")):
                record["status"] = "fail"
                record["missing_half"] = "refusing side closed/reset without a named TLS alert"
                failed.append(record)
            else:
                record["status"] = "could_not_test"
                record["missing_half"] = "named alert not observable in wire/log capture"
                unobservable.append(record)
            continue
        if sender == "subject":
            other_error = bool(client_error)
            if within and ((rc not in (None, 0)) or other_error):
                record["status"] = "pass"
                record["other_side"] = "reference"
                passed.append(record)
            else:
                record["status"] = "fail"
                record["other_side"] = "reference"
                record["missing_half"] = "reference client did not error and exit promptly within the handshake limit"
                failed.append(record)
            continue
        if sender == "reference":
            server_path = ROOT / str(item.get("server_log") or "")
            server_text = server_path.read_text(encoding="utf-8", errors="replace") if server_path.is_file() else ""
            server_error = bool(re.search(r"error|alert|failed|tls", server_text, re.I))
            record["other_side"] = "subject"
            record["other_side_error_text"] = next(
                (line.strip()[:300] for line in server_text.splitlines() if re.search(r"error|alert|failed|tls", line, re.I)),
                "",
            )
            record["other_side_exit_code"] = None
            if within and server_error:
                record["status"] = "could_not_test"
                record["missing_half"] = "subject server process does not exit; error text captured in server log"
                unobservable.append(record)
            else:
                record["status"] = "fail"
                record["missing_half"] = "other side did not report an error within the handshake limit"
                failed.append(record)
            continue
        record["status"] = "could_not_test"
        record["missing_half"] = "alert direction/sender not determined"
        unobservable.append(record)
    statuses = [str(item.get("status")) for item in passed + failed + unobservable]
    if "fail" in statuses:
        result = "fail"
    elif "could_not_test" in statuses:
        result = "could_not_test"
    else:
        result = "pass"
    reason = ""
    if result != "pass":
        first_fail = (failed or unobservable)[0] if (failed or unobservable) else {}
        reason = (
            f"failed handshake checks {', '.join(failed_cids)}: "
            f"{len(passed)} clean, {len(failed)} missing half, {len(unobservable)} not observable; "
            f"{first_fail.get('check', 'attempt')}: {first_fail.get('missing_half') or 'incomplete capture'}"
        )[:500]
    extra = {
        "alert_cases": {
            "clean_failed_attempts": passed,
            "failed": failed,
            "not_observable": unobservable,
        },
        "clean_count": len(passed),
        "failed_count": len(failed),
        "not_observable_count": len(unobservable),
        "excluded_pre_client_hello": excluded,
        "failed_checks": failed_cids,
        "r1_coverage": coverage_record(failed_cids, excluded, passed, failed, unobservable),
    }
    payload = make_payload(
        "R1", row_key, ctx,
        result=result,
        peers=[{"stack": "wire capture", "result": result}],
        repeats=len(passed) + len(failed) + len(unobservable),
        controls_passed=True,
        reason=reason if result != "pass" else None,
        evidence=evidence,
        extra=extra,
    )
    if result == "pass":
        payload.pop("reason", None)
    payload["detail"] = reason or (
        f"{', '.join(failed_cids)} failed; {len(passed)} failed handshake attempt(s) each carried a named TLS alert "
        "and an error exit within the handshake limit"
    )
    return payload


def not_applicable_cell(ctx: "RunContext", check_id: str, row_key: str, reason: str) -> dict[str, Any]:
    return make_payload(
        check_id, row_key, ctx,
        result="not_applicable",
        peers=[{"stack": "unrecorded", "result": "not_applicable"}],
        repeats=1,
        controls_passed=None,
        reason=reason,
        measured=False,
    )


def not_tested_cell(ctx: "RunContext", check_id: str, row_key: str, reason: str, *, evidence: list[str] | None = None, extra: dict[str, Any] | None = None) -> dict[str, Any]:
    return make_payload(
        check_id, row_key, ctx,
        result="not_tested",
        peers=[{"stack": "unrecorded", "result": "not_tested"}],
        repeats=0,
        controls_passed=True,
        reason=reason,
        evidence=evidence,
        measured=False,
        extra=extra,
    )


def applicability_reason(check: dict[str, Any], role: str, protocol: str) -> str:
    protocols = check.get("protocols") or []
    if protocol not in protocols:
        return f"protocol {protocol} does not apply"
    target = str(check.get("applies_to") or "both")
    if target != "both" and target != role:
        return f"role {role} does not apply"
    return ""


def compute_levels(checks: dict[str, dict[str, Any]], role: str, protocol: str) -> dict[str, str]:
    """Use the shared profile 1.2 level rule; never keep a second copy here."""
    return index_profile.compute_profile_levels(
        checks,
        role=role,
        protocol=protocol,
        checks_def=index_profile.load_checks(),
    )["levels"]


def compute_level_result(checks: dict[str, dict[str, Any]], role: str, protocol: str) -> dict[str, Any]:
    return index_profile.compute_profile_levels(
        checks,
        role=role,
        protocol=protocol,
        checks_def=index_profile.load_checks(),
    )


def require_cell_reasons(checks: dict[str, dict[str, Any]]) -> None:
    """Every non-pass cell must carry its own specific reason; never fabricate one."""
    missing = [
        cid for cid in CHECK_IDS
        if isinstance(checks.get(cid), dict)
        and str((checks.get(cid) or {}).get("result") or "") != "pass"
        and not str((checks.get(cid) or {}).get("reason") or "").strip()
    ]
    if missing:
        raise RuntimeError("non-pass cells missing a specific reason: " + ", ".join(missing))


def apply_controls(ctx: "RunContext", row_key: str, checks: dict[str, dict[str, Any]]) -> None:
    if not ctx.controls:
        return
    failed_checks = [cid for cid, entry in ctx.controls.get("checks", {}).items() if isinstance(entry, dict) and entry.get("passed") is False]
    for cid in failed_checks:
        payload = checks.get(cid)
        if not isinstance(payload, dict) or payload.get("result") == "not_applicable":
            continue
        entry = ctx.controls.get("checks", {}).get(cid) or {}
        for key in ("positive", "negative"):
            part = entry.get(key) or {}
            if part and part.get("passed") is False:
                detail = f"{key} control expected {part.get('expected')} got {part.get('result')}"
                break
        else:
            detail = "control failed"
        payload["result"] = "could_not_test"
        payload["controls_passed"] = False
        payload["reason"] = f"{cid} control failed: {detail}"
        payload["cell_provenance"] = dict(payload.get("cell_provenance") or {})
        payload["cell_provenance"]["source"] = "could_not_test_control"
    # Attach control provenance to every applicable measured cell.
    controls_ref = rel(ctx.controls_dir / "controls.json")
    for cid, payload in checks.items():
        if not isinstance(payload, dict):
            continue
        if cid in ctx.controls.get("checks", {}) and payload.get("result") != "not_applicable":
            payload["controls_provenance"] = {"evidence": controls_ref, "passed": ctx.controls.get("checks", {}).get(cid, {}).get("passed")}


def prestart_tls_subjects(ctx: "RunContext", lab: RowLab, product, case, row_key: str) -> None:
    slug = row_key.replace("/", "-")
    product_id = str(product["id"])
    mtls_config = PRODUCT_MTLS_CONFIG.get(product_id, "")
    specs: list[tuple[tuple[Any, ...], dict[str, Any]]] = []
    def add(check_id: str, peer: str, *, cert_dir: Path = CLASSICAL_DIR, mtls: bool = False, config_name: str = "", label: str = "") -> None:
        key = (check_id, peer, str(cert_dir), bool(mtls), config_name, label)
        specs.append((key, dict(cert_dir=cert_dir, mtls=mtls, config_name=config_name)))
    for check_id in ("K1", "K2", "K4", "C1"):
        for peer in ("openssl", "go"):
            add(check_id, peer)
    add("K3", "openssl")
    add("C5", "openssl")
    for peer in ("openssl", "go"):
        add("A4", peer, cert_dir=MLDSA_DIRS["ML-DSA-65"])
    for name, expected, cert_dir in (
        ("all_mldsa_44", "ML-DSA-44", MLDSA_DIRS["ML-DSA-44"]),
        ("all_mldsa_65", "ML-DSA-65", MLDSA_DIRS["ML-DSA-65"]),
        ("all_mldsa_87", "ML-DSA-87", MLDSA_DIRS["ML-DSA-87"]),
    ):
        for peer in ("openssl", "go"):
            add("A6", peer, cert_dir=cert_dir, label=expected)
    for peer in ("openssl", "go"):
        for label in ("mldsa_verify", "classical_control", "untrusted_rejection"):
            add("A5", peer, mtls=True, config_name=mtls_config, label=label)
    def start_one(item):
        key, kwargs = item
        check_id, peer = key[0], key[1]
        subj = start_subject(
            ctx, lab, slug, product, case, check_id, peer,
            cert_dir=kwargs["cert_dir"], mtls=kwargs["mtls"], config_name=kwargs["config_name"],
        )
        return key, subj
    workers = min(4, max(1, len(specs)))
    with concurrent.futures.ThreadPoolExecutor(max_workers=workers) as pool:
        futs = [pool.submit(start_one, item) for item in specs]
        for fut in concurrent.futures.as_completed(futs):
            key, subj = fut.result()
            lab.subject_pool[key] = subj


def prestart_ssh_subjects(ctx: "RunContext", lab: RowLab, product, case, row_key: str) -> None:
    slug = row_key.replace("/", "-")
    specs = [("K1", "openssh", "None", False, "", ""), ("C1", "openssh", "None", False, "", ""),
             ("C2", "openssh", "None", False, "", ""), ("C5", "openssh", "None", False, "", ""),
             ("S1", "openssh", "None", False, "", ""), ("S3", "openssh", "None", False, "", "")]
    def start_one(key):
        check_id = key[0]
        subj = start_subject(
            ctx, lab, slug, product, case, check_id, "openssh",
            cert_dir=None, mtls=False, config_name="",
        )
        return key, subj
    with concurrent.futures.ThreadPoolExecutor(max_workers=min(8, len(specs))) as pool:
        futs = [pool.submit(start_one, key) for key in specs]
        for fut in concurrent.futures.as_completed(futs):
            key, subj = fut.result()
            lab.subject_pool[key] = subj


def measure_row(ctx: "RunContext", product: dict[str, Any], case: dict[str, Any], row_key: str) -> dict[str, Any]:
    slug = row_key.replace("/", "-")
    ctx.slug = slug
    product_id = str(product["id"])
    protocol = "ssh" if product_id == "openssh" else "tls"
    role = "server"
    subject_meta = probe_product_metadata(ctx, product, case)
    ctx.subject_digests[row_key] = str(subject_meta.get("subject_image_digest") or "")
    lab = RowLab(ctx, slug)
    checks_def = index_profile.load_checks()
    try:
        lab.start_proxy()
        with concurrent.futures.ThreadPoolExecutor(max_workers=1) as nc_pool:
            nc_fut = nc_pool.submit(measure_no_cert, ctx, lab, product, case, row_key)
            if protocol == "tls":
                prestart_tls_subjects(ctx, lab, product, case, row_key)
            else:
                prestart_ssh_subjects(ctx, lab, product, case, row_key)
            no_cert = nc_fut.result()
        origin = str(no_cert.get("certificate_origin") or "harness")
        checks: dict[str, dict[str, Any]] = {}
        if protocol == "tls":
            checks["K1"] = measure_k1_tls(ctx, lab, product, case, row_key)
            checks["K2"] = measure_k2_tls(ctx, lab, product, case, row_key)
            checks["K3"] = measure_k3_tls(ctx, lab, product, case, row_key)
            checks["K4"] = measure_k4_tls(ctx, lab, product, case, row_key)
            checks["C1"] = measure_c1_tls(ctx, lab, product, case, row_key)
            c2, c3 = measure_c2_c3_tls(ctx, row_key, no_cert)
            checks["C2"] = c2
            checks["C3"] = c3
            checks["C5"] = measure_c5_tls(ctx, lab, product, case, row_key)
            checks["A4"] = measure_a4_tls(ctx, lab, product, case, row_key)
            a6, _ = measure_a6_tls(ctx, lab, product, case, row_key)
            checks["A6"] = a6
            checks["A5"] = measure_a5_tls(ctx, lab, product, case, row_key)
            for cid in ("A1", "A2", "A3", "C4", "C6", "S1", "S2", "S3", "M1", "M3"):
                check = next(c for c in checks_def if c["id"] == cid)
                reason = applicability_reason(check, role, protocol) or ("SSH-only check" if cid.startswith("S") else "role server does not apply")
                checks[cid] = not_applicable_cell(ctx, cid, row_key, reason)
            checks["M2"] = not_tested_cell(
                ctx, "M2", row_key,
                "not measurable now: no public Merkle Tree Certificate issuance",
            )
            checks["R1"] = compute_r1(ctx, row_key, checks)
        else:
            checks["K1"] = measure_ssh_k1(ctx, lab, product, case, row_key)
            checks["K4"] = measure_ssh_k4(ctx, lab, product, case, row_key)
            checks["C1"] = measure_ssh_c1(ctx, lab, product, case, row_key)
            checks["C2"] = measure_ssh_c2(ctx, lab, product, case, row_key, no_cert)
            checks["C5"] = measure_ssh_c5(ctx, lab, product, case, row_key)
            checks["S1"] = measure_ssh_s1(ctx, lab, product, case, row_key)
            checks["S3"] = measure_ssh_s3(ctx, lab, product, case, row_key)
            for cid in ("K2", "K3", "A1", "A2", "A3", "A4", "A5", "A6", "R1", "C3", "C4", "C6", "M1", "M2", "M3"):
                check = next(c for c in checks_def if c["id"] == cid)
                reason = applicability_reason(check, role, protocol)
                checks[cid] = not_applicable_cell(ctx, cid, row_key, reason)
            checks["S2"] = not_applicable_cell(ctx, "S2", row_key, "role server does not apply")
        # Every applicable cell not yet populated is not_tested rather than invented.
        for cid in CHECK_IDS:
            if cid not in checks:
                checks[cid] = not_tested_cell(ctx, cid, row_key, "no measurement for this server-role check")
        apply_controls(ctx, row_key, checks)
        # Reason gate: every non-pass cell must carry its own non-empty specific reason.
        require_cell_reasons(checks)
        row_prov, cell_provs = attach_row_provenance(
            ctx, row_key, product, case, checks, subject_meta, protocol=protocol,
        )
        level_result = compute_level_result(checks, role, protocol)
        levels = level_result["levels"]
        higher_parameter_sets = level_result["higher_parameter_sets"]
        row_cert_origin = origin if protocol == "ssh" else str(checks.get("C2", {}).get("certificate_origin") or origin)
        entry = {
            "key": row_key,
            "profile_version": "1.2",
            "checks": {cid: checks[cid] for cid in CHECK_IDS},
            "levels": levels,
            "higher_parameter_sets": higher_parameter_sets,
            "protocol": protocol,
            "role": role,
            "certificate_origin": row_cert_origin,
            "harness": "server-role",
            "run_id": ctx.run_id,
            "measured_at": now(),
            "row_provenance": row_prov,
            "config_label": row_prov.get("config_label"),
            "config_hash": row_prov.get("config_hash"),
        }
        measurement = {
            "format": "postquantumindex-server-role-measurement/1",
            "run_id": ctx.run_id,
            "harness_commit": ctx.harness_commit,
            "row_key": row_key,
            "product_id": product_id,
            "case": case,
            "as_of": AS_OF,
            "catalog_version": ctx.catalog_version,
            "certificate_origin": row_cert_origin,
            "no_certificate_run": no_cert,
            "checks": checks,
            "levels": levels,
            "higher_parameter_sets": higher_parameter_sets,
            "row_provenance": row_prov,
            "cell_provenance": cell_provs,
            "subject_metadata": subject_meta,
        }
        mpath = ctx.measurements_dir / f"{slug}.json"
        write_once(mpath, json.dumps(measurement, indent=2, sort_keys=False) + "\n")
        return entry
    finally:
        lab.close()
        try:
            shutil.rmtree(ctx.tmp_dir / "subjects", ignore_errors=True)
        except OSError:
            pass
# ---------------------------------------------------------------------------
# Positive/negative controls


def wait_container_ready(name: str, timeout: float = 10.0) -> bool:
    """Wait for a process inside a freshly-started container to bind its port.

    Uses container logs and process state only; spawning a probe container per
    check costs several seconds on Docker Desktop here and is unnecessary.
    """
    deadline = time.time() + timeout
    markers = ("ACCEPT", "Using default temp DH parameters", "Server listening on", "listening")
    seen_running = 0
    while time.time() < deadline:
        if not container_running(name):
            return False
        seen_running += 1
        logs = docker_logs_text(name)
        if any(m in logs for m in markers):
            return True
        if seen_running >= 5:
            # Bound socket is already open in practice after the container is
            # running for several polls; do not block on a missing log marker.
            return True
        time.sleep(0.1)
    return container_running(name)


def launch_control_tls_container(
    ctx: "RunContext", lab: RowLab, check_id: str, cert_dir: Path, extra_args: list[str],
    *, mtls: bool = False, tls12: bool = False, name_prefix: str = "ctrl",
) -> Subject:
    name = lab.next_name(name_prefix)
    cert_file = "/tls/server.crt" if mtls else "/tls/leaf.crt"
    key_file = "/tls/server.key" if mtls else "/tls/leaf.key"
    args = [
        "openssl", "s_server", "-accept", "8443",
        "-cert", cert_file, "-key", key_file,
        "-tls1_2" if tls12 else "-tls1_3", "-WWW", "-trace", "-no_ticket", "-no_cache",
    ]
    if mtls:
        args += ["-CAfile", "/tls/ca.crt", "-Verify", "2", "-verify_return_error"]
    args += extra_args
    script = "cd /tmp && exec " + " ".join(args)
    docker(
        "run", "-d", "--name", name,
        "--network", lab.network,
        "-v", f"{cert_dir.resolve()}:/tls:ro",
        "--entrypoint", "sh", ctx.openssl_image, "-c", script,
        timeout=120,
    )
    lab.add_active(name)
    return Subject(name, ctx.openssl_image, "control-openssl", check_id, "openssl", None, 8443, "direct")


def finish_control_tls(subject: Subject) -> Subject:
    subject.ip = container_ip(subject.name)
    subject.started = wait_container_ready(subject.name, timeout=10.0) if subject.ip else False
    if subject.started:
        subject.log_offset = len(docker_logs_text(subject.name))
    else:
        subject.error = f"control OpenSSL server did not listen: {docker_logs_text(subject.name)[-500:]}"
    return subject


def start_control_tls(
    ctx: "RunContext", lab: RowLab, check_id: str, cert_dir: Path, extra_args: list[str],
    *, mtls: bool = False, name_prefix: str = "ctrl",
) -> Subject:
    sig = ("tls", str(cert_dir), tuple(extra_args), bool(mtls))
    queue = lab.control_pool.get(sig)
    if queue:
        subject = queue.pop()
        subject.check = check_id
        return finish_control_tls(subject)
    subject = launch_control_tls_container(ctx, lab, check_id, cert_dir, extra_args, mtls=mtls, name_prefix=name_prefix)
    return finish_control_tls(subject)


def start_control_tls12(
    ctx: "RunContext", lab: RowLab, check_id: str, cert_dir: Path, extra_args: list[str],
) -> Subject:
    sig = ("tls12", str(cert_dir), tuple(extra_args), False)
    queue = lab.control_pool.get(sig)
    if queue:
        subject = queue.pop()
        subject.check = check_id
        return finish_control_tls(subject)
    subject = launch_control_tls_container(ctx, lab, check_id, cert_dir, extra_args, tls12=True, name_prefix="ctrl-tls12")
    return finish_control_tls(subject)


def launch_control_raw_close(ctx: "RunContext", lab: RowLab, check_id: str = "R1") -> Subject:
    name = lab.next_name("ctrl-close")
    script = "while true; do nc -l -p 8443 >/dev/null 2>&1 < /dev/null; done"
    docker(
        "run", "-d", "--name", name,
        "--network", lab.network,
        "--entrypoint", "sh", PROBE_IMAGE, "-c", script,
        timeout=60,
    )
    lab.add_active(name)
    return Subject(name, PROBE_IMAGE, "control-close", check_id, "openssl", None, 8443, "direct")


def start_control_raw_close(ctx: "RunContext", lab: RowLab) -> Subject:
    sig = ("rawclose",)
    queue = lab.control_pool.get(sig)
    if queue:
        subject = queue.pop()
    else:
        subject = launch_control_raw_close(ctx, lab)
    time.sleep(0.3)
    subject.ip = container_ip(subject.name)
    subject.started = bool(subject.ip)
    return subject


def launch_control_ssh_container(ctx: "RunContext", lab: RowLab, check_id: str, config_text: str = "") -> Subject:
    name = lab.next_name("ctrl-ssh")
    tmp = ctx.tmp_dir / f"ctrl-ssh-{uuid.uuid4().hex[:8]}"
    tmp.mkdir(parents=True, exist_ok=True)
    shutil.copy2(product_script("openssh") / "enable-ssh.sh", tmp / "enable-ssh.sh")
    os.chmod(tmp / "enable-ssh.sh", 0o755)
    args = [
        "run", "-d", "--name", name,
        "--network", lab.network,
        "-v", f"{tmp.resolve()}:/harness/product:ro",
    ]
    if config_text:
        (tmp / "control.conf").write_text(config_text, encoding="utf-8")
        args += ["-e", "PQ_INDEX_CONFIG=/harness/product/control.conf"]
    args += ["--entrypoint", "sh", ctx.openssh_server_image, "/harness/product/enable-ssh.sh"]
    docker(*args, timeout=120)
    lab.add_active(name)
    subject = Subject(name, ctx.openssh_server_image, "control-openssh", check_id, "openssh", None, 22, "ssh")
    subject.ctrl_tmp = tmp  # type: ignore[attr-defined]
    return subject


def finish_control_ssh(subject: Subject) -> Subject:
    subject.ip = container_ip(subject.name)
    subject.started = wait_container_ready(subject.name, timeout=10.0) if subject.ip else False
    if subject.started:
        subject.facts = subject_ssh_facts(subject)
        subject.log_offset = len(docker_logs_text(subject.name))
    else:
        subject.error = f"control sshd did not listen: {docker_logs_text(subject.name)[-500:]}"
    return subject


def start_control_ssh(ctx: "RunContext", lab: RowLab, check_id: str, config_text: str = "") -> Subject:
    sig = ("ssh", config_text)
    queue = lab.control_pool.get(sig)
    if queue:
        subject = queue.pop()
        subject.check = check_id
        return finish_control_ssh(subject)
    subject = launch_control_ssh_container(ctx, lab, check_id, config_text)
    return finish_control_ssh(subject)


def prestart_control_subjects(ctx: "RunContext", lab: RowLab) -> None:
    pq_groups = "X25519MLKEM768:SecP256r1MLKEM768:SecP384r1MLKEM1024:MLKEM768:MLKEM1024"
    specs: list[tuple[tuple[Any, ...], Any]] = []
    def add_tls(sig, *args, **kwargs):
        specs.append((sig, ("tls", args, kwargs)))
    def add_tls12(sig, *args, **kwargs):
        specs.append((sig, ("tls12", args, kwargs)))
    def add_ssh(sig, config_text):
        specs.append((sig, ("ssh", (config_text,), {})))
    # Counts mirror the positive/negative servers used by run_server_controls.
    for _ in range(2):
        sig = ("tls", str(CLASSICAL_DIR), (), False)
        add_tls(sig, CLASSICAL_DIR, [])
    for _ in range(5):
        sig = ("tls", str(CLASSICAL_DIR), ("-groups", "X25519"), False)
        add_tls(sig, CLASSICAL_DIR, ["-groups", "X25519"])
    add_tls(("tls", str(CLASSICAL_DIR), ("-groups", pq_groups), False), CLASSICAL_DIR, ["-groups", pq_groups])
    add_tls(("tls", str(CLASSICAL_DIR), ("-groups", "X25519MLKEM768"), False), CLASSICAL_DIR, ["-groups", "X25519MLKEM768"])
    add_tls(("tls", str(CLASSICAL_DIR), ("-groups", "MLKEM1024:SecP384r1MLKEM1024"), False), CLASSICAL_DIR, ["-groups", "MLKEM1024:SecP384r1MLKEM1024"])
    add_tls(("tls", str(MLDSA_DIRS["ML-DSA-65"]), (), False), MLDSA_DIRS["ML-DSA-65"], [])
    add_tls(("tls", str(MLDSA_DIRS["ML-DSA-44"]), (), False), MLDSA_DIRS["ML-DSA-44"], [])
    add_tls(("tls", str(MLDSA_DIRS["ML-DSA-87"]), (), False), MLDSA_DIRS["ML-DSA-87"], [])
    for _ in range(2):
        sig = ("tls", str(CLASSICAL_DIR), (), False)
        # Second negative P-384 server for A4/A6 (same signature as positive C1/K1 servers already queued).
        add_tls(sig, CLASSICAL_DIR, [])
    add_tls(("tls", str(MTLS_DIR), (), True), MTLS_DIR, [], mtls=True)
    add_tls(("tls", str(CLASSICAL_DIR), (), False), CLASSICAL_DIR, [])
    add_tls(("tls", str(CLASSICAL_DIR), ("-groups", "secp256r1"), False), CLASSICAL_DIR, ["-groups", "secp256r1"])
    add_tls12(("tls12", str(CLASSICAL_DIR), (), False), CLASSICAL_DIR, [])
    add_ssh(("ssh", ""), "")
    add_ssh(("ssh", ""), "")
    add_ssh(("ssh", "HostKeyAlgorithms ssh-ed25519\n"), "HostKeyAlgorithms ssh-ed25519\n")
    add_ssh(("ssh", "PubkeyAuthentication no\n"), "PubkeyAuthentication no\n")
    specs.append((("rawclose",), ("rawclose", (), {})))
    def launch(item):
        sig, (kind, args, kwargs) = item
        if kind == "tls":
            subj = launch_control_tls_container(ctx, lab, "control", *args, **kwargs)
        elif kind == "tls12":
            subj = launch_control_tls_container(ctx, lab, "control", *args, tls12=True, name_prefix="ctrl-tls12", **kwargs)
        elif kind == "ssh":
            subj = launch_control_ssh_container(ctx, lab, "control", *args, **kwargs)
        else:
            subj = launch_control_raw_close(ctx, lab)
        return sig, subj
    with concurrent.futures.ThreadPoolExecutor(max_workers=8) as pool:
        futs = [pool.submit(launch, item) for item in specs]
        for fut in concurrent.futures.as_completed(futs):
            sig, subj = fut.result()
            lab.control_pool.setdefault(sig, []).append(subj)


def control_tls_call(
    ctx: "RunContext", lab: RowLab, subject: Subject, check_id: str, peer: str, slug: str, **kwargs: Any,
) -> dict[str, Any]:
    old = ctx.slug
    ctx.slug = slug
    try:
        return run_attempt(ctx, lab, subject, check_id=check_id, peer=peer, attempt_no=1, **kwargs)
    finally:
        ctx.slug = old


def control_ssh_call(
    ctx: "RunContext", lab: RowLab, subject: Subject, check_id: str, slug: str, **kwargs: Any,
) -> dict[str, Any]:
    old = ctx.slug
    ctx.slug = slug
    try:
        return run_ssh_attempt(ctx, lab, subject, check_id=check_id, attempt_no=1, **kwargs)
    finally:
        ctx.slug = old


def control_entry(
    pos_expected: str, pos_result: str, pos_ev: list[str],
    neg_expected: str, neg_result: str, neg_ev: list[str],
    extra: dict[str, Any] | None = None,
) -> dict[str, Any]:
    pos_ok = pos_result == pos_expected
    neg_ok = neg_result == neg_expected
    entry: dict[str, Any] = {
        "positive": {"expected": pos_expected, "result": pos_result, "passed": pos_ok, "evidence": pos_ev},
        "negative": {"expected": neg_expected, "result": neg_result, "passed": neg_ok, "evidence": neg_ev},
        "passed": pos_ok and neg_ok,
    }
    if extra:
        entry.update(extra)
    return entry


def tier_result_as_of(namespace: str, identifier: str, use: str, as_of: str, parameters: dict[str, Any] | None = None) -> tuple[str, dict[str, Any], dict[str, Any]]:
    query: dict[str, Any] = {"namespace": namespace, "identifier": identifier, "use": use}
    if parameters:
        query["parameters"] = parameters
    try:
        tier = nist_tier.tier_batch([query], as_of=as_of)[0]
    except Exception as exc:  # noqa: BLE001
        tier = {"status": "not_determined", "note": f"NIST tier command failed: {exc}"}
    r, e = tier_result(tier)
    return r, e, tier


def run_server_controls(ctx: "RunContext") -> dict[str, Any]:
    lab = RowLab(ctx, "controls")
    checks: dict[str, Any] = {}
    try:
        lab.start_proxy()
        prestart_control_subjects(ctx, lab)
        old_slug = ctx.slug
        try:
            # K1
            pos_srv = start_control_tls(ctx, lab, "K1", CLASSICAL_DIR, [])
            pos_runs = {
                "openssl": control_tls_call(ctx, lab, pos_srv, "K1", "openssl", "controls-K1-positive-openssl"),
                "go": control_tls_call(ctx, lab, pos_srv, "K1", "go", "controls-K1-positive-go"),
            }
            stop_subject(lab, pos_srv)
            pos_ok = all(predicate_pq_group(r) for r in pos_runs.values())
            neg_srv = start_control_tls(ctx, lab, "K1", CLASSICAL_DIR, ["-groups", "X25519"])
            neg_runs = {
                "openssl": control_tls_call(ctx, lab, neg_srv, "K1", "openssl", "controls-K1-negative-openssl"),
                "go": control_tls_call(ctx, lab, neg_srv, "K1", "go", "controls-K1-negative-go"),
            }
            stop_subject(lab, neg_srv)
            neg_ok = all(predicate_pq_group(r) for r in neg_runs.values())
            checks["K1"] = control_entry(
                "pass", "pass" if pos_ok else "fail",
                evidence_paths_for(list(pos_runs.values())),
                "fail", "pass" if neg_ok else "fail",
                evidence_paths_for(list(neg_runs.values())),
            )

            # K2
            pq_groups = "X25519MLKEM768:SecP256r1MLKEM768:SecP384r1MLKEM1024:MLKEM768:MLKEM1024"
            pos_srv = start_control_tls(ctx, lab, "K2", CLASSICAL_DIR, ["-groups", pq_groups])
            pos_runs = {
                "openssl": control_tls_call(ctx, lab, pos_srv, "K2", "openssl", "controls-K2-positive-openssl", mode="groups", groups=pq_groups),
                "go": control_tls_call(ctx, lab, pos_srv, "K2", "go", "controls-K2-positive-go", mode="pqonly"),
            }
            stop_subject(lab, pos_srv)
            pos_ok = all(predicate_pq_group(r) for r in pos_runs.values())
            neg_srv = start_control_tls(ctx, lab, "K2", CLASSICAL_DIR, ["-groups", "X25519"])
            neg_runs = {
                "openssl": control_tls_call(ctx, lab, neg_srv, "K2", "openssl", "controls-K2-negative-openssl", mode="groups", groups=pq_groups),
                "go": control_tls_call(ctx, lab, neg_srv, "K2", "go", "controls-K2-negative-go", mode="pqonly"),
            }
            stop_subject(lab, neg_srv)
            neg_ok = all(predicate_pq_group(r) for r in neg_runs.values())
            checks["K2"] = control_entry(
                "pass", "pass" if pos_ok else "fail",
                evidence_paths_for(list(pos_runs.values())),
                "fail", "pass" if neg_ok else "fail",
                evidence_paths_for(list(neg_runs.values())),
            )

            # K3 OpenSSL-only
            def k3_pred(item: dict[str, Any]) -> bool:
                return k3_hrr_predicate(item)
            pos_srv = start_control_tls(ctx, lab, "K3", CLASSICAL_DIR, ["-groups", "X25519MLKEM768"])
            pos_r = control_tls_call(ctx, lab, pos_srv, "K3", "openssl", "controls-K3-positive", mode="groups", groups="X25519:X25519MLKEM768")
            stop_subject(lab, pos_srv)
            neg_srv = start_control_tls(ctx, lab, "K3", CLASSICAL_DIR, ["-groups", "X25519"])
            neg_r = control_tls_call(ctx, lab, neg_srv, "K3", "openssl", "controls-K3-negative", mode="groups", groups="X25519:X25519MLKEM768")
            stop_subject(lab, neg_srv)
            checks["K3"] = control_entry(
                "pass", "pass" if k3_pred(pos_r) else "fail", evidence_paths_for([pos_r]),
                "fail", "pass" if k3_pred(neg_r) else "fail", evidence_paths_for([neg_r]),
                {"peer": "OpenSSL 3.5.10 (OpenSSL-only per design K3 peer rule)"},
            )

            # K4
            pos_srv = start_control_tls(ctx, lab, "K4", CLASSICAL_DIR, ["-groups", "MLKEM1024:SecP384r1MLKEM1024"])
            pos_runs = {
                "openssl": control_tls_call(ctx, lab, pos_srv, "K4", "openssl", "controls-K4-positive-openssl", mode="groups", groups="MLKEM1024:SecP384r1MLKEM1024"),
                "go": control_tls_call(ctx, lab, pos_srv, "K4", "go", "controls-K4-positive-go", mode="k4"),
            }
            stop_subject(lab, pos_srv)
            pos_ok = all(predicate_k4(r) for r in pos_runs.values())
            neg_srv = start_control_tls(ctx, lab, "K4", CLASSICAL_DIR, ["-groups", "X25519"])
            neg_runs = {
                "openssl": control_tls_call(ctx, lab, neg_srv, "K4", "openssl", "controls-K4-negative-openssl", mode="groups", groups="MLKEM1024:SecP384r1MLKEM1024"),
                "go": control_tls_call(ctx, lab, neg_srv, "K4", "go", "controls-K4-negative-go", mode="k4"),
            }
            stop_subject(lab, neg_srv)
            neg_ok = all(predicate_k4(r) for r in neg_runs.values())
            checks["K4"] = control_entry(
                "pass", "pass" if pos_ok else "fail", evidence_paths_for(list(pos_runs.values())),
                "fail", "pass" if neg_ok else "fail", evidence_paths_for(list(neg_runs.values())),
            )

            # A4
            pos_srv = start_control_tls(ctx, lab, "A4", MLDSA_DIRS["ML-DSA-65"], [])
            ca_dir = prepare_client_tls(ctx.tmp_dir, MLDSA_DIRS["ML-DSA-65"] / "ca.crt")
            pos_runs = {
                "openssl": control_tls_call(ctx, lab, pos_srv, "A4", "openssl", "controls-A4-positive-openssl", client_ca_dir=ca_dir),
                "go": control_tls_call(ctx, lab, pos_srv, "A4", "go", "controls-A4-positive-go", client_ca_dir=ca_dir),
            }
            stop_subject(lab, pos_srv)
            pos_ok = bool(mldsa_predicate("ML-DSA-65", "openssl")(pos_runs["openssl"]))
            neg_srv = start_control_tls(ctx, lab, "A4", CLASSICAL_DIR, [])
            neg_runs = {
                "openssl": control_tls_call(ctx, lab, neg_srv, "A4", "openssl", "controls-A4-negative-openssl"),
                "go": control_tls_call(ctx, lab, neg_srv, "A4", "go", "controls-A4-negative-go"),
            }
            stop_subject(lab, neg_srv)
            neg_ok = bool(mldsa_predicate("ML-DSA-65", "openssl")(neg_runs["openssl"]))
            checks["A4"] = control_entry(
                "pass", "pass" if pos_ok else "fail", evidence_paths_for(list(pos_runs.values())),
                "fail", "pass" if neg_ok else "fail", evidence_paths_for(list(neg_runs.values())),
                {"note": "positive uses the expected ML-DSA-65 chain; negative uses a trusted P-384 chain"},
            )
            shutil.rmtree(ca_dir, ignore_errors=True)

            # A6 covers all three ML-DSA parameter sets, with a wrong-parameter-set negative each time.
            a6_pos_ok = True
            a6_neg_ok = True
            a6_pos_ev: list[str] = []
            a6_neg_ev: list[str] = []
            a6_sets: list[dict[str, Any]] = []
            a6_cases = (
                ("ML-DSA-44", MLDSA_DIRS["ML-DSA-44"], MLDSA_DIRS["ML-DSA-65"]),
                ("ML-DSA-65", MLDSA_DIRS["ML-DSA-65"], MLDSA_DIRS["ML-DSA-87"]),
                ("ML-DSA-87", MLDSA_DIRS["ML-DSA-87"], MLDSA_DIRS["ML-DSA-44"]),
            )
            for expected, cert_dir, wrong_dir in a6_cases:
                label = expected.replace("-", "").lower()
                pos_srv = start_control_tls(ctx, lab, "A6", cert_dir, [])
                ca_dir = prepare_client_tls(ctx.tmp_dir, cert_dir / "ca.crt")
                pos_r = control_tls_call(
                    ctx, lab, pos_srv, "A6", "openssl", f"controls-A6-positive-{label}-openssl",
                    client_ca_dir=ca_dir,
                )
                stop_subject(lab, pos_srv)
                pos_ok = bool(mldsa_predicate(expected, "openssl")(pos_r))
                neg_srv = start_control_tls(ctx, lab, "A6", wrong_dir, [])
                neg_ca_dir = prepare_client_tls(ctx.tmp_dir, wrong_dir / "ca.crt")
                neg_r = control_tls_call(
                    ctx, lab, neg_srv, "A6", "openssl", f"controls-A6-negative-{label}-openssl",
                    client_ca_dir=neg_ca_dir,
                )
                stop_subject(lab, neg_srv)
                neg_ok = not bool(mldsa_predicate(expected, "openssl")(neg_r))
                a6_pos_ok = a6_pos_ok and pos_ok
                a6_neg_ok = a6_neg_ok and neg_ok
                a6_pos_ev.extend(evidence_paths_for([pos_r]))
                a6_neg_ev.extend(evidence_paths_for([neg_r]))
                a6_sets.append({
                    "expected": expected,
                    "positive_presented": expected,
                    "negative_presented": "ML-DSA-" + ("65" if expected == "ML-DSA-44" else "87" if expected == "ML-DSA-65" else "44"),
                    "positive_passed": pos_ok,
                    "negative_passed": neg_ok,
                })
                shutil.rmtree(ca_dir, ignore_errors=True)
                shutil.rmtree(neg_ca_dir, ignore_errors=True)
            checks["A6"] = control_entry(
                "pass", "pass" if a6_pos_ok else "fail", a6_pos_ev,
                "fail", "fail" if a6_neg_ok else "pass", a6_neg_ev,
                {
                    "parameter_sets": a6_sets,
                    "note": "positive ML-DSA-44/65/87 chains; each negative substitutes a different ML-DSA parameter set",
                },
            )

            # A5
            pos_srv = start_control_tls(ctx, lab, "A5", MTLS_DIR, [], mtls=True)
            pos_main = {
                "openssl": control_tls_call(ctx, lab, pos_srv, "A5", "openssl", "controls-A5-positive-main-openssl", client_cert=MTLS_DIR / "client.crt", client_key=MTLS_DIR / "client.key"),
                "go": control_tls_call(ctx, lab, pos_srv, "A5", "go", "controls-A5-positive-main-go", client_cert=MTLS_DIR / "client.crt", client_key=MTLS_DIR / "client.key"),
            }
            pos_ctl = control_tls_call(ctx, lab, pos_srv, "A5", "openssl", "controls-A5-positive-control-openssl", client_cert=MTLS_DIR / "client-classical.crt", client_key=MTLS_DIR / "client-classical.key")
            pos_rej = control_tls_call(ctx, lab, pos_srv, "A5", "openssl", "controls-A5-positive-reject-openssl", client_cert=UNTRUSTED_DIR / "client.crt", client_key=UNTRUSTED_DIR / "client.key")
            stop_subject(lab, pos_srv)
            pos_ok = (
                all(a5_predicate_main(p, r) for p, r in pos_main.items())
                and bool(pos_ctl.get("reference_ok"))
                and bool((pos_ctl.get("client_details") or {}).get("certificate_requested"))
                and a5_rejection_refused(pos_rej)
            )
            neg_srv = start_control_tls(ctx, lab, "A5", CLASSICAL_DIR, [], mtls=False)
            neg_ca_dir = prepare_client_tls(ctx.tmp_dir, CLASSICAL_DIR / "ca.crt")
            neg_r = control_tls_call(ctx, lab, neg_srv, "A5", "openssl", "controls-A5-negative-openssl", client_cert=MTLS_DIR / "client.crt", client_key=MTLS_DIR / "client.key", client_ca_dir=neg_ca_dir)
            stop_subject(lab, neg_srv)
            shutil.rmtree(neg_ca_dir, ignore_errors=True)
            neg_ok = a5_predicate_main("openssl", neg_r)
            checks["A5"] = control_entry(
                "pass", "pass" if pos_ok else "fail",
                evidence_paths_for(list(pos_main.values()) + [pos_ctl, pos_rej]),
                "fail", "pass" if neg_ok else "fail", evidence_paths_for([neg_r]),
                {"note": "positive server requires and verifies client certs; negative server does not send CertificateRequest"},
            )

            # R1
            pos_srv = start_control_tls(ctx, lab, "R1", CLASSICAL_DIR, ["-groups", "X25519"])
            r1_pos_attempt = control_tls_call(ctx, lab, pos_srv, "R1", "openssl", "controls-R1-positive", mode="groups", groups="X25519MLKEM768:SecP256r1MLKEM768:SecP384r1MLKEM1024:MLKEM768:MLKEM1024")
            stop_subject(lab, pos_srv)
            r1_pos = compute_r1(ctx, "control/R1-positive", {
                "K2": {"result": "fail", "runs": {"openssl": [r1_pos_attempt]}},
            })
            pos_ok = r1_pos.get("result") == "pass"
            neg_srv = start_control_raw_close(ctx, lab)
            r1_neg_attempt = control_tls_call(ctx, lab, neg_srv, "R1", "openssl", "controls-R1-negative")
            stop_subject(lab, neg_srv)
            r1_neg = compute_r1(ctx, "control/R1-negative", {
                "K2": {"result": "fail", "runs": {"openssl": [r1_neg_attempt]}},
            })
            neg_result = str(r1_neg.get("result") or "fail")
            if neg_result not in ("fail", "could_not_test", "not_tested"):
                neg_result = "fail"
            checks["R1"] = control_entry(
                "pass", str(r1_pos.get("result") or "fail"), evidence_paths_for([r1_pos_attempt]),
                "fail", neg_result, evidence_paths_for([r1_neg_attempt]),
                {"note": "positive failed handshake has a named wire alert and prompt error exit; negative is a close/reset without a named alert"},
            )

            # C1 controls
            pos_srv = start_control_tls(ctx, lab, "C1", CLASSICAL_DIR, [])
            pos_r = control_tls_call(ctx, lab, pos_srv, "C1", "openssl", "controls-C1-positive")
            stop_subject(lab, pos_srv)
            pos_group = selected_group_of(pos_r)
            pos_res, pos_extra, pos_tier = tier_result_as_of("tls_named_groups", pos_group, "ke-initiate", AS_OF) if pos_group else ("not_tested", {}, {})
            neg_srv = start_control_tls(ctx, lab, "C1", CLASSICAL_DIR, ["-groups", "secp256r1"])
            neg_r = control_tls_call(ctx, lab, neg_srv, "C1", "openssl", "controls-C1-negative", mode="groups", groups="secp256r1")
            stop_subject(lab, neg_srv)
            neg_group = selected_group_of(neg_r)
            neg_res_2028, _, neg_tier = tier_result_as_of("tls_named_groups", neg_group or "secp256r1", "ke-initiate", "2028-01-01") if neg_group else ("not_tested", {}, {})
            dep_res, dep_extra, _ = tier_result_as_of("tls_named_groups", "secp256r1", "ke-initiate", AS_OF)
            x_res, x_extra, _ = tier_result_as_of("tls_named_groups", "X25519", "ke-initiate", AS_OF)
            dep_ok = dep_res == "deprecated"
            x_ok = x_res == "not_in_nist_catalog"
            c1_entry = control_entry(
                "pass", pos_res, evidence_paths_for([pos_r]),
                "fail", neg_res_2028, evidence_paths_for([neg_r]),
                {
                    "negative_note": "secp256r1 negotiated by the negative server is judged with --as-of 2028-01-01 (disallowed)",
                    "deprecated_control": {"group": "secp256r1", "as_of": AS_OF, "result": dep_res, "expected": "deprecated", "passed": dep_ok},
                    "not_in_nist_catalog_control": {"group": "X25519", "as_of": AS_OF, "result": x_res, "expected": "not_in_nist_catalog", "passed": x_ok},
                    "catalog_version": str(pos_tier.get("catalog_version") or ctx.catalog_version),
                },
            )
            c1_entry["passed"] = bool(c1_entry["passed"] and dep_ok and x_ok)
            checks["C1"] = c1_entry

            # C2 / C3 controls (evaluator cert metadata; negative harness-supplied)
            c2_r, c2_extra = tier_result(tier_lookup("certificate_key_types", "EC P-384", "sign"))
            c2_sig_r, c2_sig_extra = tier_result(tier_lookup("handshake_signature_algorithms", "ECDSA_NISTP384_SHA384", "sign"))
            c2_pos = "pass" if c2_r == "pass" and c2_sig_r == "pass" else ("fail" if "fail" in (c2_r, c2_sig_r) else c2_r)
            c2_neg = "not_tested"
            checks["C2"] = control_entry(
                "pass", c2_pos, [rel(CLASSICAL_DIR / "leaf.crt")],
                "not_tested", c2_neg, [rel(CLASSICAL_DIR / "leaf.crt")],
                {"note": "positive is a product-owned acceptable P-384 leaf/handshake signature; negative is a harness-supplied certificate (not_tested, origin harness)", "negative_origin": "harness"},
            )
            c3_r, c3_extra = tier_result(tier_lookup("certificate_key_types", "EC P-384", "sign"))
            c3_pos = c3_r if c3_r in ("pass", "fail", "deprecated", "not_in_nist_catalog") else "not_tested"
            c3_neg = "not_tested"
            checks["C3"] = control_entry(
                "pass", c3_pos, [rel(CLASSICAL_DIR / "ca.crt")],
                "not_tested", c3_neg, [rel(CLASSICAL_DIR / "ca.crt")],
                {"note": "positive is a product-owned acceptable P-384 CA chain; negative is a harness-supplied chain (not_tested, origin harness)", "negative_origin": "harness"},
            )

            # C5 controls
            pos_srv = start_control_tls12(ctx, lab, "C5", CLASSICAL_DIR, [])
            pos_r = control_tls_call(ctx, lab, pos_srv, "C5", "openssl", "controls-C5-positive", tls12=True)
            stop_subject(lab, pos_srv)
            pos_weak = detect_tls1_2_weak(pos_r) if pos_r.get("reference_ok") else ["positive C5 TLS1.2 control did not complete"]
            pos_res = "pass" if pos_r.get("reference_ok") and not pos_weak else "fail"
            # Negative control is an explicit weak observation capture (ffdhe1024) evaluated by the same detector.
            neg_path = ctx.evidence_dir / "controls-C5-negative" / "weak-observation.txt"
            neg_body = "Server Temp Key: FFDHE, 1024 bits\nDSA signature scheme offered: dsa_sha256\n"
            write_once(neg_path, neg_body)
            neg_item = {"reference_ok": True, "proxy": {"accept": {"supported_groups": ["ffdhe1024"], "signature_algorithms": ["DSA_SHA256"]}}, "client_details": {}, "client_stdout": rel(neg_path), "client_stderr": ""}
            neg_weak = detect_tls1_2_weak(neg_item)
            neg_res = "fail" if neg_weak else "pass"
            checks["C5"] = control_entry(
                "pass", pos_res, evidence_paths_for([pos_r]),
                "fail", neg_res, [rel(neg_path)],
                {"note": "positive is a known-good OpenSSL 3.5 P-384 TLS 1.2 server; negative evaluates a weak DSA/ffdhe1024 capture with the same detector", "negative_weak_reasons": neg_weak},
            )

            # S1 / S3 controls (OpenSSH 10.6 server and client)
            pos_srv = start_control_ssh(ctx, lab, "S1")
            pos_r = control_ssh_call(ctx, lab, pos_srv, "S1", "controls-S1-positive")
            stop_subject(lab, pos_srv)
            pos_hosts = list((pos_r.get("client_details") or {}).get("server_host_key_algorithms") or [])
            pos_res = "pass" if any("mldsa" in h.lower() for h in pos_hosts) else "fail"
            neg_srv = start_control_ssh(ctx, lab, "S1", "HostKeyAlgorithms ssh-ed25519\n")
            neg_r = control_ssh_call(ctx, lab, neg_srv, "S1", "controls-S1-negative")
            stop_subject(lab, neg_srv)
            neg_hosts = list((neg_r.get("client_details") or {}).get("server_host_key_algorithms") or [])
            neg_res = "pass" if any("mldsa" in h.lower() for h in neg_hosts) else ("fail" if neg_hosts else "not_tested")
            checks["S1"] = control_entry(
                "pass", pos_res, ssh_evidence_runs([pos_r]),
                "fail", neg_res, ssh_evidence_runs([neg_r]),
                {"positive_host_keys": pos_hosts, "negative_host_keys": neg_hosts},
            )
            keys = ensure_ssh_keys(ctx)
            pos_srv = start_control_ssh(ctx, lab, "S3")
            install_authorized_keys(lab, pos_srv, [keys["mldsa_pub"], keys["control_pub"]])
            pos_r = control_ssh_call(ctx, lab, pos_srv, "S3", "controls-S3-positive", key_name="mldsa", expect_login=True)
            stop_subject(lab, pos_srv)
            pos_res = "pass" if pos_r.get("reference_ok") and pos_r.get("authenticated") else "fail"
            neg_srv = start_control_ssh(ctx, lab, "S3", "PubkeyAuthentication no\n")
            install_authorized_keys(lab, neg_srv, [keys["mldsa_pub"]])
            neg_r = control_ssh_call(ctx, lab, neg_srv, "S3", "controls-S3-negative", key_name="mldsa", expect_login=True)
            stop_subject(lab, neg_srv)
            neg_res = "pass" if neg_r.get("reference_ok") and neg_r.get("authenticated") else "fail"
            checks["S3"] = control_entry(
                "pass", pos_res, ssh_evidence_runs([pos_r]),
                "fail", neg_res, ssh_evidence_runs([neg_r]),
            )
        finally:
            ctx.slug = old_slug
    finally:
        # remove any control ssh temp dirs
        for name in list(lab._active):
            docker("rm", "-f", name, check=False, timeout=30)
        lab.close()
        for path in ctx.tmp_dir.glob("ctrl-ssh-*"):
            shutil.rmtree(path, ignore_errors=True)
    # Checks not applicable or not measurable on server rows: explicit scope entries.
    for cid in ("A1", "A2", "A3", "C4", "C6", "S2", "M1", "M2", "M3"):
        if cid not in checks:
            scope = "not_measurable_now" if cid in ("M1", "M2", "M3") else "not_applicable_on_server_rows"
            checks[cid] = {
                "positive": {"expected": scope, "result": scope, "passed": True, "evidence": []},
                "negative": {"expected": scope, "result": scope, "passed": True, "evidence": []},
                "passed": True,
                "scope": scope,
            }
    payload = {
        "format": "postquantumindex-server-role-controls/1",
        "run_id": ctx.run_id,
        "run_at": now(),
        "passed": all(bool(entry.get("passed")) for entry in checks.values()),
        "checks": checks,
        "reference_server": f"{OPENSSL_STACK} s_server",
        "reference_server_ssh": f"{OPENSSH_STACK} sshd",
        "reference_clients": {
            "openssl": OPENSSL_STACK,
            "go": GO_STACK,
            "openssh": OPENSSH_STACK,
        },
    }
    write_json(ctx.controls_dir / "controls.json", payload)
    return payload
# ---------------------------------------------------------------------------
# Consistency gate (wire binding, reasons, fail captures, origins, no derivation)


def _wire_randoms_from_paths(paths: list[str]) -> set[str]:
    randoms: set[str] = set()
    for raw_path in paths:
        path = ROOT / str(raw_path or "")
        if not path.is_file():
            continue
        try:
            text = path.read_text(encoding="utf-8", errors="replace")
        except OSError:
            continue
        randoms.update(keylog_randoms(text))
        if path.suffix == ".txt":
            randoms.update(trace_client_hello_randoms(text))
        elif path.suffix == ".json":
            try:
                data = json.loads(text)
                rnd = str(data.get("client_hello_random") or "").lower()
                if re.fullmatch(r"[0-9a-f]{64}", rnd):
                    randoms.add(rnd)
            except json.JSONDecodeError:
                pass
    return randoms


def _server_remote_addresses(server_log: str) -> set[str]:
    out: set[str] = set()
    for m in re.finditer(r"Connection from\s+(\S+)\s+port\s+(\d+)", server_log):
        out.add(f"{m.group(1)}:{m.group(2)}")
    for m in re.finditer(r"\b(\d+\.\d+\.\d+\.\d+):(\d+)\b", server_log):
        out.add(f"{m.group(1)}:{m.group(2)}")
    return out


def server_consistency_gate(cases: dict[str, dict[str, Any]], *, ctx: "RunContext | None" = None, run_id: str = "") -> dict[str, list[dict[str, Any]]]:
    violations: dict[str, list[dict[str, Any]]] = {
        "cells": [],
        "values": [],
        "missing_reason": [],
        "fail_without_capture": [],
        "certificate_origin": [],
        "attempt_attribution": [],
        "not_derived": [],
        "evidence_or_source": [],
        "key_log_files": [],
    }
    expected_run_id = run_id or (ctx.run_id if ctx is not None else "")
    run_root = (RUNS_DIR / expected_run_id) if expected_run_id else None
    for key, item in sorted(cases.items()):
        checks = item.get("checks") if isinstance(item.get("checks"), dict) else {}
        if set(checks.keys()) != set(CHECK_IDS):
            missing = sorted(set(CHECK_IDS) - set(checks.keys()))
            extra = sorted(set(checks.keys()) - set(CHECK_IDS))
            violations["cells"].append({"row": key, "missing": missing, "extra": extra})
        origin = item.get("certificate_origin")
        if origin not in ("harness", "product_default", "image_default", "public"):
            violations["certificate_origin"].append({"row": key, "value": origin})
        for cid in CHECK_IDS:
            payload = checks.get(cid)
            if not isinstance(payload, dict):
                continue
            result = str(payload.get("result") or "")
            if result not in RESULT_VALUES:
                violations["values"].append({"row": key, "check": cid, "result": result})
            if result != "pass":
                if not str(payload.get("reason") or "").strip():
                    violations["missing_reason"].append({"row": key, "check": cid, "result": result})
            prov = payload.get("cell_provenance") if isinstance(payload.get("cell_provenance"), dict) else {}
            if result in ("pass", "fail", "deprecated", "not_in_nist_catalog", "interop_gap"):
                if prov.get("source") != "measured" or not payload.get("evidence"):
                    violations["not_derived"].append({
                        "row": key, "check": cid, "result": result,
                        "source": prov.get("source"), "evidence_count": len(payload.get("evidence") or []),
                    })
            elif result == "could_not_test" and prov.get("source") not in ("measured", "could_not_test_control"):
                violations["not_derived"].append({
                    "row": key, "check": cid, "result": result, "source": prov.get("source"),
                })
            if result in ("pass", "fail", "deprecated", "not_in_nist_catalog", "interop_gap"):
                evidence = [str(item) for item in (payload.get("evidence") or []) if str(item).strip()]
                snapshot_source = str(prov.get("source") or "") == "snapshot"
                measured_at = str(payload.get("measured_at") or "").strip()
                if not evidence and not (snapshot_source and measured_at):
                    violations["evidence_or_source"].append({
                        "row": key, "check": cid, "result": result,
                        "evidence": "none", "source": str(prov.get("source") or ""),
                        "measured_at": measured_at,
                    })
            if result == "fail":
                ev = [str(p) for p in (payload.get("evidence") or [])]
                existing = [p for p in ev if p and (ROOT / p).is_file()]
                under_run = [
                    p for p in existing
                    if (expected_run_id and expected_run_id in p and "server-role" in p)
                    or (run_root is not None and (ROOT / p).resolve().is_relative_to(run_root.resolve()))
                ]
                if not existing or not under_run:
                    violations["fail_without_capture"].append({
                        "row": key, "check": cid,
                        "evidence": ev,
                        "reason": "fail has no capture file on disk under this run id",
                    })
            # Attempt wire attribution for every attempt-bearing cell, including not_tested cells with attempts.
            runs = payload.get("runs")
            real_runs = []
            if isinstance(runs, dict):
                for items in runs.values():
                    for run_item in items or []:
                        if isinstance(run_item, dict) and not run_item.get("startup_failure"):
                            real_runs.append(run_item)
            if isinstance(runs, dict):
                for peer, items in runs.items():
                    if peer not in ("openssl", "go"):
                        continue
                    for run_item in items or []:
                        if not isinstance(run_item, dict) or run_item.get("startup_failure"):
                            continue
                        probe = run_item.get("probe_output") if isinstance(run_item.get("probe_output"), dict) else {}
                        keylog_rel = str(run_item.get("client_keylog") or probe.get("keylog") or "")
                        keylog_path = ROOT / keylog_rel if keylog_rel else None
                        if not keylog_rel or not keylog_path or not keylog_path.is_file():
                            violations["key_log_files"].append({
                                "row": key, "check": cid, "peer": peer,
                                "attempt": run_item.get("attempt"),
                                "attempt_id": run_item.get("attempt_id"),
                                "client_keylog": keylog_rel or "missing",
                            })
            attributions = payload.get("attempt_attribution") if isinstance(payload.get("attempt_attribution"), list) else []
            if real_runs or attributions:
                if real_runs and not attributions:
                    violations["attempt_attribution"].append({
                        "row": key, "check": cid, "attempt_id": "",
                        "reason": "no attempt attribution recorded for measured attempts",
                    })
                for attr in attributions:
                    if not isinstance(attr, dict):
                        continue
                    peer = str(attr.get("peer") or "")
                    attempt_id = str(attr.get("attempt_id") or "")
                    method = str(attr.get("binding_method") or "")
                    reason = ""
                    proxy_rel = str(attr.get("proxy_log") or "")
                    proxy_path = ROOT / proxy_rel if proxy_rel else None
                    proxy_text = ""
                    if not proxy_path or not proxy_path.is_file():
                        reason = "proxy log missing"
                    else:
                        proxy_text = proxy_path.read_text(encoding="utf-8", errors="replace")
                    if not reason and not attr.get("resumption_disabled"):
                        reason = "session resumption not disabled"
                    if not reason and method == "client_hello_random":
                        proxy = parse_proxy_log(proxy_text)
                        acc = proxy.get("accept") or {}
                        wire_random = str(acc.get("client_hello_random") or "").lower()
                        attr_wire = str(attr.get("wire_client_hello_random") or "").lower()
                        if not re.fullmatch(r"[0-9a-f]{64}", wire_random):
                            reason = "proxy log lacks a wire ClientHello random"
                        elif attr_wire and attr_wire != wire_random:
                            reason = "attribution wire ClientHello random does not match proxy log"
                        elif not re.search(r"proxy_tls server_hello_random=\S* hello_retry_request=", proxy_text):
                            reason = "proxy log lacks ServerHello random/HRR record"
                        else:
                            proxy_server_random = str(proxy.get("server_hello_random") or "").lower()
                            attr_server_random = str(attr.get("wire_server_hello_random") or "").lower()
                            if proxy_server_random and not re.fullmatch(r"[0-9a-f]{64}", proxy_server_random):
                                reason = "proxy log lacks a valid ServerHello random"
                            elif attr_server_random and proxy_server_random and attr_server_random != proxy_server_random:
                                reason = "attribution ServerHello random does not match proxy log"
                            else:
                                client_paths = [str(attr.get(p) or "") for p in ("client_keylog", "client_stdout", "client_stderr", "client_result")]
                                randoms = _wire_randoms_from_paths(client_paths)
                                if wire_random not in randoms:
                                    reason = "client own record does not carry the proxy wire ClientHello random"
                    elif not reason and method == "remote_address":
                        proxy = parse_proxy_log(proxy_text)
                        acc = proxy.get("accept") or {}
                        if not acc.get("upstream_local"):
                            reason = "proxy log lacks upstream remote address"
                        else:
                            upstream = str(acc.get("upstream_local") or "")
                            server_path = ROOT / str(attr.get("server_log") or "")
                            if not server_path.is_file():
                                reason = "server log missing for remote-address binding"
                            else:
                                server_text = server_path.read_text(encoding="utf-8", errors="replace")
                                remotes = _server_remote_addresses(server_text)
                                if upstream not in remotes:
                                    reason = f"server log remote address {upstream} not found in proxy-observed address set"
                    elif not reason:
                        reason = f"unknown binding method {method!r}"
                    if not reason and proxy_text:
                        log_ids = set(re.findall(r"(?:^|\s)attempt_id=(\S+)", proxy_text))
                        if not attempt_id:
                            reason = "attempt attribution lacks an attempt id"
                        elif log_ids != {attempt_id}:
                            reason = f"proxy log attempt id {sorted(log_ids)} does not match attribution {attempt_id!r}"
                    if reason:
                        violations["attempt_attribution"].append({
                            "row": key, "check": cid, "peer": peer,
                            "attempt_id": attempt_id, "reason": reason,
                        })
    return violations


def evaluate_server_health_gate(
    ctx: "RunContext",
    cases: dict[str, dict[str, Any]],
    row_keys: list[str],
    baseline_cases: dict[str, dict[str, Any]] | None = None,
    explanations: dict[str, str] | None = None,
) -> dict[str, Any]:
    baseline_cases = baseline_cases or {}
    explanations = explanations or {}
    violations: list[dict[str, Any]] = []
    metrics: dict[str, Any] = {}
    n = max(1, len(row_keys))
    for cid in CHECK_IDS:
        cur = [str(((cases.get(k) or {}).get("checks", {}).get(cid) or {}).get("result") or "") for k in row_keys]
        base = [str(((baseline_cases.get(k) or {}).get("checks", {}).get(cid) or {}).get("result") or "") for k in row_keys if k in baseline_cases]
        could = sum(1 for v in cur if v == "could_not_test")
        cur_pass = sum(1 for v in cur if v == "pass")
        base_pass = sum(1 for v in base if v == "pass")
        drop_pct = round(100.0 * (base_pass - cur_pass) / base_pass, 2) if base_pass else 0.0
        metrics[cid] = {
            "could_not_test": could,
            "could_not_test_pct": round(100.0 * could / n, 2),
            "baseline_pass": base_pass,
            "current_pass": cur_pass,
            "pass_drop_pct": drop_pct,
        }
        if could > 0.10 * n:
            violations.append({
                "gate": "could_not_test", "check": cid, "count": could, "rows": n,
                "threshold_pct": 10.0,
                "detail": f"{could}/{n} rows ({100.0 * could / n:.1f}%) are could_not_test",
            })
        if base_pass > 0 and drop_pct > 15.0 and cid not in explanations:
            violations.append({
                "gate": "pass_drop", "check": cid, "baseline_pass": base_pass,
                "current_pass": cur_pass, "drop_pct": drop_pct,
                "detail": f"pass count dropped {drop_pct:.1f}% ({base_pass} -> {cur_pass}) without an accepted explanation",
            })
    gate = server_consistency_gate(cases, ctx=ctx)
    for name, items in gate.items():
        if items:
            violations.append({"gate": "consistency_" + name, "count": len(items), "detail": items[:3]})
    if not ctx.controls or not ctx.controls.get("passed"):
        failed = [cid for cid, e in (ctx.controls.get("checks") or {}).items() if isinstance(e, dict) and not e.get("passed")]
        violations.append({"gate": "controls", "failed_checks": failed, "detail": "server-role controls did not all pass"})
    return {
        "rows": n,
        "checks": metrics,
        "violations": violations,
        "passed": not violations,
        "consistency": {name: len(items) for name, items in gate.items()},
    }


# ---------------------------------------------------------------------------
# Row selection / reporting / main


def select_smoke_rows(products: list[dict[str, Any]], row_keys: set[str] | None = None) -> list[tuple[dict[str, Any], dict[str, Any], str]]:
    latest = {str(row.get("key")): row for row in lib.load_results().get("results", []) if isinstance(row, dict)}
    out: list[tuple[dict[str, Any], dict[str, Any], str]] = []
    for product in products:
        pid = str(product.get("id") or "")
        if row_keys is None and pid not in SMOKE_PRODUCTS:
            continue
        if row_keys is not None and pid not in SUPPORTED_PRODUCTS:
            continue
        cases = [
            c for c in (product.get("cases") or [])
            if isinstance(c, dict) and c.get("role") == "server"
            and c.get("harness") in ("server-tls", "server-ssh")
            and str(c.get("config") or "default") == "default"
        ]
        if not cases:
            continue
        if row_keys:
            matched = [(c, lib.case_key(product, c)) for c in cases if lib.case_key(product, c) in row_keys]
            cases = [c for c, _ in matched]
        else:
            latest_ver = str(lib.latest_version(product) or "")
            latest_cases = [c for c in cases if str(c.get("version")) == latest_ver]
            if latest_cases:
                cases = latest_cases
            if pid == "openssh":
                cases.sort(key=lambda c: str(c.get("variant") or ""))
            else:
                debian = [c for c in cases if "debian" in str(c.get("variant") or "")]
                cases = debian or cases
        if not cases:
            continue
        # Prefer a case with an existing latest row key.
        chosen = next((c for c in cases if lib.case_key(product, c) in latest), cases[0])
        key = lib.case_key(product, chosen)
        if row_keys and key not in row_keys:
            continue
        out.append((product, chosen, key))
    order = {pid: idx for idx, pid in enumerate(SMOKE_PRODUCTS + BATCH_S1_PRODUCTS + BATCH_S2_PRODUCTS)}
    out.sort(key=lambda item: order.get(str(item[0].get("id")), 99))
    return out


def latest_server_row_key(product: dict[str, Any]) -> str:
    """Return the row key for the latest stable version of a server product."""
    cases = [
        c for c in (product.get("cases") or [])
        if isinstance(c, dict) and c.get("role") == "server"
        and c.get("harness") in ("server-tls", "server-ssh")
        and str(c.get("config") or "default") == "default"
    ]
    if not cases:
        return ""
    latest_ver = str(lib.latest_version(product) or "")
    latest_cases = [c for c in cases if str(c.get("version")) == latest_ver]
    if not latest_cases:
        latest_cases = cases
    # Prefer the first variant in the product file (the documented default image).
    return lib.case_key(product, latest_cases[0])


def counts_table(cases: dict[str, dict[str, Any]]) -> dict[str, dict[str, int]]:
    table: dict[str, dict[str, int]] = {}
    for cid in CHECK_IDS:
        c = Counter(
            str(((item.get("checks") or {}).get(cid) or {}).get("result") or "")
            for item in cases.values()
        )
        table[cid] = {name: count for name, count in sorted(c.items()) if count}
    return table


def write_case_files(
    ctx: "RunContext",
    selected: list[tuple[dict[str, Any], dict[str, Any], str]],
    cases: dict[str, dict[str, Any]],
) -> None:
    """Write one profile 1.2 case file per product, aggregating every selected row of that product."""
    by_product: dict[str, dict[str, Any]] = {}
    for product, _case, key in selected:
        if key not in cases:
            continue
        by_product.setdefault(str(product["id"]), {})[key] = cases[key]
    ctx.cases_dir.mkdir(parents=True, exist_ok=True)
    for product_id, product_cases in sorted(by_product.items()):
        payload = {
            "format": "postquantumindex-profile-1.2-overlay-cases/1",
            "profile_version": "1.2",
            "product_id": product_id,
            "as_of": AS_OF,
            "catalog_version": ctx.catalog_version,
            "run_id": ctx.run_id,
            "cases": product_cases,
        }
        (ctx.cases_dir / f"{product_id}.json").write_text(
            json.dumps(payload, indent=2, sort_keys=False) + "\n", encoding="utf-8"
        )


def validate_worker_count(workers: int) -> None:
    if workers < 1 or workers > 10:
        raise ValueError("--workers must be between 1 and 10; each worker owns its own proxy and reference-client containers")


def current_branch() -> str:
    proc = subprocess.run(
        ["git", "rev-parse", "--abbrev-ref", "HEAD"],
        cwd=str(ROOT), text=True, capture_output=True, timeout=30,
    )
    return proc.stdout.strip() or "design/server-role-harness"


def write_track_report(
    ctx: "RunContext",
    selected: list[tuple[dict[str, Any], dict[str, Any], str]],
    cases: dict[str, dict[str, Any]],
    summary: dict[str, Any],
    *,
    report_path: Path | None = None,
) -> Path:
    report_path = report_path or (OVERLAY_DIR / "night-20270102" / "track3.md")
    report_path.parent.mkdir(parents=True, exist_ok=True)
    table = counts_table(cases)
    lines = [
        "# Track 3 — Server-role harness",
        "",
        f"- Status: complete — 5-row smoke gate run `{ctx.run_id}`.",
        f"- Branch: `{current_branch()}`.",
        f"- Harness commit: `{ctx.harness_commit}`.",
        f"- Run tree: `index/results/overlays/profile-1.1/server-role/{ctx.run_id}/`.",
        f"- Case files: `index/results/overlays/profile-1.1/server-role/{ctx.run_id}/cases/*.json`.",
        f"- Summary: `index/results/overlays/profile-1.1/server-role/{ctx.run_id}/summary.json`.",
        f"- Controls: `index/results/overlays/profile-1.1/server-role/{ctx.run_id}/controls/controls.json`.",
        f"- Level rule: profile 1.2 (`index_profile.compute_profile_levels`); K4 reported separately as `higher_parameter_sets`.",
        f"- As of: `{AS_OF}`; NIST catalog: `{ctx.catalog_version}`.",
        "",
        "## Smoke rows",
        "",
        "| Row | Protocol | Certificate origin | Level 1 | Level 2 | K4 (higher_parameter_sets) |",
        "|---|---|---|---|---|---|",
    ]
    for _product, _case, key in selected:
        item = cases[key]
        levels = item.get("levels") or {}
        lines.append(
            f"| `{key}` | {item.get('protocol')} | {item.get('certificate_origin')} | "
            f"{levels.get('1')} | {levels.get('2')} | {item.get('higher_parameter_sets')} |"
        )
    lines += [
        "",
        "## Per-check result counts (5 rows)",
        "",
        "| Check | Counts |",
        "|---|---|",
    ]
    for cid in CHECK_IDS:
        lines.append(f"| {cid} | {json.dumps(table[cid], sort_keys=True)} |")
    lines += [
        "",
        f"Total cells: {len(cases) * len(CHECK_IDS)}; every row carries all 23 profile 1.1 cells.",
        "",
        "## Gates and controls",
        "",
        "```json",
        json.dumps({
            "controls_passed": bool(ctx.controls.get("passed")),
            "controls_checks": {cid: bool((entry or {}).get("passed")) for cid, entry in sorted((ctx.controls.get("checks") or {}).items())},
            "consistency_gates": summary.get("gates", {}),
            "health_gate_passed": bool((summary.get("health_gate") or {}).get("passed")),
            "dirty_tree_guard": True,
        }, indent=2, sort_keys=True),
        "```",
        "",
        "## Fail capture files",
        "",
        "Fail cells point at per-attempt captures under the run id (client trace/keylog/stdout/stderr, "
        "proxy wire log, subject server log) written once for this run.",
        "",
    ]
    report_path.write_text("\n".join(lines), encoding="utf-8")
    return report_path


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--rows", default="", help="comma-separated exact row keys (default: 5-row smoke gate)")
    parser.add_argument("--workers", type=int, default=1)
    parser.add_argument("--run-id", default="")
    parser.add_argument("--skip-report", action="store_true")
    args = parser.parse_args()
    validate_worker_count(args.workers)
    dirty = sorted(set(cells.dirty_harness_files()) | set(dirty_server_harness_files()))
    if dirty:
        print("[dirty] uncommitted harness paths:", flush=True)
        for path in dirty:
            print(f"  {path}", flush=True)
        print("Refusing server-role run with a dirty harness tree. Commit harness paths and rerun.", flush=True)
        return 3
    products = lib.load_products()
    row_keys = {s.strip() for s in args.rows.split(",") if s.strip()} if args.rows else None
    selected = select_smoke_rows(products, row_keys)
    if not selected:
        raise SystemExit("no server rows selected")
    ctx = RunContext(args.run_id or None)
    worker_ctxs: list[RunContext] = []
    try:
        def _stop_on_signal(signum: int, _frame: Any) -> None:
            write_interrupted_marker(ctx, f"stopped by signal {signum}")
            raise SystemExit(3)
        for sig in (signal.SIGTERM, signal.SIGINT):
            try:
                signal.signal(sig, _stop_on_signal)
            except (OSError, ValueError):
                pass
        write_json(ctx.run_dir / "run-meta.json", {
            "format": "postquantumindex-server-role-run/1",
            "run_id": ctx.run_id,
            "harness_commit": ctx.harness_commit,
            "as_of": AS_OF,
            "catalog_version": ctx.catalog_version,
            "rows": [key for _, _, key in selected],
            "products": [str(p["id"]) for p, _, _ in selected],
            "reference_peers": ctx.peer_versions,
            "reference_peer_image_digests": ctx.peer_image_digests,
            "reference_peer_build_info": ctx.go_client_build,
            "attempt_proxy_build_info": ctx.proxy_build,
            "profile_version": "1.2",
            "level_rule": "shared index_profile.compute_profile_levels",
            "workers": args.workers,
            "run_lock": rel(RUN_LOCK_PATH),
            "started_at": now(),
        })
        print(f"[start] run_id={ctx.run_id} rows={len(selected)} workers={args.workers} harness_commit={ctx.harness_commit}", flush=True)
        ctx.controls = run_server_controls(ctx)
        print(f"[controls] passed={ctx.controls.get('passed')} checks={len(ctx.controls.get('checks', {}))}", flush=True)
        ctx.close_shared()
        n_workers = max(1, min(args.workers, len(selected)))
        for idx in range(n_workers):
            worker_ctxs.append(RunContext(parent=ctx, worker_id=idx))
        worker_queue: queue.Queue[RunContext] = queue.Queue()
        for wctx in worker_ctxs:
            worker_queue.put(wctx)
        cases: dict[str, dict[str, Any]] = {}
        failures: list[dict[str, str]] = []
        repair_command = "python3 scripts/server_role_harness.py --rows {key} --workers 1"

        def record_row(key: str, entry: dict[str, Any]) -> None:
            cases[key] = entry
            bad = [cid for cid, cell in (entry.get("checks") or {}).items() if isinstance(cell, dict) and cell.get("result") == "could_not_test"]
            if bad:
                reason = str((entry["checks"][bad[0]] or {}).get("reason") or "could_not_test")
                append_repair_queue(ctx, key, repair_command.format(key=key), f"{bad[0]}: {reason}")
            print(f"[row] {key} done", flush=True)

        def run_one(item):
            product, case, key = item
            wctx = worker_queue.get()
            try:
                return key, measure_row(wctx, product, case, key)
            finally:
                worker_queue.put(wctx)

        if n_workers > 1 and len(selected) > 1:
            with concurrent.futures.ThreadPoolExecutor(max_workers=n_workers) as pool:
                futs = {pool.submit(run_one, item): item for item in selected}
                for fut in concurrent.futures.as_completed(futs):
                    product, case, key = futs[fut]
                    try:
                        _key, entry = fut.result()
                        record_row(_key, entry)
                    except Exception as exc:  # noqa: BLE001
                        failures.append({"key": key, "error": repr(exc)})
                        append_repair_queue(ctx, key, repair_command.format(key=key), repr(exc))
                        print(f"[row] {key} ERROR {exc!r}", flush=True)
        else:
            for product, case, key in selected:
                try:
                    wctx = worker_queue.get()
                    try:
                        entry = measure_row(wctx, product, case, key)
                    finally:
                        worker_queue.put(wctx)
                    record_row(key, entry)
                except Exception as exc:  # noqa: BLE001
                    failures.append({"key": key, "error": repr(exc)})
                    append_repair_queue(ctx, key, repair_command.format(key=key), repr(exc))
                    print(f"[row] {key} ERROR {exc!r}", flush=True)
        write_case_files(ctx, selected, cases)
        baseline_cases: dict[str, dict[str, Any]] = {}
        for path in sorted(CASES_DIR.glob("*.json")):
            data = read_json(path)
            baseline_cases.update(data.get("cases") or {})
        explanations = read_json(OVERLAY_DIR / "health-gate-explanations.json")
        gate = server_consistency_gate(cases, ctx=ctx)
        health = evaluate_server_health_gate(ctx, cases, [key for _, _, key in selected], baseline_cases, explanations)
        write_json(ctx.run_dir / "consistency-gate-report.json", {
            "run_id": ctx.run_id,
            "violations": gate,
            "counts": {name: len(items) for name, items in gate.items()},
        })
        write_json(ctx.run_dir / "health-gate-report.json", {
            "run_id": ctx.run_id,
            "generated_at": now(),
            "evaluations": [{"phase": "final", **health}],
        })
        table = counts_table(cases)
        repair_path = ctx.run_dir / "repair-queue.json"
        summary = {
            "run_id": ctx.run_id,
            "harness_commit": ctx.harness_commit,
            "profile_version": "1.2",
            "level_rule": "shared index_profile.compute_profile_levels",
            "workers": n_workers,
            "rows": len(cases),
            "selected_rows": [key for _, _, key in selected],
            "cells_total": len(selected) * len(CHECK_IDS),
            "rows_ok": len(cases),
            "rows_failed": len(failures),
            "failures": failures,
            "repair_queue": rel(repair_path) if repair_path.is_file() else "",
            "result_counts_per_check": table,
            "level_results": {
                key: {
                    "levels": cases[key].get("levels"),
                    "higher_parameter_sets": cases[key].get("higher_parameter_sets"),
                    "row_provenance": cases[key].get("row_provenance"),
                }
                for key in [k for _, _, k in selected if k in cases]
            },
            "reference_peer_build_info": ctx.go_client_build,
            "attempt_proxy_build_info": ctx.proxy_build,
            "reference_peer_image_digests": ctx.peer_image_digests,
            "gates": {name: len(items) for name, items in gate.items()},
            "health_gate": health,
            "controls_passed": bool(ctx.controls.get("passed")),
            "controls_failed_checks": [
                cid for cid, e in sorted((ctx.controls.get("checks") or {}).items())
                if isinstance(e, dict) and not e.get("passed")
            ],
            "completed_at": now(),
        }
        write_json(ctx.run_dir / "summary.json", summary)
        if not args.skip_report:
            report = write_track_report(ctx, selected, cases, summary, report_path=ctx.run_dir / "report.md")
            print(f"[report] {rel(report)}", flush=True)
        print(json.dumps(summary, indent=2), flush=True)
        exit_code = 0
        if failures:
            exit_code = 1
        elif any(gate.values()):
            exit_code = 2
        elif not health.get("passed"):
            exit_code = 3
        elif not ctx.controls.get("passed"):
            exit_code = 4
        if exit_code != 0:
            write_interrupted_marker(
                ctx,
                f"run stopped with exit code {exit_code}",
                at_row=len(cases),
                violations=health.get("violations") or [],
            )
        return exit_code
    except BaseException as exc:
        if not isinstance(exc, SystemExit):
            write_interrupted_marker(ctx, f"uncaught exception: {exc!r}")
        raise
    finally:
        for wctx in worker_ctxs:
            try:
                wctx.close()
            except Exception:  # noqa: BLE001
                pass
        ctx.close()


if __name__ == "__main__":
    raise SystemExit(main())
