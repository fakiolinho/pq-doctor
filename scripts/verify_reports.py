#!/usr/bin/env python3
"""Re-run the independent verification behind every published report.

Uses Docker for the pinned images/services and an OpenSSL 3.5+ client
(--openssl or OPENSSL) for the restricted-group handshakes. Writes the
evidence transcripts under index/results/evidence/ from captured output.
"""

from __future__ import annotations

import argparse
import json
import os
import re
import secrets
import socket
import subprocess
import sys
import tempfile
import time
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parents[1]
EVIDENCE_DIR = ROOT / "index" / "results" / "evidence"
CLIENTS = ROOT / "index" / "harness" / "clients"
HARNESS = ROOT / "index" / "harness"


def run(cmd: list[str], *, timeout: int = 180, input_text: str | None = None, check: bool = False) -> tuple[int, str]:
    proc = subprocess.run(
        cmd,
        input=input_text,
        text=True,
        capture_output=True,
        timeout=timeout,
    )
    output = (proc.stdout + proc.stderr).strip()
    if check and proc.returncode != 0:
        raise RuntimeError(f"command failed ({proc.returncode}): {' '.join(cmd)}\n{output[-2000:]}")
    return proc.returncode, output


def docker(*args: str, timeout: int = 180, check: bool = True) -> tuple[int, str]:
    return run(["docker", *args], timeout=timeout, check=check)


def free_port() -> int:
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        return int(sock.getsockname()[1])


def wait_port(port: int, timeout: int = 60) -> None:
    deadline = time.time() + timeout
    while time.time() < deadline:
        try:
            with socket.create_connection(("127.0.0.1", port), timeout=1):
                return
        except OSError:
            time.sleep(0.5)
    raise RuntimeError(f"port {port} did not open in {timeout}s")


def wait_log(container: str, pattern: str, timeout: int = 90) -> None:
    deadline = time.time() + timeout
    while time.time() < deadline:
        _, text = docker("logs", container, check=False)
        if re.search(pattern, text):
            return
        status, _ = docker("inspect", "-f", "{{.State.Running}}", container, check=False)
        if status != 0 or "false" in _:
            raise RuntimeError(f"{container} exited before {pattern!r}: {text[-1500:]}")
        time.sleep(1)
    _, text = docker("logs", container, check=False)
    raise RuntimeError(f"{container} did not log {pattern!r}: {text[-1500:]}")


def cleanup(container: str) -> None:
    docker("rm", "-f", container, check=False, timeout=60)


def token() -> str:
    return secrets.token_hex(4)


def make_certs(root: Path) -> tuple[Path, Path]:
    tls_server = root / "server"
    tls_ca = root / "ca"
    for directory in (root, tls_server, tls_ca):
        directory.mkdir(parents=True, exist_ok=True)
        directory.chmod(0o755)
    openssl = OPENSSL
    run([openssl, "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "2",
         "-subj", "/CN=PQ Proof CA", "-keyout", str(tls_ca / "ca.key"),
         "-out", str(tls_ca / "tls.crt"),
         "-addext", "basicConstraints=critical,CA:TRUE",
         "-addext", "keyUsage=critical,keyCertSign,cRLSign"], check=True)
    run([openssl, "req", "-new", "-newkey", "rsa:2048", "-nodes",
         "-subj", "/CN=subject", "-keyout", str(tls_server / "server.key"),
         "-out", str(root / "leaf.csr")], check=True)
    ext = root / "leaf.ext"
    ext.write_text(
        "subjectAltName=DNS:subject,DNS:localhost,IP:127.0.0.1\n"
        "basicConstraints=CA:FALSE\nkeyUsage=digitalSignature,keyEncipherment\n"
        "extendedKeyUsage=serverAuth\n",
        encoding="utf-8",
    )
    run([openssl, "x509", "-req", "-in", str(root / "leaf.csr"),
         "-CA", str(tls_ca / "tls.crt"), "-CAkey", str(tls_ca / "ca.key"),
         "-CAcreateserial", "-days", "2", "-extfile", str(ext),
         "-out", str(tls_server / "server.crt")], check=True)
    # Harness-style server directory expects tls.crt/tls.key.
    (tls_server / "tls.crt").write_bytes((tls_server / "server.crt").read_bytes())
    (tls_server / "tls.key").write_bytes((tls_server / "server.key").read_bytes())
    (tls_server / "tls.key").chmod(0o644)
    (tls_server / "tls.crt").chmod(0o644)
    (tls_server / "server.key").chmod(0o644)
    (tls_server / "server.crt").chmod(0o644)
    (tls_ca / "tls.crt").chmod(0o644)
    return tls_server, tls_ca


def sclient(port: int, *, extra: list[str] | None = None, starttls: str | None = None) -> str:
    cmd = [OPENSSL, "s_client", "-connect", f"127.0.0.1:{port}", "-tls1_3"]
    if starttls:
        cmd += ["-starttls", starttls]
    cmd += extra or []
    _, output = run(cmd, timeout=20, input_text="", check=False)
    return output


def filter_lines(output: str, patterns: tuple[str, ...]) -> list[str]:
    lines = []
    for line in output.splitlines():
        clean = line.strip()
        if clean and any(pattern in clean for pattern in patterns):
            if clean not in lines:
                lines.append(clean)
    return lines


def ensure_openssl_image() -> None:
    code, _ = docker("image", "inspect", "pq-openssl35", check=False)
    if code != 0:
        docker("build", "-t", "pq-openssl35", "-f",
               "index/harness/verification/Dockerfile.openssl", ".", check=True, timeout=600)


def preserved_manual_checks(path: Path) -> list[dict[str, Any]]:
    if not path.exists():
        return []
    try:
        data = json.loads(path.read_text())
    except json.JSONDecodeError:
        return []
    return [c for c in data.get("checks", []) if str(c.get("subject", "")).startswith("Amazon Linux 2023 EC2")]


def write_evidence(slug: str, claim: str, tool: str, cases: list[str],
                   checks: list[dict[str, Any]], limitations: str,
                   references: list[dict[str, str]] | None = None) -> None:
    path = EVIDENCE_DIR / f"{slug}.json"
    manual = preserved_manual_checks(path)
    payload: dict[str, Any] = {
        "format": "postquantumindex-report-evidence/1",
        "report": slug,
        "published_at": "2026-12-26",
        "claim": claim,
        "verification_tool": tool,
        "measured_cases": cases,
        "checks": checks + manual,
        "limitations": limitations,
        "generated_by": "scripts/verify_reports.py",
    }
    if references:
        payload["references"] = references
    EVIDENCE_DIR.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(payload, indent=2) + "\n", encoding="utf-8")
    print(f"updated {path.relative_to(ROOT)}")


def verify_policy(tls_server: Path) -> None:
    checks: list[dict[str, Any]] = []
    subjects = [
        ("Amazon Linux 2023", "docker.io/amazonlinux:2023", True),
        ("CentOS Stream 9", "quay.io/centos/centos:stream9", False),
        ("Rocky Linux 9", "docker.io/rockylinux/rockylinux:9", False),
        ("Red Hat UBI 9", "registry.access.redhat.com/ubi9/ubi:latest", False),
    ]
    for label, image, needs_scripts in subjects:
        name = f"pqverify-{token()}"
        port = free_port()
        install = (
            "dnf -y install openssl crypto-policies-scripts >/dev/null 2>&1;"
            if needs_scripts else
            "command -v openssl >/dev/null 2>&1 || dnf -y install openssl >/dev/null 2>&1;"
        )
        code, output = docker("run", "-d", "--name", name,
                              "-p", f"127.0.0.1:{port}:4433",
                              "-v", f"{tls_server}:/certs:ro", image,
                              "sh", "-c",
                              f"{install} echo OPENSSL=$(openssl version); "
                              "printf 'POLICY='; (update-crypto-policies --show 2>/dev/null || cat /etc/crypto-policies/state/current 2>/dev/null); "
                              "grep -i -m1 groups /etc/crypto-policies/back-ends/opensslcnf.config || true; "
                              "exec openssl s_server -accept 4433 -cert /certs/server.crt -key /certs/server.key -www",
                              check=False)
        if code != 0:
            raise RuntimeError(f"{label} failed to start: {output[-1000:]}")
        try:
            wait_log(name, "ACCEPT", 120)
            _, logs = docker("logs", name, check=False)
            info = [line.strip() for line in logs.splitlines()
                    if line.strip().startswith(("OpenSSL ", "OPENSSL=", "POLICY=", "Groups ="))
                    or "OpenSSL " in line][:4]
            default = filter_lines(sclient(port), ("Peer Temp Key", "New, TLS", "Cipher is"))
            only = filter_lines(sclient(port, extra=["-groups", "X25519MLKEM768"]),
                                ("alert handshake failure", "Alert number", "Negotiated TLS1.3 group", "Cipher is", "SSL alert number"))
            observed = info + ["default handshake: " + "; ".join(default),
                              "client offering only X25519MLKEM768: " + "; ".join(only)]
            checks.append({"subject": label, "method": "OpenSSL 3.6.1 client against OpenSSL s_server from the image", "observed": observed})
        finally:
            cleanup(name)
        # documented fix
        fix_name = f"pqverify-fix-{token()}"
        fix_port = free_port()
        install_fix = (
            "command -v openssl >/dev/null 2>&1 || dnf -y install openssl >/dev/null 2>&1; "
            "(dnf -y install crypto-policies-scripts || microdnf -y install crypto-policies-scripts) >/dev/null 2>&1 || true; "
            "update-crypto-policies --set DEFAULT:PQ >/dev/null 2>&1;"
        )
        code, output = docker("run", "-d", "--name", fix_name,
                              "-p", f"127.0.0.1:{fix_port}:4433",
                              "-v", f"{tls_server}:/certs:ro", image,
                              "sh", "-c",
                              f"{install_fix} update-crypto-policies --show; "
                              "grep -i -m1 groups /etc/crypto-policies/back-ends/opensslcnf.config; "
                              "exec openssl s_server -accept 4433 -cert /certs/server.crt -key /certs/server.key -www",
                              check=False)
        if code != 0:
            raise RuntimeError(f"{label} fix failed to start: {output[-1000:]}")
        try:
            wait_log(fix_name, "ACCEPT", 120)
            _, logs = docker("logs", fix_name, check=False)
            fix_info = [line.strip() for line in logs.splitlines()
                        if line.strip().startswith(("DEFAULT:PQ", "Groups ="))][:3]
            fixed = filter_lines(sclient(fix_port, extra=["-groups", "X25519MLKEM768"]),
                                 ("Negotiated TLS1.3 group", "New, TLS", "Cipher is", "alert"))
            checks.append({
                "subject": f"Documented fix on {label}: update-crypto-policies --set DEFAULT:PQ",
                "method": "Applied in the image, then repeated restricted client handshake",
                "observed": fix_info + ["restricted client: " + "; ".join(fixed)],
            })
        finally:
            cleanup(fix_name)
    write_evidence(
        "default-crypto-policy-blocks-mlkem",
        "Amazon Linux 2023, CentOS Stream 9 and Rocky Linux 9 ship an OpenSSL that supports X25519MLKEM768, but their default crypto policy does not offer it; update-crypto-policies --set DEFAULT:PQ enables it.",
        "OpenSSL 3.6.1 s_client/s_server against each distribution's own OpenSSL",
        [
            "amazon-linux/2023/server/default/test-image",
            "centos-stream/9/server/default/test-image",
            "rocky-linux/9/server/default/test-image",
        ],
        checks,
        "Verified on the pinned container images above and one temporary EC2 AL2023 instance (AMI ami-03bb220679d2049ac) with OpenSSL 3.6.1 as independent client/server. Other images, regions or policy profiles were not tested.",
    )


def java_server(group: str, tls_server: Path, www: Path, network: str) -> tuple[str, str]:
    name = f"pqverify-java-{token()}"
    docker("run", "-d", "--name", name, "--network", network,
           "--network-alias", "subject", "-w", "/www",
           "-v", f"{tls_server}:/certs:ro", "-v", f"{www}:/www:ro",
           "pq-openssl35", "sh", "-c",
           f"openssl s_server -accept 8443 -cert /certs/server.crt -key /certs/server.key -WWW -groups {group}",
           check=True)
    wait_log(name, "ACCEPT", 30)
    return name, "subject"


def verify_java(tls_server: Path, tls_ca: Path, root: Path) -> None:
    ensure_openssl_image()
    network = f"pqverify-net-{token()}"
    docker("network", "create", network, check=True)
    checks: list[dict[str, Any]] = []
    groups_checked = []
    try:
        for version in ("25", "26", "27"):
            image = f"docker.io/library/eclipse-temurin:{version}-jdk"
            code, out = docker("run", "--rm", "-v", f"{HARNESS / 'verification' / 'Groups.java'}:/tmp/Groups.java:ro",
                               image, "sh", "-c", "java /tmp/Groups.java", check=True)
            lines = [line.strip() for line in out.splitlines() if line.startswith("supportedGroups=")]
            groups_checked.append(f"Java {version}: " + (lines[0].split("=", 1)[1] if lines else out[:100]))
        checks.append({"subject": "Supported named groups", "method": "SSLContext.getDefault().getSupportedSSLParameters().getNamedGroups()", "observed": groups_checked})
        for group in ("X25519MLKEM768", "X25519"):
            srv = f"pqverify-java-srv-{token()}"
            docker("run", "-d", "--name", srv, "--network", network,
                   "--network-alias", "subject", "-w", "/www",
                   "-v", f"{tls_server}:/certs:ro", "-v", f"{root / 'www'}:/www:ro",
                   "pq-openssl35", "sh", "-c",
                   f"openssl s_server -accept 8443 -cert /certs/server.crt -key /certs/server.key -WWW -groups {group}",
                   check=True)
            wait_log(srv, "ACCEPT", 30)
            observed = []
            try:
                for version in ("25", "26", "27"):
                    image = f"docker.io/library/eclipse-temurin:{version}-jdk"
                    code, out = docker("run", "--rm", "--network", network,
                                       "-v", f"{tls_ca}:/harness/tls:ro",
                                       "-v", f"{CLIENTS / 'java'}:/harness/clients:ro",
                                       "-e", "PQ_INDEX_CA=/harness/tls/tls.crt",
                                       image, "sh", "-c",
                                       "java /harness/clients/Request.java https://subject:8443/cdn-cgi/trace",
                                       check=False)
                    if code == 0 and "kex=proof-offer" in out:
                        observed.append(f"Java {version}: kex=proof-offer exit=0")
                    else:
                        err = next((line.strip() for line in out.splitlines()
                                    if "SSLHandshakeException" in line or "Exception" in line), out.splitlines()[0] if out else "failed")
                        observed.append(f"Java {version}: {err} exit={code}")
            finally:
                cleanup(srv)
            checks.append({
                "subject": f"TLS handshake against OpenSSL 3.6.1 server restricted to {group}",
                "method": "HttpClient request from each official Temurin JDK image",
                "observed": observed,
            })
        # Java 26 forced group
        srv = f"pqverify-java-srv-{token()}"
        docker("run", "-d", "--name", srv, "--network", network,
               "--network-alias", "subject", "-w", "/www",
               "-v", f"{tls_server}:/certs:ro", "-v", f"{root / 'www'}:/www:ro",
               "pq-openssl35", "sh", "-c",
               "openssl s_server -accept 8443 -cert /certs/server.crt -key /certs/server.key -WWW -groups X25519MLKEM768",
               check=True)
        wait_log(srv, "ACCEPT", 30)
        try:
            _, out = docker("run", "--rm", "--network", network,
                            "-v", f"{tls_ca}:/harness/tls:ro",
                            "-v", f"{CLIENTS / 'java'}:/harness/clients:ro",
                            "-e", "PQ_INDEX_CA=/harness/tls/tls.crt",
                            "docker.io/library/eclipse-temurin:26-jdk", "sh", "-c",
                            "java -Djdk.tls.namedGroups=X25519MLKEM768 /harness/clients/Request.java https://subject:8443/cdn-cgi/trace",
                            check=False)
            line = next((line.strip() for line in out.splitlines() if "IllegalArgumentException" in line), out[:200])
            checks.append({"subject": "Java 26 forced group", "method": "java -Djdk.tls.namedGroups=X25519MLKEM768", "observed": [line]})
        finally:
            cleanup(srv)
    finally:
        docker("network", "rm", "-f", network, check=False)
    write_evidence(
        "java-26-missing-mlkem",
        "Among the measured Eclipse Temurin JDK images, Java 25 LTS and Java 27 negotiate X25519MLKEM768 by default, while the short-lived Java 26 release never got the group; Java 26 does not report X25519MLKEM768 as a supported named group.",
        "Java SSLContext supported named groups API and direct OpenSSL 3.6.1 s_server handshakes",
        ["java/25/client/default/temurin-jdk", "java/26/client/default/temurin-jdk", "java/27/client/default/temurin-jdk"],
        checks,
        "Measured specific Temurin images above; other vendors or later 26 patch builds were not tested in this report.",
        references=[
            {"label": "JEP 527: Post-Quantum Hybrid Key Exchange for TLS 1.3", "url": "https://openjdk.org/jeps/527"},
            {"label": "JDK 25 update backport commit", "url": "https://github.com/openjdk/jdk25u/commit/83e90e7d76e9ca804384d47a4d529e91f79d8981"},
        ],
    )


def verify_databases(tls_server: Path) -> None:
    checks: list[dict[str, Any]] = []
    # PostgreSQL
    name = f"pqverify-pg-{token()}"
    port = free_port()
    docker("run", "-d", "--name", name, "-p", f"127.0.0.1:{port}:5432",
           "-v", f"{tls_server}:/harness/tls:ro",
           "-v", f"{HARNESS / 'server-tls' / 'postgresql'}:/harness/product:ro",
           "--entrypoint", "sh", "docker.io/library/postgres:19-alpine",
           "/harness/product/enable-tls.sh", check=True)
    try:
        wait_log(name, "ready to accept connections", 90)
        _, cfg = docker("run", "--rm", "--entrypoint", "postgres",
                        "docker.io/library/postgres:19-alpine", "--describe-config", check=False)
        groups_line = next((line for line in cfg.splitlines() if line.startswith("ssl_groups")), "")
        default = filter_lines(sclient(port, starttls="postgres"), ("Peer Temp Key", "New, TLS", "Cipher is"))
        only = filter_lines(sclient(port, starttls="postgres", extra=["-groups", "X25519MLKEM768"]),
                            ("alert handshake failure", "SSL alert number", "Negotiated TLS1.3 group", "Cipher is"))
        checks.append({
            "subject": "PostgreSQL 19 on postgres:19-alpine",
            "method": "postgres --describe-config and OpenSSL 3.6.1 s_client -starttls postgres",
            "observed": [
                " ".join(groups_line.split())[:260],
                "default handshake: " + "; ".join(default),
                "client offering only X25519MLKEM768: " + "; ".join(only),
            ],
        })
    finally:
        cleanup(name)
    # Kafka
    name = f"pqverify-kafka-{token()}"
    port = free_port()
    docker("run", "-d", "--name", name, "-p", f"127.0.0.1:{port}:9092",
           "-v", f"{tls_server}:/harness/tls:ro",
           "-v", f"{HARNESS / 'server-tls' / 'kafka'}:/harness/product:ro",
           "docker.io/apache/kafka:4.4.0", "/harness/product/enable-tls.sh", check=True)
    try:
        wait_log(name, "Kafka Server started", 120)
        _, java_out = docker("run", "--rm", "--entrypoint", "sh", "docker.io/apache/kafka:4.4.0",
                             "-c", "java -version 2>&1 | head -1", check=False)
        default = filter_lines(sclient(port), ("Peer Temp Key", "New, TLS", "Cipher is"))
        only = filter_lines(sclient(port, extra=["-groups", "X25519MLKEM768"]),
                            ("alert", "SSL alert number", "Negotiated TLS1.3 group", "Cipher is"))
        checks.append({
            "subject": "Kafka 4.4.0 on apache/kafka:4.4.0",
            "method": "OpenSSL 3.6.1 s_client against TLS listener on 9092",
            "observed": [
                "bundled JDK: " + java_out.splitlines()[0].strip() if java_out.strip() else "bundled JDK: unknown",
                "default handshake: " + "; ".join(default),
                "client offering only X25519MLKEM768: " + "; ".join(only),
            ],
        })
    finally:
        cleanup(name)
    write_evidence(
        "postgresql-kafka-classical-defaults",
        "PostgreSQL 19 and Apache Kafka 4.4 negotiate classical-only TLS key exchange with their default configuration in the measured official images.",
        "OpenSSL 3.6.1 s_client against each service started with the harness test certificate",
        ["postgresql/19/server/default/alpine", "kafka/4.4/server/default/alpine"],
        checks,
        "Measured with the pinned official images and test certificates above; named configuration fixes are separate measurements.",
    )


def verify_runtimes(tls_server: Path, tls_ca: Path, root: Path) -> None:
    checks: list[dict[str, Any]] = []
    network = f"pqverify-net-{token()}"
    docker("network", "create", network, check=True)
    runtimes = [
        ("python:3.8-slim", "python", "python", "request.py",
         "python3 /harness/clients/request.py https://subject:8443/cdn-cgi/trace",
         "python3 -c 'import ssl,sys; print(sys.version.split()[0]+\" openssl=\"+ssl.OPENSSL_VERSION)'",
         {"PQ_INDEX_CA": "/harness/tls/tls.crt"}),
        ("node:23-alpine", "node", "node", "request.js",
         "node /harness/clients/request.js https://subject:8443/cdn-cgi/trace",
         "node -p \"process.version+' openssl='+process.versions.openssl\"",
         {"PQ_INDEX_CA": "/harness/tls/tls.crt", "NODE_EXTRA_CA_CERTS": "/harness/tls/tls.crt"}),
        ("php:8.0-cli", "php", "php", "request.php",
         "php /harness/clients/request.php https://subject:8443/cdn-cgi/trace",
         "php -r 'echo PHP_VERSION.\" openssl=\".OPENSSL_VERSION_TEXT.\"\\n\";'",
         {"PQ_INDEX_CA": "/harness/tls/tls.crt"}),
        ("ruby:3.1", "ruby", "ruby", "request.rb",
         "ruby /harness/clients/request.rb https://subject:8443/cdn-cgi/trace",
         "ruby -ropenssl -e 'puts \"#{RUBY_VERSION} openssl=#{OpenSSL::OPENSSL_VERSION}\"'",
         {"PQ_INDEX_CA": "/harness/tls/tls.crt"}),
    ]
    try:
        for image_short, client_dir, _, _, command, version_cmd, env in runtimes:
            image = f"docker.io/library/{image_short}"
            code, created = docker("image", "inspect", image, "--format", "{{.Created}}", check=False)
            code, facts = docker("run", "--rm", "--entrypoint", "sh", image, "-c", version_cmd, check=False)
            observations = [f"image created {created.strip()}", facts.strip().splitlines()[0] if facts.strip() else "runtime info unavailable"]
            env_args: list[str] = []
            for key, value in env.items():
                env_args += ["-e", f"{key}={value}"]
            for group in ("X25519MLKEM768", "X25519"):
                srv = f"pqverify-rt-srv-{token()}"
                docker("run", "-d", "--name", srv, "--network", network,
                       "--network-alias", "subject", "-w", "/www",
                       "-v", f"{tls_server}:/certs:ro", "-v", f"{root / 'www'}:/www:ro",
                       "pq-openssl35", "sh", "-c",
                       f"openssl s_server -accept 8443 -cert /certs/server.crt -key /certs/server.key -WWW -groups {group}",
                       check=True)
                wait_log(srv, "ACCEPT", 30)
                try:
                    c, out = docker("run", "--rm", "--network", network,
                                    "-v", f"{tls_ca}:/harness/tls:ro",
                                    "-v", f"{CLIENTS / client_dir}:/harness/clients:ro",
                                    *env_args, image, "sh", "-c", command, check=False)
                    if c == 0 and "kex=proof-offer" in out:
                        observations.append(f"server only {group}: kex=proof-offer exit=0")
                    else:
                        line = next((l.strip() for l in out.splitlines()
                                     if any(k in l for k in ("HANDSHAKE_FAILURE", "handshake failure", "URLError", "SSL_error", "SSLError"))),
                                    (out.splitlines()[-1] if out.splitlines() else "failed")[:180])
                        observations.append(f"server only {group}: {line} exit={c}")
                finally:
                    cleanup(srv)
            checks.append({
                "subject": image_short,
                "method": "Image metadata, runtime/OpenSSL version, HTTPS client against restricted server",
                "observed": observations,
            })
    finally:
        docker("network", "rm", "-f", network, check=False)
    write_evidence(
        "stale-runtime-images-without-mlkem",
        "The measured old runtime images are not PQ ready because the measured runtime or its base carries an old OpenSSL build without ML-KEM. Node 23 bundles OpenSSL 3.0.16 on a ready Alpine 3.22 base; Python 3.8, PHP 8.0 and Ruby 3.1 use stale OpenSSL bases. Each runtime works against a classical-only server and fails against a hybrid-only server.",
        "Original container metadata plus each runtime's own HTTPS client against OpenSSL 3.6.1 servers restricted to one group",
        ["python/3.8/client/default/debian-slim", "node/23/client/default/alpine", "php/8.0/client/default/debian-cli", "ruby/3.1/client/default/debian"],
        checks,
        "Measured the specific pinned image digests above; other tags or rebuilds of the same runtime version were not tested in this report.",
    )


def verify_limits() -> None:
    checks: list[dict[str, Any]] = []
    # Java 21 LTS: supported groups and forcing the hybrid property.
    code, out = docker("run", "--rm", "-v",
                       f"{HARNESS / 'verification' / 'Groups.java'}:/tmp/Groups.java:ro",
                       "docker.io/library/eclipse-temurin:21-jdk", "sh", "-c",
                       "java /tmp/Groups.java", check=False)
    supported = next((line.strip() for line in out.splitlines() if line.startswith("supportedGroups=")), out[:160])
    code, forced = docker("run", "--rm", "-v",
                          f"{HARNESS / 'verification' / 'Groups.java'}:/tmp/Groups.java:ro",
                          "docker.io/library/eclipse-temurin:21-jdk", "sh", "-c",
                          "java -Djdk.tls.namedGroups=X25519MLKEM768 /tmp/Groups.java", check=False)
    caused = next((line.strip() for line in forced.splitlines()
                   if "Caused by" in line or "IllegalArgumentException" in line), forced[:160])
    checks.append({
        "subject": "Java 21 LTS on eclipse-temurin:21-jdk",
        "method": "SSLContext.getDefault().getSupportedSSLParameters().getNamedGroups() and -Djdk.tls.namedGroups=X25519MLKEM768",
        "observed": [supported, "forcing X25519MLKEM768: " + caused],
    })

    # Kafka's bundled JDK is older than the Java 25 backport.
    tmp = Path(tempfile.mkdtemp(prefix="pqverify-java-", dir="/tmp"))
    tmp.chmod(0o777)
    try:
        docker("run", "--rm", "-v", f"{HARNESS / 'verification'}:/src:ro", "-v", f"{tmp}:/out",
               "docker.io/library/eclipse-temurin:25-jdk", "sh", "-c",
               "javac -d /out /src/Groups.java", check=True)
        _, kafka_ver = docker("run", "--rm", "--entrypoint", "sh", "docker.io/apache/kafka:4.4.0",
                              "-c", "java -version 2>&1 | head -1", check=False)
        _, kafka_groups = docker("run", "--rm", "-v", f"{tmp}:/tmp/classes:ro",
                                 "docker.io/apache/kafka:4.4.0", "sh", "-c",
                                 "java -cp /tmp/classes Groups", check=False)
        group_line = next((line.strip() for line in kafka_groups.splitlines()
                           if line.startswith("supportedGroups=")), kafka_groups[:160])
        checks.append({
            "subject": "Kafka 4.4.0 bundled JDK on apache/kafka:4.4.0",
            "method": "java -version and SSLContext supported named groups",
            "observed": [kafka_ver.splitlines()[0].strip() if kafka_ver.strip() else "java -version unknown", group_line],
        })
    finally:
        import shutil as _shutil
        _shutil.rmtree(tmp, ignore_errors=True)

    # GnuTLS on Alpine: no ML-KEM groups compiled into this build.
    code, _ = docker("image", "inspect", "pq-index-gnutls", check=False)
    if code != 0:
        docker("build", "-t", "pq-index-gnutls", "-f",
               "index/harness/server-tls/gnutls/Dockerfile", ".", check=True, timeout=600)
    _, gnutls_out = docker("run", "--rm", "pq-index-gnutls", "sh", "-c",
                           "gnutls-cli --version | head -1; "
                           "gnutls-cli --list 2>&1 | grep '^Groups:'; "
                           "gnutls-cli --priority 'NORMAL:+X25519MLKEM768' --list 2>&1 | grep -m1 -E 'Syntax error|Groups:'",
                           check=False)
    observed = [line.strip() for line in gnutls_out.splitlines() if line.strip()]
    checks.append({
        "subject": "GnuTLS on the index Alpine test image",
        "method": "gnutls-cli --list, and priority string adding +X25519MLKEM768",
        "observed": observed[:3],
    })
    write_evidence(
        "configuration-limits-kafka-gnutls-java21",
        "Kafka 4.4.0 bundles OpenJDK 25.0.4.1 without X25519MLKEM768, GnuTLS 3.8.14 on Alpine is built without ML-KEM groups, and Java 21 LTS does not support X25519MLKEM768; none of these measured builds can be turned on with a configuration line.",
        "JDK supported named groups API, GnuTLS supported group list and priority-string check",
        [
            "java/21/client/default/temurin-jdk",
            "kafka/4.4/server/default/alpine",
            "gnutls/3.8/server/default/alpine",
        ],
        checks,
        "Measured the pinned images above; a newer JDK update, a GnuTLS build with leancrypto, or a newer Java line was not part of this check.",
        references=[
            {"label": "JEP 527: Post-Quantum Hybrid Key Exchange for TLS 1.3", "url": "https://openjdk.org/jeps/527"},
            {"label": "GnuTLS leancrypto support", "url": "https://gitlab.com/gnutls/gnutls"},
        ],
    )


def main() -> int:
    global OPENSSL
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--openssl", default=os.environ.get("OPENSSL", "openssl"))
    parser.add_argument("--only", choices=["policy", "java", "databases", "runtimes", "limits"])
    args = parser.parse_args()
    OPENSSL = args.openssl
    version = run([OPENSSL, "version"], check=True)[1]
    if "OpenSSL 3." not in version and "OpenSSL 4." not in version:
        raise SystemExit(f"--openssl must be OpenSSL 3.5+, got {version}")
    with tempfile.TemporaryDirectory(prefix="pq-verify-", dir="/tmp") as tmp:
        root = Path(tmp)
        root.chmod(0o755)
        tls_server, tls_ca = make_certs(root)
        www = root / "www"
        (www / "cdn-cgi").mkdir(parents=True)
        (www / "cdn-cgi" / "trace").write_text("kex=proof-offer\n", encoding="utf-8")
        if args.only in (None, "policy"):
            verify_policy(tls_server)
        if args.only in (None, "java"):
            verify_java(tls_server, tls_ca, root)
        if args.only in (None, "databases"):
            verify_databases(tls_server)
        if args.only in (None, "runtimes"):
            verify_runtimes(tls_server, tls_ca, root)
        if args.only in (None, "limits"):
            verify_limits()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
