#!/usr/bin/env python3
"""Run one PQ readiness index case and write its raw report and result record.

The harnesses start pinned containers, run real handshakes and copy the
verdict, key exchange, signature and detail from pq-doctor's JSON report.
"""

from __future__ import annotations

import argparse
import json
import os
import re
import secrets
import shutil
import subprocess
import sys
import time
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

import yaml

ROOT = Path(__file__).resolve().parents[2]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT / "scripts"))

import index_lib as lib  # noqa: E402

PROBER_IMAGE = "alpine:3.22"
TIMEOUT_SERVICE = 120
TIMEOUT_PROBE = 30


def log(message: str) -> None:
    print(f"[pq-index] {message}", file=sys.stderr, flush=True)


def run(
    cmd: list[str],
    *,
    timeout: int = 120,
    check: bool = True,
    env: dict[str, str] | None = None,
    cwd: Path | None = None,
) -> subprocess.CompletedProcess[str]:
    log("+ " + " ".join(cmd))
    try:
        proc = subprocess.run(
            cmd,
            cwd=str(cwd or ROOT),
            env={**os.environ, **(env or {})},
            text=True,
            capture_output=True,
            timeout=timeout,
        )
    except subprocess.TimeoutExpired as exc:
        raise RuntimeError(f"command timed out after {timeout}s: {' '.join(cmd)}") from exc
    if check and proc.returncode != 0:
        raise RuntimeError(
            f"command failed ({proc.returncode}): {' '.join(cmd)}\n"
            f"stdout: {proc.stdout[-2000:]}\nstderr: {proc.stderr[-2000:]}"
        )
    return proc


def docker(*args: str, timeout: int = 120, check: bool = True) -> subprocess.CompletedProcess[str]:
    return run(["docker", *args], timeout=timeout, check=check)


def ensure_inside_context(path: Path) -> str:
    """Return a path relative to ROOT that Docker build can COPY from."""
    path = path.resolve()
    try:
        return path.relative_to(ROOT).as_posix()
    except ValueError as exc:
        raise RuntimeError(
            f"pq-doctor binary must be inside the repository for Docker builds: {path}"
        ) from exc


def resolve_image(ref: str) -> tuple[str, str]:
    """Pull an image tag, return (pinned reference, digest)."""
    if "@sha256:" in ref:
        return ref, ref.split("@", 1)[1]
    if ref.startswith("dockerfile:"):
        dockerfile = Path(ref.split(":", 1)[1])
        if not dockerfile.is_absolute():
            dockerfile = ROOT / dockerfile
        tag = "pq-index-build-" + secrets.token_hex(4)
        docker("build", "-f", str(dockerfile), "-t", tag, str(ROOT), timeout=600)
        digest = docker("image", "inspect", tag, "--format", "{{.Id}}").stdout.strip()
        return tag, digest
    pull = docker("pull", ref, timeout=600, check=False)
    if pull.returncode != 0:
        # Self-tests build a local image on purpose; use it when present.
        local = docker("image", "inspect", ref, "--format", "{{.Id}}", check=False)
        if local.returncode == 0 and local.stdout.strip():
            return ref, local.stdout.strip()
        raise RuntimeError(f"docker pull failed for {ref}: {(pull.stdout + pull.stderr)[-1000:]}")
    proc = docker("image", "inspect", ref, "--format", "{{json .RepoDigests}}", check=False)
    if proc.returncode == 0:
        try:
            digests = json.loads(proc.stdout.strip() or "[]")
        except json.JSONDecodeError:
            digests = []
        if digests:
            pinned = digests[0]
            digest = pinned.split("@", 1)[1] if "@" in pinned else pinned
            return pinned, digest
    proc = docker("image", "inspect", ref, "--format", "{{.Id}}")
    digest = proc.stdout.strip()
    return ref, digest


def extract_version(output: str, version: str) -> str:
    text = " ".join(output.split())
    pattern = re.escape(version) + r"(?:\.[0-9A-Za-z]+)*"
    match = re.search(pattern, text)
    if match:
        return match.group(0)
    return text[:200] or version


def image_version(image: str, product: dict[str, Any], case: dict[str, Any]) -> str:
    command = case.get("version_command") or product.get("version_command")
    if command:
        proc = docker(
            "run", "--rm", "--entrypoint", "sh", image, "-c", str(command),
            timeout=120, check=False,
        )
        output = (proc.stdout + "\n" + proc.stderr).strip()
        if output:
            return extract_version(output, str(case["version"]))
    return str(case["version"])


def clean_probe_output(text: str) -> str:
    lines = [line.strip() for line in str(text or "").splitlines() if line.strip()]
    return lines[0][:240] if lines else ""


def probe_image(image: str, command: str, timeout: int = 60) -> str:
    proc = docker(
        "run", "--rm", "--entrypoint", "sh", image, "-c", str(command),
        timeout=timeout, check=False,
    )
    if proc.returncode != 0:
        return ""
    return clean_probe_output(proc.stdout)


def empty_metadata(product: dict[str, Any]) -> dict[str, str]:
    return {
        "base_os": "",
        "tls_library": str(product.get("tls_library") or ""),
        "tls_version": "",
    }


def artifact_metadata(image: str, product: dict[str, Any]) -> dict[str, str]:
    base_os = probe_image(
        image,
        "if [ -f /etc/os-release ]; then . /etc/os-release && printf '%s' \"$PRETTY_NAME\"; "
        "else uname -s; fi",
    )
    tls_version = ""
    probe = product.get("tls_probe")
    if probe:
        tls_version = probe_image(image, str(probe))
    return {
        "base_os": base_os[:200],
        "tls_library": str(product.get("tls_library") or ""),
        "tls_version": tls_version[:240],
    }


def case_command(case: dict[str, Any]) -> str:
    harness = case.get("harness")
    if harness in ("host", "os-runner"):
        return "pq-doctor scan --json"
    if harness == "server-tls":
        target = case.get("target") or "https://subject:443"
        return f"pq-doctor probe {target} --json --timeout {TIMEOUT_PROBE}"
    if harness == "server-ssh":
        target = case.get("target") or "ssh://subject:22"
        return f"pq-doctor probe {target} --json --timeout {TIMEOUT_PROBE}"
    if harness == "client-tls":
        client_command = str(case.get("client_command") or "")
        return "pq-doctor trace-server --listen 0.0.0.0:8443\n" + client_command
    if harness == "cluster":
        command = "mesh" if case.get("check") == "mesh" else "k8s"
        return f"pq-doctor {command} --json"
    return "pq-doctor scan --json"


def uses_test_certificate(case: dict[str, Any]) -> bool:
    return case.get("harness") in ("server-tls", "server-ssh", "client-tls")


def write_result(
    out_dir: Path,
    product: dict[str, Any],
    case: dict[str, Any],
    report: dict[str, Any] | None,
    *,
    version_exact: str,
    platform_digest: str,
    tested_at: str,
    run_url: str | None,
    raw_report: str | None,
    pq_doctor_version: str,
    error: str | None = None,
    metadata: dict[str, str] | None = None,
    cnsa2_report: dict[str, Any] | None = None,
) -> dict[str, Any]:
    meta = metadata or empty_metadata(product)
    result = lib.build_result(
        product,
        case,
        report,
        version_exact=version_exact,
        platform_digest=platform_digest,
        tested_at=tested_at,
        run_url=run_url,
        raw_report=raw_report,
        pq_doctor_version=pq_doctor_version,
        error=error,
        base_os=str(meta.get("base_os") or ""),
        tls_library=str(meta.get("tls_library") or ""),
        tls_version=str(meta.get("tls_version") or ""),
        command=case_command(case),
        test_certificate=uses_test_certificate(case),
        cnsa2_report=cnsa2_report,
    )
    (out_dir / "result.json").write_text(
        json.dumps(result, indent=2, sort_keys=False) + "\n", encoding="utf-8"
    )
    log(f"result: {result['key']} -> {result['verdict']}")
    return result


def unique_name(prefix: str) -> str:
    return f"{prefix}-{secrets.token_hex(4)}"


def probe_in_container(
    binary: Path,
    network: str,
    target: str,
    *,
    timeout: int = TIMEOUT_PROBE,
    profile: str = "pq",
) -> tuple[dict[str, Any] | None, str]:
    """Run the released pq-doctor binary in a separate container on the
    private network. Returns (report or None, combined output)."""
    probe_args = ["probe", target, "--json", "--timeout", str(timeout)]
    if profile != "pq":
        probe_args += ["--profile", profile]
    proc = docker(
        "run",
        "--rm",
        "--network",
        network,
        "-v",
        f"{binary.resolve()}:/pq-doctor:ro",
        "--entrypoint",
        "/pq-doctor",
        PROBER_IMAGE,
        *probe_args,
        timeout=timeout + 20,
        check=False,
    )
    output = proc.stdout.strip()
    if output:
        try:
            return json.loads(output), output
        except json.JSONDecodeError:
            pass
    return None, (proc.stdout + "\n" + proc.stderr).strip()


def wait_for_probe(
    binary: Path,
    network: str,
    target: str,
    timeout: int = TIMEOUT_SERVICE,
) -> tuple[dict[str, Any], str]:
    deadline = time.time() + timeout
    last_output = ""
    while time.time() < deadline:
        report, output = probe_in_container(binary, network, target)
        last_output = output
        if report is not None and report.get("findings"):
            statuses = [str(f.get("status", "unknown")) for f in report["findings"]]
            if any(status != "unknown" for status in statuses):
                return report, output
        time.sleep(2)
    raise RuntimeError(f"service did not become probeable within {timeout}s: {last_output[-2000:]}")


def harness_host(
    product: dict[str, Any],
    case: dict[str, Any],
    binary: Path,
    product_dir: Path | None = None,
) -> tuple[dict[str, Any], str, str, dict[str, str], dict[str, Any] | None]:
    fixtures_path = lib.INDEX_DIR / "harness" / "host" / "fixtures.yaml"
    fixtures = lib.load_yaml(fixtures_path) or {}
    fixture_key = f"{product['id']}-{case['version']}"
    dockerfile = fixtures.get(fixture_key)
    if not dockerfile:
        raise RuntimeError(f"no host fixture for {fixture_key} in {fixtures_path}")
    binary_rel = ensure_inside_context(binary)
    image_tag = unique_name(f"pq-index-host-{product['id']}")
    try:
        docker(
            "build",
            "--build-arg",
            f"PQ_DOCTOR_BINARY={binary_rel}",
            "-f",
            str(ROOT / dockerfile),
            "-t",
            image_tag,
            str(ROOT),
            timeout=900,
        )
        digest = docker("image", "inspect", image_tag, "--format", "{{.Id}}").stdout.strip()
        version_exact = image_version(image_tag, product, case)
        meta = artifact_metadata(image_tag, product)
        cmd = (
            "if command -v start-services >/dev/null 2>&1; then "
            "start-services >/dev/null 2>&1; fi; pq-doctor scan --json"
        )
        proc = docker(
            "run", "--rm", "--network", "none", image_tag, "sh", "-c", cmd,
            timeout=TIMEOUT_SERVICE, check=False,
        )
        if proc.returncode != 0:
            raise RuntimeError(
                f"host scan exited {proc.returncode}: {(proc.stdout + proc.stderr)[-2000:]}"
            )
        try:
            report = json.loads(proc.stdout)
        except json.JSONDecodeError as exc:
            raise RuntimeError(f"host scan did not return JSON: {proc.stdout[:1000]}") from exc
        cnsa2_report = None
        cnsa2_proc = docker(
            "run", "--rm", "--network", "none", image_tag, "sh", "-c",
            cmd.replace("pq-doctor scan --json", "pq-doctor scan --profile cnsa2 --json"),
            timeout=TIMEOUT_SERVICE, check=False,
        )
        if cnsa2_proc.returncode == 0:
            try:
                cnsa2_report = json.loads(cnsa2_proc.stdout)
            except json.JSONDecodeError:
                cnsa2_report = None
        return report, version_exact, digest, meta, cnsa2_report
    finally:
        docker("rm", "-f", image_tag, check=False)
        docker("rmi", "-f", image_tag, check=False)


def harness_server_tls(
    product: dict[str, Any],
    case: dict[str, Any],
    binary: Path,
    out_dir: Path,
) -> tuple[dict[str, Any], str, str, dict[str, str], dict[str, Any] | None]:
    image, digest = resolve_image(str(case["platform"]))
    version_exact = image_version(image, product, case)
    meta = artifact_metadata(image, product)
    name = unique_name(f"pq-index-{product['id']}")
    network = unique_name("pq-index-net")
    tls_dir = out_dir / "tls"
    tls_dir.mkdir(parents=True, exist_ok=True)
    key = tls_dir / "tls.key"
    cert = tls_dir / "tls.crt"
    run(
        [
            "openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes",
            "-days", "1", "-subj", "/CN=localhost",
            "-keyout", str(key), "-out", str(cert),
        ],
        timeout=60,
    )
    product_src = lib.INDEX_DIR / "harness" / "server-tls" / product["id"]
    enable = product_src / "enable-tls.sh"
    if not enable.exists():
        raise RuntimeError(f"missing enable-tls script: {enable}")
    config_file: Path | None = None
    if case.get("config") != "default":
        config_file = lib.find_config_file(str(case.get("config_file", "")))
    docker("network", "create", network)
    try:
        args = [
            "run", "-d", "--rm", "--name", name,
            "--network", network, "--network-alias", "subject",
            "-v", f"{tls_dir.resolve()}:/harness/tls:ro",
            "-v", f"{product_src.resolve()}:/harness/product:ro",
        ]
        if config_file:
            args += [
                "-v", f"{config_file.resolve()}:/harness/config:ro",
                "-e", "PQ_INDEX_CONFIG=/harness/config",
            ]
        args += ["--entrypoint", "sh", image, "/harness/product/enable-tls.sh"]
        docker(*args)
        target = str(case.get("target") or "https://subject:443")
        try:
            report, _ = wait_for_probe(binary, network, target)
            cnsa2_report, _ = probe_in_container(binary, network, target, profile="cnsa2")
        except Exception:
            logs = docker("logs", name, check=False, timeout=30)
            (out_dir / "service.log").write_text(
                (logs.stdout + "\n" + logs.stderr), encoding="utf-8"
            )
            raise
        return report, version_exact, digest, meta, cnsa2_report
    finally:
        docker("rm", "-f", name, check=False)
        docker("network", "rm", "-f", network, check=False)


def harness_server_ssh(
    product: dict[str, Any],
    case: dict[str, Any],
    binary: Path,
    out_dir: Path,
) -> tuple[dict[str, Any], str, str, dict[str, str], dict[str, Any] | None]:
    image, digest = resolve_image(str(case["platform"]))
    version_exact = image_version(image, product, case)
    meta = artifact_metadata(image, product)
    name = unique_name(f"pq-index-{product['id']}")
    network = unique_name("pq-index-net")
    product_src = lib.INDEX_DIR / "harness" / "server-ssh" / product["id"]
    enable = product_src / "enable-ssh.sh"
    if not enable.exists():
        raise RuntimeError(f"missing enable-ssh script: {enable}")
    config_file: Path | None = None
    if case.get("config") != "default":
        config_file = lib.find_config_file(str(case.get("config_file", "")))
    docker("network", "create", network)
    try:
        args = [
            "run", "-d", "--rm", "--name", name,
            "--network", network, "--network-alias", "subject",
            "-v", f"{product_src.resolve()}:/harness/product:ro",
        ]
        if config_file:
            args += [
                "-v", f"{config_file.resolve()}:/harness/config:ro",
                "-e", "PQ_INDEX_CONFIG=/harness/config",
            ]
        args += ["--entrypoint", "sh", image, "/harness/product/enable-ssh.sh"]
        docker(*args)
        target = str(case.get("target") or "ssh://subject:22")
        try:
            report, _ = wait_for_probe(binary, network, target)
            cnsa2_report, _ = probe_in_container(binary, network, target, profile="cnsa2")
        except Exception:
            logs = docker("logs", name, check=False, timeout=30)
            (out_dir / "service.log").write_text(
                (logs.stdout + "\n" + logs.stderr), encoding="utf-8"
            )
            raise
        return report, version_exact, digest, meta, cnsa2_report
    finally:
        docker("rm", "-f", name, check=False)
        docker("network", "rm", "-f", network, check=False)


def kex_verdict(kex: str) -> str:
    lower = kex.lower()
    if "mlkem" in lower or "sntrup" in lower:
        return "ready"
    if not kex or kex == "unknown":
        return "unknown"
    return "not_ready"


def generate_client_test_certs(tls_dir: Path) -> tuple[Path, Path, Path]:
    """Create a test CA and a leaf for subject so every client verifies a real chain."""
    tls_dir.mkdir(parents=True, exist_ok=True)
    ca_cert = tls_dir / "tls.crt"
    ca_key = tls_dir / "ca.key"
    leaf_key = tls_dir / "leaf.key"
    leaf_csr = tls_dir / "leaf.csr"
    leaf_cert = tls_dir / "leaf.crt"
    ext = tls_dir / "leaf.ext"
    ca_config = tls_dir / "ca.cnf"
    ca_config.write_text(
        "[req]\n"
        "distinguished_name=dn\n"
        "[dn]\n"
        "[v3_ca]\n"
        "basicConstraints=critical,CA:TRUE\n"
        "keyUsage=critical,keyCertSign,cRLSign\n"
        "subjectKeyIdentifier=hash\n"
        "authorityKeyIdentifier=keyid:always\n",
        encoding="utf-8",
    )
    run([
        "openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "2",
        "-subj", "/CN=PQ Index Test CA", "-keyout", str(ca_key), "-out", str(ca_cert),
        "-config", str(ca_config), "-extensions", "v3_ca",
    ], timeout=60)
    ext.write_text(
        "[v3_leaf]\n"
        "subjectAltName=DNS:subject,DNS:localhost,IP:127.0.0.1\n"
        "basicConstraints=CA:FALSE\n"
        "keyUsage=digitalSignature,keyEncipherment\n"
        "extendedKeyUsage=serverAuth\n"
        "subjectKeyIdentifier=hash\n"
        "authorityKeyIdentifier=keyid,issuer\n",
        encoding="utf-8",
    )
    run([
        "openssl", "req", "-new", "-newkey", "rsa:2048", "-nodes",
        "-subj", "/CN=subject", "-keyout", str(leaf_key), "-out", str(leaf_csr),
    ], timeout=60)
    run([
        "openssl", "x509", "-req", "-in", str(leaf_csr),
        "-CA", str(ca_cert), "-CAkey", str(ca_key), "-CAcreateserial", "-days", "2",
        "-extfile", str(ext), "-extensions", "v3_leaf", "-out", str(leaf_cert),
    ], timeout=60)
    return ca_cert, leaf_cert, leaf_key


def harness_client_tls(
    product: dict[str, Any],
    case: dict[str, Any],
    binary: Path,
    out_dir: Path,
    pq_doctor_version: str,
) -> tuple[dict[str, Any], str, str, dict[str, str], dict[str, Any] | None]:
    image, digest = resolve_image(str(case["platform"]))
    version_exact = image_version(image, product, case)
    meta = artifact_metadata(image, product)
    network = unique_name("pq-index-net")
    server = unique_name("pq-index-trace")
    tls_dir = out_dir / "tls"
    _, leaf_cert, leaf_key = generate_client_test_certs(tls_dir)
    clients_dir = lib.INDEX_DIR / "harness" / "clients"
    docker("network", "create", network)
    try:
        docker(
            "run", "-d", "--rm", "--name", server,
            "--network", network, "--network-alias", "subject",
            "-v", f"{tls_dir.resolve()}:/tls",
            "-v", f"{binary.resolve()}:/pq-doctor:ro",
            "--entrypoint", "/pq-doctor",
            PROBER_IMAGE,
            "trace-server",
            "--listen", "0.0.0.0:8443",
            "--cert", f"/tls/{leaf_cert.name}",
            "--key", f"/tls/{leaf_key.name}",
            timeout=60,
        )
        deadline = time.time() + 30
        listening = False
        while time.time() < deadline:
            logs = docker("logs", server, check=False, timeout=30)
            if "listening on" in logs.stdout + logs.stderr:
                listening = True
                break
            time.sleep(0.2)
        if not listening:
            logs = docker("logs", server, check=False, timeout=30)
            raise RuntimeError(
                "trace-server did not start listening: "
                + (logs.stdout + logs.stderr)[-2000:]
            )
        client_command = case.get("client_command")
        if not client_command:
            raise RuntimeError(
                f"{lib.case_key(product, case)}: client_command is required for client-tls"
            )
        env_args: list[str] = []
        client_env = {"PQ_INDEX_CA": "/harness/tls/tls.crt", **(case.get("client_env") or {})}
        for key, value in client_env.items():
            env_args += ["-e", f"{key}={value}"]
        proc = docker(
            "run", "--rm", "--network", network,
            "-v", f"{tls_dir.resolve()}:/harness/tls:ro",
            "-v", f"{clients_dir.resolve()}:/harness/clients:ro",
            *env_args,
            "--entrypoint", "sh",
            image,
            "-c", str(client_command),
            timeout=60,
            check=False,
        )
        if proc.returncode != 0:
            logs = docker("logs", server, check=False, timeout=30)
            raise RuntimeError(
                f"client command failed ({proc.returncode}): "
                + (proc.stdout + proc.stderr)[-1500:]
                + "\nserver logs:\n"
                + (logs.stdout + logs.stderr)[-1500:]
            )
        logs = docker("logs", server, check=False, timeout=30)
        log_text = logs.stderr + "\n" + logs.stdout
        matches = re.findall(r"kex=([^,)\s]+)", log_text)
        if not matches:
            raise RuntimeError("reference server log has no negotiated kex: " + log_text[-1500:])
        kex = matches[-1]
        verdict = kex_verdict(kex)
        status = lib.status_from_verdict(verdict)
        finding = {
            "id": "tls:subject-8443",
            "layer": "TLS subject:8443",
            "status": status,
            "detail": f"TLS negotiated {kex}",
            "check": str(case.get("check") or "outbound-tls"),
            "evidence": {"protocol": "tls", "key_exchange": kex},
        }
        report = {
            "schema_version": "1.11",
            "tool": "pq-doctor",
            "version": pq_doctor_version,
            "scope": "probe",
            "profile": "pq",
            "counts": {
                "pq": 1 if status == "pq" else 0,
                "partial": 1 if status == "partial" else 0,
                "not_pq": 1 if status == "not_pq" else 0,
                "unknown": 1 if status == "unknown" else 0,
                "info": 0,
                "total": 1,
            },
            "findings": [finding],
        }
        return report, version_exact, digest, meta, None
    finally:
        docker("rm", "-f", server, check=False)
        docker("network", "rm", "-f", network, check=False)


def harness_os_runner(
    product: dict[str, Any],
    case: dict[str, Any],
    binary: Path,
) -> tuple[dict[str, Any], str, str, dict[str, str], dict[str, Any] | None]:
    command = case.get("version_command") or product.get("version_command")
    version_exact = str(case["version"])
    if command:
        proc = run(["sh", "-c", str(command)], check=False, timeout=60)
        output = (proc.stdout + "\n" + proc.stderr).strip()
        if output:
            version_exact = extract_version(output, str(case["version"]))
    proc = run([str(binary), "scan", "--json"], timeout=TIMEOUT_SERVICE, check=False)
    if proc.returncode != 0:
        raise RuntimeError(
            f"os-runner scan exited {proc.returncode}: {(proc.stdout + proc.stderr)[-2000:]}"
        )
    try:
        report = json.loads(proc.stdout)
    except json.JSONDecodeError as exc:
        raise RuntimeError(f"os-runner scan did not return JSON: {proc.stdout[:1000]}") from exc
    platform_bits = [
        os.environ.get("ImageOS", ""),
        os.environ.get("ImageVersion", ""),
        os.environ.get("RUNNER_OS", ""),
        os.environ.get("RUNNER_ARCH", ""),
    ]
    digest = ":".join(bit for bit in platform_bits if bit) or "unpinned-runner"
    cnsa2_report = None
    cnsa2_proc = run([str(binary), "scan", "--profile", "cnsa2", "--json"], timeout=TIMEOUT_SERVICE, check=False)
    if cnsa2_proc.returncode == 0:
        try:
            cnsa2_report = json.loads(cnsa2_proc.stdout)
        except json.JSONDecodeError:
            cnsa2_report = None
    return report, version_exact, digest, empty_metadata(product), cnsa2_report


def harness_cluster(
    product: dict[str, Any],
    case: dict[str, Any],
    binary: Path,
    out_dir: Path,
) -> tuple[dict[str, Any], str, str, dict[str, str], dict[str, Any] | None]:
    if not shutil.which("kind") or not shutil.which("kubectl"):
        raise RuntimeError("cluster harness requires kind and kubectl on PATH")
    name = unique_name(f"pq-index-{product['id']}")
    platform = str(case.get("platform", ""))
    try:
        create = ["kind", "create", "cluster", "--name", name, "--wait", "120s"]
        if platform.startswith("kindest/node"):
            create += ["--image", platform]
        run(create, timeout=300)
        kubeconfig = Path.home() / ".kube" / "config"
        env = {"KUBECONFIG": str(kubeconfig)}
        install = case.get("install_file")
        if install:
            script = lib.INDEX_DIR / "harness" / "cluster" / product["id"] / str(install)
            if not script.exists():
                script = lib.INDEX_DIR / "harness" / "cluster" / str(install)
            if not script.exists():
                raise RuntimeError(f"cluster install_file not found: {install}")
            run(["bash", str(script)], timeout=300, env=env)
        check = str(case.get("check") or "k8s")
        command = "mesh" if check == "mesh" else "k8s"
        proc = run([str(binary), command, "--json"], timeout=TIMEOUT_SERVICE, env=env, check=False)
        if proc.returncode != 0:
            raise RuntimeError(
                f"cluster {command} exited {proc.returncode}: {(proc.stdout + proc.stderr)[-2000:]}"
            )
        report = json.loads(proc.stdout)
        cnsa2_report = None
        cnsa2_proc = run([str(binary), command, "--profile", "cnsa2", "--json"], timeout=TIMEOUT_SERVICE, env=env, check=False)
        if cnsa2_proc.returncode == 0:
            try:
                cnsa2_report = json.loads(cnsa2_proc.stdout)
            except json.JSONDecodeError:
                cnsa2_report = None
        digest = docker("image", "inspect", platform, "--format", "{{.Id}}", check=False).stdout.strip()
        version_exact = str(case["version"])
        return report, version_exact, digest or platform or "kind", empty_metadata(product), cnsa2_report
    finally:
        run(["kind", "delete", "cluster", "--name", name], timeout=180, check=False)


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--product", help="Product id")
    parser.add_argument("--product-file", type=Path, help="Product YAML path (self-tests)")
    parser.add_argument("--case-key", required=True)
    parser.add_argument("--out-dir", type=Path, required=True)
    parser.add_argument("--pq-doctor-bin", type=Path, default=None)
    parser.add_argument("--pq-doctor-version", default=None)
    parser.add_argument("--run-url", default="")
    parser.add_argument("--tested-at", default="")
    args = parser.parse_args()

    config = lib.load_config()
    pq_version = args.pq_doctor_version or str(config.get("pq_doctor_version", "unknown"))
    binary = (args.pq_doctor_bin or Path(os.environ.get("PQ_DOCTOR_BIN", ROOT / "dist" / "pq-doctor"))).resolve()
    if not binary.exists():
        raise SystemExit(
            f"pq-doctor binary not found: {binary} (set --pq-doctor-bin or PQ_DOCTOR_BIN)"
        )
    if args.product_file:
        product = lib.load_yaml(args.product_file)
        if not isinstance(product, dict):
            raise SystemExit(f"{args.product_file}: not a product definition")
        product.setdefault("asserted", [])
        products = [product]
    else:
        if not args.product:
            raise SystemExit("--product or --product-file is required")
        products = lib.load_products()
    product, case = lib.find_case(products, args.case_key)
    tested_at = args.tested_at or lib.iso_utc(datetime.now(timezone.utc))
    date = tested_at[:10]
    raw_rel = f"index/results/raw/{date}/{args.case_key.replace('/', '-')}.json"
    out_dir: Path = args.out_dir
    out_dir.mkdir(parents=True, exist_ok=True)
    report: dict[str, Any] | None = None
    cnsa2_report: dict[str, Any] | None = None
    version_exact = str(case["version"])
    digest = "unrecorded"
    meta = empty_metadata(product)
    try:
        harness = case["harness"]
        if not binary.read_bytes()[:4] == b"\x7fELF" and harness not in ("os-runner",):
            log("warning: pq-doctor binary is not a Linux ELF for container harnesses")
        if harness == "host":
            report, version_exact, digest, meta, cnsa2_report = harness_host(product, case, binary)
        elif harness == "server-tls":
            report, version_exact, digest, meta, cnsa2_report = harness_server_tls(product, case, binary, out_dir)
        elif harness == "server-ssh":
            report, version_exact, digest, meta, cnsa2_report = harness_server_ssh(product, case, binary, out_dir)
        elif harness == "client-tls":
            report, version_exact, digest, meta, cnsa2_report = harness_client_tls(
                product, case, binary, out_dir, pq_version
            )
        elif harness == "os-runner":
            report, version_exact, digest, meta, cnsa2_report = harness_os_runner(product, case, binary)
        elif harness == "cluster":
            report, version_exact, digest, meta, cnsa2_report = harness_cluster(product, case, binary, out_dir)
        else:
            raise RuntimeError(f"unknown harness: {harness}")
        assert report is not None
        (out_dir / "raw.json").write_text(
            json.dumps(report, indent=2, sort_keys=False) + "\n", encoding="utf-8"
        )
        if cnsa2_report is not None:
            (out_dir / "raw-cnsa2.json").write_text(
                json.dumps(cnsa2_report, indent=2, sort_keys=False) + "\n", encoding="utf-8"
            )
        write_result(
            out_dir,
            product,
            case,
            report,
            version_exact=version_exact,
            platform_digest=digest,
            tested_at=tested_at,
            run_url=args.run_url or None,
            raw_report=raw_rel,
            pq_doctor_version=pq_version,
            metadata=meta,
            cnsa2_report=cnsa2_report,
        )
    except Exception as exc:  # noqa: BLE001 - failed cases must become unknown records
        log(f"case failed: {exc}")
        (out_dir / "error.log").write_text(str(exc) + "\n", encoding="utf-8")
        write_result(
            out_dir,
            product,
            case,
            None,
            version_exact=version_exact,
            platform_digest=digest,
            tested_at=tested_at,
            run_url=args.run_url or None,
            raw_report=None,
            pq_doctor_version=pq_version,
            error=str(exc),
            metadata=meta,
            cnsa2_report=None,
        )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
