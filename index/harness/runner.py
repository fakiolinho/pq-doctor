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


def container_ip(name: str) -> str:
    proc = docker(
        "inspect", "-f", "{{range .NetworkSettings.Networks}}{{.IPAddress}}{{end}}",
        name, check=False, timeout=30,
    )
    return proc.stdout.strip() if proc.returncode == 0 else ""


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
        "runtime_version": "",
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
    runtime_version = ""
    runtime_probe = product.get("runtime_probe")
    if runtime_probe:
        runtime_version = probe_image(image, str(runtime_probe))
    return {
        "base_os": base_os[:200],
        "tls_library": str(product.get("tls_library") or ""),
        "tls_version": tls_version[:240],
        "runtime_version": runtime_version[:120],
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
    if harness in lib.MOBILE_HARNESSES:
        return f"mobile harness ({harness}): one HTTPS GET with ClientHello capture and ML-DSA chain handshakes"
    if harness == "cluster":
        command = "mesh" if case.get("check") == "mesh" else "k8s"
        return f"pq-doctor {command} --json"
    if harness == "signing":
        return f"pq-doctor blockchain --probe {case.get('probe') or ''} --json"
    return "pq-doctor scan --json"


def uses_test_certificate(case: dict[str, Any]) -> bool:
    return case.get("harness") in ("server-tls", "server-ssh", "client-tls", *lib.MOBILE_HARNESSES)


def base_image_digest_for_case(
    product: dict[str, Any],
    case: dict[str, Any],
    platform_digest: str,
) -> str:
    """Return the upstream image digest used to build the tested fixture."""
    harness = case.get("harness")
    if harness in lib.MOBILE_HARNESSES:
        return ""
    if harness == "host":
        fixtures_path = lib.INDEX_DIR / "harness" / "host" / "fixtures.yaml"
        fixtures = lib.load_yaml(fixtures_path) or {}
        dockerfile = fixtures.get(f"{product['id']}-{case['version']}")
        if dockerfile:
            digest = lib.dockerfile_base_image_digest(ROOT / str(dockerfile))
            if digest:
                return digest
    platform = str(case.get("platform") or "")
    if platform.startswith("dockerfile:"):
        digest = lib.dockerfile_base_image_digest(ROOT / platform.split(":", 1)[1])
        if digest:
            return digest
    return platform_digest or "unrecorded"


def write_result(
    out_dir: Path,
    product: dict[str, Any],
    case: dict[str, Any],
    report: dict[str, Any] | None,
    *,
    version_exact: str,
    platform_digest: str,
    base_image_digest: str,
    tested_at: str,
    run_url: str | None,
    raw_report: str | None,
    pq_doctor_version: str,
    error: str | None = None,
    metadata: dict[str, str] | None = None,
    cnsa2_report: dict[str, Any] | None = None,
    fips_report: dict[str, Any] | None = None,
    signature_override: dict[str, Any] | None = None,
) -> dict[str, Any]:
    meta = metadata or empty_metadata(product)
    extra_fields = {k: v for k, v in meta.items() if k not in (
        "base_os", "tls_library", "tls_version", "runtime_version", "boot_log_text"
    )} if lib.is_mobile_case(case) else None
    result = lib.build_result(
        product,
        case,
        report,
        version_exact=version_exact,
        platform_digest=platform_digest,
        base_image_digest=base_image_digest,
        tested_at=tested_at,
        run_url=run_url,
        raw_report=raw_report,
        pq_doctor_version=pq_doctor_version,
        error=error,
        base_os=str(meta.get("base_os") or ""),
        tls_library=str(meta.get("tls_library") or ""),
        tls_version=str(meta.get("tls_version") or ""),
        runtime_version=str(meta.get("runtime_version") or ""),
        command=case_command(case),
        test_certificate=uses_test_certificate(case),
        cnsa2_report=cnsa2_report,
        fips_report=fips_report,
        signature_override=signature_override,
        extra_fields=extra_fields,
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


def report_has_pq_contradiction(report: dict[str, Any]) -> bool:
    for finding in report.get("findings") or []:
        if not isinstance(finding, dict):
            continue
        evidence = finding.get("evidence") or {}
        if not isinstance(evidence, dict):
            continue
        if str(evidence.get("protocol") or "") != "tls":
            continue
        kex = str(evidence.get("key_exchange") or "").upper()
        if ("MLKEM" in kex or "ML-KEM" in kex) and not evidence.get("pq_key_exchange"):
            return True
    return False


def wait_for_probe(
    binary: Path,
    network: str,
    target: str,
    timeout: int = TIMEOUT_SERVICE,
    container: str | None = None,
) -> tuple[dict[str, Any], str]:
    deadline = time.time() + timeout
    last_output = ""
    while time.time() < deadline:
        if container:
            state = docker("inspect", "-f", "{{.State.Running}} {{.State.ExitCode}}", container, check=False, timeout=30)
            if state.returncode != 0 or not state.stdout.strip().startswith("true"):
                details = (state.stdout + state.stderr).strip() or "container is not running"
                raise RuntimeError(f"service container exited before becoming probeable: {details}")
        report, output = probe_in_container(binary, network, target)
        last_output = output
        if report is not None and report.get("findings"):
            statuses = [str(f.get("status", "unknown")) for f in report["findings"]]
            if any(status != "unknown" for status in statuses) and not report_has_pq_contradiction(report):
                return report, output
        time.sleep(2)
    raise RuntimeError(f"service did not become probeable within {timeout}s: {last_output[-2000:]}")


def wait_tcp_ready(network: str, host: str, port: int, timeout: int = 20) -> None:
    """Wait until a TCP endpoint accepts connections before starting a client."""
    deadline = time.time() + timeout
    while time.time() < deadline:
        proc = docker(
            "run", "--rm", "--network", network, "--entrypoint", "sh", PROBER_IMAGE,
            "-c", f"nc -z -w 1 {host} {port}",
            check=False, timeout=10,
        )
        if proc.returncode == 0:
            return
        time.sleep(0.25)
    raise RuntimeError(f"TCP endpoint {host}:{port} was not ready within {timeout}s")


def wait_for_mldsa_signature_probe(
    binary: Path,
    network: str,
    target: str,
    container: str,
    timeout: int = 20,
) -> tuple[dict[str, Any], str]:
    """Probe until the ML-DSA certificate is served, or logs show a load failure."""
    deadline = time.time() + timeout
    last_report: dict[str, Any] | None = None
    last_logs = ""
    while time.time() < deadline:
        state = docker("inspect", "-f", "{{.State.Running}}", container, check=False, timeout=30)
        if state.returncode == 0 and state.stdout.strip() == "false":
            logs = docker("logs", container, check=False, timeout=30)
            last_logs = (logs.stdout + "\n" + logs.stderr).strip()
            raise RuntimeError(f"service container exited: {last_logs[-1500:]}")
        report, _ = probe_in_container(binary, network, target)
        logs = docker("logs", container, check=False, timeout=30)
        last_logs = (logs.stdout + "\n" + logs.stderr).strip()
        if report is not None:
            last_report = report
            findings = [f for f in (report.get("findings") or []) if isinstance(f, dict)]
            if findings:
                info = lib.signature_measurement(findings[0], report, {"harness": "server-tls"}, False)
                if lib.is_pq_signature_name(str(info.get("certificate_key") or "")):
                    return report, last_logs
        if lib.signature_product_load_failure(last_logs):
            if report is not None:
                return report, last_logs
        time.sleep(2)
    if last_report is not None:
        return last_report, last_logs
    raise RuntimeError(f"no ML-DSA signature probe response within {timeout}s: {last_logs[-1500:]}")


_PROFILE_SUPPORT: dict[tuple[str, str], bool] = {}


def profile_supported(binary: Path, profile: str) -> bool:
    key = (str(binary.resolve()), profile)
    if key not in _PROFILE_SUPPORT:
        proc = docker(
            "run", "--rm", "-v", f"{binary.resolve()}:/pq-doctor:ro",
            "--entrypoint", "/pq-doctor", PROBER_IMAGE, "probe", "--help",
            timeout=60, check=False,
        )
        _PROFILE_SUPPORT[key] = profile in (proc.stdout + proc.stderr)
    return _PROFILE_SUPPORT[key]


def probe_profile_if_supported(
    binary: Path, network: str, target: str, profile: str
) -> dict[str, Any] | None:
    if not profile_supported(binary, profile):
        return None
    report, _ = probe_in_container(binary, network, target, profile=profile)
    return report


def write_signature_file(out_dir: Path, signature: dict[str, Any]) -> None:
    (out_dir / "signature.json").write_text(
        json.dumps(signature, indent=2, sort_keys=False) + "\n", encoding="utf-8"
    )


def measure_host_signature(
    product: dict[str, Any],
    case: dict[str, Any],
    image_tag: str,
    out_dir: Path,
) -> dict[str, Any] | None:
    if product["id"] == "wireguard":
        return None
    config_file: Path | None = None
    if case.get("config") != "default":
        config_file = lib.find_config_file(str(case.get("config_file", "")))
    mldsa_src = lib.INDEX_DIR / "harness" / "tls" / "mldsa"
    mldsa_dir = out_dir / "tls-mldsa"
    mldsa_dir.mkdir(parents=True, exist_ok=True)
    mldsa_dir.chmod(0o777)
    shutil.copy2(mldsa_src / "leaf.crt", mldsa_dir / "tls.crt")
    shutil.copy2(mldsa_src / "leaf.key", mldsa_dir / "tls.key")
    (mldsa_dir / "tls.crt").chmod(0o644)
    (mldsa_dir / "tls.key").chmod(0o600)
    script = """
set -eu
if [ -n "${PQ_INDEX_CONFIG:-}" ] && [ -f "$PQ_INDEX_CONFIG" ]; then
  sh "$PQ_INDEX_CONFIG"
fi
found=""
for conf in $(grep -rl "ssl_certificate" /etc/nginx /etc/nginx.conf 2>/dev/null || true); do
  cert_line=$(grep -v '^[[:space:]]*#' "$conf" | grep -oE 'ssl_certificate[[:space:]]+[^;]+' | head -n 1 || true)
  key_line=$(grep -v '^[[:space:]]*#' "$conf" | grep -oE 'ssl_certificate_key[[:space:]]+[^;]+' | head -n 1 || true)
  cert=$(printf '%s' "$cert_line" | awk '{print $2}' | tr -d '";')
  key=$(printf '%s' "$key_line" | awk '{print $2}' | tr -d '";')
  if [ -n "$cert" ] && [ -n "$key" ]; then
    cp /harness/tls/tls.crt "$cert"
    cp /harness/tls/tls.key "$key"
    chmod 644 "$cert"
    chmod 600 "$key"
    found=1
  fi
done
if [ -z "$found" ]; then
  echo "no nginx ssl_certificate config found" >&2
  exit 3
fi
if command -v start-services >/dev/null 2>&1; then
  start-services >/dev/null 2>/harness/tls/signature-service.log || true
fi
pq-doctor probe https://127.0.0.1:443 --json --timeout 20 > /harness/tls/signature-report.json 2>>/harness/tls/signature-service.log || true
"""
    run_args = [
        "run", "--rm", "--network", "none",
        "-v", f"{mldsa_dir.resolve()}:/harness/tls",
    ]
    if config_file:
        run_args += [
            "-v", f"{config_file.resolve()}:/harness/config:ro",
            "-e", "PQ_INDEX_CONFIG=/harness/config",
        ]
    run_args += [image_tag, "sh", "-c", script]
    proc = docker(*run_args, timeout=TIMEOUT_SERVICE, check=False)
    log_path = mldsa_dir / "signature-service.log"
    log_text = proc.stderr
    if log_path.exists():
        log_text = log_path.read_text(encoding="utf-8", errors="replace")
    report_path = mldsa_dir / "signature-report.json"
    report: dict[str, Any] | None = None
    if report_path.exists():
        try:
            loaded = json.loads(report_path.read_text(encoding="utf-8"))
            if isinstance(loaded, dict):
                report = loaded
        except json.JSONDecodeError:
            report = None
    if report is None:
        return {
            "signature_verdict": "unknown",
            "signature_detail": "Could not test host ML-DSA-65 certificate: "
            + lib.short_error(log_text or proc.stderr, 180),
            "certificate_key": "ML-DSA-65",
            "certificate_signature": "ML-DSA-65",
        }
    findings = [f for f in (report.get("findings") or []) if isinstance(f, dict)]
    finding = next(
        (f for f in findings if (f.get("evidence") or {}).get("cert")),
        findings[0] if findings else {},
    )
    sig_info = lib.signature_measurement(finding, report, case, False)
    cert_key = str(sig_info.get("certificate_key") or "")
    serves_mldsa = lib.is_pq_signature_name(cert_key)
    verdict = sig_info["signature_verdict"]
    if serves_mldsa and verdict == "ready":
        return {
            "signature_verdict": "ready",
            "signature_detail": "Host image nginx serves an ML-DSA-65 test certificate: yes.",
            "certificate_key": cert_key or "ML-DSA-65",
            "certificate_signature": sig_info["certificate_signature"] or "ML-DSA-65",
        }
    if serves_mldsa and verdict == "partial":
        return {
            "signature_verdict": "partial",
            "signature_detail": "Host image nginx serves an ML-DSA-65 test certificate: yes. " + sig_info["signature_detail"],
            "certificate_key": cert_key or "ML-DSA-65",
            "certificate_signature": sig_info["certificate_signature"] or "ML-DSA-65",
        }
    if serves_mldsa:
        return {
            "signature_verdict": "not_ready",
            "signature_detail": "Host image nginx serves an ML-DSA-65 test certificate: no. " + sig_info["signature_detail"],
            "certificate_key": cert_key or "ML-DSA-65",
            "certificate_signature": sig_info["certificate_signature"] or "ML-DSA-65",
        }
    if verdict == "unknown":
        detail = lib.short_error(log_text, 180) if log_text else finding.get("detail", "")
        return {
            "signature_verdict": "unknown",
            "signature_detail": "Could not test host ML-DSA-65 certificate: " + (detail or "no report detail"),
            "certificate_key": "ML-DSA-65",
            "certificate_signature": "ML-DSA-65",
        }
    detail = lib.short_error(log_text, 180) if log_text else ""
    if detail == "no error output":
        detail = str(finding.get("detail") or sig_info.get("signature_detail") or "no certificate evidence")
    return {
        "signature_verdict": "not_ready",
        "signature_detail": "Host image nginx serves an ML-DSA-65 test certificate: no. " + detail,
        "certificate_key": "ML-DSA-65",
        "certificate_signature": "ML-DSA-65",
    }


def harness_signing(
    product: dict[str, Any],
    case: dict[str, Any],
    binary: Path,
    image: str,
) -> tuple[dict[str, Any], str, str, dict[str, str], dict[str, Any] | None, dict[str, Any] | None]:
    pinned, digest = resolve_image(image)
    version_exact = image_version(pinned, product, case)
    meta = artifact_metadata(pinned, product)
    probe = str(case.get("probe") or "")
    if probe not in ("bitcoin", "ethereum", "solana"):
        raise RuntimeError(f"missing or unknown signing probe: {probe!r}")
    proc = docker(
        "run", "--rm", "--network", "none",
        "-v", f"{binary.resolve()}:/pq-doctor:ro",
        "--entrypoint", "/pq-doctor", pinned,
        "blockchain", "--probe", probe, "--json",
        timeout=TIMEOUT_SERVICE, check=False,
    )
    if proc.returncode != 0:
        raise RuntimeError(
            f"pq-doctor blockchain --probe {probe} failed ({proc.returncode}): {(proc.stdout + proc.stderr)[-2000:]}"
        )
    try:
        report = json.loads(proc.stdout)
    except json.JSONDecodeError as exc:
        raise RuntimeError(f"blockchain probe did not return JSON: {proc.stdout[:1000]}") from exc
    if not isinstance(report, dict):
        raise RuntimeError("blockchain probe JSON must be an object")
    return report, version_exact, digest, meta, None, None


def harness_host(
    product: dict[str, Any],
    case: dict[str, Any],
    binary: Path,
    out_dir: Path,
) -> tuple[dict[str, Any], str, str, dict[str, str], dict[str, Any] | None, dict[str, Any] | None]:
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
        config_file = None
        if case.get("config") != "default":
            config_file = lib.find_config_file(str(case.get("config_file", "")))
        cmd = (
            'if [ -n "$PQ_INDEX_CONFIG" ] && [ -f "$PQ_INDEX_CONFIG" ]; then sh "$PQ_INDEX_CONFIG"; fi; '
            "if command -v start-services >/dev/null 2>&1; then "
            "start-services >/dev/null 2>&1; fi; pq-doctor scan --json"
        )
        run_args = ["run", "--rm", "--network", "none"]
        if config_file:
            run_args += ["-v", f"{config_file.resolve()}:/harness/config:ro", "-e", "PQ_INDEX_CONFIG=/harness/config"]
        proc = docker(
            *run_args, image_tag, "sh", "-c", cmd,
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
            *run_args, image_tag, "sh", "-c",
            cmd.replace("pq-doctor scan --json", "pq-doctor scan --profile cnsa2 --json"),
            timeout=TIMEOUT_SERVICE, check=False,
        )
        if cnsa2_proc.returncode == 0:
            try:
                cnsa2_report = json.loads(cnsa2_proc.stdout)
            except json.JSONDecodeError:
                cnsa2_report = None
        fips_report = None
        if profile_supported(binary, "fips"):
            fips_proc = docker(
                *run_args, image_tag, "sh", "-c",
                cmd.replace("pq-doctor scan --json", "pq-doctor scan --profile fips --json"),
                timeout=TIMEOUT_SERVICE, check=False,
            )
            if fips_proc.returncode == 0:
                try:
                    fips_report = json.loads(fips_proc.stdout)
                except json.JSONDecodeError:
                    fips_report = None
        signature = measure_host_signature(product, case, image_tag, out_dir)
        if signature is not None:
            write_signature_file(out_dir, signature)
        return report, version_exact, digest, meta, cnsa2_report, fips_report
    finally:
        docker("rm", "-f", image_tag, check=False)
        docker("rmi", "-f", image_tag, check=False)


def harness_server_tls(
    product: dict[str, Any],
    case: dict[str, Any],
    binary: Path,
    out_dir: Path,
) -> tuple[dict[str, Any], str, str, dict[str, str], dict[str, Any] | None, dict[str, Any] | None]:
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
    tls_dir.chmod(0o755)
    key.chmod(0o644)
    cert.chmod(0o644)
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
            "run", "-d", "--name", name,
            "--network", network, "--network-alias", "subject",
            "-v", f"{tls_dir.resolve()}:/harness/tls:ro",
            "-v", f"{product_src.resolve()}:/harness/product:ro",
        ]
        if config_file:
            args += [
                "-v", f"{config_file.resolve()}:/harness/config:ro",
                "-e", "PQ_INDEX_CONFIG=/harness/config",
            ]
        for capability in case.get("cap_add") or []:
            args += ["--cap-add", str(capability)]
        args += ["--entrypoint", "sh", image, "/harness/product/enable-tls.sh"]
        docker(*args)
        target = str(case.get("target") or "https://subject:443")
        try:
            report, _ = wait_for_probe(binary, network, target, container=name)
            cnsa2_report, _ = probe_in_container(binary, network, target, profile="cnsa2")
            fips_report = probe_profile_if_supported(binary, network, target, "fips")
        except Exception:
            logs = docker("logs", name, check=False, timeout=30)
            (out_dir / "service.log").write_text(
                (logs.stdout + "\n" + logs.stderr), encoding="utf-8"
            )
            raise

        # Measure whether the server serves an ML-DSA-65 certificate. This is
        # a separate start with the ML-DSA test certificate mounted at the
        # same paths the enable script already uses.
        harness_uses_tls_mount = any(
            "/harness/tls" in path.read_text(encoding="utf-8", errors="ignore")
            for path in product_src.rglob("*")
            if path.is_file()
        )
        if not harness_uses_tls_mount:
            signature = {
                "signature_verdict": "not_measured",
                "signature_detail": "Not measured: the product enable-tls script generates its own classical test certificate instead of using the harness certificate.",
                "certificate_key": "",
                "certificate_signature": "",
            }
            (out_dir / "signature.json").write_text(
                json.dumps(signature, indent=2, sort_keys=False) + "\n", encoding="utf-8"
            )
            return report, version_exact, digest, meta, cnsa2_report, fips_report
        server_ip = container_ip(name)
        docker("rm", "-f", name, check=False)
        mldsa_src = lib.INDEX_DIR / "harness" / "tls" / "mldsa"
        mldsa_dir = out_dir / "tls-mldsa"
        mldsa_dir.mkdir(parents=True, exist_ok=True)
        mldsa_dir.chmod(0o755)
        shutil.copy2(mldsa_src / "leaf.crt", mldsa_dir / "tls.crt")
        shutil.copy2(mldsa_src / "leaf.key", mldsa_dir / "tls.key")
        (mldsa_dir / "tls.crt").chmod(0o644)
        (mldsa_dir / "tls.key").chmod(0o644)
        if (mldsa_src / "server.p12").exists():
            shutil.copy2(mldsa_src / "server.p12", mldsa_dir / "server.p12")
            (mldsa_dir / "server.p12").chmod(0o644)
        signature: dict[str, Any] = {
            "signature_verdict": "not_ready",
            "signature_detail": "Serves an ML-DSA-65 test certificate: no.",
            "certificate_key": "ML-DSA-65",
            "certificate_signature": "ML-DSA-65",
        }
        try:
            args2 = [
                "run", "-d", "--name", name,
                "--network", network, "--network-alias", "subject",
                "-v", f"{mldsa_dir.resolve()}:/harness/tls:ro",
                "-v", f"{product_src.resolve()}:/harness/product:ro",
            ]
            if server_ip:
                args2 += ["--ip", server_ip]
            if config_file:
                args2 += [
                    "-v", f"{config_file.resolve()}:/harness/config:ro",
                    "-e", "PQ_INDEX_CONFIG=/harness/config",
                ]
            for capability in case.get("cap_add") or []:
                args2 += ["--cap-add", str(capability)]
            args2 += ["--entrypoint", "sh", image, "/harness/product/enable-tls.sh"]
            docker(*args2)
            try:
                sig_report, sig_log_text = wait_for_mldsa_signature_probe(binary, network, target, name)
                sig_finding = lib.select_finding(sig_report, case)
                sig_info = lib.signature_measurement(sig_finding, sig_report, case, False)
                cert_key = str(sig_info.get("certificate_key") or "")
                serves_mldsa = lib.is_pq_signature_name(cert_key)
                verdict = sig_info["signature_verdict"]
                if not serves_mldsa and lib.signature_product_load_failure(sig_log_text):
                    signature = {
                        "signature_verdict": "not_ready",
                        "signature_detail": "Serves an ML-DSA-65 test certificate: no. Cannot load an ML-DSA key: " + lib.signature_product_load_detail(sig_log_text),
                        "certificate_key": "ML-DSA-65",
                        "certificate_signature": "ML-DSA-65",
                    }
                elif serves_mldsa and verdict == "ready":
                    signature = {
                        "signature_verdict": "ready",
                        "signature_detail": "Serves an ML-DSA-65 test certificate: yes.",
                        "certificate_key": cert_key or "ML-DSA-65",
                        "certificate_signature": sig_info["certificate_signature"] or "ML-DSA-65",
                    }
                elif serves_mldsa and verdict == "partial":
                    signature = {
                        "signature_verdict": "partial",
                        "signature_detail": "Serves an ML-DSA-65 test certificate: yes. " + sig_info["signature_detail"],
                        "certificate_key": cert_key or "ML-DSA-65",
                        "certificate_signature": sig_info["certificate_signature"] or "ML-DSA-65",
                    }
                elif verdict == "not_ready":
                    signature = {
                        "signature_verdict": "not_ready",
                        "signature_detail": "Serves an ML-DSA-65 test certificate: no. " + sig_info["signature_detail"],
                        "certificate_key": cert_key or "ML-DSA-65",
                        "certificate_signature": sig_info["certificate_signature"] or "ML-DSA-65",
                    }
                elif verdict == "unknown":
                    signature = {
                        "signature_verdict": "unknown",
                        "signature_detail": "Serves an ML-DSA-65 test certificate: could not judge. " + sig_info["signature_detail"],
                        "certificate_key": cert_key or "ML-DSA-65",
                        "certificate_signature": sig_info["certificate_signature"] or "ML-DSA-65",
                    }
                else:
                    detail = sig_info["signature_detail"]
                    if not (cert_key or sig_info.get("certificate_signature")):
                        signature = {
                            "signature_verdict": "unknown",
                            "signature_detail": "Could not test: the harness did not present the ML-DSA-65 test certificate; the probe did not receive a TLS certificate.",
                            "certificate_key": "ML-DSA-65",
                            "certificate_signature": "ML-DSA-65",
                        }
                    else:
                        signature = {
                            "signature_verdict": "not_ready",
                            "signature_detail": "Serves an ML-DSA-65 test certificate: no. " + detail,
                            "certificate_key": "ML-DSA-65",
                            "certificate_signature": "ML-DSA-65",
                        }
            except Exception as exc:  # noqa: BLE001
                logs2 = docker("logs", name, check=False, timeout=30)
                log_text = (logs2.stdout + "\n" + logs2.stderr).strip()
                (out_dir / "signature-service.log").write_text(log_text + "\n", encoding="utf-8")
                log_detail = lib.short_error(log_text, 180) if log_text else "no error output"
                probe_detail = lib.extract_probe_detail(str(exc))
                if log_detail != "no error output":
                    detail = log_detail
                elif probe_detail:
                    detail = probe_detail
                else:
                    detail = "server did not complete a TLS handshake with the ML-DSA test certificate."
                if lib.signature_harness_error_is_untestable(detail):
                    signature = {
                        "signature_verdict": "unknown",
                        "signature_detail": "Could not test: " + detail,
                        "certificate_key": "ML-DSA-65",
                        "certificate_signature": "ML-DSA-65",
                    }
                elif lib.signature_product_load_failure(detail):
                    signature = {
                        "signature_verdict": "not_ready",
                        "signature_detail": "Serves an ML-DSA-65 test certificate: no. Cannot load an ML-DSA key: " + lib.signature_product_load_detail(detail),
                        "certificate_key": "ML-DSA-65",
                        "certificate_signature": "ML-DSA-65",
                    }
                else:
                    signature = {
                        "signature_verdict": "not_ready",
                        "signature_detail": "Serves an ML-DSA-65 test certificate: no. " + detail,
                        "certificate_key": "ML-DSA-65",
                        "certificate_signature": "ML-DSA-65",
                    }
        except Exception as exc:  # noqa: BLE001
            signature = {
                "signature_verdict": "unknown",
                "signature_detail": "Could not test ML-DSA-65 server certificate: " + str(exc)[:300],
                "certificate_key": "ML-DSA-65",
                "certificate_signature": "ML-DSA-65",
            }
        (out_dir / "signature.json").write_text(
            json.dumps(signature, indent=2, sort_keys=False) + "\n", encoding="utf-8"
        )
        return report, version_exact, digest, meta, cnsa2_report, fips_report
    finally:
        docker("rm", "-f", name, check=False)
        docker("network", "rm", "-f", network, check=False)


def harness_server_ssh(
    product: dict[str, Any],
    case: dict[str, Any],
    binary: Path,
    out_dir: Path,
) -> tuple[dict[str, Any], str, str, dict[str, str], dict[str, Any] | None, dict[str, Any] | None]:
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
            "run", "-d", "--name", name,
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
            report, _ = wait_for_probe(binary, network, target, container=name)
            cnsa2_report, _ = probe_in_container(binary, network, target, profile="cnsa2")
            fips_report = probe_profile_if_supported(binary, network, target, "fips")
        except Exception:
            logs = docker("logs", name, check=False, timeout=30)
            (out_dir / "service.log").write_text(
                (logs.stdout + "\n" + logs.stderr), encoding="utf-8"
            )
            raise
        return report, version_exact, digest, meta, cnsa2_report, fips_report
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
    tls_dir.chmod(0o755)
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
    for p in (ca_cert, ca_key, leaf_key, leaf_cert):
        if p.exists():
            p.chmod(0o644)
    return ca_cert, leaf_cert, leaf_key


def harness_client_tls(
    product: dict[str, Any],
    case: dict[str, Any],
    binary: Path,
    out_dir: Path,
    pq_doctor_version: str,
) -> tuple[dict[str, Any], str, str, dict[str, str], dict[str, Any] | None, dict[str, Any] | None]:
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
        wait_tcp_ready(network, "subject", 8443)
        server_ip = container_ip(server)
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

        # Second and third handshakes: present two ML-DSA-65 chains to measure
        # whether the client completes the all-ML-DSA chain and the mixed chain
        # (ML-DSA leaf signed by a classical ECDSA P-256 CA).
        docker("rm", "-f", server, check=False)

        def run_certificate_chain(
            chain_id: str,
            chain_label: str,
            source_dir: Path,
            certificate_signature: str,
            ready_detail: str,
        ) -> tuple[dict[str, Any], dict[str, Any]]:
            chain_dir = out_dir / f"tls-{chain_id}"
            chain_dir.mkdir(parents=True, exist_ok=True)
            chain_dir.chmod(0o755)
            shutil.copy2(source_dir / "ca.crt", chain_dir / "tls.crt")
            shutil.copy2(source_dir / "leaf.crt", chain_dir / "leaf.crt")
            shutil.copy2(source_dir / "leaf.key", chain_dir / "leaf.key")
            for name in ("tls.crt", "leaf.crt", "leaf.key"):
                (chain_dir / name).chmod(0o644)
            www_dir = chain_dir / "www"
            (www_dir / "cdn-cgi").mkdir(parents=True, exist_ok=True)
            (www_dir / "cdn-cgi" / "trace").write_text("kex=ML-DSA-65\n", encoding="utf-8")
            chain_result: dict[str, Any] = {
                "signature_verdict": "unknown",
                "signature_detail": f"{chain_label} signature handshake did not run.",
                "stop_point": "unknown",
                "certificate_key": "ML-DSA-65",
                "certificate_signature": certificate_signature,
            }
            evidence: dict[str, Any] = {
                "chain": chain_label,
                "certificate_run": f"ML-DSA-65 test certificate ({chain_label})",
                "client_command": str(client_command),
                "client_stdout": "",
                "client_stderr": "",
                "client_exit_code": None,
                "signature_algorithms": [],
                "mldsa_signature_algorithms": [],
                "signature_algorithms_cert": None,
                "mldsa_signature_algorithms_cert": None,
                "server_error": "",
                "stop_point": "unknown",
                "server_log": "",
                "build_flags": str(case.get("build_flags") or ""),
            }
            docker("rm", "-f", server, check=False)
            try:
                server_cmd = (
                    "apk add --no-cache openssl coreutils >/dev/null 2>&1; "
                    "cd /www; exec stdbuf -oL -eL openssl s_server -accept 8443 "
                    "-cert /tls/leaf.crt -key /tls/leaf.key -tls1_3 -WWW -msg -trace"
                )
                server_args = ["run", "-d", "--name", server]
                if server_ip:
                    server_args += ["--ip", server_ip]
                server_args += [
                    "--network", network, "--network-alias", "subject",
                    "-v", f"{chain_dir.resolve()}:/tls:ro",
                    "-v", f"{www_dir.resolve()}:/www:ro",
                    "--entrypoint", "sh", PROBER_IMAGE, "-c", server_cmd,
                ]
                docker(*server_args, timeout=60)
                deadline = time.time() + 45
                server_ready = False
                while time.time() < deadline:
                    pre_logs = docker("logs", server, check=False, timeout=30)
                    pre_text = pre_logs.stdout + pre_logs.stderr
                    if "Using default temp DH parameters" in pre_text or "ACCEPT" in pre_text:
                        server_ready = True
                        break
                    time.sleep(0.25)
                if not server_ready:
                    raise RuntimeError(f"{chain_label} OpenSSL trace server did not start listening.")
                proc_chain = docker(
                    "run", "--rm", "--network", network,
                    "-v", f"{chain_dir.resolve()}:/harness/tls:ro",
                    "-v", f"{clients_dir.resolve()}:/harness/clients:ro",
                    *env_args,
                    "--entrypoint", "sh",
                    image,
                    "-c", str(client_command),
                    timeout=60,
                    check=False,
                )
                # OpenSSL s_server's stdout is block-buffered when it is not a
                # terminal; a failed handshake can leave the tail of the
                # ClientHello trace in libc's buffer. Stop the single-use
                # server so it flushes before we collect the trace.
                time.sleep(0.5)
                chain_logs = docker("logs", server, check=False, timeout=30)
                chain_log_text = chain_logs.stderr + "\n" + chain_logs.stdout
                algorithms = lib.parse_client_hello_signature_algorithms(chain_log_text)
                algorithms_cert = lib.parse_client_hello_signature_algorithms_cert(chain_log_text)
                mldsa_algorithms = lib.mldsa_signature_algorithms(algorithms)
                mldsa_algorithms_cert = (
                    None if algorithms_cert is None else lib.mldsa_signature_algorithms(algorithms_cert)
                )
                server_error = lib.extract_server_signature_failure(chain_log_text)
                failure_text = proc_chain.stderr + " " + proc_chain.stdout
                client_verdict, client_detail = lib.classify_client_failure(failure_text)
                completed = proc_chain.returncode == 0 and "ML-DSA-65" in algorithms
                stop_point = lib.client_handshake_stop_point(chain_log_text, completed)
                if completed:
                    verdict = "ready"
                    detail = ready_detail
                elif "ca load failed" in failure_text.lower() and case.get("mldsa_enabled") is False:
                    verdict = "not_ready"
                    detail = "CA load failed: default build does not include ML-DSA."
                    stop_point = "before_client_hello"
                elif algorithms and "ML-DSA-65" not in algorithms:
                    verdict = "not_ready"
                    detail = lib.client_failure_detail("before_server_hello")
                    stop_point = "before_server_hello"
                elif algorithms and server_error:
                    verdict = "unknown"
                    detail = lib.client_failure_detail("before_server_hello")
                    stop_point = "before_server_hello"
                elif client_verdict == "not_ready":
                    alert = client_detail.removeprefix("TLS alert: ").rstrip(".")
                    stop_point = lib.client_handshake_stop_point(chain_log_text)
                    if stop_point not in ("after_certificate", "after_certificate_verify"):
                        stop_point = "before_server_hello"
                    verdict = "not_ready"
                    detail = lib.client_failure_detail(stop_point, alert)
                elif stop_point == "before_client_hello":
                    reason = client_detail.removeprefix("Could not test: ").rstrip(".")
                    verdict = "unknown"
                    detail = f"Could not test: handshake stopped before ClientHello: {reason}."
                elif stop_point == "before_server_hello":
                    verdict = "unknown"
                    detail = lib.client_failure_detail("before_server_hello")
                else:
                    verdict, detail = client_verdict, client_detail
                chain_result = {
                    "signature_verdict": verdict,
                    "signature_detail": detail,
                    "stop_point": stop_point,
                    "certificate_key": "ML-DSA-65",
                    "certificate_signature": certificate_signature,
                }
                evidence = {
                    "chain": chain_label,
                    "certificate_run": f"ML-DSA-65 test certificate ({chain_label})",
                    "client_command": str(client_command),
                    "client_stdout": str(proc_chain.stdout),
                    "client_stderr": str(proc_chain.stderr),
                    "client_exit_code": proc_chain.returncode,
                    "signature_algorithms": algorithms,
                    "mldsa_signature_algorithms": mldsa_algorithms,
                    "signature_algorithms_cert": algorithms_cert,
                    "mldsa_signature_algorithms_cert": mldsa_algorithms_cert,
                    "server_error": server_error,
                    "stop_point": stop_point,
                    "server_log": chain_log_text[-64000:],
                    "build_flags": str(case.get("build_flags") or ""),
                }
            except Exception as exc:  # noqa: BLE001 - keep the key-exchange result usable
                chain_result = {
                    "signature_verdict": "unknown",
                    "signature_detail": f"{chain_label} signature handshake could not be measured: {exc}",
                    "stop_point": "unknown",
                    "certificate_key": "ML-DSA-65",
                    "certificate_signature": certificate_signature,
                }
                evidence["stop_point"] = "unknown"
            return chain_result, evidence

        mldsa_src = lib.INDEX_DIR / "harness" / "tls" / "mldsa"
        mixed_src = lib.INDEX_DIR / "harness" / "tls" / "mldsa-mixed"
        mldsa_chain, mldsa_evidence = run_certificate_chain(
            "mldsa",
            "ML-DSA chain",
            mldsa_src,
            "ML-DSA-65",
            "TLS handshake completed with an ML-DSA-65 test certificate "
            "(ML-DSA-65 certificate key and signature, ML-DSA-65 handshake signature).",
        )
        mixed_chain, mixed_evidence = run_certificate_chain(
            "mldsa-mixed",
            "ML-DSA leaf, classical CA",
            mixed_src,
            "ecdsa-with-SHA256",
            "TLS handshake completed with an ML-DSA-65 leaf certificate signed by a classical ECDSA P-256 CA.",
        )
        signature_algorithms = list(mldsa_evidence.get("signature_algorithms") or [])
        mldsa_signature_algorithms = list(mldsa_evidence.get("mldsa_signature_algorithms") or [])
        signature_algorithms_cert = mldsa_evidence.get("signature_algorithms_cert")
        mldsa_signature_algorithms_cert = mldsa_evidence.get("mldsa_signature_algorithms_cert")
        mldsa_verdict = mldsa_chain["signature_verdict"]
        mixed_verdict = mixed_chain["signature_verdict"]
        if mldsa_verdict == "ready" and mixed_verdict == "ready":
            signature_verdict = "ready"
            signature_detail = (
                "TLS handshake completed with both ML-DSA-65 test chains: all ML-DSA and "
                "ML-DSA leaf signed by a classical ECDSA P-256 CA."
            )
        elif mldsa_verdict == mixed_verdict and mldsa_verdict in ("not_ready", "unknown"):
            signature_verdict = mldsa_verdict
            signature_detail = mldsa_chain["signature_detail"]
        elif mldsa_verdict == "ready" or mixed_verdict == "ready":
            signature_verdict = "interop_gap"
            signature_detail = (
                f"ML-DSA chain: {str(mldsa_chain['signature_detail']).rstrip('.')}. "
                f"ML-DSA leaf, classical CA: {str(mixed_chain['signature_detail']).rstrip('.')}."
            )
        else:
            signature_verdict = "unknown"
            signature_detail = (
                f"ML-DSA chain: {str(mldsa_chain['signature_detail']).rstrip('.')}. "
                f"ML-DSA leaf, classical CA: {str(mixed_chain['signature_detail']).rstrip('.')}."
            )
        signature_stop_point = mldsa_chain.get("stop_point") or ""

        # Third handshake: require pure ML-KEM-1024 to measure the CNSA 2.0
        # client profile. The reference server answers with a trace body.
        docker("rm", "-f", server, check=False)
        cnsa_verdict = "unknown"
        cnsa_detail = "CNSA 2.0 client handshake did not run."
        cnsa_key_exchange = ""
        try:
            cnsa_cmd = (
                "apk add --no-cache openssl >/dev/null 2>&1; "
                "echo pq-cnsa-ready; "
                "( sleep 2; printf 'HTTP/1.1 200 OK\\r\\nContent-Type: text/plain\\r\\n"
                "Content-Length: 14\\r\\nConnection: close\\r\\n\\r\\nkex=MLKEM1024\\n'; sleep 30 ) | "
                "exec openssl s_server -accept 8443 -cert /tls/leaf.crt -key /tls/leaf.key "
                "-tls1_3 -groups MLKEM1024 -quiet"
            )
            cnsa_args = [
                "run", "-d", "--rm", "--name", server,
                "--network", network, "--network-alias", "subject",
                "-v", f"{tls_dir.resolve()}:/tls:ro",
                "--entrypoint", "sh", PROBER_IMAGE, "-c", cnsa_cmd,
            ]
            if server_ip:
                cnsa_args[5:5] = ["--ip", server_ip]
            docker(*cnsa_args, timeout=60)
            deadline = time.time() + 45
            cnsa_ready = False
            while time.time() < deadline:
                cnsa_logs = docker("logs", server, check=False, timeout=30)
                if "pq-cnsa-ready" in cnsa_logs.stdout + cnsa_logs.stderr:
                    cnsa_ready = True
                    break
                time.sleep(0.2)
            if cnsa_ready:
                wait_tcp_ready(network, "subject", 8443)
                proc_cnsa = docker(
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
                if proc_cnsa.returncode == 0:
                    cnsa_verdict = "ready"
                    cnsa_key_exchange = "MLKEM1024"
                    cnsa_detail = "Client completed a TLS handshake with a server restricted to pure ML-KEM-1024."
                else:
                    cnsa_verdict, cnsa_detail = lib.classify_client_failure(
                        proc_cnsa.stderr + " " + proc_cnsa.stdout
                    )
            else:
                cnsa_detail = "CNSA 2.0 test server did not start listening."
        except Exception as exc:  # noqa: BLE001 - keep the key-exchange result usable
            cnsa_verdict = "unknown"
            cnsa_detail = f"CNSA 2.0 client handshake could not be measured: {exc}"

        finding = {
            "id": "tls:subject-8443",
            "layer": "TLS subject:8443",
            "status": status,
            "detail": f"TLS negotiated {kex}",
            "check": str(case.get("check") or "outbound-tls"),
            "signature_verdict": signature_verdict,
            "signature_detail": signature_detail,
            "signature_mldsa_chain": mldsa_chain,
            "signature_mixed_chain": mixed_chain,
            "stop_point": signature_stop_point,
            "signature_algorithms": signature_algorithms,
            "mldsa_signature_algorithms": mldsa_signature_algorithms,
            "signature_algorithms_cert": signature_algorithms_cert,
            "mldsa_signature_algorithms_cert": mldsa_signature_algorithms_cert,
            "certificate_key": "ML-DSA-65",
            "certificate_signature": "ML-DSA-65",
            "cnsa2_verdict": cnsa_verdict,
            "cnsa2_detail": cnsa_detail,
            "cnsa2_key_exchange": cnsa_key_exchange,
            "signature_evidence": {
                "mldsa_chain": mldsa_evidence,
                "mixed_chain": mixed_evidence,
            },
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
        lower_kex = kex.lower()
        final_mlkem = "mlkem" in lower_kex and "kyber" not in lower_kex and "draft" not in lower_kex
        fips_status = "pq" if final_mlkem else "not_pq"
        fips_report = {
            "schema_version": "1.11",
            "tool": "pq-doctor",
            "version": pq_doctor_version,
            "scope": "probe",
            "profile": "fips",
            "findings": [{
                "id": "tls:subject-8443",
                "layer": "TLS subject:8443",
                "status": fips_status,
                "detail": f"TLS negotiated {kex}; FIPS 203 algorithm profile only; CMVP validation and an active FIPS provider are not verified [FIPS]",
                "check": str(case.get("check") or "outbound-tls"),
                "evidence": {"protocol": "tls", "key_exchange": kex},
            }],
        }
        return report, version_exact, digest, meta, None, fips_report
    finally:
        docker("rm", "-f", server, check=False)
        docker("network", "rm", "-f", network, check=False)


def parse_mobile_results(output: str) -> list[dict[str, Any]]:
    """Read every small JSON result emitted by a mobile instrumented test."""
    results: list[dict[str, Any]] = []
    for line in str(output or "").splitlines():
        if "PQ_INDEX_RESULT=" not in line:
            continue
        payload = line.split("PQ_INDEX_RESULT=", 1)[1].strip()
        try:
            data = json.loads(payload)
            if isinstance(data, dict):
                results.append(data)
        except json.JSONDecodeError:
            continue
    return results


def parse_mobile_result(output: str) -> dict[str, Any] | None:
    """Read the first JSON result emitted by a mobile instrumented test."""
    results = parse_mobile_results(output)
    return results[0] if results else None


def _mobile_boot_log(out_dir: Path, text: str) -> None:
    (out_dir / "boot.log").write_text(str(text or "")[-20000:], encoding="utf-8")


def _android_metadata(out_dir: Path, case: dict[str, Any]) -> dict[str, Any]:
    fields: dict[str, Any] = {
        "api_level": case.get("api_level") or case.get("version"),
        "image_flavor": case.get("image_flavor") or "google_apis",
        "system_image": case.get("platform") or "",
        "evidence_level": case.get("evidence_level") or "emulator",
    }
    if shutil.which("adb"):
        def prop(name: str) -> str:
            proc = run(["adb", "shell", "getprop", name], timeout=20, check=False)
            return (proc.stdout or "").strip()
        fields.update({
            "android_release": prop("ro.build.version.release"),
            "security_patch": prop("ro.build.version.security_patch"),
            "abi": prop("ro.product.cpu.abi"),
            "webview_package": prop("com.android.webview") or prop("com.google.android.webview"),
        })
    return fields


def _ios_metadata(case: dict[str, Any]) -> dict[str, Any]:
    def cmd(args: list[str]) -> str:
        proc = run(args, timeout=30, check=False)
        return (proc.stdout or "").strip()
    wanted = str(case.get("ios_version") or case.get("version") or "")
    runtime_build = ""
    runtime_name = ""
    proc = run(["xcrun", "simctl", "list", "runtimes", "-j"], timeout=30, check=False)
    try:
        payload = json.loads(proc.stdout or "{}")
        for item in payload.get("runtimes", []):
            version = str(item.get("version") or "")
            if wanted and (version == wanted or version.startswith(wanted + ".")):
                runtime_name = str(item.get("name") or "")
                runtime_build = f"{runtime_name} {version} ({item.get('buildversion', '')})".strip()
                break
    except (json.JSONDecodeError, TypeError, AttributeError):
        runtime_build = ""
    if not runtime_build:
        runtime_build = cmd(["xcrun", "simctl", "list", "runtimes"])[:240]
    return {
        "ios_version": wanted,
        "runtime_build": runtime_build[:240],
        "xcode_version": cmd(["xcodebuild", "-version"]).replace("\n", " ")[:120],
        "simulator_device_type": cmd(["xcrun", "simctl", "list", "devicetypes"])[:240],
        "host_macos_version": cmd(["sw_vers", "-productVersion"]),
        "openssl_version": cmd(["openssl", "version"]),
        "server_address": "127.0.0.1:8443",
        "evidence_level": case.get("evidence_level") or "simulator",
    }


_ANDROID_READY = False


def _ensure_android_app(ca_path: Path, out_dir: Path) -> None:
    global _ANDROID_READY
    if _ANDROID_READY:
        return
    project = ROOT / "index" / "harness" / "mobile" / "android"
    ca_dest = project / "app" / "src" / "main" / "res" / "raw" / "harness_ca.pem"
    ca_dest.parent.mkdir(parents=True, exist_ok=True)
    ca_dest.write_bytes(ca_path.read_bytes())
    gradle = shutil.which("gradle") or "gradle"
    proc = run(
        [gradle, "--no-daemon", ":app:assembleDebug", ":app:assembleDebugAndroidTest"],
        timeout=900, check=False, cwd=project,
    )
    (out_dir / "gradle-build.log").write_text(proc.stdout + "\n" + proc.stderr, encoding="utf-8")
    if proc.returncode != 0:
        raise RuntimeError("Android harness build failed: " + (proc.stderr or proc.stdout)[-1500:])
    test_apk = next(iter(sorted((project / "app" / "build" / "outputs" / "apk" / "androidTest" / "debug").glob("*.apk"))), None)
    app_apk = project / "app" / "build" / "outputs" / "apk" / "debug" / "app-debug.apk"
    if app_apk and app_apk.exists():
        apk = run(["adb", "install", "-r", str(app_apk)], timeout=120, check=False)
        if apk.returncode != 0:
            raise RuntimeError("adb install app failed: " + (apk.stdout + apk.stderr)[-1000:])
    if test_apk and test_apk.exists():
        apk = run(["adb", "install", "-r", str(test_apk)], timeout=120, check=False)
        if apk.returncode != 0:
            raise RuntimeError("adb install test APK failed: " + (apk.stdout + apk.stderr)[-1000:])
    adb_ca = run(["adb", "push", str(ca_path), "/sdcard/harness_ca.pem"], timeout=30, check=False)
    if adb_ca.returncode != 0:
        raise RuntimeError("adb push CA failed: " + (adb_ca.stdout + adb_ca.stderr)[-1000:])
    _ANDROID_READY = True


def _android_test_class(case: dict[str, Any]) -> str:
    stem = Path(str(case.get("client_file") or "PlatformTest.java")).stem
    if stem.endswith("Test"):
        return f"org.postquantumindex.mobile.{stem}"
    return "org.postquantumindex.mobile.PlatformTest"


def _run_mobile_client(case: dict[str, Any], url: str, ca_path: Path, out_dir: Path) -> tuple[dict[str, Any] | None, str]:
    harness = str(case.get("harness") or "")
    if harness == "mobile-android":
        if not shutil.which("adb"):
            raise RuntimeError("could not test: adb is not installed")
        _ensure_android_app(ca_path, out_dir)
        test_class = _android_test_class(case)
        proc = run(
            ["adb", "shell", "am", "instrument", "-w", "-e", "class", test_class,
             "-e", "url", url, "-e", "ca", "/sdcard/harness_ca.pem",
             "org.postquantumindex.mobile.test/androidx.test.runner.AndroidJUnitRunner"],
            timeout=300, check=False,
        )
        output = proc.stdout + "\n" + proc.stderr
        parsed = parse_mobile_results(output)
        client_result = parsed[0] if parsed else None
    elif harness == "mobile-ios":
        if not shutil.which("xcodebuild"):
            raise RuntimeError("could not test: xcodebuild is not installed")
        ios = str(case.get("ios_version") or case.get("version") or "26")
        stem = Path(str(case.get("client_file") or "PlatformTests.swift")).stem
        test_class = stem if stem in ("PlatformTests", "NetworkFrameworkTests", "URLSessionTests") else "PlatformTests"
        env = {"PQ_INDEX_URL": url, "PQ_INDEX_CA_PATH": str(ca_path)}
        proc = run(
            ["xcodebuild", "test", "-scheme", "MobileTests-Package",
             "-destination", f"platform=iOS Simulator,OS={ios}",
             "-only-testing:MobileTests/{test_class}"],
            timeout=900, check=False, env=env, cwd=ROOT / "index/harness/mobile/ios",
        )
        output = proc.stdout + "\n" + proc.stderr
        parsed = parse_mobile_results(output)
        client_result = parsed[0] if parsed else None
    else:
        if not shutil.which("flutter"):
            raise RuntimeError("could not test: flutter is not installed")
        env = {"PQ_INDEX_URL": url, "PQ_INDEX_CA_PATH": str(ca_path)}
        proc = run(["flutter", "test", "integration_test/client_test.dart"], timeout=600, check=False, env=env, cwd=ROOT / "index/harness/mobile/flutter")
        output = proc.stdout + "\n" + proc.stderr
        parsed = parse_mobile_results(output)
        client_result = parsed[0] if parsed else None
    _mobile_boot_log(out_dir, output)
    return client_result, output


_NATIVE_MOBILE_SERVERS: dict[str, tuple[subprocess.Popen, Path]] = {}


def _start_mobile_pcap(out_dir: Path, label: str) -> tuple[Path | None, subprocess.Popen | None]:
    """Start a server-side packet capture for the mobile handshake (rule C3)."""
    if not shutil.which("tcpdump"):
        return None, None
    path = out_dir / f"pcap-{label}.pcap"
    if path.exists():
        path.unlink()
    prefix: list[str] = []
    if hasattr(os, "geteuid") and os.geteuid() != 0:
        if shutil.which("sudo") and run(["sudo", "-n", "true"], timeout=10, check=False).returncode == 0:
            prefix = ["sudo", "-n"]
        else:
            return None, None
    iface = "lo0" if sys.platform == "darwin" else "any"
    cmd = [*prefix, "tcpdump", "-i", iface, "-s", "0", "-w", str(path), "tcp", "port", "8443"]
    try:
        proc = subprocess.Popen(cmd, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    except OSError:
        return None, None
    time.sleep(0.5)
    if proc.poll() is not None:
        return None, None
    return path, proc


def _stop_mobile_pcap(handle: tuple[Path | None, subprocess.Popen | None] | None) -> Path | None:
    if not handle:
        return None
    path, proc = handle
    if proc is not None and proc.poll() is None:
        proc.send_signal(2)  # SIGINT lets tcpdump flush the pcap
        try:
            proc.wait(timeout=5)
        except subprocess.TimeoutExpired:
            proc.kill()
    if path is not None and path.exists() and path.stat().st_size > 24:
        return path
    return None


def _mobile_server_logs(handle: str) -> str:
    if handle.startswith("native:"):
        _, proc_path = _NATIVE_MOBILE_SERVERS[handle]
        return proc_path.read_text(encoding="utf-8", errors="replace") if proc_path.exists() else ""
    logs = docker("logs", handle, check=False, timeout=30)
    return logs.stdout + logs.stderr


def _mobile_server_stop(handle: str) -> None:
    if handle.startswith("native:"):
        proc, _ = _NATIVE_MOBILE_SERVERS.pop(handle)
        proc.terminate()
        try:
            proc.wait(timeout=5)
        except Exception:
            proc.kill()
    else:
        docker("rm", "-f", handle, check=False)


def _run_mobile_tls_server(chain_dir: Path, out_dir: Path, port: int = 8443) -> tuple[str, str]:
    """Start a single-use OpenSSL trace server on the CI host and return its handle."""
    www = chain_dir / "www"
    (www / "cdn-cgi").mkdir(parents=True, exist_ok=True)
    (www / "cdn-cgi" / "trace").write_text("kex=mobile\n", encoding="utf-8")
    if sys.platform == "darwin" and shutil.which("openssl"):
        # Simulators share the host loopback. Run OpenSSL natively (no Docker,
        # no stdbuf) and record the exact version for the evidence file.
        openssl = shutil.which("openssl") or "openssl"
        version_text = run([openssl, "version"], timeout=20, check=False).stdout.strip()
        import re as _re
        match = _re.search(r"OpenSSL\s+(\d+)\.(\d+)", version_text)
        if not match or (int(match.group(1)), int(match.group(2))) < (3, 5):
            raise RuntimeError(f"could not test: native OpenSSL 3.5+ is required on macOS for mobile trace server, got {version_text or 'unknown'}")
        log_path = out_dir / f"server-trace-{unique_name('native')}.log"
        logf = log_path.open("w", encoding="utf-8")
        cmd = [
            openssl, "s_server", "-accept", str(port),
            "-cert", str(chain_dir / "leaf.crt"), "-key", str(chain_dir / "leaf.key"),
            "-tls1_3", "-WWW", "-msg", "-trace",
        ]
        proc = subprocess.Popen(cmd, cwd=www, stdout=logf, stderr=subprocess.STDOUT, text=True)
        handle = "native:" + unique_name("mobile")
        _NATIVE_MOBILE_SERVERS[handle] = (proc, log_path)
        deadline = time.time() + 20
        while time.time() < deadline:
            text = log_path.read_text(encoding="utf-8", errors="replace") if log_path.exists() else ""
            if "ACCEPT" in text or "Using default temp DH parameters" in text:
                return handle, text
            if proc.poll() is not None:
                break
            time.sleep(0.25)
        raise RuntimeError("native mobile OpenSSL trace server did not start: " + log_path.read_text(encoding="utf-8", errors="replace")[-1000:])
    name = unique_name("pq-index-mobile-server")
    cmd = (
        "apk add --no-cache openssl coreutils >/dev/null 2>&1; "
        "cd /www; exec stdbuf -oL -eL openssl s_server -accept 8443 "
        "-cert /tls/leaf.crt -key /tls/leaf.key -tls1_3 -WWW -msg -trace"
    )
    docker(
        "run", "-d", "--name", name, "-p", f"{port}:8443",
        "-v", f"{chain_dir.resolve()}:/tls:ro", "-v", f"{www.resolve()}:/www:ro",
        "--entrypoint", "sh", PROBER_IMAGE, "-c", cmd, timeout=60,
    )
    deadline = time.time() + 45
    while time.time() < deadline:
        text = _mobile_server_logs(name)
        if "Using default temp DH parameters" in text or "ACCEPT" in text:
            return name, text
        time.sleep(0.25)
    raise RuntimeError("mobile OpenSSL trace server did not start: " + _mobile_server_logs(name)[-1000:])


def harness_mobile(
    product: dict[str, Any],
    case: dict[str, Any],
    binary: Path,
    out_dir: Path,
    pq_doctor_version: str,
) -> tuple[dict[str, Any], str, str, dict[str, Any], dict[str, Any] | None, dict[str, Any] | None]:
    harness = str(case.get("harness") or "")
    fields: dict[str, Any] = (
        _android_metadata(out_dir, case) if harness != "mobile-ios" else _ios_metadata(case)
    )
    fields["library_version"] = str(case.get("library_version") or product.get("version_command") or fields.get("library_version") or "")
    fields["platform_image_id"] = lib.mobile_platform_image_id({**fields, "version": case.get("version")})
    tls_dir = out_dir / "tls"
    _, leaf_cert, leaf_key = generate_client_test_certs(tls_dir)
    ca_path = tls_dir / "tls.crt"
    chain_dirs: list[tuple[str, str, Path, str, str]] = []
    rsa_dir = out_dir / "tls-rsa"
    rsa_dir.mkdir(parents=True, exist_ok=True)
    shutil.copy2(tls_dir / "tls.crt", rsa_dir / "tls.crt")
    shutil.copy2(leaf_cert, rsa_dir / "leaf.crt")
    shutil.copy2(leaf_key, rsa_dir / "leaf.key")
    chain_dirs.append(("default", "RSA chain", rsa_dir, "RSA", "TLS handshake completed."))
    mldsa_src = lib.INDEX_DIR / "harness" / "tls" / "mldsa"
    mixed_src = lib.INDEX_DIR / "harness" / "tls" / "mldsa-mixed"
    for cid, label, src, sig, ready in (
        ("mldsa", "ML-DSA chain", mldsa_src, "ML-DSA-65", "TLS handshake completed with an ML-DSA-65 test certificate."),
        ("mldsa-mixed", "ML-DSA leaf, classical CA", mixed_src, "ecdsa-with-SHA256", "TLS handshake completed with an ML-DSA-65 leaf under a classical CA."),
    ):
        d = out_dir / f"tls-{cid}"
        d.mkdir(parents=True, exist_ok=True)
        shutil.copy2(src / "ca.crt", d / "tls.crt")
        shutil.copy2(src / "leaf.crt", d / "leaf.crt")
        shutil.copy2(src / "leaf.key", d / "leaf.key")
        chain_dirs.append((cid, label, d, sig, ready))
    ios_target = harness == "mobile-ios" or bool(case.get("ios_version"))
    url = "https://127.0.0.1:8443/cdn-cgi/trace" if ios_target else str(case.get("target") or "https://10.0.2.2:8443/cdn-cgi/trace")
    outcomes: dict[str, dict[str, Any]] = {}
    traces: dict[str, str] = {}
    try:
        for cid, label, d, sig, ready in chain_dirs:
            name, _ = _run_mobile_tls_server(d, out_dir)
            pcap_handle = _start_mobile_pcap(out_dir, cid)
            try:
                client_result, output = _run_mobile_client(case, url, ca_path, out_dir)
                time.sleep(0.5)
                trace = _mobile_server_logs(name)
                traces[cid] = trace
                completed = bool(client_result and client_result.get("completed")) or "ServerHello, Length" in trace
                hello = lib.parse_client_hello_from_trace(trace)
                selected = lib.parse_server_hello_group(trace)
                if cid == "default":
                    pcap_path = _stop_mobile_pcap(pcap_handle)
                    pcap_handle = None
                    if pcap_path is not None:
                        fields["pcap"] = pcap_path.name
                    fields["clienthello"] = hello
                    if completed and selected:
                        verdict = "ready" if ("mlkem" in selected.lower() or "mlkem" in selected.lower()) else "not_ready"
                        detail = f"TLS negotiated {selected}"
                    elif hello.get("supported_groups") and not any("mlkem" in str(g).lower() for g in hello["supported_groups"]):
                        verdict, detail = "not_ready", "Client hello offers no post-quantum key-exchange group"
                    else:
                        verdict, detail = "unknown", "Could not test: no completed handshake or captured refusal alert"
                    outcomes[cid] = {"status": verdict, "detail": detail, "kex": selected, "hello": hello, "trace": trace}
                else:
                    # Mobile signature chain: use the same canonical wording as client-tls.
                    algos = hello.get("signature_algorithms") or []
                    alert = next((line.strip() for line in output.splitlines() if "TLS alert" in line or "HandshakeException" in line), "")
                    stop = lib.client_handshake_stop_point(trace, completed)
                    if completed:
                        s_verdict, s_detail = "ready", ready
                    elif algos and "ML-DSA-65" not in algos:
                        s_verdict = "not_ready"
                        s_detail = lib.client_failure_detail("before_server_hello", no_mldsa_offered=True)
                        stop = "before_server_hello"
                    elif alert:
                        s_verdict = "not_ready"
                        s_detail = lib.client_failure_detail(stop if stop in ("after_certificate", "after_certificate_verify") else "before_server_hello", alert)
                    else:
                        s_verdict, s_detail = "unknown", "Could not test: no completed handshake or captured refusal alert"
                    outcomes[cid] = {
                        "signature_verdict": s_verdict,
                        "signature_detail": s_detail,
                        "stop_point": stop,
                        "certificate_key": "ML-DSA-65",
                        "certificate_signature": sig,
                        "hello": hello,
                        "trace": trace,
                    }
            finally:
                if pcap_handle is not None:
                    _stop_mobile_pcap(pcap_handle)
                _mobile_server_stop(name)
    finally:
        pass
    default = outcomes.get("default", {"status": "unknown", "detail": "default handshake did not run", "kex": "", "hello": {}, "trace": ""})
    status = str(default.get("status") or "unknown")
    kex = str(default.get("kex") or "")
    mldsa_chain = outcomes.get("mldsa", {"signature_verdict": "unknown", "signature_detail": "ML-DSA chain did not run", "stop_point": "unknown", "certificate_key": "ML-DSA-65", "certificate_signature": "ML-DSA-65"})
    mixed_chain = outcomes.get("mldsa-mixed", {"signature_verdict": "unknown", "signature_detail": "mixed chain did not run", "stop_point": "unknown", "certificate_key": "ML-DSA-65", "certificate_signature": "ecdsa-with-SHA256"})
    if mldsa_chain["signature_verdict"] == "ready" and mixed_chain["signature_verdict"] == "ready":
        sig_verdict, sig_detail = "ready", "TLS handshake completed with both ML-DSA-65 test chains."
    elif mldsa_chain["signature_verdict"] == mixed_chain["signature_verdict"]:
        sig_verdict, sig_detail = mldsa_chain["signature_verdict"], mldsa_chain["signature_detail"]
    else:
        sig_verdict = "interop_gap" if "ready" in (mldsa_chain["signature_verdict"], mixed_chain["signature_verdict"]) else "unknown"
        sig_detail = f"ML-DSA chain: {mldsa_chain['signature_detail']}. ML-DSA leaf, classical CA: {mixed_chain['signature_detail']}."
    hello_default = default.get("hello") or {}
    def _chain_public(value: dict[str, Any]) -> dict[str, Any]:
        return {
            key: value.get(key)
            for key in ("signature_verdict", "signature_detail", "stop_point", "certificate_key", "certificate_signature")
            if value.get(key) is not None
        }
    mldsa_public = _chain_public(mldsa_chain)
    mixed_public = _chain_public(mixed_chain)
    finding = {
        "id": "tls:subject-8443", "layer": "TLS subject:8443", "status": lib.status_from_verdict(status),
        "detail": default.get("detail") or "mobile handshake did not complete", "check": str(case.get("check") or "outbound-tls"),
        "key_exchange": kex, "clienthello": hello_default,
        "signature_verdict": sig_verdict, "signature_detail": sig_detail,
        "signature_mldsa_chain": mldsa_public, "signature_mixed_chain": mixed_public,
        "signature_algorithms": list(hello_default.get("signature_algorithms") or []),
        "mldsa_signature_algorithms": lib.mldsa_signature_algorithms(list(hello_default.get("signature_algorithms") or [])),
        "signature_algorithms_cert": hello_default.get("signature_algorithms_cert"),
        "mldsa_signature_algorithms_cert": None if hello_default.get("signature_algorithms_cert") is None else lib.mldsa_signature_algorithms(list(hello_default.get("signature_algorithms_cert") or [])),
        "signature_evidence": {
            "mldsa_chain": {"server_log": mldsa_chain.get("trace", traces.get("mldsa", ""))[-64000:], "signature_algorithms": (mldsa_chain.get("hello") or {}).get("signature_algorithms") or [], "signature_algorithms_cert": (mldsa_chain.get("hello") or {}).get("signature_algorithms_cert"), "client_stdout": "", "client_stderr": "", "client_exit_code": None, "stop_point": mldsa_chain.get("stop_point", "unknown")},
            "mixed_chain": {"server_log": mixed_chain.get("trace", traces.get("mldsa-mixed", ""))[-64000:], "signature_algorithms": (mixed_chain.get("hello") or {}).get("signature_algorithms") or [], "signature_algorithms_cert": (mixed_chain.get("hello") or {}).get("signature_algorithms_cert"), "client_stdout": "", "client_stderr": "", "client_exit_code": None, "stop_point": mixed_chain.get("stop_point", "unknown")},
        },
        "evidence": {"protocol": "tls", "key_exchange": kex, "clienthello": hello_default},
    }
    report = {
        "schema_version": "1.13", "tool": "pq-doctor", "version": pq_doctor_version, "scope": "probe", "profile": "pq",
        "counts": {"pq": 1 if status == "ready" else 0, "partial": 0, "not_pq": 1 if status == "not_ready" else 0, "unknown": 1 if status == "unknown" else 0, "info": 0, "total": 1},
        "findings": [finding],
    }
    return report, str(case.get("version")), str(fields.get("platform_image_id") or ""), fields, None, None


def harness_os_runner(
    product: dict[str, Any],
    case: dict[str, Any],
    binary: Path,
) -> tuple[dict[str, Any], str, str, dict[str, str], dict[str, Any] | None, dict[str, Any] | None]:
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
    fips_report = None
    if profile_supported(binary, "fips"):
        fips_proc = run([str(binary), "scan", "--profile", "fips", "--json"], timeout=TIMEOUT_SERVICE, check=False)
        if fips_proc.returncode == 0:
            try:
                fips_report = json.loads(fips_proc.stdout)
            except json.JSONDecodeError:
                fips_report = None
    return report, version_exact, digest, empty_metadata(product), cnsa2_report, fips_report


def harness_cluster(
    product: dict[str, Any],
    case: dict[str, Any],
    binary: Path,
    out_dir: Path,
) -> tuple[dict[str, Any], str, str, dict[str, str], dict[str, Any] | None, dict[str, Any] | None]:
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
        fips_report = None
        if profile_supported(binary, "fips"):
            fips_proc = run([str(binary), command, "--profile", "fips", "--json"], timeout=TIMEOUT_SERVICE, env=env, check=False)
            if fips_proc.returncode == 0:
                try:
                    fips_report = json.loads(fips_proc.stdout)
                except json.JSONDecodeError:
                    fips_report = None
        digest = docker("image", "inspect", platform, "--format", "{{.Id}}", check=False).stdout.strip()
        version_exact = str(case["version"])
        return report, version_exact, digest or platform or "kind", empty_metadata(product), cnsa2_report, fips_report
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
    fips_report: dict[str, Any] | None = None
    version_exact = str(case["version"])
    digest = "unrecorded"
    meta = empty_metadata(product)
    try:
        harness = case["harness"]
        if not binary.read_bytes()[:4] == b"\x7fELF" and harness not in ("os-runner",):
            log("warning: pq-doctor binary is not a Linux ELF for container harnesses")
        if harness == "host":
            report, version_exact, digest, meta, cnsa2_report, fips_report = harness_host(product, case, binary, out_dir)
        elif harness == "server-tls":
            report, version_exact, digest, meta, cnsa2_report, fips_report = harness_server_tls(product, case, binary, out_dir)
        elif harness == "server-ssh":
            report, version_exact, digest, meta, cnsa2_report, fips_report = harness_server_ssh(product, case, binary, out_dir)
        elif harness == "client-tls":
            report, version_exact, digest, meta, cnsa2_report, fips_report = harness_client_tls(
                product, case, binary, out_dir, pq_version
            )
        elif harness == "os-runner":
            report, version_exact, digest, meta, cnsa2_report, fips_report = harness_os_runner(product, case, binary)
        elif harness == "cluster":
            report, version_exact, digest, meta, cnsa2_report, fips_report = harness_cluster(product, case, binary, out_dir)
        elif harness == "signing":
            report, version_exact, digest, meta, cnsa2_report, fips_report = harness_signing(
                product, case, binary, str(case["platform"])
            )
        elif harness in lib.MOBILE_HARNESSES:
            report, version_exact, digest, meta, cnsa2_report, fips_report = harness_mobile(
                product, case, binary, out_dir, pq_version
            )
        else:
            raise RuntimeError(f"unknown harness: {harness}")
        assert report is not None
        if cnsa2_report is not None:
            (out_dir / "raw-cnsa2.json").write_text(
                json.dumps(cnsa2_report, indent=2, sort_keys=False) + "\n", encoding="utf-8"
            )
        if fips_report is not None:
            (out_dir / "raw-fips.json").write_text(
                json.dumps(fips_report, indent=2, sort_keys=False) + "\n", encoding="utf-8"
            )
        base_image_digest = base_image_digest_for_case(product, case, digest)
        signature_override = None
        signature_path = out_dir / "signature.json"
        if signature_path.exists():
            try:
                loaded_signature = json.loads(signature_path.read_text(encoding="utf-8"))
                if isinstance(loaded_signature, dict):
                    signature_override = loaded_signature
            except json.JSONDecodeError:
                signature_override = None
        if signature_override is not None:
            report["signature_test"] = signature_override
        else:
            finding_records = [f for f in (report.get("findings") or []) if isinstance(f, dict)]
            for finding_record in finding_records:
                if finding_record.get("signature_verdict") or finding_record.get("signature_detail"):
                    signature_evidence = finding_record.get("signature_evidence") or {}
                    report["signature_test"] = {
                        "signature_verdict": finding_record.get("signature_verdict", ""),
                        "signature_detail": finding_record.get("signature_detail", ""),
                        "signature_mldsa_chain": finding_record.get("signature_mldsa_chain"),
                        "signature_mixed_chain": finding_record.get("signature_mixed_chain"),
                        "stop_point": finding_record.get("stop_point", ""),
                        "signature_algorithms": list(finding_record.get("signature_algorithms") or []),
                        "mldsa_signature_algorithms": list(finding_record.get("mldsa_signature_algorithms") or []),
                        "signature_algorithms_cert": finding_record.get("signature_algorithms_cert"),
                        "mldsa_signature_algorithms_cert": finding_record.get("mldsa_signature_algorithms_cert"),
                        "certificate_key": finding_record.get("certificate_key", ""),
                        "certificate_signature": finding_record.get("certificate_signature", ""),
                    }
                    if finding_record.get("signature_evidence"):
                        report["signature_evidence"] = finding_record["signature_evidence"]
                    break
        (out_dir / "raw.json").write_text(
            json.dumps(report, indent=2, sort_keys=False) + "\n", encoding="utf-8"
        )
        write_result(
            out_dir,
            product,
            case,
            report,
            version_exact=version_exact,
            platform_digest=digest,
            base_image_digest=base_image_digest,
            tested_at=tested_at,
            run_url=args.run_url or None,
            raw_report=raw_rel,
            pq_doctor_version=pq_version,
            metadata=meta,
            cnsa2_report=cnsa2_report,
            fips_report=fips_report,
            signature_override=signature_override,
        )
    except Exception as exc:  # noqa: BLE001 - failed cases must become unknown records
        log(f"case failed: {exc}")
        (out_dir / "error.log").write_text(str(exc) + "\n", encoding="utf-8")
        if lib.is_mobile_case(case):
            meta = dict(meta or {})
            meta.setdefault("evidence_level", case.get("evidence_level") or ("simulator" if case.get("harness") == "mobile-ios" else "emulator"))
            boot = out_dir / "boot.log"
            meta["boot_log"] = boot.read_text(encoding="utf-8", errors="replace")[:8000] if boot.exists() else str(exc)
            meta.setdefault("platform_image_id", lib.mobile_platform_image_id({**case, "version": case.get("version")}))
        write_result(
            out_dir,
            product,
            case,
            None,
            version_exact=version_exact,
            platform_digest=digest,
            base_image_digest=base_image_digest_for_case(product, case, digest),
            tested_at=tested_at,
            run_url=args.run_url or None,
            raw_report=None,
            pq_doctor_version=pq_version,
            error=str(exc),
            metadata=meta,
            cnsa2_report=None,
            fips_report=None,
        )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
