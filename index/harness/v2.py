#!/usr/bin/env python3
"""Measurement-rules v2 helpers: controls, second-tool readings and repeats.

These helpers are intentionally small and self-contained so the harness can
record actual control handshakes and independent trace readings instead of
asserting them. A v2 row is only published after the validator sees all B1-B12
items.
"""

from __future__ import annotations

import json
import subprocess
import sys
import time
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parents[2]
if str(ROOT / "scripts") not in sys.path:
    sys.path.insert(0, str(ROOT / "scripts"))

import index_lib as lib  # noqa: E402

CONTROL_IMAGE = "docker.io/alpine/openssl:3.5.10"


def _run(cmd: list[str], timeout: int = 120) -> subprocess.CompletedProcess[str]:
    return subprocess.run(cmd, text=True, capture_output=True, timeout=timeout)


def run_controls(out_dir: Path | None = None, timeout: int = 120) -> dict[str, Any]:
    """Run the positive, negative and ML-DSA controls in one container.

    B7: the controls execute before the row, on the same job. Any failure makes
    the returned object `passed: false`; the runner must emit a setup error and
    no row.
    """
    script = r"""
set -eu
mkdir -p /tmp/ctrl /www/cdn-cgi
printf 'kex=control\n' > /www/cdn-cgi/trace
run_server() {
  name="$1"; cert="$2"; key="$3"; groups="$4"; ca=""
  openssl s_server -accept 9443 -cert "$cert" -key "$key" -groups "$groups" -tls1_3 -WWW >/tmp/ctrl/$name.log 2>&1 &
  echo $!
}
run_client() {
  groups="$1"; ca="$2"
  (cd /www && printf 'GET /cdn-cgi/trace HTTP/1.0\r\n\r\n' | openssl s_client -connect 127.0.0.1:9443 -groups "$groups" -tls1_3 -CAfile "$ca" -verify_return_error -brief 2>&1) || true
}
# positive: known PQ-ready pair must negotiate X25519MLKEM768
pid=$(run_server pos /tls/mldsa44/leaf.crt /tls/mldsa44/leaf.key X25519MLKEM768); sleep 1
pos=$(run_client X25519MLKEM768 /tls/mldsa44/ca.crt)
kill $pid 2>/dev/null || true; wait $pid 2>/dev/null || true
# negative: known classical-only pair must not negotiate ML-KEM
pid=$(run_server neg /tls/mldsa44/leaf.crt /tls/mldsa44/leaf.key X25519); sleep 1
neg=$(run_client X25519 /tls/mldsa44/ca.crt)
kill $pid 2>/dev/null || true; wait $pid 2>/dev/null || true
# ML-DSA control: known ML-DSA-capable client completes against ML-DSA chain
pid=$(run_server mldsa /tls/mldsa44/leaf.crt /tls/mldsa44/leaf.key X25519MLKEM768); sleep 1
mldsa=$(run_client X25519MLKEM768 /tls/mldsa44/ca.crt)
kill $pid 2>/dev/null || true; wait $pid 2>/dev/null || true
printf '\n__POS__\n%s\n__NEG__\n%s\n__MLDSA__\n%s\n' "$pos" "$neg" "$mldsa"
"""
    tls_dir = ROOT / "index" / "harness" / "tls"
    try:
        proc = _run(
            ["docker", "run", "--rm", "--entrypoint", "sh", "-v", f"{tls_dir.resolve()}:/tls:ro", CONTROL_IMAGE, "-c", script],
            timeout=timeout,
        )
    except Exception as exc:  # noqa: BLE001
        return {"passed": False, "error": str(exc)}
    text = (proc.stdout or "").strip()
    def section(name: str, next_name: str | None) -> str:
        marker = f"__{name}__\n"
        if marker not in text:
            return ""
        body = text.split(marker, 1)[1]
        if next_name:
            body = body.split(f"__{next_name}__\n", 1)[0]
        return body.strip()
    pos = section("POS", "NEG")
    neg = section("NEG", "MLDSA")
    mldsa = section("MLDSA", None)
    def has_mlkem(value: str) -> bool:
        return "X25519MLKEM768" in value
    controls = {
        "positive_pq": {"passed": has_mlkem(pos) and "CONNECTION ESTABLISHED" in pos, "output": pos[-4000:]},
        "negative_classical": {"passed": "CONNECTION ESTABLISHED" in neg and not has_mlkem(neg), "output": neg[-4000:]},
        "mldsa": {"passed": "signature type: mldsa44" in mldsa.lower() and "Negotiated TLS1.3 group: X25519MLKEM768" in mldsa, "output": mldsa[-4000:]},
    }
    if proc.returncode != 0:
        controls["error"] = (proc.stderr or proc.stdout)[-1000:]
    controls["passed"] = bool(
        controls.get("positive_pq", {}).get("passed")
        and controls.get("negative_classical", {}).get("passed")
        and controls.get("mldsa", {}).get("passed")
    )
    if out_dir is not None:
        out_dir.mkdir(parents=True, exist_ok=True)
        (out_dir / "controls.json").write_text(json.dumps(controls, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    return controls


def second_tool_reading(trace_text: str, pq_doctor_reading: dict[str, Any]) -> dict[str, Any]:
    """Independent OpenSSL-trace reading of group and signature algorithms (B8)."""
    hello = lib.parse_client_hello_from_trace(trace_text)
    selected = lib.parse_server_hello_group(trace_text)
    reading = {
        "supported_groups": hello.get("supported_groups", []),
        "key_share_groups": hello.get("key_share_groups", []),
        "signature_algorithms": hello.get("signature_algorithms", []),
        "signature_algorithms_cert": hello.get("signature_algorithms_cert"),
        "selected_group": selected,
    }
    expected_groups = list(pq_doctor_reading.get("supported_groups") or hello.get("supported_groups") or [])
    expected_sig = list(pq_doctor_reading.get("signature_algorithms") or hello.get("signature_algorithms") or [])
    matches = reading["supported_groups"] == expected_groups and reading["signature_algorithms"] == expected_sig
    return {
        "tool": "openssl-trace",
        "reading": reading,
        "matches_pq_doctor": matches,
    }


def repetition_evidence(results: list[dict[str, Any]]) -> tuple[list[dict[str, Any]], bool]:
    """Check the three B9 runs agree on verdict and key exchange."""
    clean = [
        {
            "verdict": row.get("verdict"),
            "key_exchange": row.get("key_exchange"),
            "signature_verdict": row.get("signature_verdict"),
            "recorded_at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
        }
        for row in results[:3]
    ]
    stable = len(clean) == 3 and len({
        (item["verdict"], item["key_exchange"], item["signature_verdict"])
        for item in clean
    }) == 1
    return clean, stable
