#!/usr/bin/env python3
"""Cell provenance, reuse keys and fixture hashes for the fast profile pass."""

from __future__ import annotations

import hashlib
import json
import os
import subprocess
import sys
import threading
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

import yaml

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT / "scripts") not in sys.path:
    sys.path.insert(0, str(ROOT / "scripts"))

import index_profile  # noqa: E402
import measure_profile_checks as mpc  # noqa: E402
import measure_profile_1_1 as mp11  # noqa: E402

CHECKS = ("K1", "K2", "K3", "A5", "A6", "A1", "A2", "A3", "C4", "C6", "C1", "C5")
V2_FIELDS = {
    "K1": "default_handshake",
    "K2": "pq_only_handshake",
    "K3": "retry_handshake",
    "A5": "mtls_handshake",
    "A1": "client_signature_algorithms",
    "A2": "mldsa_chain_handshake",
    "C1": "classical_tier",
    "C5": "mitigate_now",
}
_CHECKS_CACHE: list[dict[str, Any]] | None = None
_FIXTURE_CACHE: dict[str, str] = {}
_CACHE_LOCK = threading.Lock()


def _sha(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


HARNESS_PATHS = [
    "scripts/measure_profile_checks.py",
    "scripts/measure_profile_1_1.py",
    "scripts/profile_cells.py",
    "scripts/profile_fast.py",
    "scripts/profile_1_1_overlay.py",
    "scripts/profile_controls.py",
    "scripts/index_profile.py",
    "index/harness",
    "index/profile/checks.yaml",
]

_DIRTY_CACHE: list[str] | None = None


def dirty_harness_files(*, refresh: bool = False) -> list[str]:
    global _DIRTY_CACHE
    if _DIRTY_CACHE is not None and not refresh:
        return list(_DIRTY_CACHE)
    proc = subprocess.run(
        ["git", "status", "--porcelain", "--", *HARNESS_PATHS],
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
    _DIRTY_CACHE = files
    return list(files)


def require_clean_harness() -> None:
    dirty = dirty_harness_files()
    if dirty:
        raise RuntimeError(
            "refusing cell reuse/provenance: uncommitted harness paths: " + ", ".join(dirty)
        )


def harness_commit() -> str:
    override = os.environ.get("PQ_HARNESS_COMMIT", "").strip()
    if override:
        return override
    proc = subprocess.run(
        ["git", "log", "-1", "--format=%h", "--", *HARNESS_PATHS],
        cwd=str(ROOT), text=True, capture_output=True, timeout=30,
    )
    value = proc.stdout.strip()
    if value:
        return value
    proc = subprocess.run(["git", "rev-parse", "--short", "HEAD"], cwd=str(ROOT), text=True, capture_output=True, timeout=30)
    return proc.stdout.strip() or "unknown"


def check_definition_hash(check_id: str) -> str:
    global _CHECKS_CACHE
    with _CACHE_LOCK:
        if _CHECKS_CACHE is None:
            _CHECKS_CACHE = index_profile.load_checks()
        checks = _CHECKS_CACHE
    definition = next((item for item in checks if str(item.get("id")) == check_id), None)
    if definition is None:
        return _sha(f"missing:{check_id}")
    return _sha(json.dumps(definition, sort_keys=True, separators=(",", ":")))


def measurement_hash(check_id: str) -> str:
    global _CHECKS_CACHE
    with _CACHE_LOCK:
        if _CHECKS_CACHE is None:
            _CHECKS_CACHE = index_profile.load_checks()
        checks = _CHECKS_CACHE
    return index_profile.measurement_hash(check_id, checks_def=checks)


def catalog_version() -> str:
    data = yaml.safe_load((ROOT / "data" / "nist" / "mapping.yaml").read_text(encoding="utf-8")) or {}
    return str(data.get("catalog_version") or "0.1.0")


def judging_date() -> str:
    return os.environ.get("PQ_PROFILE_AS_OF") or datetime.now(timezone.utc).strftime("%Y-%m-%d")


def image_digest(image_ref: str) -> str:
    resolved = mpc.ensure_image(image_ref)
    proc = subprocess.run(
        ["docker", "image", "inspect", resolved, "--format", "{{.Id}}"],
        text=True, capture_output=True, timeout=60,
    )
    value = proc.stdout.strip()
    return value or resolved


def reference_peer_versions(peer_digests: dict[str, str] | None = None) -> dict[str, str]:
    peer_digests = peer_digests or {}
    return {
        "openssl": f"{mpc.OPENSSL_STACK} [{mpc.OPENSSL_IMAGE} {peer_digests.get('openssl', 'unresolved')}]",
        "go": f"{mpc.GO_STACK} [{mpc.GO_RUNTIME} {peer_digests.get('go', 'unresolved')}]",
    }


def client_command_script_hash(product: dict[str, Any], case: dict[str, Any]) -> str:
    files: dict[str, str] = {}
    candidates: list[Path] = []
    client_file = str(case.get("client_file") or "")
    if client_file:
        for base in (ROOT / "index", ROOT):
            p = base / client_file
            if p.exists():
                candidates.append(p)
                break
    product_dir = ROOT / "index" / "harness" / "clients" / str(product.get("id") or "")
    if product_dir.is_dir():
        candidates.extend(sorted(p for p in product_dir.rglob("*") if p.is_file()))
    seen: set[Path] = set()
    for path in candidates:
        resolved = path.resolve()
        if resolved in seen:
            continue
        seen.add(resolved)
        try:
            rel = str(resolved.relative_to(ROOT))
        except ValueError:
            rel = str(resolved)
        files[rel] = mpc.sha256_file(resolved)
    payload = {
        "product": str(product.get("id") or ""),
        "client_command": str(case.get("client_command") or ""),
        "client_file": client_file,
        "client_env": case.get("client_env") or {},
        "files": files,
    }
    return _sha(json.dumps(payload, sort_keys=True, separators=(",", ":")))


def _tree_hash(directories: list[Path]) -> str:
    entries: list[tuple[str, str]] = []
    for directory in directories:
        if not directory.exists():
            continue
        for path in sorted(p for p in directory.rglob("*") if p.is_file()):
            try:
                rel = str(path.resolve().relative_to(ROOT))
            except ValueError:
                rel = str(path)
            entries.append((rel, mpc.sha256_file(path)))
    return _sha(json.dumps(entries, sort_keys=True, separators=(",", ":")))


def certificate_fixture_hash(check_id: str) -> str:
    with _CACHE_LOCK:
        cached = _FIXTURE_CACHE.get(check_id)
    if cached:
        return cached
    tls = ROOT / "index" / "harness" / "tls"
    if check_id in ("K1", "K2", "K3", "C4", "C6", "A1", "C1", "C5"):
        dirs = [tls / "reference-classical-p384"]
    elif check_id == "A5":
        dirs = [tls / "mtls"]
    elif check_id == "A3":
        dirs = [tls / "mldsa-mixed-p384"]
    elif check_id == "A2":
        dirs = [tls / "mldsa"]
    elif check_id == "A6":
        dirs = [tls / "mldsa44", tls / "mldsa", tls / "mldsa87"]
    else:
        dirs = []
    value = _tree_hash(dirs)
    with _CACHE_LOCK:
        _FIXTURE_CACHE[check_id] = value
    return value


def reference_server_config_hash(check_id: str) -> str:
    if check_id == "K1":
        config = {
            "peers": ["openssl", "go"],
            "openssl": {"mode": "plain", "groups": "default (unrestricted)", "server_groups": list(mpc.OPENSSL_DEFAULT_GROUPS)},
            "go": {"mode": "plain", "groups": "default (unrestricted)", "server_groups": list(mpc.GO_DEFAULT_GROUPS)},
            "cert": "reference-classical-p384",
        }
    elif check_id == "A1":
        config = {
            "peers": ["openssl", "go"],
            "mode": "plain",
            "cert": "reference-classical-p384",
            "capture": "proxy_clienthello_signature_algorithms",
            "derived_from": "K1",
        }
    elif check_id == "A2":
        config = {
            "peers": ["openssl", "go"],
            "mode": "plain",
            "cert": "mldsa",
            "chain": "all-ML-DSA ML-DSA-65",
        }
    elif check_id == "C1":
        config = {
            "derived_from": "K1",
            "server_groups": {"openssl": list(mpc.OPENSSL_DEFAULT_GROUPS), "go": list(mpc.GO_DEFAULT_GROUPS)},
            "catalog": "NIST classical tier at judging date",
        }
    elif check_id == "C5":
        config = {
            "derived_from": "K1",
            "measured": "ClientHello signature_algorithms/supported_groups",
            "unmeasured": "TLS 1.2 handshake and IKE evidence",
        }
    elif check_id == "K2":
        config = {
            "peers": ["openssl", "go"],
            "openssl": {"mode": "pqonly", "groups": "X25519MLKEM768"},
            "go": {"mode": "pqonly"},
            "cert": "reference-classical-p384",
        }
    elif check_id == "K3":
        config = {
            "preflight": {"peer": "openssl", "mode": "plain", "groups": ""},
            "candidate_openssl": {"mode": "plain", "groups": list(mpc.HYBRID_GROUPS)},
            "candidate_go": {"modes": dict(mpc.GO_HYBRID_MODES)},
            "cert": "reference-classical-p384",
        }
    elif check_id == "A5":
        config = {
            "peers": ["openssl", "go"],
            "mode": "mtls",
            "cert": "mtls",
            "server_cert": "server.crt",
            "server_key": "server.key",
            "ca": "ca.crt",
            "verify": 2,
        }
    elif check_id == "A6":
        config = {
            "peers": ["openssl", "go"],
            "mode": "plain",
            "cases": {
                "all_mldsa_44": "mldsa44",
                "all_mldsa_65": "mldsa",
                "all_mldsa_87": "mldsa87",
            },
        }
    elif check_id == "A3":
        config = {
            "peers": ["openssl", "go"],
            "mode": "plain",
            "cert": "mldsa-mixed-p384",
        }
    elif check_id == "C4":
        config = {
            "peers": ["openssl", "go"],
            "openssl": {"mode": "plain", "groups": mp11.C4_GROUPS},
            "go": {"mode": "classical-only"},
            "cert": "reference-classical-p384",
        }
    elif check_id == "C6":
        config = {
            "peers": ["openssl", "go"],
            "openssl": {"mode": "plain", "groups": mp11.C6_GROUPS, "sigalgs": mp11.C6_SIGALGS},
            "go": {"mode": "interim"},
            "cert": "reference-classical-p384",
        }
    else:
        config = {"check": check_id}
    config = {"server": config, "tls_tickets": "disabled", "tls_session_cache": "disabled"}
    return _sha(json.dumps(config, sort_keys=True, separators=(",", ":")))


def cell_provenance(
    *,
    product: dict[str, Any],
    case: dict[str, Any],
    check_id: str,
    subject_image_digest: str,
    peer_versions: dict[str, str] | None = None,
) -> dict[str, Any]:
    fields = {
        "harness_commit": harness_commit(),
        "measurement_hash": measurement_hash(check_id),
        "subject_image_digest": subject_image_digest,
        "client_command_script_hash": client_command_script_hash(product, case),
        "reference_peer_versions": reference_peer_versions(peer_versions),
        "reference_peer_build_info": mpc.go_peer_build_summary(),
        "reference_server_config_hash": reference_server_config_hash(check_id),
        "certificate_fixture_hash": certificate_fixture_hash(check_id),
        "nist_catalog_version": catalog_version(),
        "judging_date": judging_date(),
    }
    fields["cell_cache_key"] = _sha(json.dumps(fields, sort_keys=True, separators=(",", ":")))
    return fields


def attempt_attribution(payload: dict[str, Any]) -> list[dict[str, Any]]:
    runs = dict(payload.get("runs") or {}) if isinstance(payload.get("runs"), dict) else {}
    preflight_runs = payload.get("preflight_runs") if isinstance(payload.get("preflight_runs"), dict) else {}
    for peer, items in preflight_runs.items():
        existing = runs.setdefault(peer, [])
        if isinstance(existing, list) and isinstance(items, list):
            runs[peer] = list(existing) + [item for item in items if isinstance(item, dict)]
    out: list[dict[str, Any]] = []
    for peer, items in runs.items():
        if not isinstance(items, list):
            continue
        for run_item in items:
            if not isinstance(run_item, dict):
                continue
            probe = run_item.get("probe_output") if isinstance(run_item.get("probe_output"), dict) else {}
            phase = run_item.get("phase_timing") if isinstance(run_item.get("phase_timing"), dict) else {}
            out.append({
                "peer": str(peer),
                "attempt": run_item.get("attempt"),
                "attempt_id": str(run_item.get("attempt_id") or ""),
                "client_stdout": str(probe.get("stdout") or ""),
                "client_stderr": str(probe.get("stderr") or ""),
                "server_log": str(probe.get("server_log") or ""),
                "resumption_disabled": run_item.get("resumption_disabled") is True,
                "failure_phase": phase.get("failure_phase"),
            })
    return out


def is_reusable(payload: Any, expected: dict[str, Any]) -> bool:
    if dirty_harness_files():
        return False
    if not isinstance(payload, dict):
        return False
    provenance = payload.get("cell_provenance")
    if not isinstance(provenance, dict):
        return False
    if provenance.get("cell_cache_key") != expected.get("cell_cache_key"):
        return False
    for key, value in expected.items():
        if provenance.get(key) != value:
            return False
    for path in payload.get("evidence") or []:
        if str(path) and not (ROOT / str(path)).exists():
            return False
    return True


def attach_v2_provenance(
    stored: dict[str, Any],
    *,
    product: dict[str, Any],
    case: dict[str, Any],
    subject_image_digest: str,
    peer_versions: dict[str, str] | None = None,
    controls_ref: dict[str, Any] | None = None,
    only_checks: set[str] | None = None,
) -> dict[str, dict[str, Any]]:
    require_clean_harness()
    provs = {
        check_id: cell_provenance(
            product=product, case=case, check_id=check_id,
            subject_image_digest=subject_image_digest, peer_versions=peer_versions,
        )
        for check_id in list(V2_FIELDS) + ["A6"]
    }
    commit = provs["K2"]["harness_commit"]
    go_build = mpc.go_peer_build_summary()
    for check_id, field in V2_FIELDS.items():
        if only_checks is not None and check_id not in only_checks:
            continue
        payload = stored.get(field)
        if isinstance(payload, dict):
            payload["cell_provenance"] = provs[check_id]
            payload["evidence_commit"] = commit
            payload["attempt_attribution"] = attempt_attribution(payload)
            payload["go_peer_build"] = dict(go_build)
            if controls_ref:
                payload["controls_provenance"] = controls_ref
    cases = stored.get("signature_cases")
    if isinstance(cases, dict) and (only_checks is None or "A6" in only_checks):
        for name in ("all_mldsa_44", "all_mldsa_65", "all_mldsa_87"):
            payload = cases.get(name)
            if isinstance(payload, dict):
                payload["cell_provenance"] = provs["A6"]
                payload["evidence_commit"] = commit
                payload["attempt_attribution"] = attempt_attribution(payload)
                payload["go_peer_build"] = dict(go_build)
                if controls_ref:
                    payload["controls_provenance"] = controls_ref
    return provs


def attach_p11_provenance(
    case_key: str,
    *,
    product: dict[str, Any],
    case: dict[str, Any],
    subject_image_digest: str,
    peer_versions: dict[str, str] | None = None,
    controls_ref: dict[str, Any] | None = None,
    evidence_root: Path | None = None,
    only_checks: set[str] | None = None,
) -> dict[str, dict[str, Any]]:
    require_clean_harness()
    base_root = Path(evidence_root) if evidence_root is not None else mp11.EVIDENCE_ROOT
    path = base_root / case_key.replace("/", "-") / "measurements.json"
    data = json.loads(path.read_text(encoding="utf-8")) if path.is_file() else {}
    provs = {
        check_id: cell_provenance(
            product=product, case=case, check_id=check_id,
            subject_image_digest=subject_image_digest, peer_versions=peer_versions,
        )
        for check_id in ("A3", "C4", "C6")
    }
    commit = provs["A3"]["harness_commit"]
    go_build = mpc.go_peer_build_summary()
    for check_id, field in (("A3", "a3_p384_chain"), ("C4", "c4_classical_fallback"), ("C6", "c6_interim_path")):
        if only_checks is not None and check_id not in only_checks:
            continue
        payload = data.get(field)
        if isinstance(payload, dict):
            payload["cell_provenance"] = provs[check_id]
            payload["evidence_commit"] = commit
            payload["attempt_attribution"] = attempt_attribution(payload)
            payload["go_peer_build"] = dict(go_build)
            if controls_ref:
                payload["controls_provenance"] = controls_ref
    if data:
        path.write_text(json.dumps(data, indent=2, sort_keys=False) + "\n", encoding="utf-8")
    return provs
