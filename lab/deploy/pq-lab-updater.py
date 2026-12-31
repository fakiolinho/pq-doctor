#!/usr/bin/env python3
"""Pull-deploy updater for pq-lab.

Runs as the unprivileged pq-lab-updater user from a systemd timer. It checks
the configured lab-releases URL for a newer lab-v<semver> tag, downloads the
binary, SHA256SUMS and Ed25519 signature, verifies the signature against the
public key on the server and the checksum, then asks the root-owned helper
/usr/local/sbin/pq-lab-install to install and verify that same staged file.
The helper restarts pq-lab and rolls back if /readyz is not green within 60 s.

Required environment variables (no defaults; fail if unset):
  PQ_LAB_RELEASES_URL  base URL of the lab-releases index (index.json and releases/)
  PQ_LAB_PUBLIC_KEY    PEM Ed25519 public key on the server
  PQ_LAB_STATE_DIR     writable directory for staging downloads
"""
from __future__ import annotations

import hashlib
import json
import os
import re
import shutil
import subprocess
import sys
import urllib.request
from pathlib import Path

HELPER = "/usr/local/sbin/pq-lab-install"
OPENSSL = "/usr/bin/openssl"
INSTALLED_TAG = Path("/usr/local/bin/pq-lab.tag")


def env_required(name: str) -> str:
    value = os.environ.get(name, "").strip()
    if not value:
        raise SystemExit(f"error: {name} is not set (no default)")
    return value


def semver(tag: str) -> tuple[int, int, int] | None:
    m = re.fullmatch(r"lab-v(\d+)\.(\d+)\.(\d+)", tag)
    if not m:
        return None
    return tuple(int(x) for x in m.groups())


def fetch(url: str, dest: Path) -> None:
    req = urllib.request.Request(url, headers={"User-Agent": "pq-lab-updater"})
    with urllib.request.urlopen(req, timeout=30) as resp, dest.open("wb") as out:
        shutil.copyfileobj(resp, out)


def verify_signature(public_key: Path, sums: Path, signature: Path) -> None:
    proc = subprocess.run(
        [
            OPENSSL,
            "pkeyutl",
            "-verify",
            "-rawin",
            "-pubin",
            "-inkey",
            str(public_key),
            "-sigfile",
            str(signature),
            "-in",
            str(sums),
        ],
        capture_output=True,
        text=True,
    )
    if proc.returncode != 0:
        raise SystemExit(
            f"error: signature verification failed: {(proc.stderr or proc.stdout).strip()}"
        )


def verify_checksum(sums: Path, binary: Path) -> None:
    expected = None
    for line in sums.read_text(encoding="utf-8").splitlines():
        parts = line.split()
        if len(parts) == 2 and parts[1].lstrip("*") == binary.name:
            expected = parts[0].lower()
            break
    if expected is None:
        raise SystemExit(f"error: {binary.name} is not listed in SHA256SUMS")
    digest = hashlib.sha256(binary.read_bytes()).hexdigest()
    if digest != expected:
        raise SystemExit("error: binary SHA-256 does not match SHA256SUMS")


def main() -> int:
    base = env_required("PQ_LAB_RELEASES_URL").rstrip("/")
    public_key = Path(env_required("PQ_LAB_PUBLIC_KEY"))
    state_dir = Path(env_required("PQ_LAB_STATE_DIR"))
    if not public_key.is_file():
        raise SystemExit(f"error: public key not found: {public_key}")
    state_dir.mkdir(parents=True, exist_ok=True)
    staging_root = state_dir / "staging"
    staging_root.mkdir(parents=True, exist_ok=True)

    current = ""
    if INSTALLED_TAG.is_file():
        current = INSTALLED_TAG.read_text(encoding="utf-8").strip()
    current_version = semver(current) if current else None

    index_path = staging_root / "index.json"
    fetch(f"{base}/index.json", index_path)
    index = json.loads(index_path.read_text(encoding="utf-8"))
    candidates = []
    for rel in index.get("releases", []):
        tag = str(rel.get("tag", ""))
        ver = semver(tag)
        if ver is None or (current_version is not None and ver <= current_version):
            continue
        candidates.append((ver, rel))
    if not candidates:
        print(f"no update available (installed tag: {current or 'none'})")
        return 0
    candidates.sort(key=lambda x: x[0])
    version, rel = candidates[-1]
    tag = rel["tag"]
    commit = str(rel["commit"])

    stage = staging_root / tag
    if stage.exists():
        shutil.rmtree(stage)
    stage.mkdir(parents=True)
    files = {
        "pq-lab-linux-x86_64": rel["binary"],
        "SHA256SUMS": rel["sha256sums"],
        "SHA256SUMS.sig": rel["signature"],
        "TAG": rel["tag_file"],
        "COMMIT": rel["commit_file"],
    }
    for filename, url in files.items():
        fetch(f"{base}/{url.lstrip('/')}", stage / filename)
    if (stage / "TAG").read_text(encoding="utf-8").strip() != tag:
        raise SystemExit("error: downloaded TAG does not match release tag")
    if (stage / "COMMIT").read_text(encoding="utf-8").strip() != commit:
        raise SystemExit("error: downloaded COMMIT does not match release commit")
    verify_signature(public_key, stage / "SHA256SUMS", stage / "SHA256SUMS.sig")
    verify_checksum(stage / "SHA256SUMS", stage / "pq-lab-linux-x86_64")
    print(f"verified {tag} ({commit}); asking {HELPER} to install")
    proc = subprocess.run(
        ["sudo", "-n", HELPER, str(stage), tag, commit],
    )
    if proc.returncode != 0:
        print(f"error: install helper failed for {tag}", file=sys.stderr)
        return proc.returncode
    print(f"installed {tag}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
