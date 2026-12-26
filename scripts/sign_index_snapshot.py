#!/usr/bin/env python3
"""Sign the deterministic index snapshot with Ed25519 and ML-DSA-65.

Requires OpenSSL 3.5+ for ML-DSA-65 (pass --openssl if it is not first on PATH).
The private keys stay outside the repository; only public keys and signatures
are published.
"""

from __future__ import annotations

import argparse
import base64
import hashlib
import json
import subprocess
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT / "scripts") not in sys.path:
    sys.path.insert(0, str(ROOT / "scripts"))

import index_snapshot as snap  # noqa: E402


def run(cmd: list[str]) -> bytes:
    proc = subprocess.run(cmd, capture_output=True)
    if proc.returncode != 0:
        raise SystemExit(
            f"command failed ({proc.returncode}): {' '.join(cmd)}\n"
            f"{(proc.stderr + proc.stdout).decode('utf-8', 'replace')}"
        )
    return proc.stdout


def fingerprint(openssl: str, public_key: Path) -> str:
    der = run([openssl, "pkey", "-pubin", "-in", str(public_key), "-outform", "DER"])
    return hashlib.sha256(der).hexdigest()


def sign_one(openssl: str, algorithm: str, key: Path, public_path: Path, data_path: Path, sig_path: Path) -> dict:
    run([openssl, "pkey", "-in", str(key), "-pubout", "-out", str(public_path)])
    run([openssl, "pkeyutl", "-sign", "-rawin", "-inkey", str(key), "-in", str(data_path), "-out", str(sig_path)])
    sig = sig_path.read_bytes()
    return {
        "algorithm": algorithm,
        "public_key": public_path.name,
        "public_key_sha256": fingerprint(openssl, public_path),
        "signature": base64.b64encode(sig).decode("ascii"),
    }


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--ed25519-key", required=True, type=Path)
    parser.add_argument("--mldsa65-key", required=True, type=Path)
    parser.add_argument("--out-dir", type=Path, default=snap.SIGNED_DIR)
    parser.add_argument("--openssl", default="openssl")
    args = parser.parse_args()
    version = run([args.openssl, "version"]).decode()
    if "OpenSSL 3." not in version and "OpenSSL 4." not in version:
        raise SystemExit(f"--openssl must be OpenSSL 3.5+ for ML-DSA-65, got: {version.strip()}")
    manifest_path, manifest = snap.write_manifest(args.out_dir)
    data = manifest_path.read_bytes()
    with tempfile.TemporaryDirectory() as tmp:
        tmp_dir = Path(tmp)
        ed25519 = sign_one(
            args.openssl, "Ed25519", args.ed25519_key,
            args.out_dir / snap.DEFAULT_ED25519_PUBLIC,
            manifest_path, tmp_dir / "ed25519.sig",
        )
        mldsa65 = sign_one(
            args.openssl, "ML-DSA-65", args.mldsa65_key,
            args.out_dir / snap.DEFAULT_MLDSA65_PUBLIC,
            manifest_path, tmp_dir / "mldsa65.sig",
        )
    payload = {
        "format": "postquantumindex-snapshot-signature/1",
        "signed_file": snap.MANIFEST_NAME,
        "signed_sha256": hashlib.sha256(data).hexdigest(),
        "signatures": [ed25519, mldsa65],
    }
    (args.out_dir / snap.SIGNATURE_NAME).write_text(
        json.dumps(payload, indent=2, sort_keys=False) + "\n", encoding="utf-8"
    )
    print(f"signed {manifest_path} ({manifest['file_count']} files)")
    for item in payload["signatures"]:
        print(f"  {item['algorithm']}: {item['public_key_sha256']}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
