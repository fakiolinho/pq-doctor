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
import index_lib as lib  # noqa: E402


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


def sign_bytes(openssl: str, key: Path, data: bytes) -> bytes:
    with tempfile.TemporaryDirectory() as tmp:
        tmp_dir = Path(tmp)
        payload = tmp_dir / "payload.bin"
        sig = tmp_dir / "sig.bin"
        payload.write_bytes(data)
        run([openssl, "pkeyutl", "-sign", "-rawin", "-inkey", str(key), "-in", str(payload), "-out", str(sig)])
        return sig.read_bytes()


def canonical_payload(payload: dict) -> bytes:
    return json.dumps(payload, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")


def generate_receipts(openssl: str, ed_key: Path, mldsa_key: Path, out_dir: Path) -> int:
    results = lib.load_results().get("results", [])
    signed_dir = out_dir / "results"
    signed_dir.mkdir(parents=True, exist_ok=True)
    public_paths = [
        ("Ed25519", ed_key, out_dir / "public-ed25519.pem"),
        ("ML-DSA-65", mldsa_key, out_dir / "public-mldsa65.pem"),
    ]
    keys = []
    for algorithm, key, public_path in public_paths:
        run([openssl, "pkey", "-in", str(key), "-pubout", "-out", str(public_path)])
        keys.append((algorithm, key, public_path.name, fingerprint(openssl, public_path)))
    written = set()
    for result in sorted(results, key=lambda r: str(r.get("key", ""))):
        key_value = str(result.get("key", ""))
        if not key_value:
            continue
        slug = key_value.replace("/", "-")
        written.add(f"{slug}.json")
        raw_report = result.get("raw_report")
        published_raw = None
        raw_sha256 = None
        if raw_report:
            raw_path = ROOT / str(raw_report)
            if raw_path.exists():
                raw_bytes = raw_path.read_bytes()
                raw_sha256 = hashlib.sha256(raw_bytes).hexdigest()
                published_raw = str(raw_report).replace("index/results/", "", 1)
        payload = {
            "format": "postquantumindex-result-receipt/1",
            "key": key_value,
            "slug": slug,
            "result": result,
            "raw_report": published_raw,
            "raw_sha256": raw_sha256,
        }
        signature_bytes = canonical_payload(payload)
        signatures = []
        for algorithm, key_path, public_name, public_sha in keys:
            signatures.append({
                "algorithm": algorithm,
                "public_key": public_name,
                "public_key_sha256": public_sha,
                "signature": base64.b64encode(sign_bytes(openssl, key_path, signature_bytes)).decode("ascii"),
            })
        receipt = dict(payload)
        receipt["signatures"] = signatures
        (signed_dir / f"{slug}.json").write_text(
            json.dumps(receipt, indent=2, sort_keys=False) + "\n", encoding="utf-8"
        )
    for stale in signed_dir.glob("*.json"):
        if stale.name not in written:
            stale.unlink()
    return len(written)


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--ed25519-key", required=True, type=Path)
    parser.add_argument("--mldsa65-key", required=True, type=Path)
    parser.add_argument("--out-dir", type=Path, default=snap.SIGNED_DIR)
    parser.add_argument("--openssl", default="openssl")
    parser.add_argument("--skip-receipts", action="store_true")
    args = parser.parse_args()
    version = run([args.openssl, "version"]).decode()
    if "OpenSSL 3." not in version and "OpenSSL 4." not in version:
        raise SystemExit(f"--openssl must be OpenSSL 3.5+ for ML-DSA-65, got: {version.strip()}")
    receipt_count = 0
    if not args.skip_receipts:
        receipt_count = generate_receipts(args.openssl, args.ed25519_key, args.mldsa65_key, args.out_dir)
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
    if not args.skip_receipts:
        print(f"  result receipts: {receipt_count}")
    for item in payload["signatures"]:
        print(f"  {item['algorithm']}: {item['public_key_sha256']}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
