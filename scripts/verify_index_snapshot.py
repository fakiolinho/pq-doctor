#!/usr/bin/env python3
"""Verify the published Post-Quantum Index snapshot and its two signatures.

Checks every file hash, the aggregate tree hash, and both the Ed25519 and
ML-DSA-65 signatures over snapshot.json. Requires OpenSSL 3.5+ for ML-DSA-65
(--openssl /path/to/openssl or OPENSSL env).
"""

from __future__ import annotations

import argparse
import base64
import hashlib
import json
import os
import subprocess
import sys
import tempfile
import urllib.request
from pathlib import Path

MANIFEST_NAME = "snapshot.json"
SIGNATURE_NAME = "snapshot.sig.json"


class Source:
    def __init__(self, *, root: Path | None, url: str | None):
        self.root = root
        self.url = url.rstrip("/") + "/" if url else ""

    def read(self, relative: str) -> bytes:
        if ".." in Path(relative).parts or relative.startswith("/"):
            raise SystemExit(f"unsafe path in manifest: {relative}")
        if self.root is not None:
            return (self.root / relative).read_bytes()
        assert self.url
        request = urllib.request.Request(
            self.url + relative,
            headers={"User-Agent": "PQ-Index-Verifier/1.0", "Cache-Control": "no-cache"},
        )
        with urllib.request.urlopen(request, timeout=30) as response:
            return response.read()


def canonical_payload(payload: dict) -> bytes:
    return json.dumps(payload, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")


def verify_receipt(source: "Source", openssl: str, manifest: dict, algorithms: dict, result_arg: str) -> None:
    import hashlib as _hashlib

    slug = result_arg.replace("/", "-") if "/" in result_arg else result_arg
    if not slug.endswith(".json"):
        slug += ".json"
    receipt_path = f"signed/results/{slug}"
    manifest_paths = {str(entry.get("path")) for entry in manifest.get("files", [])}
    if receipt_path not in manifest_paths:
        raise SystemExit(f"result receipt is not listed in the signed snapshot: {receipt_path}")
    receipt = json.loads(source.read(receipt_path).decode("utf-8"))
    if receipt.get("format") != "postquantumindex-result-receipt/1":
        raise SystemExit(f"unexpected receipt format in {receipt_path}")
    payload = {k: v for k, v in receipt.items() if k != "signatures"}
    data = canonical_payload(payload)
    sigs = {item.get("algorithm"): item for item in receipt.get("signatures", [])}
    for required in ("Ed25519", "ML-DSA-65"):
        item = sigs.get(required)
        if not item:
            raise SystemExit(f"{receipt_path}: missing {required} signature")
        pub = source.read(f"signed/{item['public_key']}")
        der = subprocess.run(
            [openssl, "pkey", "-pubin", "-outform", "DER"],
            input=pub, capture_output=True,
        )
        if der.returncode != 0:
            raise SystemExit(f"{receipt_path}: could not read {required} public key")
        if _hashlib.sha256(der.stdout).hexdigest() != item.get("public_key_sha256"):
            raise SystemExit(f"{receipt_path}: {required} public key fingerprint mismatch")
        snapshot_sig = algorithms.get(required) or {}
        if snapshot_sig and snapshot_sig.get("public_key_sha256") != item.get("public_key_sha256"):
            raise SystemExit(f"{receipt_path}: {required} public key differs from snapshot signer")
        verify_signature(openssl, pub, data, base64.b64decode(item["signature"]))
    raw_report = receipt.get("raw_report")
    raw_sha = receipt.get("raw_sha256")
    if not raw_report or not raw_sha:
        raise SystemExit(f"{receipt_path}: receipt has no raw report hash")
    raw = source.read(str(raw_report))
    if _hashlib.sha256(raw).hexdigest() != raw_sha:
        raise SystemExit(f"{receipt_path}: raw report hash mismatch")
    result = receipt.get("result") or {}
    if str(result.get("key")) != str(receipt.get("key")):
        raise SystemExit(f"{receipt_path}: receipt key and result key differ")
    print(
        f"verified result: {receipt.get('key')} verdict={result.get('verdict')} "
        f"raw={raw_report} sha256={raw_sha}"
    )


def verify_signature(openssl: str, public_key: bytes, data: bytes, signature: bytes) -> None:
    with tempfile.TemporaryDirectory() as tmp:
        tmp_dir = Path(tmp)
        pub = tmp_dir / "public.pem"
        payload = tmp_dir / "snapshot.json"
        sig = tmp_dir / "signature.bin"
        pub.write_bytes(public_key)
        payload.write_bytes(data)
        sig.write_bytes(signature)
        proc = subprocess.run(
            [openssl, "pkeyutl", "-verify", "-rawin", "-pubin",
             "-inkey", str(pub), "-in", str(payload), "-sigfile", str(sig)],
            capture_output=True,
        )
        if proc.returncode != 0:
            raise SystemExit(
                "signature verification failed: "
                + (proc.stderr + proc.stdout).decode("utf-8", "replace").strip()
            )


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--root", type=Path, help="Local copy of the published /data directory")
    parser.add_argument("--url", default="https://postquantumindex.org/data/", help="Published /data base URL")
    parser.add_argument("--openssl", default=os.environ.get("OPENSSL", "openssl"))
    parser.add_argument("--result", help="Verify one result receipt by slug (e.g. nginx-1.31-server-default-debian)")
    args = parser.parse_args()
    if args.root is None and not args.url:
        parser.error("give --root or --url")
    source = Source(root=args.root, url=None if args.root else args.url)

    manifest_bytes = source.read(f"signed/{MANIFEST_NAME}")
    manifest = json.loads(manifest_bytes.decode("utf-8"))
    sig_meta = json.loads(source.read(f"signed/{SIGNATURE_NAME}").decode("utf-8"))

    if sig_meta.get("signed_sha256") != hashlib.sha256(manifest_bytes).hexdigest():
        raise SystemExit("signed_sha256 does not match snapshot.json")

    tree = hashlib.sha256()
    for entry in manifest.get("files", []):
        path = str(entry["path"])
        content = source.read(path)
        if len(content) != entry["bytes"]:
            raise SystemExit(f"{path}: size mismatch ({len(content)} != {entry['bytes']})")
        digest = hashlib.sha256(content).hexdigest()
        if digest != entry["sha256"]:
            raise SystemExit(f"{path}: sha256 mismatch")
        tree.update(f"{path}\0{digest}\0{len(content)}\n".encode("utf-8"))
    if tree.hexdigest() != manifest.get("tree_sha256"):
        raise SystemExit("file hashes do not match tree_sha256")
    if len(manifest.get("files", [])) != manifest.get("file_count"):
        raise SystemExit("file_count does not match files")

    algorithms = {item.get("algorithm"): item for item in sig_meta.get("signatures", [])}
    for required in ("Ed25519", "ML-DSA-65"):
        item = algorithms.get(required)
        if not item:
            raise SystemExit(f"missing {required} signature")
        pub = source.read(f"signed/{item['public_key']}")
        der = subprocess.run(
            [args.openssl, "pkey", "-pubin", "-outform", "DER"],
            input=pub, capture_output=True,
        )
        if der.returncode != 0:
            raise SystemExit(f"could not read {required} public key")
        if hashlib.sha256(der.stdout).hexdigest() != item.get("public_key_sha256"):
            raise SystemExit(f"{required} public key fingerprint mismatch")
        verify_signature(args.openssl, pub, manifest_bytes, base64.b64decode(item["signature"]))

    print(
        f"verified snapshot: {manifest['file_count']} files, "
        f"{manifest['total_bytes']} bytes, tree {manifest['tree_sha256']}"
    )
    for item in sig_meta["signatures"]:
        print(f"  {item['algorithm']}: {item['public_key_sha256']}")
    if args.result:
        verify_receipt(source, args.openssl, manifest, algorithms, args.result)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
