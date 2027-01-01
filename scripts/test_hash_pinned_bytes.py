#!/usr/bin/env python3
"""Fail if a hash-pinned file's working tree bytes differ from its recorded hash.

This catches line-ending conversion on Windows (and any other checkout
transformation) for files whose SHA-256 is recorded in the repository.
"""
from __future__ import annotations

import base64
import hashlib
import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
errors: list[str] = []


def check(label: str, path: Path, expected: str) -> None:
    if not path.is_file():
        errors.append(f"{label}: missing {path.relative_to(ROOT)}")
        return
    actual = hashlib.sha256(path.read_bytes()).hexdigest()
    if actual != expected:
        errors.append(
            f"{label}: {path.relative_to(ROOT)} sha256 {actual} != recorded {expected}"
        )


def main() -> int:
    # NIST catalog files: hashes recorded in SOURCE.json.
    nist_dir = ROOT / "data" / "nist" / "0.1.0"
    source = json.loads((nist_dir / "SOURCE.json").read_text(encoding="utf-8"))
    for entry in source["files"]:
        check("NIST catalog", nist_dir / entry["name"], entry["sha256"])

    # Lab test roots: hashes recorded in lab/testca/roots.json are over the
    # DER-encoded certificate, not the PEM wrapper.
    roots = json.loads((ROOT / "lab" / "testca" / "roots.json").read_text(encoding="utf-8"))
    for entry in roots["roots"]:
        path = ROOT / "lab" / "testca" / "roots" / entry["file"]
        if not path.is_file():
            errors.append(f"lab root: missing {path.relative_to(ROOT)}")
            continue
        pem = path.read_text(encoding="utf-8")
        der = base64.b64decode("".join(
            line.strip() for line in pem.splitlines() if not line.startswith("-----")
        ))
        actual = hashlib.sha256(der).hexdigest()
        if actual != entry["sha256"]:
            errors.append(
                f"lab root: {path.relative_to(ROOT)} DER sha256 {actual} != recorded {entry['sha256']}"
            )

    # Signed dataset snapshot: signed_sha256 in snapshot.sig.json.
    signed = ROOT / "index" / "results" / "signed"
    sig = json.loads((signed / "snapshot.sig.json").read_text(encoding="utf-8"))
    check("signed snapshot", signed / "snapshot.json", sig["signed_sha256"])

    # Result receipts: raw_sha256 points at the raw report under index/results/.
    for receipt_path in sorted((signed / "results").glob("*.json")):
        receipt = json.loads(receipt_path.read_text(encoding="utf-8"))
        raw = receipt.get("raw_report")
        expected = receipt.get("raw_sha256")
        if raw and expected:
            check(f"receipt {receipt_path.name}", ROOT / "index" / "results" / raw, expected)

    # Snapshot manifest entries for signed result receipts and raw reports.
    manifest = json.loads((signed / "snapshot.json").read_text(encoding="utf-8"))
    for entry in manifest.get("files", []):
        path = str(entry.get("path", ""))
        if path.startswith("signed/results/"):
            check(
                "snapshot manifest",
                signed / "results" / path.split("/", 2)[2],
                entry["sha256"],
            )
        elif path.startswith("raw/"):
            check("snapshot manifest", ROOT / "index" / "results" / path, entry["sha256"])

    if errors:
        print("hash-pinned file check FAILED:", file=sys.stderr)
        for error in errors:
            print(f"  - {error}", file=sys.stderr)
        return 1
    print(
        "hash-pinned file check passed: NIST catalog, lab roots, signed snapshot, "
        "result receipts, and snapshot raw/receipt entries match recorded SHA-256"
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
