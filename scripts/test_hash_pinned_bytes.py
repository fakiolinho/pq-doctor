#!/usr/bin/env python3
"""Fail if a hash-pinned file's working tree bytes differ from its recorded hash.

This catches line-ending conversion on Windows (and any other checkout
transformation) for files whose SHA-256 is recorded in the repository.
"""
from __future__ import annotations

import base64
import hashlib
import json
import os
import subprocess
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
errors: list[str] = []


def git_blob_bytes(path: Path, tmp_objects: Path) -> bytes:
    """Bytes of the blob git would commit (clean filters applied), without touching the index."""
    rel = str(path.relative_to(ROOT))
    env = os.environ.copy()
    env["GIT_OBJECT_DIRECTORY"] = str(tmp_objects)
    common = subprocess.run(
        ["git", "rev-parse", "--git-common-dir"],
        cwd=str(ROOT), text=True, capture_output=True, check=True,
    ).stdout.strip()
    common_path = (ROOT / common).resolve() if not Path(common).is_absolute() else Path(common)
    env["GIT_ALTERNATE_OBJECT_DIRECTORIES"] = str(common_path / "objects")
    oid = subprocess.run(
        ["git", "hash-object", "-w", "--path", rel, str(path)],
        cwd=str(ROOT), env=env, text=True, capture_output=True, check=True,
    ).stdout.strip()
    return subprocess.run(
        ["git", "cat-file", "blob", oid],
        cwd=str(ROOT), env=env, capture_output=True, check=True,
    ).stdout


def check_blob(label: str, path: Path, expected: str, tmp_objects: Path) -> None:
    if not path.is_file():
        errors.append(f"{label}: missing {path.relative_to(ROOT)}")
        return
    content = git_blob_bytes(path, tmp_objects)
    actual = hashlib.sha256(content).hexdigest()
    if actual != expected:
        errors.append(
            f"{label}: {path.relative_to(ROOT)} blob sha256 {actual} != recorded {expected}"
        )
    if path.read_bytes() != content:
        errors.append(
            f"{label}: {path.relative_to(ROOT)} working tree differs from committed blob; line-ending conversion is active"
        )


def main() -> int:
    with tempfile.TemporaryDirectory(prefix="pq-hash-objects-") as tmp:
        tmp_objects = Path(tmp) / "objects"
        tmp_objects.mkdir(parents=True)
        return _main(tmp_objects)


def _main(tmp_objects: Path) -> int:
    # Every hash-pinned/generated path must have -text so git never converts bytes.
    pinned_globs = [
        "data/nist", "lab/examples/captures", "index", "tests/fixtures",
        "lab/testca", "lab/testdata",
    ]
    listed = subprocess.run(
        ["git", "ls-files", "-z", "--", *pinned_globs, "*.p12", "*.der", "*.png", "*.pem"],
        cwd=str(ROOT), capture_output=True, check=True,
    ).stdout.split(b"\0")
    paths = sorted({p.decode("utf-8", errors="replace") for p in listed if p})
    if paths:
        attr = subprocess.run(
            ["git", "check-attr", "text", "--stdin"],
            cwd=str(ROOT), input="\n".join(paths) + "\n",
            text=True, capture_output=True, check=True,
        )
        for line in attr.stdout.splitlines():
            if "text: set" in line or "text: auto" in line or "text eol=" in line:
                errors.append(f"gitattributes: {line} (pinned paths must be -text/unset)")

    # NIST catalog files: hashes recorded in SOURCE.json.
    nist_dir = ROOT / "data" / "nist" / "0.1.0"
    source = json.loads((nist_dir / "SOURCE.json").read_text(encoding="utf-8"))
    for entry in source["files"]:
        check_blob("NIST catalog", nist_dir / entry["name"], entry["sha256"], tmp_objects)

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
    check_blob("signed snapshot", signed / "snapshot.json", sig["signed_sha256"], tmp_objects)

    # Result receipts: raw_sha256 points at the raw report under index/results/.
    for receipt_path in sorted((signed / "results").glob("*.json")):
        receipt = json.loads(receipt_path.read_text(encoding="utf-8"))
        raw = receipt.get("raw_report")
        expected = receipt.get("raw_sha256")
        if raw and expected:
            check_blob(f"receipt {receipt_path.name}", ROOT / "index" / "results" / raw, expected, tmp_objects)

    # Snapshot manifest entries for signed result receipts and raw reports.
    manifest = json.loads((signed / "snapshot.json").read_text(encoding="utf-8"))
    for entry in manifest.get("files", []):
        path = str(entry.get("path", ""))
        if path.startswith("signed/results/"):
            check_blob(
                "snapshot manifest",
                signed / "results" / path.split("/", 2)[2],
                entry["sha256"],
                tmp_objects,
            )
        elif path.startswith("raw/"):
            check_blob("snapshot manifest", ROOT / "index" / "results" / path, entry["sha256"], tmp_objects)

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
