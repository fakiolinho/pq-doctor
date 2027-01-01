#!/usr/bin/env python3
"""Fail if a hash-pinned file's committed blob differs from its recorded hash.

Batches git operations so the whole check stays fast: one temporary-index
`git add --renormalize`, one `git ls-files -s`, and one `git cat-file --batch`.
"""
from __future__ import annotations

import base64
import hashlib
import json
import os
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
errors: list[str] = []


def git_path(name: str) -> Path:
    value = subprocess.run(
        ["git", "rev-parse", "--git-path", name],
        cwd=str(ROOT), text=True, capture_output=True, check=True,
    ).stdout.strip()
    path = Path(value)
    return path if path.is_absolute() else (ROOT / path)


def check_attributes() -> None:
    pinned_globs = [
        "data/nist", "lab/examples/captures", "index", "tests/fixtures",
        "lab/testca", "lab/testdata",
    ]
    listed = subprocess.run(
        ["git", "ls-files", "-z", "--", *pinned_globs, "*.p12", "*.der", "*.png", "*.pem"],
        cwd=str(ROOT), capture_output=True, check=True,
    ).stdout.split(b"\0")
    paths = sorted({p.decode("utf-8", errors="replace") for p in listed if p})
    if not paths:
        return
    attr = subprocess.run(
        ["git", "check-attr", "text", "--stdin"],
        cwd=str(ROOT), input="\n".join(paths) + "\n",
        text=True, capture_output=True, check=True,
    )
    for line in attr.stdout.splitlines():
        if "text: set" in line or "text: auto" in line or "text eol=" in line:
            errors.append(f"gitattributes: {line} (pinned paths must be -text/unset)")


def batch_blob_bytes(paths: list[Path]) -> dict[str, bytes]:
    """Return clean-filtered committed blob bytes for paths using one temp index."""
    rels = sorted({str(p.relative_to(ROOT)).replace("\\", "/") for p in paths if p.is_file()})
    if not rels:
        return {}
    with tempfile.TemporaryDirectory(prefix="pq-hash-objects-") as tmp:
        tmp_path = Path(tmp)
        index = tmp_path / "index"
        shutil.copyfile(git_path("index"), index)
        objects = tmp_path / "objects"
        objects.mkdir()
        env = os.environ.copy()
        env["GIT_INDEX_FILE"] = str(index)
        env["GIT_OBJECT_DIRECTORY"] = str(objects)
        env["GIT_ALTERNATE_OBJECT_DIRECTORIES"] = str(git_path("objects"))
        pathspec_file = tmp_path / "pathspec"
        pathspec_file.write_bytes(b"\0".join(rel.encode("utf-8") for rel in rels) + b"\0")
        subprocess.run(
            ["git", "add", "--renormalize", "--pathspec-from-file", str(pathspec_file),
             "--pathspec-file-nul"],
            cwd=str(ROOT), env=env, capture_output=True, check=True,
        )
        listing = subprocess.run(
            ["git", "ls-files", "-s", "-z"],
            cwd=str(ROOT), env=env, capture_output=True, check=True,
        ).stdout
        rel_set = set(rels)
        oid_by_rel: dict[str, str] = {}
        for entry in listing.split(b"\0"):
            if not entry:
                continue
            meta, raw_path = entry.split(b"\t", 1)
            rel = raw_path.decode("utf-8").replace("\\", "/")
            if rel not in rel_set:
                continue
            oid_by_rel[rel] = meta.split()[1].decode()
        unique_oids = sorted(set(oid_by_rel.values()))
        if not unique_oids:
            return {}
        batch = subprocess.run(
            ["git", "cat-file", "--batch"],
            cwd=str(ROOT), env=env, input=("\n".join(unique_oids) + "\n").encode(),
            capture_output=True, check=True,
        ).stdout
        contents: dict[str, bytes] = {}
        pos = 0
        while pos < len(batch):
            nl = batch.index(b"\n", pos)
            header = batch[pos:nl].decode().split()
            oid, kind, size = header[0], header[1], int(header[2])
            pos = nl + 1
            data = batch[pos:pos + size]
            pos += size + 1
            if kind == "blob":
                contents[oid] = data
        return {
            rel: contents[oid]
            for rel, oid in oid_by_rel.items()
            if oid in contents
        }


def main() -> int:
    check_attributes()

    checks: list[tuple[str, Path, str]] = []
    # NIST catalog files: hashes recorded in SOURCE.json.
    nist_dir = ROOT / "data" / "nist" / "0.1.0"
    source = json.loads((nist_dir / "SOURCE.json").read_text(encoding="utf-8"))
    for entry in source["files"]:
        checks.append(("NIST catalog", nist_dir / entry["name"], entry["sha256"]))

    # Signed dataset snapshot: signed_sha256 in snapshot.sig.json.
    signed = ROOT / "index" / "results" / "signed"
    sig = json.loads((signed / "snapshot.sig.json").read_text(encoding="utf-8"))
    checks.append(("signed snapshot", signed / "snapshot.json", sig["signed_sha256"]))

    # Result receipts: raw_sha256 points at the raw report under index/results/.
    for receipt_path in sorted((signed / "results").glob("*.json")):
        receipt = json.loads(receipt_path.read_text(encoding="utf-8"))
        raw = receipt.get("raw_report")
        expected = receipt.get("raw_sha256")
        if raw and expected:
            checks.append((f"receipt {receipt_path.name}", ROOT / "index" / "results" / raw, expected))

    # Snapshot manifest entries for signed result receipts and raw reports.
    manifest = json.loads((signed / "snapshot.json").read_text(encoding="utf-8"))
    for entry in manifest.get("files", []):
        path = str(entry.get("path", ""))
        if path.startswith("signed/results/"):
            checks.append((
                "snapshot manifest",
                signed / "results" / path.split("/", 2)[2],
                entry["sha256"],
            ))
        elif path.startswith("raw/"):
            checks.append(("snapshot manifest", ROOT / "index" / "results" / path, entry["sha256"]))

    blobs = batch_blob_bytes([path for _, path, _ in checks])
    for label, path, expected in checks:
        if not path.is_file():
            errors.append(f"{label}: missing {path.relative_to(ROOT)}")
            continue
        rel_key = str(path.relative_to(ROOT)).replace("\\", "/")
        content = blobs.get(rel_key)
        if content is None:
            errors.append(f"{label}: could not read committed blob for {path.relative_to(ROOT)}")
            continue
        actual = hashlib.sha256(content).hexdigest()
        if actual != expected:
            errors.append(
                f"{label}: {path.relative_to(ROOT)} blob sha256 {actual} != recorded {expected}"
            )
        if path.read_bytes() != content:
            errors.append(
                f"{label}: {path.relative_to(ROOT)} working tree differs from committed blob; line-ending conversion is active"
            )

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
