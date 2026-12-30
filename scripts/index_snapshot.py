#!/usr/bin/env python3
"""Build and check the deterministic manifest of published index data."""

from __future__ import annotations

import argparse
import hashlib
import json
import sys
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT / "scripts") not in sys.path:
    sys.path.insert(0, str(ROOT / "scripts"))

import index_lib as lib  # noqa: E402

SIGNED_DIR = lib.RESULTS_DIR / "signed"
MANIFEST_NAME = "snapshot.json"
SIGNATURE_NAME = "snapshot.sig.json"
DEFAULT_ED25519_PUBLIC = "public-ed25519.pem"
DEFAULT_MLDSA65_PUBLIC = "public-mldsa65.pem"


def published_data_files() -> dict[str, bytes]:
    """Return every file published under /data/, keyed by relative path."""
    files: dict[str, bytes] = {}
    latest = lib.load_results()
    files["latest.json"] = (json.dumps(latest, indent=2, sort_keys=False) + "\n").encode("utf-8")
    schema_dir = lib.INDEX_DIR / "schema"
    if schema_dir.exists():
        for path in sorted(schema_dir.glob("*.json")):
            files[f"schema/{path.name}"] = path.read_bytes()
    history_dir = lib.RESULTS_DIR / "history"
    if history_dir.exists():
        for path in sorted(history_dir.glob("*.json")):
            files[f"history/{path.name}"] = path.read_bytes()
    raw_dir = lib.RESULTS_DIR / "raw"
    if raw_dir.exists():
        for path in sorted(raw_dir.rglob("*.json")):
            rel = path.relative_to(raw_dir).as_posix()
            files[f"raw/{rel}"] = path.read_bytes()
    evidence_dir = lib.RESULTS_DIR / "evidence"
    if evidence_dir.exists():
        for path in sorted(evidence_dir.rglob("*")):
            if not path.is_file():
                continue
            rel = path.relative_to(evidence_dir).as_posix()
            files[f"evidence/{rel}"] = path.read_bytes()
    usage_dir = lib.INDEX_DIR / "usage"
    if (usage_dir / "weights.json").exists():
        files["usage.json"] = (usage_dir / "weights.json").read_bytes()
    files["v1/index.json"] = (json.dumps(lib.current_data_v1(), indent=2, sort_keys=False) + "\n").encode("utf-8")
    popularity_path = lib.INDEX_DIR / "popularity.json"
    if popularity_path.exists():
        files["popularity.json"] = popularity_path.read_bytes()
    files["notices.json"] = (json.dumps(lib.notice_records(), indent=2, sort_keys=False) + "\n").encode("utf-8")
    files["reports.json"] = (json.dumps(lib.reports_payload(), indent=2, sort_keys=False) + "\n").encode("utf-8")
    eol = lib.INDEX_DIR / "eol.json"
    if eol.exists():
        files["eol.json"] = eol.read_bytes()
    crosscheck = lib.RESULTS_DIR / "crosscheck" / "pqstatus.json"
    if crosscheck.exists():
        files["crosscheck/pqstatus.json"] = crosscheck.read_bytes()
    endpoints_dir = lib.INDEX_DIR / "endpoints"
    if (endpoints_dir / "latest.json").exists():
        files["endpoints.json"] = (endpoints_dir / "latest.json").read_bytes()
    for subdir in ("history", "raw"):
        endpoint_sub = endpoints_dir / subdir
        if endpoint_sub.exists():
            for path in sorted(endpoint_sub.rglob("*.json")):
                rel = path.relative_to(endpoints_dir).as_posix()
                files[f"endpoints/{rel}"] = path.read_bytes()
    receipts_dir = SIGNED_DIR / "results"
    if receipts_dir.exists():
        for path in sorted(receipts_dir.glob("*.json")):
            files[f"signed/results/{path.name}"] = path.read_bytes()
    return files


def build_manifest(files: dict[str, bytes] | None = None) -> dict[str, Any]:
    data = published_data_files() if files is None else files
    entries = []
    tree = hashlib.sha256()
    total = 0
    for path in sorted(data):
        content = data[path]
        digest = hashlib.sha256(content).hexdigest()
        entries.append({"path": path, "sha256": digest, "bytes": len(content)})
        tree.update(f"{path}\0{digest}\0{len(content)}\n".encode("utf-8"))
        total += len(content)
    latest = json.loads(data["latest.json"].decode("utf-8")) if "latest.json" in data else {}
    return {
        "format": "postquantumindex-data-snapshot/1",
        "generated_at": latest.get("generated_at", ""),
        "pq_doctor_version": latest.get("pq_doctor_version", ""),
        "file_count": len(entries),
        "total_bytes": total,
        "tree_sha256": tree.hexdigest(),
        "files": entries,
    }


def manifest_bytes(manifest: dict[str, Any]) -> bytes:
    return (json.dumps(manifest, indent=2, sort_keys=False) + "\n").encode("utf-8")


def write_manifest(out_dir: Path = SIGNED_DIR) -> tuple[Path, dict[str, Any]]:
    manifest = build_manifest()
    path = out_dir / MANIFEST_NAME
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(manifest_bytes(manifest))
    return path, manifest


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--out-dir", type=Path, default=SIGNED_DIR)
    args = parser.parse_args()
    path, manifest = write_manifest(args.out_dir)
    print(
        f"wrote {path}: {manifest['file_count']} files, "
        f"{manifest['total_bytes']} bytes, tree {manifest['tree_sha256']}"
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
