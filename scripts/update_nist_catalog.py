#!/usr/bin/env python3
"""Fetch a new NIST cryptographic algorithm status catalog into data/nist/.

Run this by hand when NIST publishes a new catalog. It never overwrites an
existing versioned directory and it is not run by CI.

Usage:
    python scripts/update_nist_catalog.py
    python scripts/update_nist_catalog.py --source-dir https://.../data/
"""

from __future__ import annotations

import argparse
import hashlib
import json
import shutil
import sys
import tempfile
import urllib.request
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Callable

ROOT = Path(__file__).resolve().parents[1]
DEFAULT_SOURCE_DIR = "https://csrc.nist.gov/csrc/media/Projects/crypto-transitions/data/"
DATA_ROOT = ROOT / "data" / "nist"
FILES = [
    "crypto-status.json",
    "crypto-status.schema.json",
    "crypto-status.csv",
    "crypto-status-transitions.csv",
]


def fetch_bytes(url: str) -> bytes:
    request = urllib.request.Request(url, headers={"User-Agent": "pq-doctor-nist-catalog-updater"})
    with urllib.request.urlopen(request, timeout=60) as response:
        return response.read()


def sha256_hex(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def version_key(name: str) -> tuple[int, ...]:
    parts = []
    for chunk in name.replace("-", ".").split("."):
        parts.append(int(chunk) if chunk.isdigit() else 0)
    return tuple(parts)


def existing_versions(data_root: Path) -> list[Path]:
    if not data_root.is_dir():
        return []
    versions = [
        path
        for path in data_root.iterdir()
        if path.is_dir() and (path / "crypto-status.json").is_file()
    ]
    return sorted(versions, key=lambda path: version_key(path.name))


def load_catalog(path: Path) -> dict[str, Any]:
    return json.loads(path.read_text(encoding="utf-8"))


def status_timelines(catalog: dict[str, Any]) -> dict[str, Any]:
    return {
        str(record.get("id")): record.get("status")
        for record in catalog.get("records") or []
    }


def diff_status_timelines(
    old: dict[str, Any], new: dict[str, Any]
) -> list[str]:
    """Return human-readable lines describing status timeline changes."""
    old_timelines = status_timelines(old)
    new_timelines = status_timelines(new)
    lines: list[str] = []
    added = sorted(set(new_timelines) - set(old_timelines))
    removed = sorted(set(old_timelines) - set(new_timelines))
    if added:
        lines.append("Added records: " + ", ".join(added))
    if removed:
        lines.append("Removed records: " + ", ".join(removed))
    changed = [
        record_id
        for record_id in sorted(set(old_timelines) & set(new_timelines))
        if old_timelines[record_id] != new_timelines[record_id]
    ]
    if changed:
        lines.append(f"Changed status timelines ({len(changed)}):")
        for record_id in changed:
            lines.append(f"  {record_id}:")
            lines.append(
                "    before: "
                + json.dumps(old_timelines[record_id], ensure_ascii=False, sort_keys=True)
            )
            lines.append(
                "    after:  "
                + json.dumps(new_timelines[record_id], ensure_ascii=False, sort_keys=True)
            )
    if not lines:
        lines.append("No status timeline changes.")
    return lines


def validate_catalog(catalog: dict[str, Any], schema: dict[str, Any]) -> None:
    import jsonschema

    jsonschema.validate(instance=catalog, schema=schema)


def write_versioned_catalog(
    data_root: Path,
    source_dir: str,
    retrieved_at: datetime,
    fetch: Callable[[str], bytes] = fetch_bytes,
) -> Path:
    base = source_dir if source_dir.endswith("/") else source_dir + "/"
    payloads: dict[str, bytes] = {}
    for name in FILES:
        url = base + name
        try:
            payloads[name] = fetch(url)
        except Exception as exc:  # noqa: BLE001 - report the failing URL
            raise SystemExit(f"failed to fetch {url}: {exc}") from exc

    try:
        catalog = json.loads(payloads["crypto-status.json"].decode("utf-8"))
        schema = json.loads(payloads["crypto-status.schema.json"].decode("utf-8"))
    except json.JSONDecodeError as exc:
        raise SystemExit(f"invalid JSON from {base}: {exc}") from exc

    validate_catalog(catalog, schema)

    dataset_version = str(catalog.get("dataset", {}).get("version") or "").strip()
    schema_version = str(catalog.get("schema_version") or "").strip()
    if not dataset_version:
        raise SystemExit("catalog has no dataset.version")
    if not schema_version:
        raise SystemExit("catalog has no schema_version")

    destination = data_root / dataset_version
    if destination.exists():
        raise SystemExit(
            f"refusing to overwrite existing catalog version: {destination}"
        )

    source = {
        "dataset_version": dataset_version,
        "schema_version": schema_version,
        "source_directory": base,
        "retrieved_at": retrieved_at.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "files": [
            {
                "name": name,
                "url": base + name,
                "sha256": sha256_hex(payloads[name]),
            }
            for name in FILES
        ],
    }

    data_root.mkdir(parents=True, exist_ok=True)
    temp_dir = Path(tempfile.mkdtemp(prefix=f".{dataset_version}.", dir=data_root))
    try:
        for name in FILES:
            (temp_dir / name).write_bytes(payloads[name])
        (temp_dir / "SOURCE.json").write_text(
            json.dumps(source, indent=2) + "\n", encoding="utf-8"
        )
        if destination.exists():
            raise SystemExit(
                f"refusing to overwrite existing catalog version: {destination}"
            )
        temp_dir.rename(destination)
    except Exception:
        shutil.rmtree(temp_dir, ignore_errors=True)
        raise

    return destination


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--source-dir",
        default=DEFAULT_SOURCE_DIR,
        help="directory URL holding the four NIST catalog files",
    )
    parser.add_argument(
        "--data-dir",
        type=Path,
        default=DATA_ROOT,
        help="destination root for versioned catalog directories",
    )
    args = parser.parse_args(argv)

    data_root = args.data_dir
    previous_paths = existing_versions(data_root)
    previous_catalog = load_catalog(previous_paths[-1] / "crypto-status.json") if previous_paths else None

    destination = write_versioned_catalog(
        data_root,
        args.source_dir,
        datetime.now(timezone.utc),
    )
    catalog = load_catalog(destination / "crypto-status.json")
    records = catalog.get("records") or []

    print(f"wrote {destination}")
    print(f"schema_version: {catalog['schema_version']}")
    print(f"dataset_version: {catalog['dataset']['version']}")
    print(f"records: {len(records)}")
    if previous_paths:
        print(f"diff against {previous_paths[-1].name}:")
        for line in diff_status_timelines(previous_catalog or {}, catalog):
            print(line)
    else:
        print("first catalog: no previous version to diff")
    return 0


if __name__ == "__main__":
    sys.exit(main())
