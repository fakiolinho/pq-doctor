#!/usr/bin/env python3
"""Build the deterministic Post-Quantum Index dataset deposit bundle.

Writes dist/postquantumindex-data-<version>.zip and
dist/zenodo-dataset-metadata.json. Nothing is uploaded.
"""

from __future__ import annotations

import argparse
import base64
import hashlib
import json
import re
import sys
import zipfile
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT / "scripts") not in sys.path:
    sys.path.insert(0, str(ROOT / "scripts"))

import index_lib as lib  # noqa: E402

FIXED_ZIP_TIME = (1980, 1, 1, 0, 0, 0)
FIXED_ZIP_MODE = 0o100644
ORCID = "0009-0007-8176-5388"
TITLE = "Post-Quantum Index: measured post-quantum readiness of software versions"
KEYWORDS = [
    "post-quantum cryptography",
    "ML-KEM",
    "ML-DSA",
    "TLS",
    "SSH",
    "cryptographic inventory",
]


def cff_version(path: Path) -> str:
    text = path.read_text(encoding="utf-8")
    match = re.search(r'^version:\s*["\']?([^"\'\n]+)["\']?\s*$', text, re.M)
    if not match:
        raise SystemExit(f"{path}: no version field")
    return match.group(1).strip()


def snapshot_info() -> tuple[str, dict[str, Any]]:
    path = lib.RESULTS_DIR / "signed" / "snapshot.json"
    snapshot = json.loads(path.read_text(encoding="utf-8"))
    generated = str(snapshot.get("generated_at") or "")
    date = generated[:10]
    if not date:
        raise SystemExit(f"{path}: no generated_at date")
    return date, snapshot


def deposit_files() -> dict[str, bytes]:
    files: dict[str, bytes] = {}
    latest = lib.RESULTS_DIR / "latest.json"
    endpoints = lib.INDEX_DIR / "endpoints" / "latest.json"
    if not latest.exists():
        raise SystemExit(f"missing {latest}")
    if not endpoints.exists():
        raise SystemExit(f"missing {endpoints}")
    files["results/latest.json"] = latest.read_bytes()
    files["endpoints/latest.json"] = endpoints.read_bytes()
    for path in sorted((lib.INDEX_DIR / "schema").glob("*.json")):
        files[f"schemas/{path.name}"] = path.read_bytes()
    signed_dir = lib.RESULTS_DIR / "signed"
    for name in ("snapshot.json", "snapshot.sig.json", "public-ed25519.pem", "public-mldsa65.pem"):
        path = signed_dir / name
        if not path.exists():
            raise SystemExit(f"missing {path}")
        files[f"signed/{name}"] = path.read_bytes()
    sig_meta = json.loads((signed_dir / "snapshot.sig.json").read_text(encoding="utf-8"))
    by_algorithm = {item.get("algorithm"): item for item in sig_meta.get("signatures", [])}
    for algo, name in (("Ed25519", "ed25519.sig"), ("ML-DSA-65", "mldsa65.sig")):
        item = by_algorithm.get(algo)
        if not item or not item.get("signature"):
            raise SystemExit(f"snapshot.sig.json: missing {algo} signature")
        files[f"signed/{name}"] = base64.b64decode(item["signature"])
    verifier = ROOT / "scripts" / "verify_index_snapshot.py"
    if verifier.exists():
        files["signed/verify_index_snapshot.py"] = verifier.read_bytes()
    files["DATASET.md"] = (ROOT / "index" / "DATASET.md").read_bytes()
    files["CITATION.cff"] = (ROOT / "index" / "CITATION.cff").read_bytes()
    files["LICENSE-DATA"] = (ROOT / "LICENSE-DATA").read_bytes()
    return files


def write_bundle(out_dir: Path = ROOT / "dist") -> tuple[Path, Path, str]:
    version = cff_version(ROOT / "index" / "CITATION.cff")
    npm_version = json.loads((ROOT / "packages" / "npm" / "package.json").read_text(encoding="utf-8")).get("version")
    pyproject = (ROOT / "packages" / "pypi" / "pyproject.toml").read_text(encoding="utf-8")
    pypi_match = re.search(r'^version\s*=\s*"([^"]+)"', pyproject, re.M)
    pypi_version = pypi_match.group(1) if pypi_match else ""
    if version != npm_version or version != pypi_version:
        raise SystemExit(
            f"dataset version mismatch: CFF {version}, npm {npm_version}, PyPI {pypi_version}"
        )
    snapshot_date, snapshot = snapshot_info()
    cff_text = (ROOT / "index" / "CITATION.cff").read_text(encoding="utf-8")
    release_match = re.search(r'^date-released:\s*["\']?([^"\'\n]+)', cff_text, re.M)
    cff_date = release_match.group(1).strip() if release_match else ""
    if cff_date != snapshot_date:
        raise SystemExit(f"index/CITATION.cff date-released {cff_date} != snapshot date {snapshot_date}")

    files = deposit_files()
    checksum_lines = [
        f"{hashlib.sha256(content).hexdigest()}  {name}\n"
        for name, content in sorted(files.items())
    ]
    files["SHA256SUMS"] = "".join(checksum_lines).encode("utf-8")

    out_dir.mkdir(parents=True, exist_ok=True)
    zip_path = out_dir / f"postquantumindex-data-{version}.zip"
    with zipfile.ZipFile(zip_path, "w", compression=zipfile.ZIP_STORED) as archive:
        for name in sorted(files):
            info = zipfile.ZipInfo(name, date_time=FIXED_ZIP_TIME)
            info.compress_type = zipfile.ZIP_STORED
            info.create_system = 3
            info.external_attr = FIXED_ZIP_MODE << 16
            archive.writestr(info, files[name])
    digest = hashlib.sha256(zip_path.read_bytes()).hexdigest()

    metadata = {
        "upload_type": "dataset",
        "title": TITLE,
        "creators": [
            {
                "name": "Fakiolas, Marios",
                "affiliation": "HelloWorld PC",
                "orcid": ORCID,
            }
        ],
        "description": (
            "Measured post-quantum readiness verdicts for pinned software versions, with "
            "raw pq-doctor reports, evidence levels, exact tested artifacts and a signed "
            "snapshot. The dataset is compiled by the open-source pq-doctor tool and "
            "published with the methodology at https://postquantumindex.org."
        ),
        "license": "CC-BY-4.0",
        "access_right": "open",
        "keywords": KEYWORDS,
        "version": version,
        "publication_date": snapshot_date,
        "related_identifiers": [
            {
                "relation": "isCompiledBy",
                "identifier": "https://github.com/fakiolinho/pq-doctor",
                "resource_type": "software",
            },
            {
                "relation": "isCompiledBy",
                "identifier": "10.5281/zenodo.25815052",
                "resource_type": "software",
            },
            {
                "relation": "isDocumentedBy",
                "identifier": "https://postquantumindex.org/methodology/",
            },
        ],
    }
    metadata_path = out_dir / "zenodo-dataset-metadata.json"
    metadata_path.write_text(json.dumps(metadata, indent=2) + "\n", encoding="utf-8")
    return zip_path, metadata_path, digest


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--out-dir", type=Path, default=ROOT / "dist")
    args = parser.parse_args()
    zip_path, metadata_path, digest = write_bundle(args.out_dir)
    with zipfile.ZipFile(zip_path) as archive:
        sums_digest = hashlib.sha256(archive.read("SHA256SUMS")).hexdigest()
    print(f"wrote {zip_path}")
    print(f"zip_sha256={digest}")
    print(f"sha256sums_sha256={sums_digest}")
    print(f"wrote {metadata_path}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
