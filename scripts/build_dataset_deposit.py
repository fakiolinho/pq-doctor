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


def profile_1_1_qualifying(clients: list[str]) -> tuple[dict[str, dict[str, Any]], list[str]]:
    cases: dict[str, dict[str, Any]] = {}
    for path in sorted((lib.ROOT / "index/results/overlays/profile-1.1/cases").glob("*.json")):
        cases.update(json.loads(path.read_text(encoding="utf-8")).get("cases") or {})
    qualifying: dict[str, dict[str, Any]] = {}
    excluded: list[str] = []
    for key in clients:
        item = cases.get(key) or {}
        checks = item.get("checks") if isinstance(item.get("checks"), dict) else {}
        if len(checks) == 23 and all(
            isinstance(payload, dict) and str(payload.get("result") or "").strip()
            for payload in checks.values()
        ):
            qualifying[key] = item
        else:
            excluded.append(key)
    return qualifying, excluded


def profile_1_1_files(clients: list[str], snapshot_date: str) -> tuple[dict[str, bytes], dict[str, Any]]:
    qualifying, excluded = profile_1_1_qualifying(clients)
    overlay_dir = lib.ROOT / "index/results/overlays/profile-1.1"
    overlay_index = json.loads((overlay_dir / "index.json").read_text(encoding="utf-8"))
    generated = str(overlay_index.get("generated_at") or "2027-01-01T00:00:00Z")
    profile_date = generated[:10]
    products = sorted({key.split("/")[0] for key in qualifying})
    rows = []
    row_keys = [key for key in clients if key in qualifying]
    evidence_paths: set[str] = set()
    for key in row_keys:
        item = dict(qualifying[key])
        item["profile_version"] = "1.1"
        rows.append(item)
        for payload in (item.get("checks") or {}).values():
            if isinstance(payload, dict):
                for path in payload.get("evidence") or []:
                    evidence_paths.add(str(path))
    results = {
        "format": "postquantumindex-profile-1.1-deposit/1",
        "profile_version": "1.1",
        "frozen_snapshot": "1.1.7",
        "accepted_overlay_commit": "d040ede46",
        "generated_at": generated,
        "qualifying_client_rows": len(rows),
        "qualifying_products": len(products),
        "excluded_rows": excluded,
        "rows": rows,
    }
    files: dict[str, bytes] = {
        "profile-1.1/results.json": (json.dumps(results, indent=2, sort_keys=True) + "\n").encode("utf-8"),
        "profile-1.1/index.json": json.dumps(
            {"profile_version": "1.1", "frozen_snapshot": "1.1.7",
             "accepted_overlay_commit": "d040ede46", "generated_at": generated,
             "rows": len(rows), "products": len(products)},
            indent=2, sort_keys=True,
        ).encode("utf-8") + b"\n",
        "checks.yaml": (lib.ROOT / "index/profile/checks.yaml").read_bytes(),
        "nist/mapping.yaml": (lib.ROOT / "data/nist/mapping.yaml").read_bytes(),
    }
    for rel in (
        "data/nist/0.1.0/SOURCE.json",
        "data/nist/0.1.0/crypto-status.json",
        "data/nist/0.1.0/crypto-status.schema.json",
    ):
        files[f"nist/{rel.split('data/nist/', 1)[1]}"] = (lib.ROOT / rel).read_bytes()
    catalog_sha = hashlib.sha256((lib.ROOT / "data/nist/0.1.0/crypto-status.json").read_bytes()).hexdigest()
    files["nist/0.1.0/crypto-status.json.sha256"] = f"{catalog_sha}  crypto-status.json\n".encode("utf-8")
    missing = []
    for rel in sorted(evidence_paths):
        path = lib.ROOT / rel
        if not path.is_file():
            missing.append(rel)
            continue
        files[f"evidence/{rel}"] = path.read_bytes()
    if missing:
        raise SystemExit(f"profile 1.1 evidence missing: {missing[:5]}")
    latest = json.loads((lib.RESULTS_DIR / "latest.json").read_text(encoding="utf-8"))
    server_rows = [r for r in latest.get("results", []) if str(r.get("role")) == "server"]
    baseline_date = str(latest.get("generated_at") or snapshot_date)[:10]
    client_counts: dict[str, dict[str, int]] = {}
    server_counts: dict[str, dict[str, int]] = {}
    for cid in ("K1", "K2", "K3", "K4", "A1", "A2", "A3", "A4", "A5", "A6", "R1",
                "C1", "C2", "C3", "C4", "C5", "C6", "S1", "S2", "S3", "M1", "M2", "M3"):
        cc: dict[str, int] = {}
        for key in row_keys:
            result = str(((qualifying[key].get("checks") or {}).get(cid) or {}).get("result") or "missing")
            cc[result] = cc.get(result, 0) + 1
        client_counts[cid] = dict(sorted(cc.items()))
        sc: dict[str, int] = {}
        for row in server_rows:
            checks = row.get("checks") if isinstance(row.get("checks"), dict) else {}
            if isinstance(checks.get(cid), dict):
                result = str(checks[cid].get("result") or "missing")
                sc[result] = sc.get(result, 0) + 1
        server_counts[cid] = dict(sorted(sc.items()))
    readme = [
        "# Post-Quantum Index dataset — profile 1.1 release draft",
        "",
        f"- Proposed dataset version: **1.2.0** under concept DOI 10.5281/zenodo.25835401",
        f"- Frozen snapshot rows: 1.1.7 unchanged (results/latest.json; server rows keep profile 1.0 and their 11 existing cells; date {baseline_date})",
        f"- Profile 1.1 results accepted at overlay commit `d040ede46`: {len(rows)} client rows across {len(products)} products; date {profile_date}",
        f"- Rows qualifying for profile 1.1 label (all 23 cells hold a result or stated reason): **{len(rows)}** client rows, **{len(products)}** products; excluded rows: **{len(excluded)}**",
        f"- checks.yaml SHA-256: {hashlib.sha256(files['checks.yaml']).hexdigest()}",
        f"- NIST catalog copy: nist/0.1.0/crypto-status.json SHA-256: {catalog_sha}",
        f"- NIST mapping copy: nist/mapping.yaml SHA-256: {hashlib.sha256(files['nist/mapping.yaml']).hexdigest()}",
        "",
        "## Coverage per check and role, with dates",
        "",
        "Client = 126 client-tls client rows, profile 1.1, date " + profile_date + "; server = " + str(len(server_rows)) + " frozen profile 1.0 server rows, date " + baseline_date + ". Server rows on new checks are not covered; server rows keep their 1.0 label and existing cells.",
        "",
        "| Check | Client rows (profile 1.1) results | Server rows (profile 1.0) results | Client date | Server date |",
        "|---|---|---|---|---|",
    ]
    for cid in client_counts:
        readme.append(
            f"| {cid} | {json.dumps(client_counts[cid], sort_keys=True)} | "
            f"{json.dumps(server_counts[cid], sort_keys=True) if server_counts[cid] else 'not covered (profile 1.0 server rows)'} | {profile_date} | {baseline_date} |"
        )
    readme += [
        "",
        "## Evidence",
        "",
        f"Evidence for every cell of the profile 1.1 client rows is included under `evidence/` ({len(evidence_paths)} captured files, paths mirrored from the repository).",
        "",
        "## What is NOT covered",
        "",
        "- Server rows on the new profile 1.1 checks: server rows keep their profile 1.0 label and existing cells.",
        "- Mobile products and platforms.",
        "- Browsers.",
        "- macOS and Windows clients.",
        "",
        "## Why version 1.2.0",
        "",
        "The release keeps the frozen 1.1.7 rows unchanged and adds the accepted profile 1.1 results as a backward-compatible new dataset layer; the minor bump marks that new profile content under the same concept DOI.",
        "",
    ]
    files["README.md"] = ("\n".join(readme)).encode("utf-8")
    cff = (lib.ROOT / "index" / "CITATION.cff").read_text(encoding="utf-8")
    cff = re.sub(r"^version:\s*\S+", "version: 1.2.0", cff, count=1, flags=re.M)
    cff = re.sub(r'^date-released:\s*"[^"]*"', 'date-released: "2027-01-01"', cff, count=1, flags=re.M)
    files["CITATION.cff"] = cff.encode("utf-8")
    summary = {
        "qualifying_client_rows": len(rows),
        "qualifying_products": len(products),
        "excluded_rows": len(excluded),
        "client_counts": client_counts,
        "server_counts": server_counts,
        "catalog_sha256": catalog_sha,
        "evidence_files": len(evidence_paths),
        "profile_date": profile_date,
        "baseline_date": baseline_date,
        "server_rows": len(server_rows),
    }
    return files, summary


def write_bundle(
    out_dir: Path = ROOT / "dist",
    *,
    version_override: str | None = None,
    publication_date_override: str | None = None,
    include_profile_1_1: bool = False,
) -> tuple[Path, Path, str]:
    version = version_override or cff_version(ROOT / "index" / "CITATION.cff")
    if not version_override:
        npm_version = json.loads((ROOT / "packages" / "npm" / "package.json").read_text(encoding="utf-8")).get("version")
        pyproject = (ROOT / "packages" / "pypi" / "pyproject.toml").read_text(encoding="utf-8")
        pypi_match = re.search(r'^version\s*=\s*"([^"]+)"', pyproject, re.M)
        pypi_version = pypi_match.group(1) if pypi_match else ""
        if version != npm_version or version != pypi_version:
            raise SystemExit(
                f"dataset version mismatch: CFF {version}, npm {npm_version}, PyPI {pypi_version}"
            )
    snapshot_date, snapshot = snapshot_info()
    publication_date = publication_date_override or snapshot_date
    if not publication_date_override:
        cff_text = (ROOT / "index" / "CITATION.cff").read_text(encoding="utf-8")
        release_match = re.search(r'^date-released:\s*["\']?([^"\'\n]+)', cff_text, re.M)
        cff_date = release_match.group(1).strip() if release_match else ""
        if cff_date != snapshot_date:
            raise SystemExit(f"index/CITATION.cff date-released {cff_date} != snapshot date {snapshot_date}")

    files = deposit_files()
    profile_summary: dict[str, Any] = {}
    if include_profile_1_1:
        import profile_fast as fast
        clients = [str(row["key"]) for row in fast.selected_case_rows()]
        extra, profile_summary = profile_1_1_files(clients, snapshot_date)
        files.update(extra)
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
            + (" This release adds the accepted profile 1.1 results for 126 client rows across 20 products while keeping the frozen 1.1.7 rows unchanged." if include_profile_1_1 else "")
        ),
        "license": "CC-BY-4.0",
        "access_right": "open",
        "keywords": KEYWORDS,
        "version": version,
        "publication_date": publication_date,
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
    parser.add_argument("--version", default=None, help="override draft dataset version")
    parser.add_argument("--publication-date", default=None, help="override draft publication date")
    parser.add_argument("--include-profile-1-1", action="store_true", help="include accepted profile 1.1 results and evidence")
    args = parser.parse_args()
    zip_path, metadata_path, digest = write_bundle(
        args.out_dir,
        version_override=args.version,
        publication_date_override=args.publication_date,
        include_profile_1_1=args.include_profile_1_1,
    )
    with zipfile.ZipFile(zip_path) as archive:
        sums_digest = hashlib.sha256(archive.read("SHA256SUMS")).hexdigest()
    print(f"wrote {zip_path}")
    print(f"zip_sha256={digest}")
    print(f"sha256sums_sha256={sums_digest}")
    print(f"wrote {metadata_path}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
