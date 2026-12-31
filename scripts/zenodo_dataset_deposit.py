#!/usr/bin/env python3
"""Create a new unpublished Zenodo draft version of the dataset record.

The token is read from the ZENODO_TOKEN environment variable and is sent only
in the Authorization header. This script never calls Zenodo's publish action.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import re
import sys
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path
from typing import Any

PRODUCTION_API = "https://zenodo.org/api"
SANDBOX_API = "https://sandbox.zenodo.org/api"
ALLOWED_API_BASES = {PRODUCTION_API, SANDBOX_API}
USER_AGENT = "pq-index-dataset-deposit/1.0 (+https://postquantumindex.org; dataset automation)"
CONCEPT_DOI_RE = re.compile(r"^10\.(5281|5072)/zenodo\.(\d+)$")
VERSION_RE = re.compile(r"^[0-9]+\.[0-9]+\.[0-9]+(?:[-+][0-9A-Za-z.-]+)?$")
DATE_RE = re.compile(r"^\d{4}-\d{2}-\d{2}$")


class ZenodoError(RuntimeError):
    pass


def redact(text: str, token: str) -> str:
    value = str(text or "")
    if token:
        value = value.replace(token, "[redacted]")
    return value


def normalize_api_base(api_base: str) -> str:
    base = str(api_base or "").strip().rstrip("/")
    if base not in ALLOWED_API_BASES:
        raise ZenodoError(
            "api base must be https://zenodo.org/api or https://sandbox.zenodo.org/api"
        )
    return base


def parse_concept_doi(concept_doi: str) -> tuple[str, str]:
    value = str(concept_doi or "").strip()
    for prefix in ("https://doi.org/", "http://doi.org/", "doi:"):
        if value.lower().startswith(prefix):
            value = value[len(prefix):]
            break
    match = CONCEPT_DOI_RE.fullmatch(value)
    if not match:
        raise ZenodoError(f"not a Zenodo concept DOI: {concept_doi!r}")
    return match.group(1), match.group(2)


def validate_target(api_base: str, concept_doi: str) -> tuple[str, str]:
    base = normalize_api_base(api_base)
    prefix, record_id = parse_concept_doi(concept_doi)
    if base == SANDBOX_API and prefix != "5072":
        raise ZenodoError("sandbox.zenodo.org requires a 10.5072/zenodo.* concept DOI")
    if base == PRODUCTION_API and prefix != "5281":
        raise ZenodoError("zenodo.org requires a 10.5281/zenodo.* concept DOI")
    return base, record_id


def _same_api_url(api_base: str, url: str, path_prefix: str) -> str:
    base = urllib.parse.urlsplit(api_base)
    target = urllib.parse.urlsplit(str(url or ""))
    if target.scheme != base.scheme or target.netloc != base.netloc:
        raise ZenodoError(f"unexpected Zenodo link origin: {url!r}")
    if not target.path.startswith(path_prefix):
        raise ZenodoError(f"unexpected Zenodo link path: {url!r}")
    return urllib.parse.urlunsplit(target)


def _request(
    method: str,
    url: str,
    *,
    token: str = "",
    data: bytes | None = None,
    content_type: str | None = None,
) -> bytes:
    headers = {"User-Agent": USER_AGENT, "Accept": "application/json"}
    if content_type:
        headers["Content-Type"] = content_type
    if token:
        headers["Authorization"] = f"Bearer {token}"
    request = urllib.request.Request(url, data=data, headers=headers, method=method)
    safe_url = url.split("?", 1)[0]
    try:
        with urllib.request.urlopen(request, timeout=120) as response:
            return response.read()
    except urllib.error.HTTPError as exc:
        raw = exc.read().decode("utf-8", errors="replace")[:2000]
        message = raw
        try:
            parsed = json.loads(raw)
            if isinstance(parsed, dict):
                message = str(parsed.get("message") or raw)
                errors = parsed.get("errors")
                if errors:
                    message += " " + json.dumps(errors, ensure_ascii=False)
        except (json.JSONDecodeError, TypeError):
            pass
        raise ZenodoError(
            f"{method} {safe_url} failed with HTTP {exc.code}: {redact(message, token)}"
        ) from None
    except urllib.error.URLError as exc:
        raise ZenodoError(f"{method} {safe_url} failed: {redact(str(exc.reason), token)}") from None


def _json_request(
    method: str,
    url: str,
    *,
    token: str = "",
    payload: dict[str, Any] | None = None,
    raw_body: bytes | None = None,
    content_type: str | None = None,
) -> dict[str, Any]:
    data = raw_body
    if payload is not None:
        data = json.dumps(payload, ensure_ascii=False).encode("utf-8")
        content_type = content_type or "application/json"
    raw = _request(method, url, token=token, data=data, content_type=content_type)
    if not raw.strip():
        return {}
    try:
        parsed = json.loads(raw.decode("utf-8"))
    except json.JSONDecodeError as exc:
        raise ZenodoError(f"{method} {url.split('?', 1)[0]} returned non-JSON: {redact(raw[:300].decode('utf-8', errors='replace'), token)}") from exc
    if not isinstance(parsed, dict):
        raise ZenodoError(f"{method} {url.split('?', 1)[0]} returned a non-object JSON body")
    return parsed


def deposit_draft(
    *,
    bundle: Path,
    metadata_path: Path,
    concept_doi: str,
    version: str,
    publication_date: str,
    api_base: str,
    token: str,
    receipt_path: Path | None = None,
) -> dict[str, Any]:
    if not re.fullmatch(VERSION_RE, str(version or "")):
        raise ZenodoError(f"invalid dataset version: {version!r}")
    if not re.fullmatch(DATE_RE, str(publication_date or "")):
        raise ZenodoError(f"invalid publication date: {publication_date!r}")
    if not token.strip():
        raise ZenodoError("ZENODO_TOKEN is not set")
    base, concept_id = validate_target(api_base, concept_doi)
    if not bundle.is_file():
        raise ZenodoError(f"bundle is missing: {bundle}")
    if not metadata_path.is_file():
        raise ZenodoError(f"metadata is missing: {metadata_path}")
    metadata = json.loads(metadata_path.read_text(encoding="utf-8"))
    if not isinstance(metadata, dict):
        raise ZenodoError("metadata must be a JSON object")
    metadata["version"] = str(version)
    metadata["publication_date"] = str(publication_date)
    bundle_bytes = bundle.read_bytes()
    bundle_sha256 = hashlib.sha256(bundle_bytes).hexdigest()

    # Resolve the concept DOI's latest published record without sending the token.
    record = _json_request("GET", f"{base}/records/{concept_id}")
    if str(record.get("conceptrecid")) != concept_id:
        raise ZenodoError(
            f"concept DOI {concept_doi} resolved to another concept record ({record.get('conceptrecid')!r})"
        )
    latest_id = record.get("id")
    if not isinstance(latest_id, int):
        raise ZenodoError("latest Zenodo record has no numeric id")

    # The response is the original record; the new draft is in links.latest_draft.
    version_response = _json_request(
        "POST",
        f"{base}/deposit/depositions/{latest_id}/actions/newversion",
        token=token,
        raw_body=b"",
        content_type=None,
    )
    latest_draft = ((version_response.get("links") or {}).get("latest_draft"))
    if not latest_draft:
        raise ZenodoError("Zenodo new-version response has no links.latest_draft")
    draft_url = _same_api_url(base, str(latest_draft), "/api/deposit/depositions/")
    draft = _json_request("GET", draft_url, token=token)
    draft_id = draft.get("id")
    if not isinstance(draft_id, int):
        raise ZenodoError("new Zenodo draft has no numeric id")
    if draft.get("submitted") is True or draft.get("state") == "done":
        raise ZenodoError("Zenodo returned a published deposition instead of a draft")

    # Remove files inherited from the previous version, then upload the new bundle.
    for item in draft.get("files") or []:
        if not isinstance(item, dict):
            continue
        file_id = item.get("id")
        if not file_id:
            raise ZenodoError("inherited Zenodo file has no id to delete")
        delete_url = f"{base}/deposit/depositions/{draft_id}/files/{urllib.parse.quote(str(file_id), safe='')}"
        _request("DELETE", delete_url, token=token)

    bucket_url = ((draft.get("links") or {}).get("bucket"))
    if not bucket_url:
        raise ZenodoError("new Zenodo draft has no links.bucket")
    bucket_url = _same_api_url(base, str(bucket_url), "/api/files/").rstrip("/")
    upload_url = f"{bucket_url}/{urllib.parse.quote(bundle.name)}"
    upload_raw = _request(
        "PUT",
        upload_url,
        token=token,
        data=bundle_bytes,
        content_type="application/zip",
    )
    try:
        upload = json.loads(upload_raw.decode("utf-8"))
    except json.JSONDecodeError:
        upload = {}
    if upload.get("key") and upload.get("key") != bundle.name:
        raise ZenodoError(f"Zenodo stored the unexpected file key {upload.get('key')!r}")

    updated = _json_request(
        "PUT",
        f"{base}/deposit/depositions/{draft_id}",
        token=token,
        payload={"metadata": metadata},
    )
    final = _json_request("GET", f"{base}/deposit/depositions/{draft_id}", token=token)
    if final.get("submitted") is True or final.get("state") == "done" or updated.get("submitted") is True:
        raise ZenodoError("Zenodo draft unexpectedly became published")
    final_metadata = final.get("metadata") if isinstance(final.get("metadata"), dict) else {}
    if final_metadata.get("version") != str(version):
        raise ZenodoError(f"Zenodo draft version is {final_metadata.get('version')!r}, expected {version!r}")
    if final_metadata.get("publication_date") != str(publication_date):
        raise ZenodoError(
            f"Zenodo draft publication_date is {final_metadata.get('publication_date')!r}, expected {publication_date!r}"
        )
    files = [item for item in (final.get("files") or []) if isinstance(item, dict)]
    if not any(item.get("filename") == bundle.name for item in files):
        raise ZenodoError(f"Zenodo draft does not list uploaded file {bundle.name}")

    links = final.get("links") if isinstance(final.get("links"), dict) else {}
    draft_html = str(
        links.get("latest_draft_html")
        or links.get("html")
        or ((draft.get("links") or {}).get("html"))
        or draft_url
    )
    receipt = {
        "api_base": base,
        "environment": "sandbox" if base == SANDBOX_API else "production",
        "concept_doi": str(concept_doi).strip(),
        "previous_record_id": latest_id,
        "draft_deposition_id": draft_id,
        "draft_url": draft_html,
        "version": str(version),
        "publication_date": str(publication_date),
        "file": bundle.name,
        "bytes": len(bundle_bytes),
        "sha256": bundle_sha256,
        "status": "draft_unpublished",
        "submitted": False,
    }
    if receipt_path is not None:
        receipt_path.parent.mkdir(parents=True, exist_ok=True)
        receipt_path.write_text(json.dumps(receipt, indent=2) + "\n", encoding="utf-8")
    return receipt


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--bundle", type=Path, required=True)
    parser.add_argument("--metadata", type=Path, required=True)
    parser.add_argument("--concept-doi", required=True)
    parser.add_argument("--version", required=True)
    parser.add_argument("--publication-date", required=True)
    parser.add_argument("--api-base", default=PRODUCTION_API)
    parser.add_argument("--receipt", type=Path)
    args = parser.parse_args()
    token = os.environ.get("ZENODO_TOKEN", "")
    try:
        receipt = deposit_draft(
            bundle=args.bundle,
            metadata_path=args.metadata,
            concept_doi=args.concept_doi,
            version=args.version,
            publication_date=args.publication_date,
            api_base=args.api_base,
            token=token,
            receipt_path=args.receipt,
        )
    except (ZenodoError, OSError, json.JSONDecodeError) as exc:
        print(f"error: {redact(str(exc), token)}", file=sys.stderr)
        return 1
    print(f"resolved concept DOI {receipt['concept_doi']} -> previous record {receipt['previous_record_id']}")
    print(f"created/reused draft deposition {receipt['draft_deposition_id']} ({receipt['environment']})")
    print(f"uploaded {receipt['file']} bytes={receipt['bytes']} sha256={receipt['sha256']}")
    print(f"set version={receipt['version']} publication_date={receipt['publication_date']}")
    print(f"DRAFT unpublished; owner review required: {receipt['draft_url']}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
