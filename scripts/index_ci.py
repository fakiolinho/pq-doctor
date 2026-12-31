#!/usr/bin/env python3
"""CI helpers for the Post-Quantum Index: plan, versions, collect, diff, validate."""

from __future__ import annotations

import argparse
import hashlib
import json
import re
import shutil
import sys
import urllib.request
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

import yaml

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT / "scripts"))

import index_lib as lib  # noqa: E402


def load_validator(schema_path: Path):
    try:
        from jsonschema import Draft202012Validator  # type: ignore
    except ImportError as exc:  # pragma: no cover
        raise SystemExit("jsonschema is required: use docs/requirements.txt via uvx") from exc
    schema = lib.load_json(schema_path)
    return Draft202012Validator(schema)


def validate_products(
    products_dir: Path = lib.PRODUCTS_DIR,
    schema_path: Path = lib.INDEX_DIR / "schema" / "product.schema.json",
) -> list[dict[str, Any]]:
    products = lib.load_products(products_dir)
    validator = load_validator(schema_path)
    errors: list[str] = []
    for product in products:
        candidate = {k: v for k, v in product.items() if not k.startswith("_")}
        for error in sorted(validator.iter_errors(candidate), key=lambda e: list(e.absolute_path)):
            location = "/".join(str(p) for p in error.absolute_path) or "(root)"
            errors.append(f"{product.get('id', '?')}: {location}: {error.message}")
        for index, case in enumerate(product.get("cases") or []):
            if case.get("harness") in lib.MOBILE_HARNESSES:
                if case.get("harness") == "mobile-android" and not case.get("api_level"):
                    errors.append(f"{product.get('id', '?')}: cases[{index}]: api_level is required for Android mobile cases")
                if case.get("harness") == "mobile-ios" and not case.get("ios_version"):
                    errors.append(f"{product.get('id', '?')}: cases[{index}]: ios_version is required for iOS mobile cases")
                if case.get("harness") == "mobile-flutter" and not (case.get("api_level") or case.get("ios_version")):
                    errors.append(f"{product.get('id', '?')}: cases[{index}]: Flutter cases need api_level or ios_version")
                if case.get("api_level") and not case.get("image_flavor"):
                    errors.append(f"{product.get('id', '?')}: cases[{index}]: image_flavor is required for Android mobile cases")
                if case.get("evidence_level") and case.get("evidence_level") not in lib.MOBILE_EVIDENCE_LEVELS:
                    errors.append(f"{product.get('id', '?')}: cases[{index}]: evidence_level must be emulator, simulator or device")
            if case.get("config") != "default":
                for field in ("config_file", "config_doc", "config_label"):
                    if not case.get(field):
                        errors.append(
                            f"{product.get('id', '?')}: cases[{index}]: {field} is required when config != default"
                        )
                if case.get("config_file"):
                    try:
                        lib.find_config_file(str(case["config_file"]))
                    except FileNotFoundError as exc:
                        errors.append(f"{product.get('id', '?')}: {exc}")
    try:
        lib.all_case_keys(products)
    except ValueError as exc:
        errors.append(str(exc))
    if errors:
        raise SystemExit("product validation failed:\n  - " + "\n  - ".join(errors))
    return products


def validate_v2_rows(data: dict[str, Any]) -> list[str]:
    """Measurement-rules v2 gate for every row marked methodology_version 2.

    Existing v1 rows keep methodology_version 1 and are tracked in
    index/results/evidence/gap-report-v2.md instead of being relabelled.
    """
    import gap_report_v2

    errors: list[str] = []
    for row in data.get("results", []):
        key = str(row.get("key") or "?")
        version = str(row.get("methodology_version") or "")
        if version not in ("1", "2"):
            errors.append(f"{key}: missing methodology_version (expected 1 or 2)")
            continue
        if version != "2":
            continue
        json.dumps(row)  # keep row serialisable before evidence helpers
        latest_row = dict(row)
        raw = gap_report_v2._raw_report(latest_row)
        receipt = gap_report_v2._receipt(latest_row)
        missing = gap_report_v2._missing_for(latest_row, raw, receipt)
        for item in missing:
            if item.startswith("B12 "):
                continue
            errors.append(f"{key}: v2 evidence missing {item}")
    return errors


def validate_results(
    results_path: Path = lib.LATEST_PATH,
    schema_path: Path = lib.INDEX_DIR / "schema" / "result.schema.json",
) -> None:
    data = lib.load_results(results_path)
    validator = load_validator(schema_path)
    errors = [
        f"{'/'.join(str(p) for p in error.absolute_path) or '(root)'}: {error.message}"
        for error in sorted(validator.iter_errors(data), key=lambda e: list(e.absolute_path))
    ]
    mobile_errors = validate_mobile_results(data)
    errors.extend(mobile_errors)
    errors.extend(validate_v2_rows(data))
    if errors:
        raise SystemExit("result validation failed:\n  - " + "\n  - ".join(errors))


def _raw_strings(value: Any) -> list[str]:
    if isinstance(value, str):
        return [value]
    if isinstance(value, dict):
        out: list[str] = []
        for item in value.values():
            out.extend(_raw_strings(item))
        return out
    if isinstance(value, list):
        out = []
        for item in value:
            out.extend(_raw_strings(item))
        return out
    return []


def _signature_evidence(raw: dict[str, Any]) -> dict[str, Any]:
    if isinstance(raw.get("signature_evidence"), dict):
        return raw["signature_evidence"]
    for finding in raw.get("findings") or []:
        if isinstance(finding, dict) and isinstance(finding.get("signature_evidence"), dict):
            return finding["signature_evidence"]
    return {}


def _chain_evidence(raw: dict[str, Any], chain_name: str) -> dict[str, Any]:
    evidence = _signature_evidence(raw)
    value = evidence.get(chain_name)
    if isinstance(value, dict):
        return value
    if chain_name == "mldsa_chain" and any(
        key in evidence for key in ("server_log", "client_stdout", "client_stderr", "signature_algorithms")
    ):
        return evidence
    return {}


def _evidence_ref_exists(ref: str) -> bool:
    ref = str(ref or "").strip()
    if not ref:
        return False
    if ref.startswith(("http://", "https://", "/")):
        return True
    path = ROOT / ref
    return path.exists() or (ROOT / "index/results/evidence" / ref).exists()


def _clienthello_capture(value: Any) -> dict[str, Any] | None:
    if not isinstance(value, dict):
        return None
    hello = value.get("clienthello") if isinstance(value.get("clienthello"), dict) else value
    groups = hello.get("supported_groups")
    if isinstance(groups, list) and any(str(g).strip() for g in groups):
        return hello
    return None


def validate_mobile_results(data: dict[str, Any]) -> list[str]:
    errors: list[str] = []
    for row in data.get("results", []):
        key = str(row.get("key") or "?")
        level = str(row.get("evidence_level") or "")
        mobile = level in lib.MOBILE_EVIDENCE_LEVELS or str(row.get("key") or "").split("/", 1)[0] in {
            "android-platform", "okhttp", "cronet", "android-webview",
            "flutter-android", "ios-platform", "ios-network-fw", "flutter-ios",
        }
        if not mobile:
            continue
        if level not in lib.MOBILE_EVIDENCE_LEVELS:
            errors.append(f"{key}: mobile result evidence_level must be emulator, simulator or device")
        if not str(row.get("platform_image_id") or "").strip():
            errors.append(f"{key}: mobile result requires platform_image_id")
        verdict = str(row.get("verdict") or "")
        hello = _clienthello_capture(row.get("clienthello")) or _clienthello_capture(row)
        if not hello:
            raw_rel = row.get("raw_report")
            raw_path = ROOT / str(raw_rel) if raw_rel else None
            raw = None
            if raw_path and raw_path.exists():
                try:
                    raw = json.loads(raw_path.read_text(encoding="utf-8"))
                except (OSError, json.JSONDecodeError):
                    raw = None
            if isinstance(raw, dict):
                for finding in raw.get("findings") or []:
                    if not isinstance(finding, dict):
                        continue
                    hello = _clienthello_capture(finding) or _clienthello_capture(finding.get("evidence"))
                    if hello:
                        break
                if not hello:
                    hello = _clienthello_capture(raw.get("clienthello"))
            if not hello and not (verdict == "unknown" and str(row.get("boot_log") or "").strip()):
                errors.append(f"{key}: mobile verdict requires a captured ClientHello")
        if not row.get("run_url"):
            errors.append(f"{key}: mobile result requires a CI run_url")
        if not row.get("raw_report") and not (verdict == "unknown" and str(row.get("boot_log") or "").strip()):
            errors.append(f"{key}: mobile result requires a raw_report")
        kind = row.get("tls_stack_kind")
        if kind is not None:
            if kind not in ("platform", "bundled"):
                errors.append(f"{key}: tls_stack_kind must be platform or bundled")
            evidence = row.get("tls_stack_evidence")
            oldest = _clienthello_capture((evidence or {}).get("oldest") if isinstance(evidence, dict) else None)
            newest = _clienthello_capture((evidence or {}).get("newest") if isinstance(evidence, dict) else None)
            if not oldest or not newest:
                errors.append(f"{key}: tls_stack_kind requires two captured ClientHellos (oldest and newest)")
            elif kind in ("platform", "bundled"):
                expected = lib.decide_tls_stack_kind(
                    [str(x) for x in oldest.get("supported_groups") or []],
                    [str(x) for x in newest.get("supported_groups") or []],
                )
                if kind != expected:
                    errors.append(f"{key}: tls_stack_kind {kind!r} does not match the two ClientHello captures (expected {expected!r})")
    return errors


def _validate_manual_review(key: str, row: dict[str, Any], raw_path: Path | None, errors: list[str]) -> dict[str, Any] | None:
    review = row.get("manual_review")
    if review is None:
        return None
    if not isinstance(review, dict):
        errors.append(f"{key}: manual_review must be an object")
        return None
    for field in ("status", "reason", "evidence", "reviewed_at"):
        if not str(review.get(field) or "").strip():
            errors.append(f"{key}: manual_review.{field} is required")
    evidence_ref = str(review.get("evidence") or "").strip()
    if evidence_ref and not _evidence_ref_exists(evidence_ref):
        errors.append(f"{key}: manual_review.evidence does not exist: {evidence_ref}")
    if not raw_path or not raw_path.exists():
        errors.append(f"{key}: manual_review row has no raw report")
    return review


def _validate_chain_result(
    key: str,
    chain_name: str,
    label: str,
    chain: Any,
    evidence: dict[str, Any],
    errors: list[str],
    no_mldsa_offered: bool = False,
) -> None:
    if not isinstance(chain, dict):
        errors.append(f"{key}: missing {chain_name} result")
        return
    verdict = str(chain.get("signature_verdict") or "")
    detail = str(chain.get("signature_detail") or "").strip()
    stop_point = str(chain.get("stop_point") or "")
    if verdict not in ("ready", "partial", "not_ready", "unknown", "interop_gap", "not_measured"):
        errors.append(f"{key}: {chain_name} has an invalid signature_verdict {verdict!r}")
    if not detail:
        errors.append(f"{key}: {chain_name} has an empty signature_detail")
    if verdict == "ready":
        if stop_point != "completed":
            errors.append(f"{key}: ready {chain_name} has stop_point {stop_point!r}, expected completed")
    elif stop_point == "before_server_hello":
        expected_detail = lib.NO_MLDSA_DETAIL if no_mldsa_offered else lib.NO_COMMON_SIGALG_DETAIL
        if detail != expected_detail:
            errors.append(f"{key}: {chain_name} before_server_hello wording is invalid")
    elif stop_point == "after_certificate":
        if not detail.startswith("Client rejected the ML-DSA certificate: "):
            errors.append(f"{key}: {chain_name} after_certificate wording is invalid")
    elif stop_point == "after_certificate_verify":
        if not detail.startswith("Client rejected the ML-DSA handshake signature: "):
            errors.append(f"{key}: {chain_name} after_certificate_verify wording is invalid")
    elif stop_point == "before_client_hello":
        if not (detail.startswith("Could not test:") or "CA load failed" in detail):
            errors.append(f"{key}: {chain_name} before_client_hello wording is invalid")
    else:
        errors.append(f"{key}: {chain_name} has an unknown stop_point {stop_point!r}")
    if stop_point in ("before_server_hello", "before_client_hello") and "Cannot verify an ML-DSA certificate" in detail:
        errors.append(f"{key}: {chain_name} says client cannot verify a certificate the server never sent")
    if "load an ML-DSA key" in detail.lower():
        errors.append(f"{key}: {chain_name} uses server load wording")
    if not evidence:
        errors.append(f"{key}: {chain_name} has no captured evidence in the raw report")
    elif not str(evidence.get("server_log") or "").strip():
        errors.append(f"{key}: {chain_name} has no captured server log in the raw report")


def validate_signature_evidence(results_path: Path = lib.LATEST_PATH) -> None:
    data = lib.load_results(results_path)
    errors: list[str] = validate_mobile_results(data)
    for row in data.get("results", []):
        key = str(row.get("key") or "")
        role = str(row.get("role") or "")
        verdict = str(row.get("signature_verdict") or "")
        detail = str(row.get("signature_detail") or "").strip()
        raw_rel = row.get("raw_report")
        raw_path = ROOT / str(raw_rel) if raw_rel else None
        raw: dict[str, Any] | None = None
        if raw_path and raw_path.exists():
            try:
                loaded = json.loads(raw_path.read_text(encoding="utf-8"))
                if isinstance(loaded, dict):
                    raw = loaded
            except (json.JSONDecodeError, OSError):
                errors.append(f"{key}: raw report is not readable JSON")
        review = _validate_manual_review(key, row, raw_path, errors)
        if role == "client":
            algorithms = row.get("signature_algorithms")
            mldsa_algorithms = row.get("mldsa_signature_algorithms")
            if not isinstance(algorithms, list):
                errors.append(f"{key}: client row has no signature_algorithms list")
                algorithms_list: list[str] = []
            else:
                algorithms_list = [str(item) for item in algorithms if str(item)]
            if not isinstance(mldsa_algorithms, list):
                errors.append(f"{key}: client row has no mldsa_signature_algorithms list")
                mldsa_list: list[str] = []
            else:
                mldsa_list = [str(item) for item in mldsa_algorithms if str(item)]
            if mldsa_list != lib.mldsa_signature_algorithms(algorithms_list):
                errors.append(f"{key}: mldsa_signature_algorithms does not match the ClientHello list")
            mldsa_evidence = _chain_evidence(raw or {}, "mldsa_chain")
            mixed_evidence = _chain_evidence(raw or {}, "mixed_chain")
            if algorithms_list:
                evidence_list = mldsa_evidence.get("signature_algorithms") if isinstance(mldsa_evidence.get("signature_algorithms"), list) else []
                if [str(item) for item in evidence_list] != algorithms_list:
                    errors.append(f"{key}: signature_algorithms does not match the raw report evidence")
            if "signature_algorithms_cert" not in row:
                errors.append(f"{key}: client row has no signature_algorithms_cert field")
            cert_algorithms = row.get("signature_algorithms_cert")
            cert_mldsa = row.get("mldsa_signature_algorithms_cert")
            if cert_algorithms is not None and not isinstance(cert_algorithms, list):
                errors.append(f"{key}: signature_algorithms_cert must be a list or null")
            elif cert_algorithms is not None and cert_mldsa != lib.mldsa_signature_algorithms([str(x) for x in cert_algorithms]):
                errors.append(f"{key}: mldsa_signature_algorithms_cert does not match the extension list")
            if cert_algorithms is None and cert_mldsa is not None:
                errors.append(f"{key}: absent signature_algorithms_cert must have null mldsa_signature_algorithms_cert")
            if mldsa_evidence:
                if "signature_algorithms_cert" not in mldsa_evidence:
                    errors.append(f"{key}: raw report evidence has no signature_algorithms_cert field")
                elif mldsa_evidence.get("signature_algorithms_cert") != cert_algorithms:
                    errors.append(f"{key}: signature_algorithms_cert does not match the raw report evidence")
                server_log = str(mldsa_evidence.get("server_log") or "")
                if cert_algorithms is None and "extension_type=signature_algorithms_cert(50)" in server_log:
                    errors.append(f"{key}: signature_algorithms_cert is null but the extension is present in the trace")
                if cert_algorithms is not None and "extension_type=signature_algorithms_cert(50)" not in server_log:
                    errors.append(f"{key}: signature_algorithms_cert is non-null but the extension is absent from the trace")
            no_mldsa = not bool(mldsa_list) and bool(algorithms_list or cert_algorithms is not None)
            _validate_chain_result(key, "mldsa_chain", "ML-DSA chain", row.get("signature_mldsa_chain"), mldsa_evidence, errors, no_mldsa)
            _validate_chain_result(key, "mixed_chain", "ML-DSA leaf, classical CA", row.get("signature_mixed_chain"), mixed_evidence, errors, no_mldsa)
            if verdict == "interop_gap":
                gap = row.get("interop_gap_evidence")
                if not isinstance(gap, dict):
                    errors.append(f"{key}: interop_gap requires interop_gap_evidence")
                else:
                    completed = gap.get("completed") if isinstance(gap.get("completed"), dict) else {}
                    failed = gap.get("failed") if isinstance(gap.get("failed"), dict) else {}
                    for slot, item in (("completed", completed), ("failed", failed)):
                        if not str(item.get("server") or "").strip():
                            errors.append(f"{key}: interop_gap_evidence.{slot}.server is required")
                        if not str(item.get("handshake") or "").strip():
                            errors.append(f"{key}: interop_gap_evidence.{slot}.handshake is required")
                        if not _evidence_ref_exists(str(item.get("evidence") or "")):
                            errors.append(f"{key}: interop_gap_evidence.{slot}.evidence does not exist")
                    if str(completed.get("server") or "") and completed.get("server") == failed.get("server"):
                        errors.append(f"{key}: interop_gap requires completed and failed handshakes against different server implementations")
                chain_verdicts = [
                    str((row.get("signature_mldsa_chain") or {}).get("signature_verdict") or "")
                    if isinstance(row.get("signature_mldsa_chain"), dict) else "",
                    str((row.get("signature_mixed_chain") or {}).get("signature_verdict") or "")
                    if isinstance(row.get("signature_mixed_chain"), dict) else "",
                ]
                if "ready" not in chain_verdicts or not any(v in ("not_ready", "unknown") for v in chain_verdicts):
                    errors.append(f"{key}: interop_gap requires one completed and one failed chain handshake")
            if "ML-DSA-65" in mldsa_list and verdict != "ready":
                if verdict == "interop_gap":
                    pass
                elif verdict == "unknown" and detail.startswith("Could not test"):
                    linked = (
                        bool(review and _evidence_ref_exists(str(review.get("evidence") or "")))
                        or bool(row.get("report_url"))
                    )
                    if not linked:
                        errors.append(f"{key}: could not test with offered ML-DSA-65 requires a linked evidence folder or report")
                else:
                    errors.append(f"{key}: client offers ML-DSA-65 and did not complete; must be interop_gap or could not test with linked evidence")
            if "load an ML-DSA key" in detail.lower():
                errors.append(f"{key}: client signature detail uses server load wording")
            if verdict == "not_ready":
                if detail == lib.NO_COMMON_SIGALG_DETAIL and not mldsa_list and (algorithms_list or cert_algorithms is not None):
                    errors.append(f"{key}: no ML-DSA offered; use {lib.NO_MLDSA_DETAIL!r} instead of the no-common wording")
                if detail == lib.NO_MLDSA_DETAIL and mldsa_list:
                    errors.append(f"{key}: hello offers ML-DSA; reserve {lib.NO_MLDSA_DETAIL!r} for hellos that offer none")
            chain_stops = [
                str((row.get(name) or {}).get("stop_point") or "")
                if isinstance(row.get(name), dict) else ""
                for name in ("signature_mldsa_chain", "signature_mixed_chain")
            ]
            if any(stop in ("before_server_hello", "before_client_hello") for stop in chain_stops) and "Cannot verify an ML-DSA certificate" in detail:
                errors.append(f"{key}: row says client cannot verify a certificate the server never sent")
        if verdict != "not_ready":
            continue
        if not detail:
            errors.append(f"{key}: not_ready signature row has an empty detail")
            continue
        if not raw_path or not raw_path.exists() or raw is None:
            errors.append(f"{key}: not_ready signature row has no raw report")
            continue
        raw_text = raw_path.read_text(encoding="utf-8")
        if review is not None:
            continue
        if role == "client":
            if "ML-DSA-65" in mldsa_list:
                errors.append(f"{key}: client offers ML-DSA-65 and must not be auto-classified not_ready")
            if detail not in _raw_strings(raw) and detail not in raw_text:
                # Client chain wording is captured in the structured signature_test/evidence; check the raw JSON.
                errors.append(f"{key}: signature detail not found in raw report")
        else:
            if detail not in _raw_strings(raw) and detail not in raw_text:
                errors.append(f"{key}: signature detail not found in raw report")
        if "ML-DSA-65 test certificate handshake failed" in detail:
            errors.append(f"{key}: not_ready usage uses a generic default string")
    if errors:
        raise SystemExit("signature evidence validation failed:\n  - " + "\n  - ".join(errors))


def parse_products_arg(value: str | None) -> list[str] | None:
    if not value:
        return None
    items = [item.strip() for item in value.replace(",", " ").split() if item.strip()]
    return items or None


def cmd_validate(args: argparse.Namespace) -> int:
    products = validate_products(Path(args.products_dir), Path(args.schema))
    validate_results(Path(args.results), Path(args.result_schema))
    validate_signature_evidence(Path(args.results))
    print(f"validated {len(products)} product files and {args.results}")
    return 0


def cmd_plan(args: argparse.Namespace) -> int:
    products = validate_products(Path(args.products_dir), Path(args.schema))
    by_id = {p["id"]: p for p in products}
    event = args.event
    selected_ids: list[str]
    if event == "pull_request":
        changed_file = args.changed_files
        changed_text = Path(changed_file).read_text(encoding="utf-8") if changed_file else args.changed_products or ""
        selected_ids = []
        for line in changed_text.replace(",", "\n").splitlines():
            line = line.strip()
            if not line:
                continue
            name = Path(line).name
            if line.startswith("index/products/") and name.endswith(".yaml"):
                pid = name[:-5]
                if pid in by_id and pid not in selected_ids:
                    selected_ids.append(pid)
            elif line.endswith(".yaml") and name[:-5] in by_id and line == name:
                pid = name[:-5]
                if pid not in selected_ids:
                    selected_ids.append(pid)
    else:
        requested = parse_products_arg(args.products)
        if requested is None:
            selected_ids = [p["id"] for p in products]
        else:
            unknown = [pid for pid in requested if pid not in by_id]
            if unknown:
                raise SystemExit(f"unknown product id(s): {', '.join(unknown)}")
            selected_ids = requested

    wanted_keys = {
        item.strip()
        for item in str(getattr(args, "cases", "") or "").replace(",", " ").split()
        if item.strip()
    }
    include: list[dict[str, Any]] = []
    for pid in selected_ids:
        product = by_id[pid]
        # Mobile cases run in the weekly mobile workflow (Android emulator / iOS simulator),
        # not in the container-based index matrix. Unpublished new-product definitions
        # stay out of the matrix until their harness is ready to produce v2 evidence.
        if lib.is_mobile_product(product) or product.get("published", True) is False:
            continue
        for index, case in enumerate(product.get("cases") or []):
            key = lib.case_key(product, case)
            if wanted_keys and key not in wanted_keys:
                continue
            include.append(
                {
                    "product": pid,
                    "case": index,
                    "key": key,
                }
            )
    if wanted_keys:
        found = {item["key"] for item in include}
        missing_keys = sorted(wanted_keys - found)
        if missing_keys:
            raise SystemExit("unknown case key(s): " + ", ".join(missing_keys))
    count = len(include)
    chunk_size = max(1, int(getattr(args, "chunk_size", 8) or 8))
    if count == 0:
        chunks = [{"chunk": 0, "key": "none", "cases": json.dumps([{"product": "_none", "case": 0, "key": "none"}], separators=(",", ":"))}]
    else:
        chunks = []
        for start in range(0, len(include), chunk_size):
            part = include[start : start + chunk_size]
            number = len(chunks) + 1
            chunks.append(
                {
                    "chunk": number,
                    "key": f"chunk-{number}-{len(part)}",
                    "cases": json.dumps(part, separators=(",", ":")),
                }
            )
    matrix = {"include": chunks}
    if args.github_output:
        with Path(args.github_output).open("a", encoding="utf-8") as fh:
            fh.write("matrix=" + json.dumps(matrix, separators=(",", ":")) + "\n")
            fh.write(f"count={count}\n")
            fh.write(f"has_cases={'true' if count else 'false'}\n")
    else:
        print(json.dumps({"matrix": matrix, "count": count, "is_pr": event == "pull_request"}))
    print(f"planned {count} case(s) for event={event}: {', '.join(selected_ids) or 'none'}")
    return 0


def cmd_versions(args: argparse.Namespace) -> int:
    products = lib.load_products(Path(args.products_dir))
    today = datetime.now(timezone.utc).date().isoformat()
    lines = ["## Missing supported versions", ""]
    for product in products:
        source = product.get("versions_source")
        if not source:
            continue
        if "endoflife.date/api/" not in str(source):
            lines.append(f"- **{product['name']}**: versions source is {source} (manual check)")
            continue
        try:
            request = urllib.request.Request(str(source), headers={"User-Agent": "pq-doctor-index"})
            with urllib.request.urlopen(request, timeout=20) as response:
                data = json.load(response)
        except Exception as exc:  # noqa: BLE001 - reporting job must not fail the run
            lines.append(f"- **{product['name']}**: could not read {source}: {exc}")
            continue
        covered = {str(c["version"]) for c in product.get("cases") or []}
        supported: list[str] = []
        for row in data if isinstance(data, list) else []:
            cycle = str(row.get("cycle", "")).strip()
            if not cycle:
                continue
            eol = row.get("eol")
            active = eol is False or (isinstance(eol, str) and eol >= today)
            if active and cycle not in supported:
                supported.append(cycle)
        missing = [cycle for cycle in supported if cycle not in covered]
        if missing:
            lines.append(f"- **{product['name']}**: {', '.join(missing)}")
        else:
            lines.append(f"- **{product['name']}**: none")
    text = "\n".join(lines) + "\n"
    if args.github_summary:
        with Path(args.github_summary).open("a", encoding="utf-8") as fh:
            fh.write(text)
    print(text)
    return 0


def result_slug(key: str) -> str:
    return key.replace("/", "-")


def find_result_files(incoming: Path) -> list[Path]:
    return sorted(incoming.rglob("result.json"))


def stale_now(result: dict[str, Any], stale_days: int, now: datetime) -> bool:
    return lib.is_stale(result, stale_days, now)


def cmd_collect(args: argparse.Namespace) -> int:
    incoming = Path(args.incoming)
    results_dir = Path(args.results_dir)
    results_dir.mkdir(parents=True, exist_ok=True)
    config = lib.load_config(Path(args.config))
    stale_days = int(config.get("stale_days", 30))
    now = lib.parse_datetime(args.now) if args.now else datetime.now(timezone.utc)
    date = args.date or now.strftime("%Y-%m-%d")
    pq_version = args.pq_doctor_version or config.get("pq_doctor_version", "unknown")
    run_url = args.run_url

    previous_path = results_dir / "latest.json"
    previous = lib.load_results(previous_path)
    old_by_key = lib.result_map(previous.get("results", []))

    new_by_key: dict[str, dict[str, Any]] = {}
    raw_sources: dict[str, Path] = {}
    attachment_sources: dict[str, list[Path]] = {}
    result_files = find_result_files(incoming)
    if not result_files:
        raise SystemExit(f"no result.json files found under {incoming}")
    for path in result_files:
        data = lib.load_json(path)
        key = str(data.get("key", ""))
        if not key:
            raise SystemExit(f"{path}: result has no key")
        if key in new_by_key:
            raise SystemExit(f"duplicate result for {key} in {path}")
        new_by_key[key] = data
        raw = path.parent / "raw.json"
        if raw.exists():
            raw_sources[key] = raw
        attachments = [
            item for item in sorted(path.parent.iterdir())
            if item.is_file() and item.name not in {
                "result.json", "raw.json", "error.log", "service.log",
                "boot.log", "gradle-build.log", "signature.json",
                "raw-cnsa2.json", "raw-fips.json",
            }
        ]
        if attachments:
            attachment_sources[key] = attachments

    merged = dict(old_by_key)
    changed: list[dict[str, Any]] = []
    new_cases: list[dict[str, Any]] = []
    became_unknown: list[dict[str, Any]] = []
    raw_destinations: list[tuple[Path, Path]] = []

    for key, new in new_by_key.items():
        old = old_by_key.get(key)
        if new.get("verdict") == "unknown":
            if old and old.get("verdict") != "unknown":
                kept = dict(old)
                kept["last_confirmed"] = old.get("tested_at")
                kept["last_attempt"] = {
                    "tested_at": new.get("tested_at"),
                    "error": new.get("error") or new.get("detail") or "unknown",
                    "run_url": new.get("run_url"),
                }
                merged[key] = kept
                became_unknown.append(
                    {
                        "key": key,
                        "id": new.get("id"),
                        "error": new.get("error") or new.get("detail") or "unknown",
                        "tested_at": new.get("tested_at"),
                    }
                )
            else:
                merged[key] = new
                if old:
                    became_unknown.append(
                        {
                            "key": key,
                            "id": new.get("id"),
                            "error": new.get("error") or new.get("detail") or "unknown",
                            "tested_at": new.get("tested_at"),
                        }
                    )
        else:
            merged[key] = new
            if old is None:
                new_cases.append({"key": key, "id": new.get("id"), "verdict": new.get("verdict")})
            elif old.get("verdict") != new.get("verdict"):
                entry = {
                    "date": date,
                    "key": key,
                    "from": old.get("verdict"),
                    "to": new.get("verdict"),
                    "cause": "",
                    "note": "",
                    "run_url": new.get("run_url") or run_url,
                }
                changed.append(entry)
        # Copy raw report into results/raw/<date>/, updating the record path.
        if key in raw_sources:
            slug = result_slug(key)
            if results_dir.resolve() == lib.RESULTS_DIR.resolve():
                rel = Path("index") / "results" / "raw" / date / f"{slug}.json"
                dest = ROOT / rel
                merged[key]["raw_report"] = rel.as_posix()
            else:
                dest = results_dir / "raw" / date / f"{slug}.json"
                merged[key]["raw_report"] = str(dest)
            raw_destinations.append((raw_sources[key], dest))
        elif new.get("raw_report") and results_dir.resolve() != lib.RESULTS_DIR.resolve():
            # Tests may use an arbitrary directory; keep relative paths usable.
            pass

    for source, dest in raw_destinations:
        dest.parent.mkdir(parents=True, exist_ok=True)
        shutil.copy2(source, dest)
    for key, sources in attachment_sources.items():
        slug = result_slug(key)
        evidence_files = []
        for source in sources:
            if results_dir.resolve() == lib.RESULTS_DIR.resolve():
                rel = Path("index") / "results" / "evidence" / "attachments" / slug / source.name
                dest = ROOT / rel
                recorded = rel.as_posix()
            else:
                dest = results_dir / "evidence" / "attachments" / slug / source.name
                recorded = dest.as_posix()
            dest.parent.mkdir(parents=True, exist_ok=True)
            shutil.copy2(source, dest)
            evidence_files.append({
                "path": recorded,
                "sha256": hashlib.sha256(dest.read_bytes()).hexdigest(),
                "bytes": dest.stat().st_size,
            })
        if evidence_files:
            merged[key]["evidence_files"] = evidence_files

    for result in merged.values():
        result["stale"] = stale_now(result, stale_days, now)

    latest = {
        "schema_version": "1",
        "generated_at": lib.iso_utc(now),
        "pq_doctor_version": pq_version,
        "run_url": run_url or latest_run_url(merged),
        "results": [
            merged[key]
            for key in sorted(merged, key=lambda k: (str(merged[k].get("id", "")), k))
        ],
    }
    (results_dir / "latest.json").write_text(
        json.dumps(latest, indent=2, sort_keys=False) + "\n", encoding="utf-8"
    )
    history_dir = results_dir / "history"
    history_dir.mkdir(parents=True, exist_ok=True)
    (history_dir / f"{date}.json").write_text(
        json.dumps(latest, indent=2, sort_keys=False) + "\n", encoding="utf-8"
    )

    changelog_path = Path(args.changelog)
    entries = lib.load_changelog(changelog_path)
    if changed:
        entries.extend(changed)
        changelog_path.write_text(
            yaml.safe_dump(entries, sort_keys=False, allow_unicode=True), encoding="utf-8"
        )

    summary = {
        "date": date,
        "run_url": run_url,
        "changed": changed,
        "new": new_cases,
        "became_unknown": became_unknown,
        "result_count": len(new_by_key),
        "unknown_count": sum(1 for r in new_by_key.values() if r.get("verdict") == "unknown"),
    }
    if args.diff_json:
        Path(args.diff_json).write_text(json.dumps(summary, indent=2) + "\n", encoding="utf-8")
    markdown = render_diff_markdown(summary)
    if args.summary_out:
        Path(args.summary_out).write_text(markdown + "\n", encoding="utf-8")
    if args.github_summary:
        with Path(args.github_summary).open("a", encoding="utf-8") as fh:
            fh.write(markdown + "\n")
    print(markdown)
    try:
        validate_results(results_dir / "latest.json", Path(args.result_schema))
    except SystemExit as exc:
        print(str(exc), file=sys.stderr)
        return 1
    return 0


def latest_run_url(results: dict[str, dict[str, Any]]) -> str | None:
    urls = [str(r.get("run_url")) for r in results.values() if r.get("run_url")]
    return urls[0] if urls else None


def render_diff_markdown(summary: dict[str, Any]) -> str:
    lines = [
        f"## Index run {summary.get('date')}",
        "",
        f"- cases run: {summary.get('result_count', 0)}",
        f"- unknown: {summary.get('unknown_count', 0)}",
        "",
        "### Changed verdicts",
        "",
    ]
    if summary.get("changed"):
        lines.append("| Key | From | To | Cause |")
        lines.append("|---|---|---|---|")
        for item in summary["changed"]:
            lines.append(
                f"| `{item['key']}` | {item['from']} | {item['to']} | {item.get('cause') or 'pending'} |"
            )
    else:
        lines.append("None.")
    lines.extend(["", "### New cases", ""])
    if summary.get("new"):
        lines.append("| Key | Verdict |")
        lines.append("|---|---|")
        for item in summary["new"]:
            lines.append(f"| `{item['key']}` | {item.get('verdict')} |")
    else:
        lines.append("None.")
    lines.extend(["", "### Became unknown", ""])
    if summary.get("became_unknown"):
        lines.append("| Key | Error |")
        lines.append("|---|---|")
        for item in summary["became_unknown"]:
            lines.append(f"| `{item['key']}` | {lib.markdown_cell(item.get('error'))} |")
    else:
        lines.append("None.")
    lines.append("")
    return "\n".join(lines)


def cmd_diff(args: argparse.Namespace) -> int:
    old = lib.load_results(Path(args.old))
    new = lib.load_results(Path(args.new))
    old_map = lib.result_map(old.get("results", []))
    new_map = lib.result_map(new.get("results", []))
    changed, new_cases, unknown = [], [], []
    for key, item in new_map.items():
        prev = old_map.get(key)
        if prev is None:
            new_cases.append({"key": key, "id": item.get("id"), "verdict": item.get("verdict")})
        elif prev.get("verdict") != item.get("verdict"):
            changed.append(
                {
                    "key": key,
                    "from": prev.get("verdict"),
                    "to": item.get("verdict"),
                    "cause": "",
                }
            )
        if item.get("verdict") == "unknown":
            unknown.append(
                {
                    "key": key,
                    "id": item.get("id"),
                    "error": item.get("error") or item.get("detail") or "unknown",
                    "tested_at": item.get("tested_at"),
                }
            )
    summary = {
        "date": str(new.get("generated_at") or "")[:10],
        "changed": changed,
        "new": new_cases,
        "became_unknown": unknown,
        "result_count": len(new_map),
        "unknown_count": sum(1 for r in new_map.values() if r.get("verdict") == "unknown"),
    }
    md = render_diff_markdown(summary)
    if args.json:
        print(json.dumps(summary, indent=2))
    else:
        print(md)
    if args.summary_out:
        Path(args.summary_out).write_text(md + "\n", encoding="utf-8")
    return 0


def cmd_check_changelog(args: argparse.Namespace) -> int:
    entries = lib.load_changelog(Path(args.file))
    errors: list[str] = []
    for i, entry in enumerate(entries):
        if not isinstance(entry, dict):
            errors.append(f"entry {i}: must be a mapping")
            continue
        for field in ("date", "key", "from", "to", "cause", "run_url"):
            if not entry.get(field):
                errors.append(f"{entry.get('key', f'entry {i}')}: missing {field}")
        cause = entry.get("cause")
        if cause and cause not in ("software", "tool", "harness"):
            errors.append(f"{entry.get('key')}: cause must be software, tool or harness, got {cause!r}")
    if errors:
        print("changelog check failed:", file=sys.stderr)
        for error in errors:
            print(f"  - {error}", file=sys.stderr)
        return 1
    print(f"changelog valid: {len(entries)} entries")
    return 0


def cmd_check_notices(args: argparse.Namespace) -> int:
    config = lib.load_config(Path(args.config))
    notice_days = int(config.get("notice_days", 0))
    notices = lib.load_notices(Path(args.notices))
    products = {p["id"]: p for p in lib.load_products(Path(args.products_dir))}
    latest = lib.load_results(Path(args.results))
    now = lib.parse_datetime(args.now) if args.now else datetime.now(timezone.utc)
    not_ready_products = sorted(
        {
            str(r.get("id"))
            for r in latest.get("results", [])
            if r.get("verdict") == "not_ready"
        }
    )
    errors: list[str] = []
    if notice_days > 0:
        for pid in not_ready_products:
            if pid not in products:
                continue
            notice = notices.get(pid)
            if not notice:
                errors.append(f"{pid}: first not_ready verdict needs a notice in index/notices.yaml")
                continue
            notified = lib.parse_datetime(str(notice.get("notified_at", "")) + "T00:00:00Z" if len(str(notice.get("notified_at", ""))) == 10 else str(notice.get("notified_at", "")))
            if not notified:
                errors.append(f"{pid}: notice has no valid notified_at")
                continue
            if (now - notified).days < notice_days:
                errors.append(
                    f"{pid}: notice period has not elapsed ({notice_days} days; notified {notified.date()})"
                )
    if errors:
        print("notice check failed:", file=sys.stderr)
        for error in errors:
            print(f"  - {error}", file=sys.stderr)
        return 1
    print(f"notice check ok: {len(not_ready_products)} not_ready product(s), notice_days={notice_days}")
    return 0


def cmd_stale(args: argparse.Namespace) -> int:
    config = lib.load_config(Path(args.config))
    stale_days = int(config.get("stale_days", 30))
    now = lib.parse_datetime(args.now) if args.now else datetime.now(timezone.utc)
    results_path = Path(args.results)
    data = lib.load_results(results_path)
    stale = []
    for result in data.get("results", []):
        is_stale = lib.is_stale(result, stale_days, now)
        result["stale"] = is_stale
        if is_stale:
            stale.append(result)
    if args.rewrite:
        results_path.write_text(json.dumps(data, indent=2) + "\n", encoding="utf-8")
    lines = [
        f"## Stale cases (older than {stale_days} days)",
        "",
        f"{len(stale)} case(s) stale as of {now.date().isoformat()}.",
    ]
    for result in stale:
        lines.append(f"- `{result['key']}` last tested {str(result.get('tested_at', ''))[:10]}")
    text = "\n".join(lines) + "\n"
    if args.github_summary:
        with Path(args.github_summary).open("a", encoding="utf-8") as fh:
            fh.write(text)
    print(text)
    return 0


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    sub = parser.add_subparsers(dest="command", required=True)

    p = sub.add_parser("validate")
    p.add_argument("--products-dir", default=str(lib.PRODUCTS_DIR))
    p.add_argument("--schema", default=str(lib.INDEX_DIR / "schema" / "product.schema.json"))
    p.add_argument("--results", default=str(lib.LATEST_PATH))
    p.add_argument("--result-schema", default=str(lib.INDEX_DIR / "schema" / "result.schema.json"))
    p.set_defaults(func=cmd_validate)

    p = sub.add_parser("plan")
    p.add_argument("--event", default="workflow_dispatch")
    p.add_argument("--products", default="")
    p.add_argument("--changed-files", default="")
    p.add_argument("--changed-products", default="")
    p.add_argument("--cases", default="")
    p.add_argument("--chunk-size", type=int, default=8)
    p.add_argument("--products-dir", default=str(lib.PRODUCTS_DIR))
    p.add_argument("--schema", default=str(lib.INDEX_DIR / "schema" / "product.schema.json"))
    p.add_argument("--github-output", default="")
    p.set_defaults(func=cmd_plan)

    p = sub.add_parser("versions")
    p.add_argument("--products-dir", default=str(lib.PRODUCTS_DIR))
    p.add_argument("--github-summary", default="")
    p.set_defaults(func=cmd_versions)

    p = sub.add_parser("collect")
    p.add_argument("--incoming", required=True)
    p.add_argument("--results-dir", default=str(lib.RESULTS_DIR))
    p.add_argument("--changelog", default=str(lib.CHANGELOG_PATH))
    p.add_argument("--config", default=str(lib.CONFIG_PATH))
    p.add_argument("--result-schema", default=str(lib.INDEX_DIR / "schema" / "result.schema.json"))
    p.add_argument("--date", default="")
    p.add_argument("--now", default="")
    p.add_argument("--run-url", default="")
    p.add_argument("--pq-doctor-version", default="")
    p.add_argument("--diff-json", default="")
    p.add_argument("--summary-out", default="")
    p.add_argument("--github-summary", default="")
    p.set_defaults(func=cmd_collect)

    p = sub.add_parser("diff")
    p.add_argument("--old", required=True)
    p.add_argument("--new", required=True)
    p.add_argument("--json", action="store_true")
    p.add_argument("--summary-out", default="")
    p.set_defaults(func=cmd_diff)

    p = sub.add_parser("check-changelog")
    p.add_argument("--file", default=str(lib.CHANGELOG_PATH))
    p.set_defaults(func=cmd_check_changelog)

    p = sub.add_parser("check-notices")
    p.add_argument("--notices", default=str(lib.NOTICES_PATH))
    p.add_argument("--results", default=str(lib.LATEST_PATH))
    p.add_argument("--config", default=str(lib.CONFIG_PATH))
    p.add_argument("--products-dir", default=str(lib.PRODUCTS_DIR))
    p.add_argument("--now", default="")
    p.set_defaults(func=cmd_check_notices)

    p = sub.add_parser("stale")
    p.add_argument("--results", default=str(lib.LATEST_PATH))
    p.add_argument("--config", default=str(lib.CONFIG_PATH))
    p.add_argument("--now", default="")
    p.add_argument("--rewrite", action="store_true")
    p.add_argument("--github-summary", default="")
    p.set_defaults(func=cmd_stale)

    args = parser.parse_args()
    return int(args.func(args))


if __name__ == "__main__":
    raise SystemExit(main())
