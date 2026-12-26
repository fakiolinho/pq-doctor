"""Shared helpers for the Post-Quantum Index generator and CI scripts."""

from __future__ import annotations

import json
import re
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

import yaml

ROOT = Path(__file__).resolve().parents[1]
INDEX_DIR = ROOT / "index"
PRODUCTS_DIR = INDEX_DIR / "products"
RESULTS_DIR = INDEX_DIR / "results"
CONFIG_PATH = INDEX_DIR / "config.yaml"
CHANGELOG_PATH = INDEX_DIR / "changelog.yaml"
NOTICES_PATH = INDEX_DIR / "notices.yaml"
LATEST_PATH = RESULTS_DIR / "latest.json"
DOCS_INDEX_DIR = ROOT / "docs" / "pq-index"

CATEGORY_LABELS = {
    "linux": "Linux distributions",
    "ssh": "SSH",
    "crypto-libraries": "Cryptographic libraries",
    "web": "Web servers and proxies",
    "http-clients": "HTTP clients",
    "databases": "Databases and caches",
    "messaging": "Messaging and coordination",
    "operating-systems": "Desktop and server operating systems",
    "voice": "Voice",
    "vpn": "VPN",
    "languages": "Languages and runtimes",
    "kubernetes": "Kubernetes",
}

CATEGORY_ORDER = list(CATEGORY_LABELS)

HEADLINE_READY_DEFAULT = "PQ ready by default"
HEADLINE_READY_CONFIG = "PQ ready after configuration"
HEADLINE_NOT_READY = "Not PQ ready"
HEADLINE_UNKNOWN = "Could not test"
HEADLINE_UNTESTED = "Untested"

VERDICT_LABELS = {
    "ready": "PQ ready",
    "partial": "Partly PQ ready",
    "not_ready": "Not PQ ready",
    "unknown": "Could not judge",
    "untested": "Untested",
}


def load_yaml(path: Path) -> Any:
    with path.open(encoding="utf-8") as fh:
        data = yaml.safe_load(fh)
    return data


def load_json(path: Path) -> Any:
    with path.open(encoding="utf-8") as fh:
        return json.load(fh)


def load_config(path: Path = CONFIG_PATH) -> dict[str, Any]:
    return load_yaml(path) or {}


def load_products(directory: Path = PRODUCTS_DIR) -> list[dict[str, Any]]:
    products: list[dict[str, Any]] = []
    for path in sorted(directory.glob("*.yaml")):
        product = load_yaml(path) or {}
        if not isinstance(product, dict):
            raise ValueError(f"{path}: product definition must be a mapping")
        product.setdefault("asserted", [])
        product["_file"] = str(path.relative_to(ROOT)) if path.is_relative_to(ROOT) else str(path)
        products.append(product)
    return products


def load_results(path: Path = LATEST_PATH) -> dict[str, Any]:
    if not path.exists():
        return {
            "schema_version": "1",
            "generated_at": None,
            "pq_doctor_version": None,
            "run_url": None,
            "results": [],
        }
    data = load_json(path)
    if not isinstance(data, dict):
        raise ValueError(f"{path}: result file must be an object")
    data.setdefault("results", [])
    return data


def load_changelog(path: Path = CHANGELOG_PATH) -> list[dict[str, Any]]:
    if not path.exists():
        return []
    data = load_yaml(path)
    if data is None:
        return []
    if not isinstance(data, list):
        raise ValueError(f"{path}: changelog must be a list")
    return data


def load_notices(path: Path = NOTICES_PATH) -> dict[str, Any]:
    if not path.exists():
        return {}
    data = load_yaml(path)
    return data or {}


def parse_datetime(value: str | None) -> datetime | None:
    if not value:
        return None
    text = value.strip()
    if text.endswith("Z"):
        text = text[:-1] + "+00:00"
    dt = datetime.fromisoformat(text)
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    return dt.astimezone(timezone.utc)


def iso_utc(dt: datetime | None = None) -> str:
    dt = (dt or datetime.now(timezone.utc)).astimezone(timezone.utc)
    return dt.replace(microsecond=0).isoformat().replace("+00:00", "Z")


def platform_family(case: dict[str, Any]) -> str:
    if case.get("platform_family"):
        return str(case["platform_family"])
    harness = case.get("harness", "")
    if harness in ("host", "server-tls", "server-ssh", "client-tls"):
        platform = str(case.get("platform", ""))
        if platform.startswith(("docker.io/", "ghcr.io/", "quay.io/")):
            return "docker"
        if "/" in platform and ":" in platform:
            return "docker"
        return "image"
    if harness == "cluster":
        return "k8s"
    if harness == "os-runner":
        return "os"
    platform = str(case.get("platform", "unknown")).split(":", 1)[0]
    return re.sub(r"[^a-z0-9-]+", "-", platform.lower()).strip("-") or "unknown"


def case_variant(case: dict[str, Any]) -> str:
    return str(case.get("variant") or platform_family(case))


def case_key(product: dict[str, Any], case: dict[str, Any]) -> str:
    return f"{product['id']}/{case['version']}/{case['role']}/{case['config']}/{case_variant(case)}"


def all_case_keys(products: list[dict[str, Any]]) -> dict[str, tuple[str, dict[str, Any]]]:
    keys: dict[str, tuple[str, dict[str, Any]]] = {}
    duplicates: list[str] = []
    for product in products:
        for case in product.get("cases") or []:
            key = case_key(product, case)
            if key in keys:
                duplicates.append(key)
            else:
                keys[key] = (product["id"], case)
    if duplicates:
        raise ValueError("duplicate case keys: " + ", ".join(sorted(set(duplicates))))
    return keys


def find_case(products: list[dict[str, Any]], key: str) -> tuple[dict[str, Any], dict[str, Any]]:
    for product in products:
        for case in product.get("cases") or []:
            if case_key(product, case) == key:
                return product, case
    raise KeyError(f"unknown case key: {key}")


def verdict_from_status(status: str) -> str:
    return {
        "pq": "ready",
        "partial": "partial",
        "not_pq": "not_ready",
        "unknown": "unknown",
    }.get(status, "unknown")


def status_from_verdict(verdict: str) -> str:
    return {
        "ready": "pq",
        "partial": "partial",
        "not_ready": "not_pq",
        "unknown": "unknown",
    }.get(verdict, "unknown")


def select_finding(report: dict[str, Any], case: dict[str, Any]) -> dict[str, Any]:
    findings = report.get("findings") if isinstance(report, dict) else None
    if not isinstance(findings, list) or not findings:
        raise ValueError("pq-doctor report has no findings")
    wanted_check = case.get("check")
    wanted_layer = case.get("layer")
    if wanted_layer:
        matches = [f for f in findings if f.get("layer") == wanted_layer]
        if wanted_check:
            narrowed = [f for f in matches if f.get("check") == wanted_check]
            if narrowed:
                matches = narrowed
        if len(matches) == 1:
            return matches[0]
        if len(matches) > 1:
            raise ValueError(
                f"multiple findings with layer={wanted_layer!r}: "
                + ", ".join(str(f.get("id")) for f in matches)
            )
        raise ValueError(
            f"no finding with layer={wanted_layer!r}; got "
            + ", ".join(sorted({str(f.get("layer")) for f in findings}))
        )
    wanted = wanted_check
    if wanted:
        matches = [f for f in findings if f.get("check") == wanted]
        if len(matches) == 1:
            return matches[0]
        if len(matches) > 1:
            raise ValueError(
                f"multiple findings with check={wanted!r}: "
                + ", ".join(str(f.get("id")) for f in matches)
            )
        raise ValueError(
            f"no finding with check={wanted!r}; got "
            + ", ".join(sorted({str(f.get("check")) for f in findings}))
        )
    if len(findings) == 1:
        return findings[0]
    raise ValueError(
        f"report has {len(findings)} findings; set case.check or case.layer to select one"
    )


def evidence_level_for(finding: dict[str, Any], harness: str, key_exchange: str = "") -> str:
    detail = str(finding.get("detail", "")).lower()
    if "inferred" in detail and "tested" not in detail:
        return "configured"
    if not key_exchange:
        # Library or crypto-policy rows without a negotiated key exchange are configured.
        return "configured"
    if harness in ("host", "os-runner"):
        return "configured" if "inferred" in detail else "negotiated"
    return "negotiated"


def build_result(
    product: dict[str, Any],
    case: dict[str, Any],
    report: dict[str, Any] | None,
    *,
    version_exact: str,
    platform_digest: str,
    tested_at: str,
    run_url: str | None,
    raw_report: str | None,
    pq_doctor_version: str,
    error: str | None = None,
    base_os: str = "",
    tls_library: str = "",
    tls_version: str = "",
    command: str = "",
    test_certificate: bool = False,
    cnsa2_report: dict[str, Any] | None = None,
) -> dict[str, Any]:
    key = case_key(product, case)
    result: dict[str, Any] = {
        "key": key,
        "id": product["id"],
        "version": case["version"],
        "version_exact": version_exact or case["version"],
        "platform": case["platform"],
        "platform_digest": platform_digest or "unrecorded",
        "variant": case_variant(case),
        "role": case["role"],
        "config": case["config"],
        "verdict": "unknown",
        "evidence_level": "negotiated",
        "key_exchange": "",
        "signature": "",
        "detail": "",
        "finding_id": None,
        "pq_doctor_version": pq_doctor_version,
        "tested_at": tested_at,
        "run_url": run_url,
        "raw_report": raw_report,
        "base_os": base_os,
        "tls_library": tls_library,
        "tls_version": tls_version,
        "command": command,
        "test_certificate": bool(test_certificate),
        "cnsa2_verdict": "not_measured",
        "cnsa2_detail": "",
        "cnsa2_key_exchange": "",
    }
    if report is None or error:
        result["detail"] = (error or "test did not produce a pq-doctor report")[:2000]
        result["error"] = result["detail"]
        return result
    try:
        finding = select_finding(report, case)
    except ValueError as exc:
        result["detail"] = str(exc)[:2000]
        result["error"] = result["detail"]
        return result
    evidence = finding.get("evidence") or {}
    detail = str(finding.get("detail") or "")
    key_exchange = str(evidence.get("key_exchange") or "") or key_exchange_from_detail(detail)
    result.update(
        {
            "verdict": verdict_from_status(str(finding.get("status", "unknown"))),
            "evidence_level": evidence_level_for(finding, case.get("harness", ""), key_exchange),
            "key_exchange": key_exchange,
            "signature": str(evidence.get("signature") or ""),
            "detail": detail,
            "finding_id": finding.get("id"),
        }
    )
    if cnsa2_report is not None:
        try:
            cnsa2_finding = select_finding(cnsa2_report, case)
        except ValueError:
            cnsa2_finding = None
        if cnsa2_finding is not None:
            cnsa2_evidence = cnsa2_finding.get("evidence") or {}
            result["cnsa2_verdict"] = verdict_from_status(str(cnsa2_finding.get("status", "unknown")))
            result["cnsa2_detail"] = str(cnsa2_finding.get("detail") or "")
            result["cnsa2_key_exchange"] = str(
                cnsa2_evidence.get("mlkem1024_key_exchange")
                or cnsa2_evidence.get("key_exchange")
                or ""
            )
    elif case.get("harness") == "client-tls":
        result["cnsa2_verdict"] = "not_measured"
        result["cnsa2_detail"] = "Client-side CNSA 2.0 (pure ML-KEM-1024) is not measured by this harness."
    if case.get("config") == "cnsa2" and result.get("cnsa2_verdict") == "ready":
        cnsa_kex = str(result.get("cnsa2_key_exchange") or "MLKEM1024")
        fallback = str(result.get("key_exchange") or "classical")
        result["verdict"] = "ready"
        result["key_exchange"] = cnsa_kex
        result["evidence_level"] = "negotiated"
        result["detail"] = (
            f"CNSA 2.0 profile selects pure {cnsa_kex}; "
            f"the default pq probe offers hybrid groups first and falls back to {fallback}."
        )
    return result


def load_usage_weights() -> dict[str, Any]:
    path = INDEX_DIR / "usage" / "weights.json"
    if not path.exists():
        return {"captured_at": "", "products": {}}
    try:
        return json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError):
        return {"captured_at": "", "products": {}}


def current_data_v1() -> dict[str, Any]:
    config = load_config()
    base = str(config.get("site_url") or "https://postquantumindex.org/")
    if not base.endswith("/"):
        base += "/"
    latest = load_results()
    results = result_map(latest.get("results", []))
    return build_data_v1(
        [p for p in load_products() if p.get("published", True) is not False],
        latest,
        results,
        load_usage_weights(),
        base,
    )


def version_sort_key(version: str) -> tuple[Any, ...]:
    parts = re.findall(r"\d+|[A-Za-z]+", str(version))
    key: list[Any] = []
    for part in parts:
        if part.isdigit():
            key.append((0, int(part)))
        else:
            key.append((1, part.lower()))
    return tuple(key)


def result_map(results: list[dict[str, Any]]) -> dict[str, dict[str, Any]]:
    return {str(r["key"]): r for r in results}


def is_stale(result: dict[str, Any], stale_days: int, now: datetime) -> bool:
    if result.get("stale") is True:
        return True
    tested = parse_datetime(result.get("tested_at"))
    if not tested or stale_days <= 0:
        return False
    return (now - tested).days > stale_days


def product_versions(product: dict[str, Any]) -> list[str]:
    seen: dict[str, None] = {}
    for case in product.get("cases") or []:
        seen.setdefault(str(case["version"]), None)
    return sorted(seen, key=version_sort_key)


def cases_for_version(product: dict[str, Any], version: str) -> list[dict[str, Any]]:
    return [c for c in product.get("cases") or [] if str(c["version"]) == str(version)]


def headline_for_version(
    product: dict[str, Any],
    version: str,
    results: dict[str, dict[str, Any]],
) -> dict[str, Any]:
    cases = cases_for_version(product, version)
    default_results: list[dict[str, Any]] = []
    named_results: list[dict[str, Any]] = []
    for case in cases:
        result = results.get(case_key(product, case))
        if not result:
            continue
        if case.get("config") == "default":
            default_results.append(result)
        else:
            named_results.append(result)
    all_results = default_results + named_results
    if not all_results:
        return {
            "headline": HEADLINE_UNTESTED,
            "default_verdict": None,
            "config_verdict": None,
            "key_exchange": "",
            "signature": "",
            "last_tested": None,
            "tested_count": 0,
            "total_count": len(cases),
        }
    default_ready = bool(default_results) and all(
        r.get("verdict") == "ready" for r in default_results
    )
    any_default_ready = any(r.get("verdict") == "ready" for r in default_results)
    any_named_ready = any(r.get("verdict") == "ready" for r in named_results)
    known = [r for r in all_results if r.get("verdict") != "unknown"]
    if default_ready:
        headline = HEADLINE_READY_DEFAULT
    elif any_named_ready or (any_default_ready and not default_ready):
        headline = HEADLINE_READY_CONFIG if (any_named_ready or any_default_ready) else HEADLINE_NOT_READY
    elif not known:
        headline = HEADLINE_UNKNOWN
    else:
        headline = HEADLINE_NOT_READY
    primary = default_results[0] if default_results else named_results[0]
    if headline == HEADLINE_READY_CONFIG:
        named_ready = [r for r in named_results if r.get("verdict") == "ready"]
        if named_ready:
            primary = named_ready[0]
    config_verdict = None
    if named_results:
        config_verdict = "ready" if any_named_ready else named_results[0].get("verdict")
    tested = [parse_datetime(r.get("tested_at")) for r in all_results]
    tested_dates = [d for d in tested if d is not None]
    return {
        "headline": headline,
        "default_verdict": default_results[0].get("verdict") if default_results else None,
        "config_verdict": config_verdict,
        "key_exchange": primary.get("key_exchange", ""),
        "signature": primary.get("signature", ""),
        "last_tested": max(tested_dates) if tested_dates else None,
        "tested_count": len(all_results),
        "total_count": len(cases),
    }


def latest_version(product: dict[str, Any]) -> str | None:
    versions = product_versions(product)
    return versions[-1] if versions else None


def artifact_label(product: dict[str, Any], version: str, version_exact: str = "") -> str:
    template = str(
        product.get("artifact_label")
        or "The {name} {version} artifact measured by pq-doctor"
    )
    return template.format(
        name=product.get("name", product.get("id", "")),
        version=version,
        version_exact=version_exact or version,
    )


def tls_library_display(result: dict[str, Any] | None) -> str:
    if not result:
        return "n/a"
    library = str(result.get("tls_library") or "").strip()
    version = str(result.get("tls_version") or "").strip()
    version = re.sub(r"\s*\(Library:.*$", "", version)
    version = re.sub(
        r"\bOpenSSL\s+(\d+(?:\.\d+)+)\s+\d{1,2}\s+[A-Z][a-z]{2}\s+\d{4}",
        r"OpenSSL \1",
        version,
    )
    version = re.sub(r"\s+\d{4}-\d{2}-\d{2}$", "", version)
    if not version:
        return library or "n/a"
    if library and not version.lower().startswith(library.lower()):
        return f"{library} {version}"
    return version


def key_exchange_from_detail(detail: str) -> str:
    match = re.search(r"\b(?:offers|negotiates)\s+([A-Za-z0-9][A-Za-z0-9_.-]*)", str(detail or ""))
    return match.group(1) if match else ""


def clean_finding_detail(detail: str) -> str:
    """Drop ephemeral test-certificate noise from the verdict sentence."""
    text = str(detail or "")
    text = re.sub(r";?\s*cert(?:ificate)?\b.*$", "", text, flags=re.IGNORECASE)
    return text.strip(" ;,")


def ready_since_version(
    product: dict[str, Any],
    boundary: str | None,
    results: dict[str, dict[str, Any]],
) -> str | None:
    if not boundary:
        return None
    boundary_key = version_sort_key(boundary)
    for version in product_versions(product):
        if version_sort_key(version) <= boundary_key:
            continue
        if headline_for_version(product, version, results)["headline"] == HEADLINE_READY_DEFAULT:
            return version
    return None


def first_ready_versions(
    product: dict[str, Any],
    results: dict[str, dict[str, Any]],
) -> tuple[str | None, str | None]:
    ready_default: str | None = None
    ready_any: str | None = None
    for version in product_versions(product):
        cases = cases_for_version(product, version)
        default_cases = [c for c in cases if c.get("config") == "default"]
        default_results = [
            results[case_key(product, c)]
            for c in default_cases
            if case_key(product, c) in results
        ]
        if default_results and all(r.get("verdict") == "ready" for r in default_results):
            if ready_default is None:
                ready_default = version
        any_results = [
            results[case_key(product, c)]
            for c in cases
            if case_key(product, c) in results
        ]
        if any(r.get("verdict") == "ready" for r in any_results):
            if ready_any is None:
                ready_any = version
    return ready_default, ready_any


def readiness_boundary(
    product: dict[str, Any],
    results: dict[str, dict[str, Any]],
) -> str | None:
    """Walk versions newest to oldest; return the first not-ready version.

    That version is where the measured history stops: it is the first step back
    that no longer supports post-quantum key exchange.
    """
    for version in reversed(product_versions(product)):
        cases = cases_for_version(product, version)
        if not any(case_key(product, c) in results for c in cases):
            continue
        info = headline_for_version(product, version, results)
        if info["headline"] == HEADLINE_NOT_READY:
            return version
    return None


def product_status_summary(
    product: dict[str, Any],
    results: dict[str, dict[str, Any]],
) -> dict[str, Any]:
    version = latest_version(product)
    if version is None:
        return {"latest_version": None, "headline": HEADLINE_UNTESTED}
    info = headline_for_version(product, version, results)
    info["latest_version"] = version
    return info


def find_config_file(path_value: str) -> Path:
    candidates = [ROOT / path_value, INDEX_DIR / path_value]
    for candidate in candidates:
        if candidate.is_file():
            return candidate
    raise FileNotFoundError(f"config_file not found: {path_value}")


def resolve_repo_path(path_value: str) -> Path:
    for base in (ROOT, INDEX_DIR):
        candidate = base / path_value
        if candidate.exists():
            return candidate
    return ROOT / path_value


def markdown_cell(value: Any) -> str:
    text = "" if value is None else str(value)
    text = text.replace("\r", " ").replace("\n", " ").replace("|", "\\|")
    return text.strip()


def usage_shares(
    product: dict[str, Any],
    results: dict[str, dict[str, Any]],
    usage_entry: dict[str, Any] | None,
) -> dict[str, Any]:
    versions = product_versions(product)
    entry = usage_entry or {}
    raw_weights = entry.get("weights") or {}
    weights: dict[str, float] = {}
    for version in versions:
        try:
            value = float(raw_weights.get(str(version), 0))
        except (TypeError, ValueError):
            value = 0.0
        weights[str(version)] = value
    weighted = bool(versions) and all(weights.get(str(v), 0) > 0 for v in versions)
    if not weighted:
        weights = {str(v): 1.0 for v in versions}
    buckets = {"ready": 0.0, "after_config": 0.0, "not_ready": 0.0, "unknown": 0.0}
    total = sum(weights.values()) or 1.0
    for version in versions:
        headline = headline_for_version(product, version, results)["headline"]
        if headline == HEADLINE_READY_DEFAULT:
            bucket = "ready"
        elif headline == HEADLINE_READY_CONFIG:
            bucket = "after_config"
        elif headline == HEADLINE_NOT_READY:
            bucket = "not_ready"
        else:
            bucket = "unknown"
        buckets[bucket] += weights[str(version)]
    shares = {key: round(value * 100.0 / total, 1) for key, value in buckets.items()}
    return {
        "shares": shares,
        "weighted": weighted,
        "source": entry.get("source", "none"),
        "basis": entry.get("basis", "unweighted"),
        "captured_at": entry.get("captured_at", ""),
        "note": entry.get("note", ""),
    }


def version_state(headline: str) -> str:
    if headline == HEADLINE_READY_DEFAULT:
        return "ready"
    if headline == HEADLINE_READY_CONFIG:
        return "after_config"
    if headline == HEADLINE_NOT_READY:
        return "not_ready"
    return "unknown"


def variant_state(product: dict[str, Any], version: str, variant: str, results: dict[str, dict[str, Any]]) -> str:
    cases = [c for c in cases_for_version(product, version) if case_variant(c) == variant]
    evaluated = [(c, results.get(case_key(product, c))) for c in cases]
    known = [(c, r) for c, r in evaluated if r is not None]
    if not known:
        return "unknown"
    default = [(c, r) for c, r in known if c.get("config") == "default"]
    named = [(c, r) for c, r in known if c.get("config") != "default"]
    if default:
        if all(r.get("verdict") == "ready" for _, r in default):
            return "ready"
        if any(r.get("verdict") == "ready" for _, r in named):
            return "after_config"
        if all(r.get("verdict") == "unknown" for _, r in default):
            return "unknown"
        return "not_ready" if any(r.get("verdict") == "not_ready" for _, r in default) else "unknown"
    if any(r.get("verdict") == "ready" for _, r in named):
        return "after_config"
    if all(r.get("verdict") == "unknown" for _, r in named):
        return "unknown"
    return "not_ready" if any(r.get("verdict") == "not_ready" for _, r in named) else "unknown"


def build_data_v1(
    products: list[dict[str, Any]],
    latest: dict[str, Any],
    results: dict[str, dict[str, Any]],
    usage: dict[str, Any] | None,
    site_base: str = "https://postquantumindex.org/",
) -> dict[str, Any]:
    base = site_base if site_base.endswith("/") else site_base + "/"
    usage_products = (usage or {}).get("products") or {}
    out_products = []
    for product in sorted(products, key=category_sort_key):
        versions = list(reversed(product_versions(product)))
        usage_info = usage_shares(product, results, usage_products.get(product["id"]) or {})
        usage_info["captured_at"] = usage_info.get("captured_at") or (usage or {}).get("captured_at", "")
        version_rows = []
        case_rows = []
        for version in versions:
            info = headline_for_version(product, version, results)
            variants = list(dict.fromkeys(case_variant(c) for c in product.get("cases") or [] if str(c["version"]) == str(version)))
            variant_rows = []
            for variant in variants:
                state = variant_state(product, version, variant, results)
                case = next(
                    (c for c in cases_for_version(product, version) if case_variant(c) == variant and results.get(case_key(product, c))),
                    None,
                )
                case_key_value = case_key(product, case) if case else None
                variant_rows.append({
                    "variant": variant,
                    "state": state,
                    "case_key": case_key_value,
                    "evidence_url": f"{base}{product['id']}/{version}/#case-{case_key_value.replace('/', '-')}" if case_key_value else None,
                })
            version_rows.append({
                "version": str(version),
                "lts": is_lts(product, version),
                "state": version_state(info["headline"]),
                "headline": info["headline"],
                "key_exchange": info.get("key_exchange") or "",
                "variants": variant_rows,
                "url": f"{base}{product['id']}/{version}/",
                "last_tested": info.get("last_tested").isoformat() if info.get("last_tested") else None,
            })
            for case in cases_for_version(product, version):
                result = results.get(case_key(product, case))
                if not result:
                    continue
                k = case_key(product, case)
                case_rows.append({
                    "key": k,
                    "version": str(version),
                    "role": case.get("role"),
                    "config": case.get("config"),
                    "variant": case_variant(case),
                    "verdict": result.get("verdict"),
                    "key_exchange": result.get("key_exchange") or "",
                    "evidence_level": result.get("evidence_level") or "",
                    "cnsa2_verdict": result.get("cnsa2_verdict") or "not_measured",
                    "url": f"{base}{product['id']}/{version}/#case-{k.replace('/', '-')}",
                })
        out_products.append({
            "id": product["id"],
            "name": product.get("name", product["id"]),
            "category": product.get("category", ""),
            "url": f"{base}{product['id']}/",
            "usage": usage_info,
            "versions": version_rows,
            "cases": case_rows,
        })
    return {
        "schema": "postquantumindex.verdicts",
        "schema_version": "1.0",
        "generated_at": latest.get("generated_at", ""),
        "pq_doctor_version": latest.get("pq_doctor_version", ""),
        "products": out_products,
    }


def is_lts(product: dict[str, Any], version: Any) -> bool:
    return str(version) in {str(v) for v in (product.get("lts_versions") or [])}


def category_label(category: str) -> str:
    return CATEGORY_LABELS.get(category, category.replace("-", " ").title())


def category_sort_key(product: dict[str, Any]) -> tuple[int, int, str]:
    cat = product.get("category", "")
    order = CATEGORY_ORDER.index(cat) if cat in CATEGORY_ORDER else len(CATEGORY_ORDER)
    try:
        wave = int(product.get("wave", 99))
    except (TypeError, ValueError):
        wave = 99
    return (order, wave, str(product.get("name", product.get("id", ""))).lower())
