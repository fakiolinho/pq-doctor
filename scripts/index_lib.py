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
ROADMAP_PATH = INDEX_DIR / "roadmap.yaml"
NOTICES_DIR = INDEX_DIR / "notices"
LATEST_PATH = RESULTS_DIR / "latest.json"
DOCS_INDEX_DIR = ROOT / "docs" / "pq-index"

CATEGORY_LABELS = {
    "linux": "Linux distributions",
    "blockchain": "Blockchain and cryptocurrency",
    "ssh": "SSH",
    "crypto-libraries": "Cryptographic libraries",
    "web": "Web servers and proxies",
    "http-clients": "HTTP clients",
    "mobile": "Mobile platforms and clients",
    "databases": "Databases and caches",
    "secrets": "Secrets management",
    "coordination": "Coordination and service discovery",
    "messaging": "Messaging and coordination",
    "operating-systems": "Desktop and server operating systems",
    "voice": "Voice",
    "vpn": "VPN",
    "languages": "Languages and runtimes",
    "kubernetes": "Kubernetes",
    "observability": "Observability",
    "infrastructure": "Infrastructure",
    "mail": "Mail",
    "browsers": "Browsers",
    "network-libraries": "Network libraries",
}

CATEGORY_ORDER = list(CATEGORY_LABELS)

HEADLINE_READY_DEFAULT = "PQ ready by default"
HEADLINE_READY_CONFIG = "PQ ready after configuration"
HEADLINE_NOT_READY = "Not PQ ready"
HEADLINE_UNKNOWN = "Could not test"
HEADLINE_UNTESTED = "Untested"
HEADLINE_DEPENDS_ON_BASE_IMAGE = "Depends on base image"
HEADLINE_DIFFERS_BETWEEN_IMAGES = "Differs between images"

VERDICT_LABELS = {
    "ready": "PQ ready",
    "partial": "Partly PQ ready",
    "not_ready": "Not PQ ready",
    "unknown": "Could not test",
    "interop_gap": "Fails with some servers",
    "not_measured": "Not measured",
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


def load_roadmap(path: Path = ROADMAP_PATH) -> dict[str, Any]:
    if not path.exists():
        return {}
    data = load_yaml(path)
    return data if isinstance(data, dict) else {}


def measurement_kind(product: dict[str, Any]) -> str:
    return str(product.get("measurement") or "key-exchange")


def load_notice_drafts(
    notices_dir: Path = NOTICES_DIR,
    notices_path: Path = NOTICES_PATH,
    products_dir: Path = PRODUCTS_DIR,
) -> list[dict[str, Any]]:
    """Return prepared notice drafts with their product contacts."""
    if not notices_dir.exists():
        return []
    notices = load_notices(notices_path)
    products = {p["id"]: p for p in load_products(products_dir)}
    drafts: list[dict[str, Any]] = []
    for path in sorted(notices_dir.glob("*.md")):
        text = path.read_text(encoding="utf-8")
        meta: dict[str, Any] = {}
        body = text
        if text.startswith("---"):
            parts = text.split("---", 2)
            if len(parts) == 3:
                meta = load_yaml_text(parts[1]) or {}
                body = parts[2].lstrip("\n")
        report = str(meta.get("report") or path.stem)
        product_ids = [str(x) for x in (meta.get("products") or [])]
        contacts = []
        for pid in product_ids:
            record = notices.get(pid) or {}
            product = products.get(pid) or {}
            contacts.append({
                "product": pid,
                "name": product.get("name", pid),
                "contact": str(record.get("contact") or product.get("security_contact") or ""),
                "method": str(record.get("method") or "security-contact-page"),
                "status": str(record.get("status") or meta.get("status") or "prepared"),
                "notified_at": record.get("notified_at"),
                "public_thread": str(record.get("public_thread") or ""),
                "public_answer": str(record.get("public_answer") or ""),
            })
        drafts.append({
            "slug": path.stem,
            "report": report,
            "subject": str(meta.get("subject") or report),
            "products": product_ids,
            "status": str(meta.get("status") or "prepared"),
            "source": path.relative_to(ROOT).as_posix(),
            "contacts": contacts,
            "body": body.strip(),
        })
    drafts.sort(key=lambda d: d["slug"])
    return drafts


def report_records(reports_dir: Path | None = None) -> list[dict[str, Any]]:
    """Structured verified-report records, including Markdown bodies."""
    directory = reports_dir or (ROOT / "index" / "reports")
    records: list[dict[str, Any]] = []
    if not directory.exists():
        return records
    for path in sorted(directory.glob("*.md")):
        text = path.read_text(encoding="utf-8")
        meta: dict[str, Any] = {}
        body = text
        if text.startswith("---"):
            parts = text.split("---", 2)
            if len(parts) == 3:
                meta = yaml.safe_load(parts[1]) or {}
                body = parts[2].lstrip("\n")
        slug = path.stem
        evidence = RESULTS_DIR / "evidence" / f"{slug}.json"
        records.append({
            "slug": slug,
            "title": str(meta.get("title") or slug),
            "description": str(meta.get("description") or ""),
            "published_at": str(meta.get("published_at") or ""),
            "status": str(meta.get("status") or "verified"),
            "products": [str(x) for x in (meta.get("products") or [])],
            "cases": [str(x) for x in (meta.get("cases") or [])],
            "verification": str(meta.get("verification") or ""),
            "featured": bool(meta.get("featured")),
            "url": f"/reports/{slug}/",
            "evidence_url": f"/data/evidence/{slug}.json" if evidence.exists() else None,
            "body": body,
        })
    records.sort(key=lambda r: (bool(r["featured"]), r["published_at"], r["slug"]), reverse=True)
    return records


def reports_payload(reports_dir: Path | None = None) -> dict[str, Any]:
    return {
        "schema": "postquantumindex.reports",
        "schema_version": "1.0",
        "reports": report_records(reports_dir),
    }


def notice_records() -> dict[str, Any]:
    """Compact published notice dataset (also included in the signed snapshot)."""
    return {
        "schema": "postquantumindex.notices",
        "schema_version": "1.0",
        "notices": load_notice_drafts(),
    }


def load_yaml_text(text: str) -> Any:
    return yaml.safe_load(text)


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


def dockerfile_base_image_digest(path: Path) -> str:
    """Return the upstream base image digest from the final FROM stage of a Dockerfile."""
    if not path.is_file():
        return ""
    digests = []
    for line in path.read_text(encoding="utf-8", errors="replace").splitlines():
        stripped = line.strip()
        if not stripped.upper().startswith("FROM "):
            continue
        match = re.search(r"@(sha256:[0-9a-f]{64})", stripped)
        if match:
            digests.append(match.group(1))
    return digests[-1] if digests else ""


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
    if harness in MOBILE_HARNESSES:
        return "simulator" if harness == "mobile-ios" else "emulator"
    detail = str(finding.get("detail", "")).lower()
    if "inferred" in detail and "tested" not in detail:
        return "configured"
    if harness == "signing":
        return "protocol-defined"
    if not key_exchange:
        # Library or crypto-policy rows without a negotiated key exchange are configured.
        return "configured"
    if harness in ("host", "os-runner"):
        return "configured" if "inferred" in detail else "negotiated"
    return "negotiated"


ANSI_ESCAPE_RE = re.compile(r"\x1b\[[0-9;?]*[ -/]*[@-~]")
TLS_ALERT_RE = re.compile(
    r"(handshake[_ ]?failure|HandshakeFailure|Handshake Failure|"
    r"bad_certificate|unknown_ca|certificate_unknown|insufficient_security|"
    r"protocol_version|decrypt_error|unsupported_certificate|access_denied|"
    r"decode_error|internal_error)",
    re.IGNORECASE,
)


def short_error(raw: str, limit: int = 180) -> str:
    """Reduce noisy client/server logs to one short line."""
    text = ANSI_ESCAPE_RE.sub("", raw or "")
    text = text.replace("https://subject:8443/cdn-cgi/trace", "the test endpoint")
    text = text.replace("subject:8443", "the test endpoint")
    text = text.replace("/cdn-cgi/trace", "")
    candidates: list[tuple[int, str]] = []
    for line in text.splitlines():
        candidate = line.strip()
        if not candidate:
            continue
        if candidate.startswith("{"):
            try:
                obj = json.loads(candidate)
            except (json.JSONDecodeError, ValueError):
                match = re.search(r'"msg"\s*:\s*"((?:\\.|[^"\\])*)"', candidate)
                if not match:
                    continue
                try:
                    candidate = json.loads('"' + match.group(1) + '"')
                except (json.JSONDecodeError, ValueError):
                    candidate = match.group(1)
            else:
                if not isinstance(obj, dict):
                    continue
                parts = []
                for key in ("msg", "message", "error"):
                    value = obj.get(key)
                    if isinstance(value, str) and value.strip():
                        parts.append(value.strip())
                attr = obj.get("attr")
                if isinstance(attr, dict):
                    for key in ("error", "message"):
                        value = attr.get(key)
                        if isinstance(value, str) and value.strip():
                            parts.append(value.strip())
                if not parts:
                    continue
                candidate = ": ".join(dict.fromkeys(parts))
        lower = candidate.lower()
        is_noise = any(tag in lower for tag in ("[warning]", "[warn]", "[info]", "[note]", "[system]", " info ", " warn ", " debug "))
        if is_noise and not any(tok in lower for tok in ("fatal", "error", "exception")):
            continue
        score = 0
        if any(tok in lower for tok in ("fatal", "exception", "error", "emerg")):
            score += 3
        if any(tok in lower for tok in ("failed", "cannot", "could not", "unable", "unsupported", "not supported", "invalid value", "refused")):
            score += 1
        if score and re.search(
            r"(certificate|private key|public key|signature algorithm|keystore|\btls\b|\bssl\b|\bx509\b|\bkey\b)",
            lower,
        ):
            score += 4
        if score and "caused by" in lower:
            score += 1
        if score:
            candidates.append((score, candidate))
    if not candidates:
        return "no error output"
    best_score = max(score for score, _ in candidates)
    cleaned = " ".join(next(c for score, c in candidates if score == best_score).split())
    lower = cleaned.lower()
    for token in (
        "failed to ", "cannot ", "could not ", "unable to ",
        "invalid value", "error: ", "failed with ", "failed", "refused",
    ):
        index = lower.find(token)
        if index >= 0:
            cleaned = cleaned[index:]
            break
    cleaned = re.split(r'["{}]', cleaned)[0]
    return cleaned[:limit].strip(" .:;-, ") or "no error output"


def extract_probe_detail(text: str, limit: int = 180) -> str:
    """Pull the last pq-doctor finding detail out of a timeout message."""
    match = re.search(r'"detail"\s*:\s*"((?:\\.|[^"\\])*)"', text or "")
    if not match:
        return ""
    try:
        detail = json.loads('"' + match.group(1) + '"')
    except (json.JSONDecodeError, ValueError):
        detail = match.group(1)
    detail = ANSI_ESCAPE_RE.sub("", str(detail))
    return " ".join(detail.split())[:limit].strip(" .:;-, ")

def classify_client_failure(raw: str) -> tuple[str, str]:
    """Classify a client failure as a TLS-alert not-ready or an untestable error."""
    text = ANSI_ESCAPE_RE.sub("", raw or "")
    text = text.replace("https://subject:8443/cdn-cgi/trace", "the test endpoint")
    text = text.replace("subject:8443", "the test endpoint")
    text = text.replace("/cdn-cgi/trace", "")
    cleaned = " ".join(text.split())
    match = TLS_ALERT_RE.search(cleaned)
    if match:
        token = match.group(1).lower().replace("_", " ")
        if "handshake" in token:
            token = "handshake failure"
        return "not_ready", f"TLS alert: {token}."
    for pattern, label in (
        (r"CA load failed", "CA load failed"),
        (r"ConnectionRefused", "connection refused"),
        (r"connection refused", "connection refused"),
        (r"EPROTO", "TLS handshake failed (EPROTO)"),
        (r"certificate verify failed", "certificate verify failed"),
        (r"SSLHandshakeException", "TLS handshake failed"),
        (r"AuthenticationException", "TLS authentication failed"),
        (r"SSLError", "TLS error"),
        (r"Connection reset", "connection reset"),
        (r"timed out|timeout", "connection timed out"),
    ):
        if re.search(pattern, cleaned, re.IGNORECASE):
            return "unknown", f"Could not test: {label}."
    short = cleaned[:180].strip(" .:;-")
    if not short:
        short = "no error output from client"
    return "unknown", f"Could not test: {short}."


SIGNATURE_ALGORITHM_LINE_RE = re.compile(r"^\s+([A-Za-z0-9_-]+) \(0x[0-9A-Fa-f]+\)\s*$")


def normalize_signature_algorithm(name: str) -> str:
    """Normalize OpenSSL trace names for ML-DSA while preserving other names."""
    value = str(name or "").strip()
    lowered = value.lower().replace("_", "-")
    mapping = {
        "mldsa44": "ML-DSA-44",
        "mldsa65": "ML-DSA-65",
        "mldsa87": "ML-DSA-87",
        "ml-dsa-44": "ML-DSA-44",
        "ml-dsa-65": "ML-DSA-65",
        "ml-dsa-87": "ML-DSA-87",
    }
    return mapping.get(lowered, value)


def parse_client_hello_signature_algorithms(log_text: str) -> list[str]:
    """Read the signature_algorithms list from an OpenSSL -trace ClientHello."""
    lines = str(log_text or "").splitlines()
    for index, line in enumerate(lines):
        if "extension_type=signature_algorithms(13)" not in line:
            continue
        algorithms: list[str] = []
        for candidate in lines[index + 1 :]:
            match = SIGNATURE_ALGORITHM_LINE_RE.match(candidate)
            if not match:
                break
            algorithm = normalize_signature_algorithm(match.group(1))
            if algorithm and algorithm not in algorithms:
                algorithms.append(algorithm)
        if algorithms:
            return algorithms
    return []


def _signature_algorithm_code_map(log_text: str) -> dict[str, str]:
    mapping: dict[str, str] = {}
    lines = str(log_text or "").splitlines()
    for index, line in enumerate(lines):
        if "extension_type=signature_algorithms(13)" not in line:
            continue
        for candidate in lines[index + 1 :]:
            match = re.match(r"^\s+([A-Za-z0-9_-]+) \(0x([0-9A-Fa-f]+)\)\s*$", candidate)
            if not match:
                break
            code = int(match.group(2), 16)
            mapping[f"{code:04x}"] = normalize_signature_algorithm(match.group(1))
    return mapping


def parse_client_hello_signature_algorithms_cert(log_text: str) -> list[str] | None:
    """Read extension 50 (signature_algorithms_cert) from an OpenSSL trace.

    Returns None when the extension is absent and a list when it is present.
    """
    lines = str(log_text or "").splitlines()
    for index, line in enumerate(lines):
        if "extension_type=signature_algorithms_cert(50)" not in line:
            continue
        raw_bytes: list[int] = []
        for candidate in lines[index + 1 :]:
            match = re.match(r"^\s+[0-9a-fA-F]{4} - ((?:[0-9a-fA-F]{2,4}[ -]*)+)", candidate)
            if not match:
                break
            chunk = match.group(1)
            # Drop the trailing ASCII preview outside the hex area.
            hex_part = re.split(r"\s{2,}", chunk)[0]
            for token in hex_part.split():
                if re.fullmatch(r"[0-9a-fA-F]{4}", token):
                    raw_bytes.extend([int(token[0:2], 16), int(token[2:4], 16)])
                elif re.fullmatch(r"[0-9a-fA-F]{2}", token):
                    raw_bytes.append(int(token, 16))
        if len(raw_bytes) < 2:
            return []
        length = int.from_bytes(bytes(raw_bytes[:2]), "big")
        payload = raw_bytes[2 : 2 + length]
        names: list[str] = []
        name_map = _signature_algorithm_code_map(log_text)
        for offset in range(0, len(payload) - 1, 2):
            code = f"{payload[offset]:02x}{payload[offset + 1]:02x}"
            name = name_map.get(code)
            if not name:
                code_int = int(code, 16)
                if code_int in (0x0904, 0x0905, 0x0906):
                    name = {0x0904: "ML-DSA-44", 0x0905: "ML-DSA-65", 0x0906: "ML-DSA-87"}[code_int]
                else:
                    name = "0x" + code
            if name not in names:
                names.append(name)
        return names
    return None


def client_handshake_stage(server_log: str, client_detail: str = "") -> str:
    """Classify where a client signature attempt stopped from captured evidence."""
    text = str(server_log or "")
    if "ClientHello," not in text:
        return "before_client_hello"
    if str(client_detail or "").startswith("TLS alert:"):
        return "after_server_response"
    return "after_client_hello"


def client_handshake_stop_point(server_log: str, completed: bool = False) -> str:
    """Return the server trace stop point for a client certificate handshake."""
    if completed:
        return "completed"
    text = str(server_log or "")
    if "ClientHello," not in text:
        return "before_client_hello"
    if "CertificateVerify" in text:
        return "after_certificate_verify"
    if "Certificate," in text or "Certificate:" in text:
        return "after_certificate"
    return "before_server_hello"


NO_MLDSA_DETAIL = "Client hello offers no ML-DSA signature algorithm"
NO_COMMON_SIGALG_DETAIL = "Server found no common signature algorithm"


def client_failure_detail(stop_point: str, alert: str = "", no_mldsa_offered: bool = False) -> str:
    """Return the canonical failure wording for the handshake stop point."""
    if stop_point == "before_server_hello":
        # Reserve the OpenSSL "no common" wording for hellos that offered
        # ML-DSA; a hello that offers none says so directly.
        return NO_MLDSA_DETAIL if no_mldsa_offered else NO_COMMON_SIGALG_DETAIL
    if stop_point == "after_certificate":
        return f"Client rejected the ML-DSA certificate: {alert}"
    if stop_point == "after_certificate_verify":
        return f"Client rejected the ML-DSA handshake signature: {alert}"
    return f"Could not test: handshake stopped at {stop_point}"


MOBILE_HARNESSES = ("mobile-android", "mobile-ios", "mobile-flutter")
MOBILE_EVIDENCE_LEVELS = ("emulator", "simulator", "device")


def is_mobile_case(case: dict[str, Any]) -> bool:
    return str(case.get("harness") or "") in MOBILE_HARNESSES


def is_mobile_product(product: dict[str, Any]) -> bool:
    return str(product.get("category") or "") == "mobile" or any(
        is_mobile_case(case) for case in (product.get("cases") or [])
    )


def mobile_platform_image_id(fields: dict[str, Any]) -> str:
    """Stable identifier for an Android emulator or iOS simulator image.

    Mobile images are identified by package/revision metadata, not a
    container registry digest. The same fields are printed on the result
    and described in the methodology.
    """
    if fields.get("api_level") not in (None, ""):
        parts = [
            "android",
            f"api{fields.get('api_level')}",
            fields.get("android_release") or "",
            fields.get("image_flavor") or "",
            fields.get("abi") or "",
            fields.get("system_image") or "",
            fields.get("security_patch") or "",
            fields.get("conscrypt_module_version") or "",
            fields.get("webview_package") or "",
            fields.get("webview_version") or "",
            fields.get("emulator_version") or "",
            fields.get("library_version") or "",
        ]
    else:
        parts = [
            "ios",
            fields.get("ios_version") or fields.get("version") or "",
            fields.get("runtime_build") or "",
            fields.get("xcode_version") or "",
            fields.get("simulator_device_type") or "",
            fields.get("library_version") or "",
        ]
    return "-".join(re.sub(r"[^A-Za-z0-9._-]+", "_", str(p)).strip("_") for p in parts if str(p).strip())


def parse_trace_extension_lines(log_text: str, extension: str) -> list[str]:
    """Read indented name lines following an OpenSSL -trace extension header."""
    lines = str(log_text or "").splitlines()
    out: list[str] = []
    for index, line in enumerate(lines):
        if f"extension_type={extension}" not in line:
            continue
        for candidate in lines[index + 1 :]:
            if not candidate.startswith("          "):
                break
            text = candidate.strip()
            if not text or candidate.startswith("          0000 -"):
                break
            out.append(text)
        return out
    return []


def parse_client_hello_from_trace(log_text: str) -> dict[str, Any]:
    """Structured ClientHello fields from OpenSSL -trace output."""
    groups: list[str] = []
    for line in parse_trace_extension_lines(log_text, "supported_groups(10)"):
        match = re.match(r"([A-Za-z0-9_.-]+) \([^)]*\)\s*$", line)
        if match:
            name = match.group(1)
            if name not in groups:
                groups.append(name)
    key_share: list[str] = []
    for line in parse_trace_extension_lines(log_text, "key_share(51)"):
        match = re.match(r"NamedGroup:\s*([A-Za-z0-9_.-]+)", line)
        if match and match.group(1) not in key_share:
            key_share.append(match.group(1))
    alpn: list[str] = []
    for line in parse_trace_extension_lines(log_text, "application_layer_protocol_negotiation(16)"):
        if line and not line.startswith("extension_type"):
            if line not in alpn:
                alpn.append(line)
    sig = parse_client_hello_signature_algorithms(log_text)
    sig_cert = parse_client_hello_signature_algorithms_cert(log_text)
    return {
        "supported_groups": groups,
        "key_share_groups": key_share,
        "signature_algorithms": sig,
        "signature_algorithms_cert": sig_cert,
        "alpn": alpn,
    }


def parse_server_hello_group(log_text: str) -> str:
    """Return the key_share NamedGroup selected in an OpenSSL ServerHello."""
    lines = str(log_text or "").splitlines()
    in_server_hello = False
    in_key_share = False
    for line in lines:
        if "ServerHello, Length" in line:
            in_server_hello = True
            in_key_share = False
            continue
        if in_server_hello and ("Sent TLS Record" in line or "Received TLS Record" in line):
            if not in_key_share:
                in_server_hello = False
        if not in_server_hello:
            continue
        if "extension_type=key_share(51)" in line:
            in_key_share = True
            continue
        if in_key_share:
            match = re.search(r"NamedGroup:\s*([A-Za-z0-9_.-]+)", line)
            if match:
                return match.group(1)
            if "extension_type=" in line:
                in_key_share = False
    return ""


def decide_tls_stack_kind(oldest_groups: list[str], newest_groups: list[str]) -> str:
    """Decide the label from two ClientHello group lists across OS versions."""
    old = [normalize_tls_group(g) for g in oldest_groups]
    new = [normalize_tls_group(g) for g in newest_groups]
    return "platform" if old != new else "bundled"


def normalize_tls_group(name: str) -> str:
    text = str(name or "").strip()
    lowered = text.lower().replace("_", "").replace("-", "")
    aliases = {
        "x25519mlkem768": "X25519MLKEM768",
        "x25519mlkem768": "X25519MLKEM768",
        "secp256r1mlkem768": "SecP256r1MLKEM768",
        "secp384r1mlkem1024": "SecP384r1MLKEM1024",
        "mlkem768": "MLKEM768",
        "mlkem1024": "MLKEM1024",
        "x25519": "X25519",
        "secp256r1": "SecP256r1",
        "secp384r1": "SecP384r1",
        "p256": "SecP256r1",
        "p384": "SecP384r1",
    }
    if lowered in aliases:
        return aliases[lowered]
    upper = text.upper()
    if "MLKEM" in upper:
        return text
    return text


def mldsa_signature_algorithms(algorithms: list[str]) -> list[str]:
    wanted = {"ML-DSA-44", "ML-DSA-65", "ML-DSA-87"}
    return [item for item in algorithms if item in wanted]


def extract_server_signature_failure(log_text: str) -> str:
    """Return an exact captured OpenSSL signature selection error phrase."""
    for line in str(log_text or "").splitlines():
        if "no suitable signature algorithm" in line:
            return "no suitable signature algorithm"
    return ""


def signature_product_load_failure(detail: str) -> bool:
    """True when the product itself could not parse or load an ML-DSA key/certificate."""
    lower = str(detail or "").lower()
    tokens = (
        "failed to parse private key",
        "decode error",
        "failed to load cert/key pair",
        "failed to load certificate:",
        "cannot read certificate file",
        "could not read server certificate private key",
        "could not find server certificate private key",
        "keyfactory not available",
        "signature algorithm is not supported",
        "unable to parse signature algorithm",
        "unsupported algorithm",
        "unable to get certificate",
        "failed to load certificate chain",
        "failed to create ssl context",
        "no available authentication scheme",
        "ssl_config:group_pairs",
        "privatekeyinfo",
        "ca load failed",
        "no signature schemes in common",
    )
    return any(token in lower for token in tokens)


def signature_harness_error_is_untestable(detail: str) -> bool:
    """True when a server ML-DSA certificate test failed on path, permission or connection setup."""
    lower = str(detail or "").lower()
    tokens = (
        "no such file",
        "permission denied",
        "connection refused",
        "connection timed out",
        "timed out",
    )
    return any(token in lower for token in tokens)


def signature_product_load_detail(detail: str) -> str:
    """Return a short, plain detail for an ML-DSA key or certificate load failure."""
    lower = str(detail or "").lower()
    if "keyfactory not available" in lower:
        return "Java KeyFactory not available."
    if "signature algorithm is not supported" in lower:
        return "the signature algorithm is not supported."
    if "unable to parse signature algorithm" in lower:
        return "unable to parse signature algorithm."
    if "unsupported algorithm" in lower or "pkey_set_type" in lower:
        return "OpenSSL does not support ML-DSA."
    if "decode error" in lower:
        return "OpenSSL decode error."
    if "failed to parse private key" in lower or "failed to load cert/key pair" in lower:
        return "failed to parse private key."
    if "ssl_config:group_pairs" in lower or "privatekeyinfo" in lower:
        return "Erlang ssl cannot use the ML-DSA-65 private key."
    if "ca load failed" in lower:
        return "CA load failed."
    if "no signature schemes in common" in lower:
        return "no signature scheme in common with the ML-DSA-65 test certificate."
    if "server certificate private key" in lower:
        return "OpenSSL could not load the ML-DSA-65 private key."
    if "unable to get certificate" in lower:
        return "could not load the ML-DSA-65 certificate and key."
    if "failed to load certificate chain" in lower:
        return "failed to load the ML-DSA-65 certificate chain."
    if "failed to create ssl context" in lower:
        return "failed to create an SSL context with the ML-DSA-65 keystore."
    if "no available authentication scheme" in lower:
        return "no available authentication scheme."
    cleaned = short_error(str(detail or ""), 180).strip(" .:;-")
    return (cleaned or "could not load the ML-DSA-65 key or certificate") + "."


def is_pq_signature_name(name: str) -> bool:
    upper = str(name or "").upper()
    return "ML-DSA" in upper or "ML_DSA" in upper or "SLH-DSA" in upper or "SLH_DSA" in upper


def classify_ssh_host_key(name: str) -> bool | None:
    lower = str(name or "").lower()
    if any(token in lower for token in ("ml-dsa", "mldsa", "slh-dsa", "slhdsa", "xmss", "sphincs")):
        return True
    if lower.startswith((
        "ssh-rsa", "rsa-sha2-", "ssh-dss", "ssh-ed25519", "ssh-ed448",
        "ecdsa-sha2-", "sk-ssh-ed25519", "sk-ecdsa-",
    )):
        return False
    return None


def _pq_word(value: bool | None) -> str:
    if value is True:
        return "PQ"
    if value is False:
        return "classical"
    return "unknown"


def signature_measurement(
    finding: dict[str, Any],
    report: dict[str, Any] | None,
    case: dict[str, Any],
    test_certificate: bool = False,
) -> dict[str, Any]:
    """Measure the presented authentication/signature algorithms for one case."""
    evidence = finding.get("evidence") or {}
    explicit = str(finding.get("signature_verdict") or evidence.get("signature_verdict") or "")
    if explicit:
        return {
            "signature_verdict": explicit,
            "signature_detail": str(
                finding.get("signature_detail") or evidence.get("signature_detail") or ""
            ),
            "certificate_key": str(
                finding.get("certificate_key") or evidence.get("certificate_key") or ""
            ),
            "certificate_signature": str(
                finding.get("certificate_signature") or evidence.get("certificate_signature") or ""
            ),
            "signature_algorithms": list(
                finding.get("signature_algorithms") or evidence.get("signature_algorithms") or []
            ),
            "mldsa_signature_algorithms": list(
                finding.get("mldsa_signature_algorithms") or evidence.get("mldsa_signature_algorithms") or []
            ),
            "signature_algorithms_cert": (
                finding["signature_algorithms_cert"]
                if "signature_algorithms_cert" in finding
                else evidence.get("signature_algorithms_cert")
            ),
            "mldsa_signature_algorithms_cert": (
                finding["mldsa_signature_algorithms_cert"]
                if "mldsa_signature_algorithms_cert" in finding
                else evidence.get("mldsa_signature_algorithms_cert")
            ),
            "signature_mldsa_chain": finding.get("signature_mldsa_chain"),
            "signature_mixed_chain": finding.get("signature_mixed_chain"),
            "stop_point": finding.get("stop_point") or evidence.get("stop_point") or "",
            "clienthello": finding.get("clienthello") or evidence.get("clienthello"),
            "tls_stack_evidence": finding.get("tls_stack_evidence") or evidence.get("tls_stack_evidence"),
            "ssh_host_keys": [],
        }
    if case.get("harness") == "signing":
        scheme = str(evidence.get("signature") or "")
        if scheme:
            pq = is_pq_signature_name(scheme)
            return {
                "signature_verdict": "ready" if pq else "not_ready",
                "signature_detail": (
                    f"Test message signed with {scheme} ({'post-quantum' if pq else 'classical'}); "
                    f"{'PQ ready' if pq else 'not PQ ready'}."
                ),
                "certificate_key": "",
                "certificate_signature": "",
                "ssh_host_keys": [],
            }
    if not (evidence.get("cert") or evidence.get("signature") or evidence.get("ssh_host_keys")):
        for candidate in (report or {}).get("findings") or []:
            if not isinstance(candidate, dict):
                continue
            candidate_evidence = candidate.get("evidence") or {}
            if (
                candidate_evidence.get("cert")
                or candidate_evidence.get("signature")
                or candidate_evidence.get("ssh_host_keys")
            ):
                evidence = candidate_evidence
                break

    ssh_keys = [str(k) for k in (evidence.get("ssh_host_keys") or []) if str(k)]
    if ssh_keys:
        pq = [k for k in ssh_keys if classify_ssh_host_key(k) is True]
        classical = [k for k in ssh_keys if classify_ssh_host_key(k) is False]
        unknown = [k for k in ssh_keys if classify_ssh_host_key(k) is None]
        if pq and not classical:
            verdict = "ready"
            detail = "offers post-quantum host-key algorithms; PQ ready"
        elif pq:
            verdict = "partial"
            detail = "offers post-quantum host-key algorithms alongside classical ones; the client's choice decides which is used"
        elif classical:
            verdict = "not_ready"
            detail = "classical host-key algorithms only; not PQ ready"
        else:
            verdict = "unknown"
            detail = "no recognised host-key algorithm; cannot judge PQ readiness"
        parts = [f"host keys {', '.join(ssh_keys)}", f"PQ: {', '.join(pq) or 'none'}", f"classical: {', '.join(classical) or 'none'}"]
        if unknown:
            parts.append(f"unknown: {', '.join(unknown)}")
        return {
            "signature_verdict": verdict,
            "signature_detail": "; ".join(parts) + f"; {detail}",
            "certificate_key": "",
            "certificate_signature": "",
            "ssh_host_keys": ssh_keys,
        }

    cert = evidence.get("cert") if isinstance(evidence.get("cert"), dict) else None
    scheme = str(evidence.get("signature") or "")
    if cert or scheme:
        if case.get("harness") == "host" and cert and str(cert.get("key_algorithm") or "").upper() == "RSA":
            cert_key = ""
            if cert.get("key_size"):
                cert_key = f"RSA-{cert.get('key_size')}"
            return {
                "signature_verdict": "not_measured",
                "signature_detail": "Not measured: harness test certificate is RSA.",
                "certificate_key": cert_key,
                "certificate_signature": str(cert.get("signature_algorithm") or ""),
                "ssh_host_keys": [],
            }
        key_alg = str((cert or {}).get("key_algorithm") or "")
        sig_alg = str((cert or {}).get("signature_algorithm") or "")
        key_pq = None
        if cert and key_alg and key_alg.lower() != "unknown":
            key_pq = is_pq_signature_name(key_alg)
        sig_pq = None
        if cert and sig_alg and not sig_alg[:1].isdigit():
            sig_pq = is_pq_signature_name(sig_alg)
        scheme_pq = None
        if scheme and "Unknown" not in scheme:
            scheme_pq = is_pq_signature_name(scheme)
        values = [key_pq, sig_pq, scheme_pq]
        any_pq = any(v is True for v in values)
        if cert:
            all_pq = key_pq is True and sig_pq is True and scheme_pq is not False
        else:
            all_pq = scheme_pq is True
        if all_pq:
            verdict = "ready"
            detail = "post-quantum certificate key, certificate signature and handshake signature"
        elif any_pq:
            verdict = "partial"
            detail = "some of the certificate key, certificate signature or handshake signature is post-quantum; not fully PQ ready"
        elif cert and key_pq is False and sig_pq is False:
            verdict = "not_ready"
            detail = "classical certificate key and signature; not PQ ready"
        elif any(v is False for v in values):
            verdict = "not_ready"
            detail = "classical signature algorithm observed; not PQ ready"
        else:
            verdict = "unknown"
            detail = "algorithm unknown; cannot judge PQ readiness"
        chain = evidence.get("chain") if isinstance(evidence.get("chain"), list) else []
        if verdict == "ready" and any(
            isinstance(item, dict)
            and not (
                is_pq_signature_name(str(item.get("key_algorithm") or ""))
                and is_pq_signature_name(str(item.get("signature_algorithm") or ""))
            )
            for item in chain
        ):
            verdict = "partial"
            detail = "post-quantum leaf key, certificate signature and handshake signature, but the presented chain includes a certificate that is not PQ ready; not fully PQ ready"
        client_auth = evidence.get("client_auth_signatures") or []
        if verdict == "ready" and any(not is_pq_signature_name(str(s)) for s in client_auth):
            verdict = "partial"
            detail = "post-quantum server authentication, but the server's client-certificate request accepts classical signature algorithms; mTLS client authentication is not fully PQ ready"

        cert_key = ""
        if cert:
            key_alg_name = key_alg or "unknown"
            if key_alg_name.upper() == "EC" and cert.get("curve"):
                cert_key = f"{key_alg_name} {cert.get('curve')}"
            elif cert.get("key_size"):
                cert_key = f"{key_alg_name}-{cert.get('key_size')}"
            else:
                cert_key = key_alg_name
        parts: list[str] = []
        if cert:
            parts.append(f"certificate key {cert_key} ({_pq_word(key_pq)})")
            parts.append(f"certificate signed with {sig_alg or 'unknown'} ({_pq_word(sig_pq)})")
        if scheme:
            parts.append(f"handshake signature {scheme} ({_pq_word(scheme_pq)})")
        detail_text = "; ".join(parts) + f"; {detail}"
        if test_certificate:
            detail_text += " Measured on the ephemeral harness test certificate; product certificate selection is not tested."
        return {
            "signature_verdict": verdict,
            "signature_detail": detail_text,
            "certificate_key": cert_key,
            "certificate_signature": sig_alg,
            "ssh_host_keys": [],
        }

    if case.get("harness") == "client-tls":
        detail = "Client-side outbound TLS probe; server certificate and handshake signatures are not measured by this harness."
    else:
        detail = "No certificate or signature evidence in the probe report."
    return {
        "signature_verdict": "not_measured",
        "signature_detail": detail,
        "certificate_key": "",
        "certificate_signature": "",
        "ssh_host_keys": [],
    }


def build_result(
    product: dict[str, Any],
    case: dict[str, Any],
    report: dict[str, Any] | None,
    *,
    version_exact: str,
    platform_digest: str,
    base_image_digest: str = "",
    tested_at: str,
    run_url: str | None,
    raw_report: str | None,
    pq_doctor_version: str,
    error: str | None = None,
    base_os: str = "",
    tls_library: str = "",
    tls_version: str = "",
    runtime_version: str = "",
    command: str = "",
    test_certificate: bool = False,
    cnsa2_report: dict[str, Any] | None = None,
    fips_report: dict[str, Any] | None = None,
    signature_override: dict[str, Any] | None = None,
    extra_fields: dict[str, Any] | None = None,
) -> dict[str, Any]:
    key = case_key(product, case)
    mobile = is_mobile_case(case)
    mobile_extra = dict(extra_fields or {})
    if mobile:
        mobile_extra.setdefault(
            "evidence_level",
            case.get("evidence_level")
            or ("simulator" if case.get("harness") == "mobile-ios" else "emulator"),
        )
        for field in (
            "api_level", "android_release", "system_image", "image_flavor",
            "security_patch", "conscrypt_module_version", "webview_package",
            "webview_version", "emulator_version", "abi", "ios_version",
            "runtime_build", "xcode_version", "simulator_device_type",
            "host_macos_version", "library_version",
        ):
            if case.get(field) is not None:
                mobile_extra.setdefault(field, case.get(field))
        if isinstance(mobile_extra.get("api_level"), str):
            try:
                mobile_extra["api_level"] = int(mobile_extra["api_level"])
            except ValueError:
                pass
        mobile_extra.setdefault(
            "platform_image_id",
            mobile_platform_image_id({**mobile_extra, "version": case.get("version")}),
        )
    result: dict[str, Any] = {
        "key": key,
        "id": product["id"],
        "version": case["version"],
        "version_exact": version_exact or case["version"],
        "platform": case["platform"],
        "platform_digest": platform_digest or "unrecorded",
        "base_image_digest": base_image_digest or platform_digest or "unrecorded",
        "variant": case_variant(case),
        "role": case["role"],
        "config": case["config"],
        "verdict": "unknown",
        "evidence_level": "negotiated",
        "key_exchange": "",
        "signature": "",
        "signature_default": "",
        "signature_mldsa": "",
        "signature_algorithms": [],
        "mldsa_signature_algorithms": [],
        "signature_algorithms_cert": None,
        "mldsa_signature_algorithms_cert": None,
        "signature_mldsa_chain": None,
        "signature_mixed_chain": None,
        "stop_point": "",
        "signature_verdict": "not_measured",
        "signature_detail": "",
        "certificate_key": "",
        "certificate_signature": "",
        "ssh_host_keys": [],
        "detail": "",
        "finding_id": None,
        "pq_doctor_version": pq_doctor_version,
        "tested_at": tested_at,
        "run_url": run_url,
        "raw_report": raw_report,
        "base_os": base_os,
        "tls_library": tls_library,
        "tls_library_version": tls_library_version({"tls_library": tls_library, "tls_version": tls_version}),
        "tls_version": tls_version,
        "command": command,
        "build_flags": str(case.get("build_flags") or ""),
        "test_certificate": bool(test_certificate),
        "cnsa2_verdict": "not_measured",
        "cnsa2_detail": "",
        "cnsa2_key_exchange": "",
        "fips_verdict": "not_measured",
        "fips_detail": "",
        "fips_key_exchange": "",
        "methodology_version": "2",
    }
    if runtime_version:
        result["runtime_version"] = runtime_version[:120]
    if mobile:
        result.pop("base_image_digest", None)
        result.update({k: v for k, v in mobile_extra.items() if v not in (None, "")})
        result["platform_image_id"] = str(
            mobile_extra.get("platform_image_id")
            or mobile_platform_image_id({**mobile_extra, "version": case.get("version")})
        )
        if result.get("evidence_level") not in MOBILE_EVIDENCE_LEVELS:
            result["evidence_level"] = str(mobile_extra.get("evidence_level") or "emulator")
        if result["platform_image_id"]:
            result["platform_digest"] = result["platform_image_id"]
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
    if case.get("config") != "default":
        detail = re.sub(r"\s+by default(?=\s*\(tested\)|\s*$)", " under the documented configuration", detail)
    key_exchange = str(evidence.get("key_exchange") or "") or key_exchange_from_detail(detail)
    signature_info = signature_measurement(finding, report, case, bool(test_certificate))
    if signature_override:
        signature_info.update(signature_override)
    default_signature = str(evidence.get("signature") or "")
    mldsa_markers = " ".join(
        str(signature_info.get(field) or "")
        for field in ("signature_verdict", "signature_detail", "certificate_key", "certificate_signature")
    ) + " " + default_signature + " " + detail
    is_ml_dsa_cert_run = (
        case.get("harness") in ("server-tls", "client-tls", "host")
        and not signature_info.get("ssh_host_keys")
        and (
            bool(finding.get("signature_verdict") or evidence.get("signature_verdict"))
            or "ML-DSA" in mldsa_markers
            or signature_info["signature_verdict"] in ("ready", "partial")
        )
    )
    mldsa_signature = ""
    if is_ml_dsa_cert_run and signature_info["signature_verdict"] in ("ready", "partial"):
        mldsa_signature = str(signature_info.get("signature_mldsa") or "") or "ML-DSA-65"
    result.update(
        {
            "verdict": verdict_from_status(str(finding.get("status", "unknown"))),
            "evidence_level": evidence_level_for(finding, case.get("harness", ""), key_exchange),
            "key_exchange": key_exchange,
            "signature": default_signature,
            "signature_default": default_signature,
            "signature_mldsa": mldsa_signature if is_ml_dsa_cert_run else "",
            "signature_verdict": signature_info["signature_verdict"],
            "signature_detail": signature_info["signature_detail"],
            "signature_algorithms": list(signature_info.get("signature_algorithms") or []),
            "mldsa_signature_algorithms": list(signature_info.get("mldsa_signature_algorithms") or []),
            "signature_algorithms_cert": signature_info.get("signature_algorithms_cert"),
            "mldsa_signature_algorithms_cert": signature_info.get("mldsa_signature_algorithms_cert"),
            "signature_mldsa_chain": signature_info.get("signature_mldsa_chain"),
            "signature_mixed_chain": signature_info.get("signature_mixed_chain"),
            "stop_point": str(signature_info.get("stop_point") or ""),
            "certificate_key": signature_info["certificate_key"],
            "certificate_signature": signature_info["certificate_signature"],
            "ssh_host_keys": signature_info["ssh_host_keys"],
            "detail": detail,
            "finding_id": finding.get("id"),
        }
    )
    if mobile:
        for field in ("clienthello", "tls_stack_kind", "tls_stack_evidence", "boot_log"):
            val = mobile_extra.get(field)
            if val is None:
                val = finding.get(field) if field != "tls_stack_kind" else evidence.get(field)
            if val is None and field == "clienthello":
                val = evidence.get("clienthello") or signature_info.get("clienthello")
            if val not in (None, ""):
                result[field] = val
        if result.get("evidence_level") not in MOBILE_EVIDENCE_LEVELS:
            result["evidence_level"] = evidence_level_for(finding, str(case.get("harness") or ""), key_exchange)
        if mobile_extra.get("evidence_level") in MOBILE_EVIDENCE_LEVELS:
            result["evidence_level"] = mobile_extra["evidence_level"]
    if is_ml_dsa_cert_run:
        if signature_info["signature_verdict"] in ("ready", "partial"):
            result["signature"] = mldsa_signature or "ML-DSA-65"
            result["certificate_key"] = signature_info["certificate_key"] or "ML-DSA-65"
            result["certificate_signature"] = signature_info["certificate_signature"] or "ML-DSA-65"
        else:
            result["signature"] = ""
            result["certificate_key"] = ""
            result["certificate_signature"] = ""
    if result["signature_verdict"] == "not_ready":
        signature_detail = str(result["signature_detail"] or "").strip()
        generic_handshake = "ML-DSA-65 test certificate handshake failed" in signature_detail
        captured_tokens = (
            "alert", "handshake_failure", "handshake failure", "ssl routines", "error:",
            "no suitable signature algorithm", "client hello offers no ml-dsa", "client hello does not offer ml-dsa-65",
        )
        client_wrong_phrase = str(case.get("role") or "") == "client" and "load an ML-DSA key" in signature_detail.lower()
        if not signature_detail or (generic_handshake and not any(t in signature_detail.lower() for t in captured_tokens)) or client_wrong_phrase:
            result["signature_verdict"] = "unknown"
            result["signature_detail"] = "Could not test: no captured signature failure evidence."
    if result["signature_verdict"] in ("unknown", "interop_gap") or str(result["signature_detail"]).startswith("Could not test"):
        result["signature"] = ""
        result["signature_mldsa"] = ""
        result["certificate_key"] = ""
        result["certificate_signature"] = ""
    if finding.get("cnsa2_verdict"):
        result["cnsa2_verdict"] = str(finding.get("cnsa2_verdict"))
        result["cnsa2_detail"] = str(finding.get("cnsa2_detail") or "")
        result["cnsa2_key_exchange"] = str(finding.get("cnsa2_key_exchange") or "")
    if cnsa2_report is not None:
        try:
            cnsa2_finding = select_finding(cnsa2_report, case)
        except ValueError:
            cnsa2_finding = None
        if cnsa2_finding is not None:
            cnsa2_evidence = cnsa2_finding.get("evidence") or {}
            raw_cnsa_detail = str(cnsa2_finding.get("detail") or "")
            result["cnsa2_verdict"] = verdict_from_status(str(cnsa2_finding.get("status", "unknown")))
            result["cnsa2_detail"] = clean_finding_detail(raw_cnsa_detail)
            result["cnsa2_key_exchange"] = str(
                cnsa2_evidence.get("mlkem1024_key_exchange")
                or cnsa2_evidence.get("key_exchange")
                or ""
            )
            cnsa_lower = raw_cnsa_detail.lower()
            rejected_tokens = (
                "fatal alert",
                "handshake failure",
                "insufficientsecurity",
                "insufficient_security",
                "unexpected message",
                "unexpectedmessage",
                "no supported named groups",
                "ml-kem-1024 handshake",
            )
            if (
                result["cnsa2_verdict"] == "unknown"
                and result.get("verdict") in ("ready", "not_ready", "partial")
                and "MLKEM1024" not in str(result.get("key_exchange") or "").upper()
                and any(token in cnsa_lower for token in rejected_tokens)
            ):
                result["cnsa2_verdict"] = "not_ready"
                result["cnsa2_detail"] = (
                    result["cnsa2_detail"]
                    + "; a pure ML-KEM-1024-only handshake was rejected by the server"
                )
    elif case.get("harness") == "client-tls" and result.get("cnsa2_verdict") == "not_measured":
        result["cnsa2_verdict"] = "not_measured"
        result["cnsa2_detail"] = "Client-side CNSA 2.0 (pure ML-KEM-1024) is not measured by this harness."
    if fips_report is not None:
        try:
            fips_finding = select_finding(fips_report, case)
        except ValueError:
            fips_finding = None
        if fips_finding is not None:
            fips_evidence = fips_finding.get("evidence") or {}
            result["fips_verdict"] = verdict_from_status(str(fips_finding.get("status", "unknown")))
            result["fips_detail"] = clean_finding_detail(str(fips_finding.get("detail") or ""))
            negative = any(
                token in detail.lower()
                for token in (
                    "doesn't support",
                    "does not support",
                    "doesn't offer",
                    "does not offer",
                    "no ml-kem",
                    "no supported named groups",
                    "lacks",
                    "without ml-kem",
                    "without the ml-kem",
                    "not offer",
                    "unsupported",
                )
            )
            if result.get("verdict") != "ready" and result["fips_verdict"] == "ready" and negative:
                result["fips_verdict"] = "not_ready"
                result["fips_detail"] = (
                    clean_finding_detail(str(result.get("detail") or ""))
                    + "; default configuration does not offer final ML-KEM (FIPS 203 algorithm profile only; CMVP validation and an active FIPS provider are not verified) [FIPS]"
                )
            fips_clean_detail = clean_finding_detail(str(fips_finding.get("detail") or ""))
            fips_match = re.search(
                r"(?:offers|negotiates) final ML-KEM ([A-Za-z0-9][A-Za-z0-9_.-]*)",
                fips_clean_detail,
                flags=re.IGNORECASE,
            )
            result["fips_key_exchange"] = str(
                (fips_match.group(1) if fips_match else "")
                or fips_evidence.get("key_exchange")
                or key_exchange_from_detail(fips_clean_detail)
                or ""
            )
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
    try:
        import index_profile
        index_profile.map_row(result, product)
    except Exception:
        pass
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


def default_variant_results(
    product: dict[str, Any],
    version: str,
    results: dict[str, dict[str, Any]],
) -> list[tuple[str, dict[str, Any]]]:
    rows: list[tuple[str, dict[str, Any]]] = []
    seen: set[str] = set()
    for case in cases_for_version(product, version):
        if str(case.get("config") or "default") != "default":
            continue
        result = results.get(case_key(product, case))
        if not result:
            continue
        variant = case_variant(case)
        if variant in seen:
            continue
        seen.add(variant)
        rows.append((variant, result))
    return rows


def default_variants_disagree(
    product: dict[str, Any],
    version: str,
    results: dict[str, dict[str, Any]],
) -> bool:
    rows = default_variant_results(product, version, results)
    return len(rows) > 1 and len({str(result.get("verdict") or "unknown") for _, result in rows}) > 1


def default_variant_base_images(
    product: dict[str, Any],
    version: str,
    results: dict[str, dict[str, Any]],
) -> set[str]:
    rows = default_variant_results(product, version, results)
    return {
        str(result.get("base_os") or variant).strip()
        for variant, result in rows
        if str(result.get("base_os") or variant).strip()
    }


def version_confounded_with_base(
    product: dict[str, Any],
    version: str,
    results: dict[str, dict[str, Any]],
) -> bool:
    """Whether a version line was measured on only one base while the product
    has measured default rows on more than one base OS/image. Comparing that
    version with another line would confound the version and base image."""
    all_bases: set[str] = set()
    for candidate in product_versions(product):
        all_bases.update(default_variant_base_images(product, candidate, results))
    version_bases = default_variant_base_images(product, version, results)
    return len(all_bases) > 1 and len(version_bases) == 1


def mixed_variant_cause_is_tls(
    product: dict[str, Any],
    version: str,
    results: dict[str, dict[str, Any]],
) -> bool:
    rows = default_variant_results(product, version, results)
    versions = {
        str(result.get("tls_library_version") or tls_library_version(result) or "").strip()
        for _, result in rows
    }
    return len(versions) > 1


def mixed_variant_rollup_message(
    product: dict[str, Any],
    version: str,
    results: dict[str, dict[str, Any]],
) -> str:
    if mixed_variant_cause_is_tls(product, version, results):
        return HEADLINE_DEPENDS_ON_BASE_IMAGE
    return HEADLINE_DIFFERS_BETWEEN_IMAGES


def version_rollup_headline(
    product: dict[str, Any],
    version: str,
    results: dict[str, dict[str, Any]],
) -> str:
    if default_variants_disagree(product, version, results):
        return mixed_variant_rollup_message(product, version, results)
    return headline_for_version(product, version, results)["headline"]


def version_rollup_state(
    product: dict[str, Any],
    version: str,
    results: dict[str, dict[str, Any]],
) -> str:
    if default_variants_disagree(product, version, results):
        return "depends_on_base"
    return version_state(headline_for_version(product, version, results)["headline"])


def human_base_os_name(base_os: Any, *, variant: Any = "", platform: Any = "") -> str:
    raw = str(base_os or "").strip()
    variant_text = str(variant or "").lower()
    platform_text = str(platform or "").lower()
    combined = f"{variant_text} {platform_text}"
    if "ubi" in combined:
        ubi = re.search(r"ubi[-_ ]?(\d+)", combined)
        rhel = re.search(r"Red Hat Enterprise Linux\s+([0-9]+(?:\.[0-9]+)*)", raw)
        if ubi and rhel:
            return f"Red Hat UBI {ubi.group(1)} (RHEL {rhel.group(1)})"
    if not raw:
        return str(variant or "").strip()
    text = re.sub(r"\s*\([^)]*\)", "", raw).strip()
    text = re.sub(r"^Debian GNU/Linux\b", "Debian", text)
    text = re.sub(r"^Alpine Linux\b", "Alpine", text)
    text = re.sub(r"^Red Hat Enterprise Linux\b", "RHEL", text)
    text = re.sub(r"\s+v(?=\d)", " ", text)
    text = re.sub(r"\s+LTS$", "", text)
    ubuntu = re.match(r"^(Ubuntu)\s+(\d+\.\d+)(?:\.\d+)?$", text)
    if ubuntu:
        text = f"{ubuntu.group(1)} {ubuntu.group(2)}"
    text = re.sub(r"\s+", " ", text).strip()
    return text or str(variant or "").strip()


def variant_display_from_result(result: dict[str, Any] | None, fallback: str = "") -> str:
    if not result:
        return fallback
    name = human_base_os_name(
        result.get("base_os"),
        variant=fallback or result.get("variant") or "",
        platform=result.get("platform"),
    )
    library = str(result.get("tls_library") or "").strip()
    version = str(result.get("tls_library_version") or "").strip() or tls_library_version(result)
    if version and version.lower() != "n/a":
        label = f"{library} {version}".strip()
        return f"{name} ({label})"
    return name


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
            "signature_verdict": "not_measured",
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
    elif any_named_ready:
        headline = HEADLINE_READY_CONFIG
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
        "signature_verdict": primary.get("signature_verdict") or "not_measured",
        "last_tested": max(tested_dates) if tested_dates else None,
        "tested_count": len(all_results),
        "total_count": len(cases),
    }


def signature_state_for_version(
    product: dict[str, Any],
    version: str,
    results: dict[str, dict[str, Any]],
) -> str:
    cases = cases_for_version(product, version)
    default_results = [
        results[case_key(product, c)]
        for c in cases
        if case_key(product, c) in results and c.get("config") == "default"
    ]
    chosen = default_results or [
        results[case_key(product, c)] for c in cases if case_key(product, c) in results
    ]
    verdicts = [str(r.get("signature_verdict") or "not_measured") for r in chosen]
    if not verdicts:
        return "not_measured"
    if all(v == "ready" for v in verdicts):
        return "ready"
    if any(v == "interop_gap" for v in verdicts):
        return "interop_gap"
    if any(v == "partial" for v in verdicts):
        return "partial"
    if any(v == "not_ready" for v in verdicts):
        return "not_ready"
    if all(v == "not_measured" for v in verdicts):
        return "not_measured"
    return "unknown"


def latest_version(product: dict[str, Any]) -> str | None:
    versions = product_versions(product)
    return versions[-1] if versions else None


def latest_signature_counts(
    products: list[dict[str, Any]],
    results: dict[str, dict[str, Any]],
) -> dict[str, int]:
    counts = {"ready": 0, "partial": 0, "not_ready": 0, "interop_gap": 0, "not_measured": 0, "unknown": 0}
    for product in products:
        version = latest_version(product)
        state = signature_state_for_version(product, version, results) if version else "not_measured"
        counts[state] = counts.get(state, 0) + 1
    return counts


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
        r"\bOpenSSL\s+(\d+(?:\.\d+)*[a-z]?)\s+\d{1,2}\s+[A-Z][a-z]{2}\s+\d{4}",
        r"OpenSSL \1",
        version,
    )
    version = re.sub(r"\s+\d{4}-\d{2}-\d{2}$", "", version)
    if not version:
        return library or "n/a"
    if library and not version.lower().startswith(library.lower()):
        return f"{library} {version}"
    return version


def tls_library_version(result: dict[str, Any] | None) -> str:
    if not result:
        return ""
    display = tls_library_display(result).strip()
    library = str(result.get("tls_library") or "").strip()
    if display and library and display.lower().startswith(library.lower()):
        return display[len(library):].strip(" _-") or display
    return display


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



FLOOR_BACKPORT_CHECK = "index/results/evidence/{product_id}/floor-check.md"


def _parse_major_minor(version: str) -> tuple[int, int] | None:
    import re as _re

    match = _re.search(r"(\d+)\.(\d+)", str(version or ""))
    if not match:
        return None
    return int(match.group(1)), int(match.group(2))


def capability_cause_for_result(product: dict[str, Any], result: dict[str, Any] | None) -> dict[str, Any] | None:
    """Return a capability cause when a not-ready row predates ML-KEM support.

    Policy/configuration causes do not count toward the A2 floor. The cause is
    read from the measured row's library/runtime version and detail, never
    inferred from the version number of the product itself.
    """
    if not result or str(result.get("verdict") or "") != "not_ready":
        return None
    detail = str(result.get("detail") or "").lower()
    cause_text = str(product.get("cause") or "").lower()
    policy_markers = (
        "crypto policy", "crypto-policies", "policy default", "default policy",
        "doesn't offer", "does not offer", "not offered by default",
        "configuration disables", "disabled by default", "opt-in",
    )
    if any(marker in detail for marker in policy_markers):
        return None
    if "crypto policy" in cause_text and not any(
        marker in cause_text for marker in ("predates", "built without ml-kem", "does not include ml-kem")
    ):
        return None
    library = str(result.get("tls_library") or "").strip()
    version = str(result.get("tls_library_version") or "").strip()
    if library == "OpenSSL":
        parsed = _parse_major_minor(version)
        if parsed and parsed < (3, 5):
            return {
                "library": "OpenSSL",
                "version": version,
                "cause": f"OpenSSL {version} predates ML-KEM support (OpenSSL 3.5)",
            }
        return None
    if library == "Go crypto/tls":
        import re as _re

        match = _re.search(r"go(\d+)\.(\d+)", version)
        if match:
            parsed = (int(match.group(1)), int(match.group(2)))
            if parsed < (1, 24):
                return {
                    "library": "Go",
                    "version": version,
                    "cause": f"Go {version} predates default ML-KEM support (Go 1.24)",
                }
        return None
    if library == "SunJSSE" or "jdk sunjsse" in str(product.get("tls_stack_kind") or "").lower():
        if "negotiated secp384r1" in detail or str(result.get("key_exchange") or "").lower() == "secp384r1":
            return {
                "library": "SunJSSE",
                "version": version,
                "cause": f"SunJSSE {version} does not include ML-KEM support (JDK 527 hybrid key exchange)",
            }
        return None
    capability_markers = (
        "doesn't support", "does not support", "lacks", "no ml-kem",
        "without ml-kem", "classical only", "offers no post-quantum",
        "doesn't include", "does not include", "built without",
    )
    if any(marker in detail for marker in capability_markers) or any(
        marker in cause_text for marker in ("built without ml-kem", "without ml-kem", "does not support ml-kem")
    ):
        return {
            "library": library or "TLS library",
            "version": version or "unknown",
            "cause": f"{library or 'TLS library'} {version or 'version not recorded'} does not include ML-KEM support",
        }
    return None


def product_floor(
    product: dict[str, Any],
    results: dict[str, dict[str, Any]],
) -> dict[str, Any]:
    """Compute the measurement floor from measured lines (rules A2/A4/A5).

    Floor per base image/variant: walk newest to oldest and stop at the second
    of two consecutive not-ready lines whose evidence has a capability cause.
    A policy/configuration failure does not count.
    """
    versions = product_versions(product)
    variants: list[str] = []
    for version in versions:
        for case in cases_for_version(product, version):
            variant = case_variant(case)
            if variant not in variants:
                variants.append(variant)
    by_variant: dict[str, Any] = {}
    for variant in variants:
        measured: list[tuple[str, dict[str, Any], dict[str, Any]]] = []
        for version in reversed(versions):
            candidates = [
                case for case in cases_for_version(product, version)
                if case_variant(case) == variant and str(case.get("config") or "default") == "default"
            ]
            rows = [results.get(case_key(product, case)) for case in candidates]
            rows = [row for row in rows if row]
            if not rows:
                continue
            measured.append((version, candidates[0], rows))
        # Walk newest to oldest tracking consecutive not-ready capability lines.
        previous_not_ready: dict[str, Any] | None = None
        floor_line: str | None = None
        cause: str | None = None
        evidence_keys: list[str] = []
        for version, case, rows in measured:
            causes = [c for row in rows if (c := capability_cause_for_result(product, row))]
            # A version is capability-not-ready only when all of its default
            # rows are not ready and each has a capability cause.
            is_capability_not_ready = bool(rows) and all(
                str(row.get("verdict") or "") == "not_ready" for row in rows
            ) and len(causes) == len(rows)
            if is_capability_not_ready:
                key = case_key(product, case)
                if previous_not_ready is not None:
                    floor_line = version
                    cause = causes[0]["cause"]
                    evidence_keys = [case_key(product, previous_not_ready["case"]), key]
                    break
                previous_not_ready = {"case": case, "version": version, "cause": causes[0]["cause"]}
            else:
                previous_not_ready = None
        by_variant[variant] = {
            "line": floor_line,
            "cause": cause,
            "evidence_keys": evidence_keys,
            "established": floor_line is not None,
        }
    established = [item for item in by_variant.values() if item["established"]]
    if established:
        chosen = max(established, key=lambda item: version_sort_key(str(item["line"])))
        # Prefer a line common to all established base images only when they
        # agree; otherwise expose the top-level line and the per-base map.
        top_line = chosen["line"]
        top_cause = chosen["cause"]
        evidence_keys: list[str] = []
        for item in established:
            for key in item["evidence_keys"]:
                if key not in evidence_keys:
                    evidence_keys.append(key)
    else:
        top_line = None
        top_cause = None
        evidence_keys = []
    backport_rel = FLOOR_BACKPORT_CHECK.format(product_id=product["id"])
    backport_path = ROOT / backport_rel
    return {
        "line": top_line,
        "cause": top_cause,
        "evidence_keys": evidence_keys,
        "backport_check": backport_rel if backport_path.exists() else "not recorded",
        "status": "established" if top_line else "not_established",
        "base_images": by_variant,
    }


def floor_remark_text(
    product: dict[str, Any],
    results: dict[str, dict[str, Any]],
) -> str:
    """Generate the A6 remark for the version table from measured data."""
    name = str(product.get("name") or product.get("id") or "")
    floor = product_floor(product, results)
    versions = product_versions(product)
    parts: list[str] = []
    if floor["line"]:
        line = str(floor["line"])
        cause = str(floor["cause"] or "the measured library predates ML-KEM support")
        # Name the two consecutive not-ready lines that establish the floor.
        floor_keys = [key for key in floor["evidence_keys"]]
        lines_in_pair: list[str] = []
        for key in floor_keys:
            match = next(
                (
                    str(case["version"]) for case in product.get("cases") or []
                    if case_key(product, case) == key
                ),
                None,
            )
            if match and match not in lines_in_pair:
                lines_in_pair.append(match)
        pair_text = " and ".join(lines_in_pair) if lines_in_pair else line
        base_note = ""
        base_images = floor.get("base_images") or {}
        distinct_floors = {
            (str(item.get("line")), str(item.get("cause")))
            for item in base_images.values() if item.get("established")
        }
        if len(distinct_floors) > 1:
            base_note = " The floor is tracked per base image; the lines above are the oldest measured per-base floors."
        parts.append(
            f"We measured down to {name} {line}. {pair_text} are not ready because {cause}. "
            f"Older versions were not measured. They ship an older {cause.split()[0]} and we do not expect them "
            f"to be ready; that is an expectation, not a measurement.{base_note}"
        )
    else:
        parts.append(
            f"We have not reached the measurement floor for {name}. "
            "Older versions were not measured and no verdict is implied for them."
        )
    # A6 second sentence: a newer line fails while an older line passes.
    non_monotonic_pair: tuple[str, str] | None = None
    for older_index, older in enumerate(versions):
        older_headline = headline_for_version(product, older, results)["headline"]
        if older_headline != HEADLINE_READY_DEFAULT:
            continue
        for newer in versions[older_index + 1 :]:
            newer_headline = headline_for_version(product, newer, results)["headline"]
            if newer_headline == HEADLINE_NOT_READY:
                non_monotonic_pair = (older, newer)
                break
        if non_monotonic_pair:
            break
    if non_monotonic_pair:
        older, newer = non_monotonic_pair
        parts.append(
            f"Readiness is not in version order here: {older} is ready and {newer}, which is newer, is not."
        )
    return " ".join(parts)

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
        if any(r.get("verdict") == "partial" for _, r in default):
            return "partial"
        return "not_ready" if any(r.get("verdict") == "not_ready" for _, r in default) else "unknown"
    if any(r.get("verdict") == "ready" for _, r in named):
        return "after_config"
    if all(r.get("verdict") == "unknown" for _, r in named):
        return "unknown"
    if any(r.get("verdict") == "partial" for _, r in named):
        return "partial"
    return "not_ready" if any(r.get("verdict") == "not_ready" for _, r in named) else "unknown"


def deciding_component_for(product: dict[str, Any]) -> str:
    explicit = product.get("deciding_component")
    if explicit:
        return str(explicit)
    pid = str(product.get("id") or "")
    lib = str(product.get("tls_library") or "")
    kind = str(product.get("tls_stack_kind") or "")
    cause = str(product.get("cause") or "").lower()
    category = str(product.get("category") or "")
    if pid == "postgresql":
        return "PostgreSQL ssl_groups and OpenSSL decide"
    if pid == "mysql":
        return "MySQL TLS defaults decide"
    if pid == "clickhouse":
        return "ClickHouse Poco TLS layer and bundled OpenSSL decide"
    if lib == "SunJSSE":
        return "bundled JDK SunJSSE decides"
    if lib == "Go crypto/tls":
        return "Go toolchain used to build it decides"
    if lib == "OpenSSL":
        if "bundles its own openssl" in kind.lower() or "bundles its own openssl" in cause:
            return "bundled OpenSSL decides"
        if "crypto policy" in cause:
            return "system OpenSSL build and crypto policy decide"
        if category == "linux":
            return "system OpenSSL build and crypto policy decide"
        return "base image OpenSSL build decides"
    if "rustls" in lib.lower():
        return "bundled rustls and crypto provider decide"
    if "boringssl" in lib.lower():
        return "bundled BoringSSL decides"
    if "libressl" in lib.lower():
        return "bundled LibreSSL decides"
    if "gnutls" in lib.lower():
        return "GnuTLS library decides"
    if "wolfssl" in lib.lower():
        return "bundled wolfSSL decides"
    if "aws-lc" in lib.lower():
        return "bundled AWS-LC decides"
    if "openssh" in lib.lower():
        return "OpenSSH build and sshd_config decide"
    if "strongswan" in lib.lower():
        return "strongSwan proposal and plugins decide"
    if "wireguard" in lib.lower():
        return "WireGuard handshake decides"
    if "dart" in lib.lower():
        return "bundled Dart SDK TLS stack decides"
    if "deno" in lib.lower():
        return "bundled Deno/rustls TLS stack decides"
    if "bun" in lib.lower():
        return "bundled Bun/BoringSSL TLS stack decides"
    if "erlang" in lib.lower():
        return "Erlang/OTP ssl and base image OpenSSL decide"
    return f"{product.get('name', pid or 'Product')} TLS stack decides"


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
    transport_products = [
        product for product in products
        if measurement_kind(product) != "transaction-signatures"
    ]
    for product in sorted(transport_products, key=category_sort_key):
        versions = list(reversed(product_versions(product)))
        usage_info = usage_shares(product, results, usage_products.get(product["id"]) or {})
        usage_info["captured_at"] = usage_info.get("captured_at") or (usage or {}).get("captured_at", "")
        version_rows = []
        case_rows = []
        for version in versions:
            info = headline_for_version(product, version, results)
            mixed_variants = default_variants_disagree(product, str(version), results)
            rollup_headline = (
                mixed_variant_rollup_message(product, str(version), results)
                if mixed_variants
                else info["headline"]
            )
            variants = list(dict.fromkeys(case_variant(c) for c in product.get("cases") or [] if str(c["version"]) == str(version)))
            variant_rows = []
            for variant in variants:
                state = variant_state(product, version, variant, results)
                case = next(
                    (c for c in cases_for_version(product, version) if case_variant(c) == variant and results.get(case_key(product, c))),
                    None,
                )
                case_result = results.get(case_key(product, case)) if case else None
                case_key_value = case_key(product, case) if case else None
                variant_rows.append({
                    "variant": variant,
                    "base_os": (case_result or {}).get("base_os") or "",
                    "tls_library": (case_result or {}).get("tls_library") or "",
                    "tls_library_version": (
                        (case_result or {}).get("tls_library_version")
                        or tls_library_version(case_result)
                    ),
                    "state": state,
                    "case_key": case_key_value,
                    "evidence_url": f"{base}{product['id']}/{version}/#case-{case_key_value.replace('/', '-')}" if case_key_value else None,
                })
            version_rows.append({
                "version": str(version),
                "lts": is_lts(product, version),
                "state": "depends_on_base" if mixed_variants else version_state(info["headline"]),
                "headline": rollup_headline,
                "key_exchange": info.get("key_exchange") or "",
                "signature_verdict": signature_state_for_version(product, str(version), results),
                "variants": variant_rows,
                "url": f"{base}{product['id']}/{version}/",
                "last_tested": info.get("last_tested").isoformat() if info.get("last_tested") else None,
            })
            for case in cases_for_version(product, version):
                result = results.get(case_key(product, case))
                if not result:
                    continue
                k = case_key(product, case)
                row = {
                    "key": k,
                    "version": str(version),
                    "role": case.get("role"),
                    "config": case.get("config"),
                    "variant": case_variant(case),
                    "verdict": result.get("verdict"),
                    "key_exchange": result.get("key_exchange") or "",
                    "signature": result.get("signature") or "",
                    "signature_verdict": result.get("signature_verdict") or "not_measured",
                    "signature_detail": result.get("signature_detail") or "",
                    "signature_algorithms": list(result.get("signature_algorithms") or []),
                    "mldsa_signature_algorithms": list(result.get("mldsa_signature_algorithms") or []),
                    "signature_algorithms_cert": result.get("signature_algorithms_cert"),
                    "mldsa_signature_algorithms_cert": result.get("mldsa_signature_algorithms_cert"),
                    "signature_mldsa_chain": result.get("signature_mldsa_chain"),
                    "signature_mixed_chain": result.get("signature_mixed_chain"),
                    "certificate_key": result.get("certificate_key") or "",
                    "certificate_signature": result.get("certificate_signature") or "",
                    "tls_library": result.get("tls_library") or "",
                    "tls_library_version": result.get("tls_library_version") or tls_library_version(result),
                    "evidence_level": result.get("evidence_level") or "",
                    "profile_version": result.get("profile_version") or "1.0",
                    "checks": result.get("checks") or {},
                    "levels": result.get("levels") or {},
                    "higher_parameter_sets": result.get("higher_parameter_sets") or ((result.get("checks") or {}).get("K4") or {}).get("result") or None,
                    "base_image_digest": result.get("base_image_digest") or "",
                    "cnsa2_verdict": result.get("cnsa2_verdict") or "not_measured",
                    "fips_verdict": result.get("fips_verdict") or "not_measured",
                    "test_certificate": bool(result.get("test_certificate")),
                    "url": f"{base}{product['id']}/{version}/#case-{k.replace('/', '-')}",
                    "receipt_url": f"{base}data/signed/results/{k.replace('/', '-')}.json",
                }
                for field in (
                    "platform_image_id", "api_level", "android_release", "system_image",
                    "image_flavor", "security_patch", "conscrypt_module_version",
                    "webview_package", "webview_version", "emulator_version", "abi",
                    "ios_version", "runtime_build", "xcode_version",
                    "simulator_device_type", "host_macos_version", "library_version",
                    "tls_stack_kind", "clienthello", "tls_stack_evidence",
                ):
                    if field in result and result[field] not in (None, ""):
                        row[field] = result[field]
                case_rows.append(row)
        out_products.append({
            "id": product["id"],
            "name": product.get("name", product["id"]),
            "category": product.get("category", ""),
            "line_depth": int(product.get("line_depth") or 1),
            "deciding_component": deciding_component_for(product),
            "url": f"{base}{product['id']}/",
            "usage": usage_info,
            "floor": product_floor(product, results),
            "versions": version_rows,
            "cases": case_rows,
        })
    mobile_products = [p for p in transport_products if is_mobile_product(p)]
    standard_products = [p for p in transport_products if not is_mobile_product(p)]
    latest_signature = latest_signature_counts(standard_products, results)
    mobile_signature = latest_signature_counts(mobile_products, results)
    case_signature = {"ready": 0, "partial": 0, "not_ready": 0, "interop_gap": 0, "unknown": 0, "not_measured": 0}
    for row in results.values():
        if str(row.get("id") or "") in {p["id"] for p in mobile_products}:
            continue
        state = str(row.get("signature_verdict") or "not_measured")
        case_signature[state] = case_signature.get(state, 0) + 1
    return {
        "schema": "postquantumindex.verdicts",
        "schema_version": "1.3",
        "profile_version": "1.0",
        "generated_at": latest.get("generated_at", ""),
        "pq_doctor_version": latest.get("pq_doctor_version", ""),
        "signature_verdicts": latest_signature,
        **({"mobile_signature_verdicts": mobile_signature} if mobile_products else {}),
        "signature_case_verdicts": case_signature,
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
