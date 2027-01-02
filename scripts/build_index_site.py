#!/usr/bin/env python3
"""Build the fresh, standalone Compass-themed Post-Quantum Index site.

This does not use MkDocs or its templates. It writes plain HTML, CSS and JS
into .index-site/site for Cloudflare Workers static assets.
"""

from __future__ import annotations

import hashlib
import html
import json
import os
import re
import shutil
import subprocess
import sys
from datetime import datetime, timedelta, timezone
from email.utils import format_datetime
from pathlib import Path
from typing import Any
from urllib.parse import urlencode, urlparse

import markdown
import yaml

try:
    from pygments import highlight as pygments_highlight
    from pygments.formatters import HtmlFormatter
    from pygments.lexers import TextLexer, get_lexer_by_name, guess_lexer
    from pygments.util import ClassNotFound
except ImportError:  # pragma: no cover - the build requirements pin Pygments
    pygments_highlight = None
    HtmlFormatter = None
    TextLexer = None
    get_lexer_by_name = None
    guess_lexer = None
    ClassNotFound = Exception

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT / "scripts") not in sys.path:
    sys.path.insert(0, str(ROOT / "scripts"))

import index_lib as lib  # noqa: E402
import index_snapshot as snapshot  # noqa: E402

STAGE = ROOT / ".index-site"
SITE = STAGE / "site"
REPORTS_DIR = ROOT / "index" / "reports"
SOCIAL_CARD_GENERIC = "assets/social-card-generic.png"
SOCIAL_CARD_HOME = "assets/social-card-home.png"
SOCIAL_CARD_REPORT_CRYPTO_POLICY = "assets/social-card-report-crypto-policy.png"
SOCIAL_CARD_REPORT_ENDPOINTS = "assets/social-card-report-endpoints.png"
CRYPTO_POLICY_REPORT_SLUG = "default-crypto-policy-blocks-mlkem"
ENDPOINTS_REPORT_SLUG = "public-endpoints-readiness"
ORCID_URL = "https://orcid.org/0009-0007-8176-5388"
AUTHOR_NAME = "Marios Fakiolas"
AUTHOR_CITE = "Fakiolas, M."
AUTHOR_BIBTEX = "Fakiolas, Marios"
DATASET_TITLE = "Post-Quantum Index: measured post-quantum readiness of software versions"


def endpoint_run_stats() -> dict[str, Any]:
    path = lib.INDEX_DIR / "endpoints" / "latest.json"
    if not path.exists():
        return {"ready": 0, "not_ready": 0, "total": 0, "date": "", "pq_doctor_version": ""}
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except (json.JSONDecodeError, OSError):
        return {"ready": 0, "not_ready": 0, "total": 0, "date": "", "pq_doctor_version": ""}
    rows = data.get("results") or []
    return {
        "ready": sum(1 for row in rows if row.get("verdict") == "ready"),
        "not_ready": sum(1 for row in rows if row.get("verdict") == "not_ready"),
        "total": len(rows),
        "date": str(data.get("generated_at") or "")[:10],
        "pq_doctor_version": str(data.get("pq_doctor_version") or ""),
    }


def transport_case_counts(results: dict[str, dict[str, Any]]) -> tuple[int, int]:
    standard = [r for r in results.values() if r.get("evidence_level") != "protocol-defined"]
    return sum(1 for r in standard if r.get("verdict") == "not_ready"), len(standard)


def signature_verdict_totals(products: list[dict[str, Any]], results: dict[str, dict[str, Any]]) -> dict[str, int]:
    counts = lib.latest_signature_counts(products, results)
    counts.setdefault("ready", 0)
    counts.setdefault("partial", 0)
    counts.setdefault("not_ready", 0)
    counts.setdefault("interop_gap", 0)
    counts.setdefault("unknown", 0)
    counts.setdefault("not_measured", 0)
    return counts


def signature_case_totals(results: dict[str, dict[str, Any]]) -> dict[str, int]:
    counts = {"ready": 0, "partial": 0, "not_ready": 0, "interop_gap": 0, "unknown": 0, "not_measured": 0}
    for row in results.values():
        state = str(row.get("signature_verdict") or "not_measured")
        counts[state] = counts.get(state, 0) + 1
    return counts


def signature_counts_text(products: list[dict[str, Any]], results: dict[str, dict[str, Any]], *, include_cases: bool = True) -> str:
    latest = signature_verdict_totals(products, results)
    text = (
        f"Latest-version signature verdicts: {latest['ready']} PQ ready, {latest['partial']} partly PQ ready, "
        f"{latest['not_ready']} not PQ ready, {latest['interop_gap']} fails with some servers (interop_gap), "
        f"{latest['unknown']} could not test, {latest['not_measured']} not measured."
    )
    if include_cases:
        cases = signature_case_totals(results)
        text += (
            f" Across all measured cases: {cases['ready']} ready, {cases['partial']} partly ready, "
            f"{cases['not_ready']} not ready, {cases['interop_gap']} interop_gap, "
            f"{cases['unknown']} unknown, {cases['not_measured']} not measured."
        )
    return text


def external_links_open_new_tab(page: str, site_base: str) -> str:
    """Open links whose host differs from the current site in a new tab."""
    site_host = (urlparse(site_base).hostname or "").lower()

    def annotate(match: re.Match[str]) -> str:
        tag = match.group(0)
        href_match = re.search(r'\bhref="([^"]*)"', tag)
        if not href_match:
            return tag
        href = html.unescape(href_match.group(1)).strip()
        parsed = urlparse(href)
        if parsed.scheme not in ("http", "https") or not parsed.hostname:
            return tag
        if parsed.hostname.lower() == site_host:
            return tag
        tag = re.sub(r'\s+target="[^"]*"', '', tag)
        tag = re.sub(r'\s+rel="[^"]*"', '', tag)
        return tag[:-1] + ' target="_blank" rel="noopener">'

    return re.sub(r'<a\b[^>]*>', annotate, page)


def esc(value: Any) -> str:
    return html.escape("" if value is None else str(value), quote=True)


def social_card_shell(body: str, bottom_right: bool = True) -> str:
    return (
        '<svg xmlns="http://www.w3.org/2000/svg" width="1200" height="630" viewBox="0 0 1200 630">'
        '<defs>'
        '<linearGradient id="g" gradientUnits="userSpaceOnUse" x1="12" y1="0" x2="84" y2="0">'
        '<stop offset="0" stop-color="#9575CD"/><stop offset="1" stop-color="#26C6DA"/></linearGradient>'
        '<linearGradient id="bar" x1="0" y1="0" x2="1" y2="0">'
        '<stop offset="0" stop-color="#9575CD"/><stop offset="1" stop-color="#26C6DA"/></linearGradient>'
        '<radialGradient id="glow" cx="0.12" cy="0.08" r="0.95">'
        '<stop offset="0" stop-color="#9575CD" stop-opacity="0.26"/>'
        '<stop offset="0.55" stop-color="#26C6DA" stop-opacity="0.06"/>'
        '<stop offset="1" stop-color="#030712" stop-opacity="0"/></radialGradient>'
        '</defs>'
        '<rect width="1200" height="630" fill="#030712"/>'
        '<rect width="1200" height="630" fill="url(#glow)"/>'
        '<rect x="0" y="0" width="1200" height="8" fill="url(#bar)"/>'
        '<g transform="translate(80 58) scale(0.78)" fill="url(#g)" shape-rendering="crispEdges">'
        '<rect x="15" y="30" width="10" height="20"/><rect x="25" y="30" width="10" height="10"/>'
        '<rect x="35" y="30" width="10" height="10"/><rect x="45" y="40" width="10" height="10"/>'
        '<rect x="65" y="40" width="10" height="10"/><rect x="75" y="30" width="10" height="10"/>'
        '<rect x="85" y="30" width="10" height="10"/><rect x="95" y="30" width="10" height="20"/>'
        '<rect x="15" y="50" width="10" height="20"/><rect x="25" y="60" width="10" height="10"/>'
        '<rect x="35" y="60" width="10" height="10"/><rect x="45" y="50" width="10" height="10"/>'
        '<rect x="65" y="50" width="10" height="10"/><rect x="75" y="60" width="10" height="10"/>'
        '<rect x="85" y="60" width="10" height="10"/><rect x="95" y="50" width="10" height="20"/>'
        '<rect x="15" y="70" width="10" height="20"/><rect x="95" y="70" width="10" height="20"/></g>'
        '<text x="180" y="118" font-family="ui-monospace, SFMono-Regular, Menlo, Consolas, monospace" '
        'font-size="24" font-weight="700" letter-spacing="0.12em" fill="#b39ddb">POST-QUANTUM INDEX</text>'
        + body
        + (
            '<text x="1120" y="596" text-anchor="end" font-family="ui-monospace, SFMono-Regular, Menlo, Consolas, monospace" '
            'font-size="22" fill="#6e7681">postquantumindex.org</text>'
            if bottom_right
            else ""
        )
        + '</svg>'
    )


def social_card_text(x: int, y: int, text: str, size: int, fill: str = "#f0f6fc", weight: int = 400,
                     family: str = "Inter, -apple-system, BlinkMacSystemFont, Helvetica Neue, Arial, sans-serif") -> str:
    return (
        f'<text x="{x}" y="{y}" font-family="{family}" font-size="{size}" font-weight="{weight}" '
        f'fill="{fill}">{esc(text)}</text>'
    )


def social_card_svgs(products: list[dict[str, Any]], results: dict[str, dict[str, Any]]) -> dict[str, str]:
    standard = {
        key: result for key, result in results.items()
        if result.get("evidence_level") != "protocol-defined"
    }
    total = len(standard)
    ready = sum(1 for r in standard.values() if r.get("verdict") == "ready")
    not_ready = sum(1 for r in standard.values() if r.get("verdict") == "not_ready")
    partial = sum(1 for r in standard.values() if r.get("verdict") == "partial")
    products_line = f"{len(products)} products."
    cases_line = f"{total} measured cases."
    verdict_line = f"{ready} PQ ready by default. {not_ready} not PQ ready."
    if partial:
        verdict_line += f" {partial} partly ready."
    generic = social_card_shell(
        social_card_text(80, 250, "Post-Quantum Index", 86, weight=700)
        + social_card_text(80, 330, "Measured post-quantum key-exchange readiness", 38, "#cbd5e1")
        + social_card_text(80, 385, "for the software people actually deploy.", 38, "#cbd5e1")
        + social_card_text(80, 520, "Every verdict links to a CI run, raw report and signed receipt.", 26, "#94a3b8")
    )
    home = social_card_shell(
        social_card_text(80, 245, products_line, 76, weight=700)
        + social_card_text(80, 335, cases_line, 76, weight=700)
        + social_card_text(80, 425, verdict_line, 32, "#cbd5e1")
        + social_card_text(80, 520, "Measured, not asserted. Every verdict has its evidence linked.", 26, "#94a3b8")
    )
    report = social_card_shell(
        social_card_text(80, 190, "VERIFIED REPORT", 26, "#b39ddb", 700,
                         "ui-monospace, SFMono-Regular, Menlo, Consolas, monospace")
        + social_card_text(80, 270, "Amazon Linux 2023, CentOS Stream 9", 50, weight=700)
        + social_card_text(80, 335, "and Rocky Linux 9 leave ML-KEM off", 50, weight=700)
        + social_card_text(80, 400, "in the default crypto policy", 50, weight=700)
        + social_card_text(80, 475, "OpenSSL 3.5 ships X25519MLKEM768, but the default policy omits it.", 27, "#cbd5e1")
        + social_card_text(80, 518, "DEFAULT:PQ enables it.", 27, "#cbd5e1")
        + social_card_text(80, 596, "postquantumindex.org/reports/default-crypto-policy-blocks-mlkem/",
                           19, "#6e7681", 400, "ui-monospace, SFMono-Regular, Menlo, Consolas, monospace"),
        bottom_right=False,
    )
    ep_stats = endpoint_run_stats()
    standard_total = len(standard)
    standard_not_ready = sum(1 for r in standard.values() if r.get("verdict") == "not_ready")
    ep_date = ep_stats.get("date") or "latest run"
    endpoints_report = social_card_shell(
        social_card_text(80, 190, f"VERIFIED REPORT · {ep_date}", 26, "#b39ddb", 700,
                         "ui-monospace, SFMono-Regular, Menlo, Consolas, monospace")
        + social_card_text(80, 280, f"{ep_stats['ready']} of {ep_stats['total']}", 84, weight=700)
        + social_card_text(80, 345, "public TLS services are PQ ready", 38, "#cbd5e1")
        + social_card_text(80, 455, f"{standard_not_ready} of {standard_total}", 84, weight=700)
        + social_card_text(80, 520, "measured product cases are not PQ ready", 38, "#cbd5e1")
        + social_card_text(80, 596, "postquantumindex.org/endpoints/",
                           19, "#6e7681", 400, "ui-monospace, SFMono-Regular, Menlo, Consolas, monospace"),
        bottom_right=False,
    )
    return {
        SOCIAL_CARD_GENERIC: generic,
        SOCIAL_CARD_HOME: home,
        SOCIAL_CARD_REPORT_CRYPTO_POLICY: report,
        SOCIAL_CARD_REPORT_ENDPOINTS: endpoints_report,
    }


def write_social_cards(assets_dir: Path, products: list[dict[str, Any]], results: dict[str, dict[str, Any]]) -> None:
    rsvg = shutil.which("rsvg-convert")
    if not rsvg:
        raise SystemExit(
            "rsvg-convert is required to render the Post-Quantum Index social cards; "
            "install librsvg (librsvg2-bin on Debian/Ubuntu)"
        )
    for rel, svg in social_card_svgs(products, results).items():
        svg_path = assets_dir / Path(rel).with_suffix(".svg").name
        png_path = assets_dir / Path(rel).name
        svg_path.write_text(svg, encoding="utf-8")
        subprocess.run([rsvg, "-w", "1200", "-h", "630", str(svg_path), "-o", str(png_path)], check=True)


def fmt_date(dt: datetime | None) -> str:
    return dt.strftime("%Y-%m-%d") if dt else "Untested"


def fmt_datetime(dt: datetime | None) -> str:
    return dt.strftime("%Y-%m-%d %H:%M UTC") if dt else "Untested"


def inline_md(text: Any) -> str:
    return re.sub(r"`([^`]+)`", r"<code>\1</code>", esc(text))


def verdict_label(verdict: str | None) -> str:
    return lib.VERDICT_LABELS.get(verdict or "", "Untested")


def status_class(verdict: str | None) -> str:
    return {
        "ready": "status-ready",
        "partial": "status-partial",
        "not_ready": "status-not-ready",
        "unknown": "status-unknown",
        "interop_gap": "status-interop",
        "not_measured": "status-untested",
    }.get(verdict or "", "status-untested")


def status_pill(verdict: str | None, label: str | None = None) -> str:
    return f'<span class="status {status_class(verdict)}">{esc(label or verdict_label(verdict))}</span>'


def headline_class(headline: str) -> str:
    return {
        lib.HEADLINE_READY_DEFAULT: "status-ready",
        lib.HEADLINE_READY_CONFIG: "status-config",
        lib.HEADLINE_NOT_READY: "status-not-ready",
        lib.HEADLINE_UNKNOWN: "status-unknown",
        lib.HEADLINE_UNTESTED: "status-untested",
    }.get(headline, "status-untested")


def headline_pill(headline: str) -> str:
    return f'<span class="status {headline_class(headline)}">{esc(headline)}</span>'


def load_usage() -> dict[str, Any]:
    path = ROOT / "index" / "usage" / "weights.json"
    if not path.exists():
        return {"captured_at": "", "products": {}}
    try:
        return json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError):
        return {"captured_at": "", "products": {}}


def usage_for(product: dict[str, Any], results: dict[str, dict[str, Any]], usage: dict[str, Any]) -> dict[str, Any]:
    entry = (usage.get("products") or {}).get(product["id"]) or {}
    info = lib.usage_shares(product, results, entry)
    info["captured_at"] = info.get("captured_at") or usage.get("captured_at", "")
    return info


def usage_share_block(product: dict[str, Any], results: dict[str, dict[str, Any]], usage: dict[str, Any]) -> str:
    info = usage_for(product, results, usage)
    shares = info["shares"]
    if info["weighted"]:
        title = "Usage-weighted share"
        basis = f"Usage-weighted by {info['basis']} (captured {info['captured_at'] or 'n/a'})"
    else:
        title = "Share of measured versions"
        reason = info.get("note") or "per-version usage counts are not available for every measured line"
        basis = f"Equal weights across measured versions: {reason}"
    segments = []
    labels = [
        ("ready", "Ready by default", "var(--ok-bg)", "var(--ok-fg)"),
        ("after_config", "After configuration", "var(--warn-bg)", "var(--warn-fg)"),
        ("not_ready", "Not ready", "var(--bad-bg)", "var(--bad-fg)"),
        ("unknown", "Unknown", "var(--unknown-bg)", "var(--unknown-fg)"),
    ]
    for key, label, bg, fg in labels:
        value = shares.get(key, 0.0)
        if value <= 0:
            continue
        segments.append(
            f'<span class="usage-seg usage-{key}" style="width:{value}%" '
            f'title="{esc(label)}: {value}%"></span>'
        )
    legend = "".join(
        f'<span class="usage-legend-item"><span class="usage-swatch usage-{key}"></span>'
        f'{esc(label)} <strong>{shares.get(key, 0.0)}%</strong></span>'
        for key, label, _, _ in labels
    )
    return (
        '<div class="usage-share">'
        f'<div class="usage-head"><span class="usage-title">{esc(title)}</span>'
        f'<span class="usage-basis">{esc(basis)}</span></div>'
        f'<div class="usage-bar" role="img" aria-label="{esc(title)} by readiness state">'
        + "".join(segments)
        + "</div>"
        '<div class="usage-legend">' + legend + "</div>"
        "</div>"
    )


def lts_badge(title: str = "Long-term support release") -> str:
    return f'<span class="lts-badge" title="{esc(title)}">LTS</span>'


def site_url(config: dict[str, Any]) -> str:
    url = str(config.get("site_url") or "https://postquantumindex.org/")
    return url if url.endswith("/") else url + "/"


EOL_DATA: dict[str, Any] = {}


def load_eol_data() -> dict[str, Any]:
    path = lib.INDEX_DIR / "eol.json"
    if not path.exists():
        return {}
    try:
        return json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError):
        return {}


def version_eol_status(product: dict[str, Any], version: str, today: datetime) -> dict[str, Any]:
    cycles = ((EOL_DATA.get("products") or {}).get(product["id"]) or {}).get("cycles") or {}
    entry = cycles.get(str(version))
    if not entry:
        return {"known": False, "eol": False, "label": "", "date": None}
    raw = entry.get("eol")
    date_text = raw[:10] if isinstance(raw, str) else ""
    is_eol = raw is True or (isinstance(raw, str) and len(raw) >= 10 and raw[:10] <= today.strftime("%Y-%m-%d"))
    support = entry.get("support")
    support_text = support[:10] if isinstance(support, str) else ""
    if is_eol:
        label = f"End of life ({date_text})" if date_text else "End of life"
    elif date_text:
        label = f"Supported until {date_text}"
    elif support_text:
        label = f"Supported until {support_text}"
    elif raw is False:
        label = "Supported"
    else:
        label = "Support status unknown"
    return {"known": True, "eol": is_eol, "label": label, "date": date_text or support_text or None}


def lts_badge_for(product: dict[str, Any], version: str, today: datetime) -> str:
    if not lib.is_lts(product, version):
        return ""
    status = version_eol_status(product, version, today)
    if status.get("eol"):
        return ""
    return lts_badge()


def eol_badge_for(product: dict[str, Any], version: str, today: datetime) -> str:
    status = version_eol_status(product, version, today)
    if status.get("eol"):
        return f'<span class="eol-badge" title="{esc(status["label"])}">EOL</span>'
    return ""


def stale_markup(result: dict[str, Any], stale_days: int, now: datetime) -> str:
    tested = lib.parse_datetime(result.get("tested_at"))
    if not tested:
        return "Untested"
    date = tested.strftime("%Y-%m-%d")
    if lib.is_stale(result, stale_days, now):
        return f'<span class="pq-stale">last tested {date}</span>'
    return esc(date)


SHELL_COMMANDS = {
    "uvx", "pq-doctor", "python", "python3", "docker", "node", "deno", "bun",
    "elixir", "dart", "ruby", "php", "go", "java", "curl", "openssl", "nginx",
    "httpd", "ssh", "sudo", "update-crypto-policies", "update-ca-certificates",
    "cat", "grep", "sed", "awk", "redis-server", "valkey-server", "haproxy",
    "caddy", "printf", "echo", "tests", "sh", "bash", "bunx", "npx", "npm",
    "cargo", "dotnet", "gnutls-cli", "certtool", "psql", "mysql", "mariadb",
    "sqlite3", "systemctl", "apk", "apt", "apt-get", "dnf", "yum", "tdnf",
    "zypper", "rpm", "dpkg", "tar", "wget", "jq", "kind", "kubectl", "helm",
    "nft", "iptables", "ip", "dig", "getent", "hostname", "uname", "lsb_release",
    "nginx", "apachectl", "httpd", "sshd", "ssh-keygen", "openssl",
}


DOCKERFILE_INSTRUCTIONS = {
    "FROM", "RUN", "CMD", "LABEL", "MAINTAINER", "EXPOSE", "ENV", "ADD",
    "COPY", "ENTRYPOINT", "VOLUME", "USER", "WORKDIR", "ARG", "ONBUILD",
    "STOPSIGNAL", "HEALTHCHECK", "SHELL",
}
SQL_START_RE = re.compile(
    r"^(?:SELECT|SET|ALTER|INSERT|UPDATE|DELETE|CREATE|DROP|SHOW|USE|GRANT|REVOKE|BEGIN|COMMIT|EXPLAIN|WITH)\b",
    re.IGNORECASE,
)


def looks_like_dockerfile(text: str) -> bool:
    lines = [line.strip() for line in text.splitlines() if line.strip() and not line.strip().startswith("#")]
    return bool(lines) and all(line.split()[0].upper() in DOCKERFILE_INSTRUCTIONS for line in lines)


def looks_like_sql(text: str) -> bool:
    lines = [line.strip() for line in text.splitlines() if line.strip() and not line.strip().startswith(("--", "#"))]
    return bool(lines) and any(SQL_START_RE.match(line) for line in lines) and all(
        SQL_START_RE.match(line) or line.endswith(";") for line in lines
    )


def looks_like_config(text: str) -> bool:
    lines = [line.strip() for line in text.splitlines() if line.strip() and not line.strip().startswith(("#", "//", ";"))]
    if not lines or len(lines) > 40:
        return False
    if all(line.startswith("-") and "=" in line for line in lines):
        return False
    return all(re.match(r"^[A-Za-z0-9_.-]+\s*(?:=|:)\s*\S", line) for line in lines)


def looks_like_shell(text: str) -> bool:
    for line in text.splitlines():
        stripped = line.strip()
        if not stripped or stripped.startswith("#"):
            continue
        words = stripped.split()
        first = words[0]
        if first in ("$", "#"):
            return True
        if first == "sudo" and len(words) > 1:
            first = words[1]
        return first in SHELL_COMMANDS or first.startswith("pq-doctor")
    return False


def shell_highlight(text: str) -> str:
    rendered_lines: list[str] = []
    for line in text.splitlines():
        stripped = line.lstrip()
        indent = line[: len(line) - len(stripped)]
        if stripped.startswith("#"):
            rendered_lines.append(f'{esc(indent)}<span class="c1">{esc(stripped)}</span>')
            continue
        parts = re.split(r"(\s+)", line)
        out: list[str] = []
        index = 0
        expect_command = True
        for part in parts:
            if not part:
                continue
            if part.isspace():
                out.append(esc(part))
                continue
            if part == "\\":
                out.append('<span class="se">\\</span>')
                continue
            if (part.startswith("'") and part.endswith("'")) or (part.startswith('"') and part.endswith('"')):
                out.append(f'<span class="s2">{esc(part)}</span>')
                index += 1
                expect_command = False
                continue
            if part.startswith("--") or (part.startswith("-") and len(part) > 1 and not part.isdigit()):
                out.append(f'<span class="na">{esc(part)}</span>')
                expect_command = False
            elif expect_command:
                if part in ("sudo", "env"):
                    out.append(f'<span class="k">{esc(part)}</span>')
                    continue
                out.append(f'<span class="nf">{esc(part)}</span>')
                expect_command = False
                index += 1
                continue
            elif part in ("|", "||", "&&", ">", ">>", "<", ";"):
                out.append(f'<span class="o">{esc(part)}</span>')
                expect_command = True
                index = 0
            elif part == "=":
                out.append(f'<span class="o">{esc(part)}</span>')
            elif part.startswith("$") or part.startswith("http://") or part.startswith("https://"):
                out.append(f'<span class="s">{esc(part)}</span>')
            elif any(part.endswith(ext) for ext in (".sh", ".py", ".js", ".ts", ".json", ".txt", ".go", ".rs", ".java", ".rb", ".php", ".exs", ".dart")):
                out.append(f'<span class="s">{esc(part)}</span>')
            elif "/" in part and not part.startswith("/"):
                out.append(f'<span class="s">{esc(part)}</span>')
            elif part.startswith("/"):
                out.append(f'<span class="s">{esc(part)}</span>')
            elif "=" in part and not part.startswith("="):
                key, _, value = part.partition("=")
                out.append(f'<span class="na">{esc(key)}</span><span class="o">=</span><span class="s2">{esc(value)}</span>')
            elif index == 1 and not part.startswith("-"):
                out.append(f'<span class="nb">{esc(part)}</span>')
            else:
                out.append(esc(part))
            index += 1
        rendered_lines.append("".join(out))
    return "\n".join(rendered_lines)


def highlight_terminal(lines: list[str]) -> str:
    rendered: list[str] = []
    for line in lines:
        stripped = line.strip()
        if line.startswith("$ "):
            rendered.append('<span class="o">$</span> ' + shell_highlight(line[2:]))
            continue
        if stripped.startswith(("#", "//")):
            indent = line[: len(line) - len(line.lstrip())]
            rendered.append(f'{esc(indent)}<span class="c1">{esc(stripped)}</span>')
            continue
        match = re.match(r"^\[([^\]]+)\]\s+(.*)$", line)
        if match:
            rendered.append(
                f'<span class="o">[</span><span class="k">{esc(match.group(1))}</span>'
                f'<span class="o">]</span> <span class="nb">{esc(match.group(2))}</span>'
            )
            continue
        if re.match(r"^[A-Za-z0-9_]+=", line):
            rendered.append(
                re.sub(
                    r"([A-Za-z0-9_]+)=([^\s]+(?:\s+(?![A-Za-z0-9_]+=)[^\s]+)*)",
                    r'<span class="na">\1</span><span class="o">=</span><span class="s2">\2</span>',
                    esc(line),
                )
            )
            continue
        keyval = re.match(r"^([A-Za-z][A-Za-z0-9 _./()-]{0,42}?)(\s*[:=]\s*)(.*)$", line)
        if keyval and not line.startswith(("New,", "OpenSSL ", "Red Hat ")):
            rendered.append(
                f'<span class="na">{esc(keyval.group(1))}</span>'
                f'<span class="o">{esc(keyval.group(2))}</span>'
                f'<span class="s2">{esc(keyval.group(3))}</span>'
            )
            continue
        if any(token in stripped.lower() for token in ("alert", "handshake failure", "exception", "error:", "verify error")):
            rendered.append(f'<span class="ne">{esc(line)}</span>')
            continue
        if looks_like_shell(line):
            rendered.append(shell_highlight(line))
            continue
        if SQL_START_RE.match(stripped):
            rendered.append(f'<span class="k">{esc(stripped.split()[0])}</span>{esc(stripped[len(stripped.split()[0]):])}')
            continue
        escaped_line = esc(line)
        rendered.append(re.sub(r"(https?://[^\s<]+)", r'<span class="s">\1</span>', escaped_line))
    return "\n".join(rendered)


def highlight_code(code: str, language: str | None = None) -> tuple[str, str]:
    """Return (highlighted HTML, language name). Falls back to escaped text."""
    text = code.rstrip()
    if language in ("console", "terminal", "output", "text"):
        return highlight_terminal(text.splitlines()), "bash"
    if language in ("bash", "sh", "shell", "zsh") or (language is None and looks_like_shell(text)):
        return shell_highlight(text), "bash"
    if language is None or language in ("", "text-only"):
        lines = [line.strip() for line in text.splitlines() if line.strip()]
        if looks_like_dockerfile(text):
            language = "dockerfile"
        elif looks_like_sql(text):
            language = "sql"
        elif lines and all(line.startswith("-") and "=" in line for line in lines):
            return shell_highlight(text), "bash"
        elif looks_like_config(text):
            language = "ini"
    if pygments_highlight is None or HtmlFormatter is None or TextLexer is None:
        return highlight_terminal(text.splitlines()), "bash"
    try:
        if language:
            lexer = get_lexer_by_name(language)
        else:
            try:
                lexer = guess_lexer(text)
            except ClassNotFound:
                lexer = TextLexer()
    except ClassNotFound:
        lexer = TextLexer()
    rendered = pygments_highlight(text, lexer, HtmlFormatter(nowrap=True))
    return rendered.rstrip("\n"), getattr(lexer, "name", language or "text")


def code_block(
    code: str,
    *,
    copy_id: str | None = None,
    language: str | None = None,
    wrap: bool = False,
) -> str:
    ident = f' id="{esc(copy_id)}"' if copy_id else ""
    target = f' data-copy-target="{esc(copy_id)}"' if copy_id else ""
    highlighted, language_name = highlight_code(code, language)
    classes = "code-block wrap" if wrap else "code-block"
    return (
        f'<div class="{classes}">'
        f'<button class="copy-btn" type="button"{target} aria-label="Copy code">Copy</button>'
        f'<pre><code{ident} class="language-{esc(language_name.lower().replace(" ", "-"))}">'
        f"{highlighted}</code></pre>"
        "</div>"
    )


def product_latest_url(product: dict[str, Any]) -> str:
    return f"/{product['id']}/"


def theme_switcher_html() -> str:
    return (
        '<div class="theme-switcher" role="group" aria-label="Theme">'
        '<button class="theme-option" type="button" data-theme-choice="system" aria-pressed="true" title="System theme" aria-label="System theme">'
        '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true">'
        '<rect width="20" height="14" x="2" y="3" rx="2"/><line x1="8" x2="16" y1="21" y2="21"/><line x1="12" x2="12" y1="17" y2="21"/></svg></button>'
        '<button class="theme-option" type="button" data-theme-choice="light" aria-pressed="false" title="Light theme" aria-label="Light theme">'
        '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true">'
        '<circle cx="12" cy="12" r="4"/><path d="M12 2v2"/><path d="M12 20v2"/><path d="m4.93 4.93 1.41 1.41"/>'
        '<path d="m17.66 17.66 1.41 1.41"/><path d="M2 12h2"/><path d="M20 12h2"/>'
        '<path d="m6.34 17.66-1.41 1.41"/><path d="m19.07 4.93-1.41 1.41"/></svg></button>'
        '<button class="theme-option" type="button" data-theme-choice="dark" aria-pressed="false" title="Dark theme" aria-label="Dark theme">'
        '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true">'
        '<path d="M12 3a6 6 0 0 0 9 9 9 9 0 1 1-9-9Z"/></svg></button>'
        '</div>'
    )


def sidebar_html(products: list[dict[str, Any]], active: str, root: str = "") -> str:
    nav_items = [
        ("overview", "Overview", f"{root}/"),
        ("summary", "Summary", f"{root}/summary/"),
        ("reports", "Reports", f"{root}/reports/"),
        ("endpoints", "Public endpoints", f"{root}/endpoints/"),
        ("client", "Test your client", f"{root}/test-your-client/"),
        ("deadlines", "Deadlines", f"{root}/deadlines/"),
        ("sectors", "By sector", f"{root}/sectors/"),
        ("appliances", "Appliances", f"{root}/appliances/"),
        ("notices", "Notices", f"{root}/notices/"),
        ("requests", "Requests", f"{root}/requests/"),
        ("developers", "Build on data", f"{root}/developers/"),
        ("stack", "Check my stack", f"{root}/stack/"),
        ("changelog", "Changelog", f"{root}/changelog/"),
        ("methodology", "Methodology", f"{root}/methodology/"),
        ("profile", "Profile", f"{root}/profile/"),
        ("coverage", "100 products", f"{root}/coverage/"),
        *(([("mobile-guide", "Which users negotiate PQ", f"{root}/guides/which-users-negotiate-pq/")] if any(lib.is_mobile_product(p) for p in products) else [])),
        ("data", "Data", f"{root}/data/"),
    ]
    parts = ['<aside class="sidebar" id="sidebar" aria-label="Site navigation">']
    parts.append(
        '<div class="brand">'
        f'<a href="{root}/"><img class="brand-logo" src="{root}/assets/mark.svg" alt="" width="34" height="34">'
        'Post-Quantum Index</a>'
        '<button class="icon-btn sidebar-close" id="sidebar-close" type="button" aria-label="Close navigation">'
        '<svg viewBox="0 0 24 24" width="16" height="16" fill="none" stroke="currentColor" stroke-width="2.25" '
        'stroke-linecap="round" aria-hidden="true" focusable="false"><path d="M6 6l12 12"/><path d="M18 6 6 18"/></svg>'
        "</button>"
        "</div>"
        '<div class="sidebar-mobile-tools">'
        '<div class="sidebar-mobile-label">Appearance</div>'
        + theme_switcher_html() +
        "</div>"
    )
    parts.append('<nav class="nav">')
    parts.append('<div class="nav-section"><div class="nav-label">Index</div>')
    for key, label, href in nav_items:
        current = ' aria-current="page"' if active == key else ""
        parts.append(f'<a class="nav-item" href="{esc(href)}"{current}>{esc(label)}</a>')
    parts.append("</div>")
    parts.append('<div class="nav-section"><div class="nav-label">Products</div>')
    categories: dict[str, list[dict[str, Any]]] = {}
    for product in sorted(products, key=lib.category_sort_key):
        categories.setdefault(product["category"], []).append(product)
    for category in sorted(
        categories,
        key=lambda c: lib.CATEGORY_ORDER.index(c) if c in lib.CATEGORY_ORDER else len(lib.CATEGORY_ORDER),
    ):
        parts.append(f'<div class="nav-label" style="margin-top:0.45rem">{esc(lib.category_label(category))}</div>')
        for product in categories[category]:
            current = ' aria-current="page"' if active == product["id"] else ""
            parts.append(
                f'<a class="nav-item nav-product" href="{root}{esc(product_latest_url(product))}"{current}>'
                f'{esc(product["name"])}</a>'
            )
    parts.append("</div></nav>")
    parts.append("</aside>")
    return "".join(parts)


def absolute_site_url(site_base: str, href: str) -> str:
    if href.startswith(("http://", "https://")):
        return href
    return site_base.rstrip("/") + "/" + href.lstrip("/")


def structured_graph(
    *,
    title: str,
    description: str,
    canonical: str,
    site_base: str,
    breadcrumbs: list[tuple[str, str | None]],
    extra: list[dict[str, Any]] | None = None,
) -> dict[str, Any]:
    root = site_base.rstrip("/")
    org_id = f"{root}/#organization"
    website_id = f"{root}/#website"
    page_url = canonical or site_base
    graph: list[dict[str, Any]] = [
        {
            "@type": "Organization",
            "@id": org_id,
            "name": "HelloWorld PC",
            "url": "https://helloworldpc.com/",
            "logo": {"@type": "ImageObject", "url": f"{root}/assets/mark.svg"},
            "sameAs": ["https://github.com/fakiolinho/pq-doctor"],
        },
        {
            "@type": "WebSite",
            "@id": website_id,
            "name": "Post-Quantum Index",
            "alternateName": "PQ Index",
            "url": site_base,
            "description": description,
            "publisher": {"@id": org_id},
            "inLanguage": "en",
            "potentialAction": {
                "@type": "SearchAction",
                "target": {
                    "@type": "EntryPoint",
                    "urlTemplate": f"{root}/?q={{search_term_string}}",
                },
                "query-input": "required name=search_term_string",
            },
        },
        {
            "@type": "WebPage",
            "@id": f"{page_url}#webpage",
            "url": page_url,
            "name": title,
            "description": description,
            "isPartOf": {"@id": website_id},
            "inLanguage": "en",
        },
    ]
    if len(breadcrumbs) > 1:
        items = []
        for index, (label, href) in enumerate(breadcrumbs, start=1):
            item: dict[str, Any] = {"@type": "ListItem", "position": index, "name": label}
            if href:
                item["item"] = absolute_site_url(site_base, href)
            elif index == len(breadcrumbs) and canonical:
                item["item"] = canonical
            items.append(item)
        graph.append({"@type": "BreadcrumbList", "@id": f"{page_url}#breadcrumb", "itemListElement": items})
    for item in extra or []:
        clean = {k: v for k, v in item.items() if k != "@context"}
        graph.append(clean)
    return {"@context": "https://schema.org", "@graph": graph}


def citation_snapshot() -> tuple[str, str]:
    manifest_path = snapshot.SIGNED_DIR / snapshot.MANIFEST_NAME
    try:
        manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError):
        manifest = {}
    date = str(manifest.get("generated_at") or "")[:10]
    if not date:
        date = datetime.now(timezone.utc).strftime("%Y-%m-%d")
    return date, str(manifest.get("tree_sha256") or "")[:12]


def normalize_doi(value: Any) -> str:
    text = str(value or "").strip()
    for prefix in ("https://doi.org/", "http://doi.org/", "doi:"):
        if text.lower().startswith(prefix):
            text = text[len(prefix):]
            break
    return text.strip()


def dataset_citation_fields(config: dict[str, Any] | None) -> dict[str, str]:
    cfg = config or {}
    return {
        "doi": normalize_doi(cfg.get("dataset_doi")),
        "version_doi": normalize_doi(cfg.get("dataset_version_doi")),
        "version": str(cfg.get("dataset_version") or "").strip(),
    }


def dataset_publisher(dataset_doi: Any = "") -> str:
    return "Zenodo" if normalize_doi(dataset_doi) else "HelloWorld PC"


def citation_note(
    snapshot_date: str,
    short_sha: str,
    dataset_doi: Any = "",
    dataset_version_doi: Any = "",
    dataset_version: str = "",
) -> str:
    doi = normalize_doi(dataset_doi)
    version_doi = normalize_doi(dataset_version_doi)
    if doi:
        note = f"Part of the Post-Quantum Index dataset, doi:{doi}."
        if version_doi:
            label = f"version {dataset_version} DOI" if dataset_version else "version DOI"
            note += f" {label}: {version_doi}."
        return f"{note} Snapshot {snapshot_date}, sha256 {short_sha}"
    return f"Snapshot {snapshot_date}, sha256 {short_sha}"


def citation_year(date: str) -> str:
    year = str(date or "")[:4]
    return year if year.isdigit() else "2026"


def bibtex_key(*parts: Any) -> str:
    raw = "_".join(str(part) for part in parts if str(part or "").strip())
    key = re.sub(r"[^A-Za-z0-9]+", "_", raw).strip("_").lower()
    return key or "pqindex"


def bibtex_value(value: Any) -> str:
    return str(value or "").replace("{", "").replace("}", "").replace("\n", " ")


def dataset_citation(
    url: str,
    snapshot_date: str,
    short_sha: str,
    *,
    title: str = DATASET_TITLE,
    doi: Any = "",
    version_doi: Any = "",
    version: str = "",
) -> str:
    year = citation_year(snapshot_date)
    subject = title[len("Post-Quantum Index: "):] if title.startswith("Post-Quantum Index: ") else title
    text = (
        f"{AUTHOR_CITE} ({year}). Post-Quantum Index: {subject}. "
        f"Snapshot {snapshot_date}, sha256 {short_sha}. {url}"
    )
    doi_value = normalize_doi(doi)
    version_doi_value = normalize_doi(version_doi)
    if doi_value:
        text += f" DOI: https://doi.org/{doi_value} (concept DOI, all versions)"
    elif version_doi_value:
        text += f" DOI: https://doi.org/{version_doi_value}"
    if version_doi_value:
        label = f"version {version}" if version else "this version"
        text += f"; {label} DOI: https://doi.org/{version_doi_value}"
    return text


def dataset_bibtex(
    key: str,
    url: str,
    snapshot_date: str,
    short_sha: str,
    *,
    title: str = DATASET_TITLE,
    year: str = "",
    doi: Any = "",
    version_doi: Any = "",
    version: str = "",
) -> str:
    year = year or citation_year(snapshot_date)
    doi_value = normalize_doi(doi)
    version_doi_value = normalize_doi(version_doi)
    note = f"Snapshot {snapshot_date}, sha256 {short_sha}"
    if version_doi_value:
        label = f"version {version} DOI" if version else "version DOI"
        note += f"; {label}: {version_doi_value}"
    return (
        f"@misc{{{key},\n"
        f"  author = {{{AUTHOR_BIBTEX}}},\n"
        f"  title = {{{bibtex_value(title)}}},\n"
        f"  year = {{{year}}},\n"
        f"  publisher = {{{dataset_publisher(doi_value or version_doi_value)}}},\n"
        f"  url = {{{url}}},\n"
        + (f"  doi = {{{doi_value}}},\n" if doi_value else "")
        + (f"  version = {{{version}}},\n" if version else "")
        + f"  note = {{{note}}}\n"
        "}"
    )


def row_bibtex(
    key: str,
    url: str,
    snapshot_date: str,
    short_sha: str,
    *,
    title: str,
    year: str = "",
    dataset_doi: Any = "",
    dataset_version_doi: Any = "",
    dataset_version: str = "",
) -> str:
    year = year or citation_year(snapshot_date)
    return (
        f"@misc{{{key},\n"
        f"  author = {{{AUTHOR_BIBTEX}}},\n"
        f"  title = {{{bibtex_value(title)}}},\n"
        f"  year = {{{year}}},\n"
        f"  publisher = {{HelloWorld PC}},\n"
        f"  url = {{{url}}},\n"
        f"  note = {{{citation_note(snapshot_date, short_sha, dataset_doi, dataset_version_doi, dataset_version)}}}\n"
        "}"
    )


def render_cite_section(
    *,
    plain_text: str,
    bibtex: str,
    cff_href: str,
    dataset_doi: Any = "",
    dataset_version_doi: Any = "",
    dataset_version: str = "",
    software_doi: Any = "",
    copy_prefix: str = "cite",
    include_software_link: bool = False,
    collapsible: bool = False,
) -> str:
    d_doi = normalize_doi(dataset_doi)
    dv_doi = normalize_doi(dataset_version_doi)
    s_doi = normalize_doi(software_doi)
    links = [f'<a href="{esc(cff_href)}">CITATION.cff</a>']
    if include_software_link and cff_href != "/CITATION.cff":
        links.append('<a href="/CITATION.cff">software CITATION.cff</a>')
    links.append('<a href="/data/#cite">how to cite</a>')
    parts = [
        "<h2>Cite this</h2>",
        '<p class="section-lead">Use this citation when quoting a measured row or page. The snapshot manifest binds the data to its hash.</p>',
        "<h3>Plain text</h3>",
        code_block(plain_text, copy_id=f"{copy_prefix}-plain", language="text"),
        "<h3>BibTeX</h3>",
        code_block(bibtex, copy_id=f"{copy_prefix}-bibtex", language="bibtex"),
        f'<p class="small muted">Machine-readable citation: {" · ".join(links)}</p>',
    ]
    if d_doi:
        parts.append(
            f'<p class="small cite-doi">Dataset DOI: <a href="https://doi.org/{esc(d_doi)}">https://doi.org/{esc(d_doi)}</a> (concept DOI, all versions)</p>'
        )
    if dv_doi:
        version_label = f" ({esc(dataset_version)})" if dataset_version else ""
        parts.append(
            f'<p class="small cite-doi">Dataset version DOI{version_label}: <a href="https://doi.org/{esc(dv_doi)}">https://doi.org/{esc(dv_doi)}</a></p>'
        )
    if s_doi:
        parts.append(
            f'<p class="small cite-doi">Measured with pq-doctor: <a href="https://doi.org/{esc(s_doi)}">https://doi.org/{esc(s_doi)}</a></p>'
        )
    inner = "".join(parts)
    if collapsible:
        return (
            '<section class="cite-this" id="cite">'
            '<details class="citation-details citation-text"><summary>Citation text</summary>'
            f'<div class="citation-text-body">{inner}</div>'
            '</details></section>'
        )
    return f'<section class="cite-this" id="cite">{inner}</section>'


def _row_citation_plain(url: str, snapshot_date: str, short_sha: str, title: str) -> str:
    year = citation_year(snapshot_date)
    return f"{AUTHOR_CITE} ({year}). {title}. Snapshot {snapshot_date}, sha256 {short_sha}. {url}"


def product_page_citation_values(
    product: dict[str, Any],
    site_base: str,
    *,
    dataset_doi: Any = "",
    dataset_version_doi: Any = "",
    dataset_version: str = "",
) -> tuple[str, str]:
    snapshot_date, short_sha = citation_snapshot()
    subject = f"{product['name']}, all measured versions"
    url = f"{site_base.rstrip('/')}{product_latest_url(product)}"
    title = f"Post-Quantum Index: {subject}"
    year = citation_year(snapshot_date)
    plain = _row_citation_plain(url, snapshot_date, short_sha, title)
    bib = row_bibtex(
        bibtex_key("pqindex", product["id"]),
        url,
        snapshot_date,
        short_sha,
        title=title,
        year=year,
        dataset_doi=dataset_doi,
        dataset_version_doi=dataset_version_doi,
        dataset_version=dataset_version,
    )
    return plain, bib


def version_citation_values(
    product: dict[str, Any],
    version: str,
    cases: list[dict[str, Any]],
    results: dict[str, dict[str, Any]],
    site_base: str,
    *,
    dataset_doi: Any = "",
    dataset_version_doi: Any = "",
    dataset_version: str = "",
) -> tuple[str, str]:
    snapshot_date, short_sha = citation_snapshot()
    variants = {lib.case_variant(case) for case in cases}
    configs = {str(case.get("config") or "default") for case in cases}
    if len(variants) > 1 or len(configs) > 1:
        subject = f"{product['name']} {version}, all variants"
        key = bibtex_key("pqindex", product["id"], version, "all_variants")
    else:
        chosen_case = next((case for case in cases if lib.case_key(product, case) in results), None)
        if chosen_case is None and cases:
            chosen_case = cases[0]
        role = str((chosen_case or {}).get("role") or "default")
        config_name = str((chosen_case or {}).get("config") or "default")
        subject = f"{product['name']} {version}, {role}, {config_name}"
        key = bibtex_key("pqindex", product["id"], version, role, config_name)
    url = f"{site_base.rstrip('/')}{version_url(product, version)}"
    title = f"Post-Quantum Index: {subject}"
    year = citation_year(snapshot_date)
    plain = _row_citation_plain(url, snapshot_date, short_sha, title)
    bib = row_bibtex(
        key,
        url,
        snapshot_date,
        short_sha,
        title=title,
        year=year,
        dataset_doi=dataset_doi,
        dataset_version_doi=dataset_version_doi,
        dataset_version=dataset_version,
    )
    return plain, bib


def row_citation_values(
    product: dict[str, Any],
    version: str,
    case: dict[str, Any],
    site_base: str,
    *,
    dataset_doi: Any = "",
    dataset_version_doi: Any = "",
    dataset_version: str = "",
    result: dict[str, Any] | None = None,
) -> tuple[str, str]:
    snapshot_date, short_sha = citation_snapshot()
    role = str(case.get("role") or "case")
    config_name = str(case.get("config") or "default")
    variant = lib.case_variant(case)
    variant_label = variant_display_with_tls(result or {}, variant)
    subject = f"{product['name']} {version}, {role}, {config_name}, {variant_label}"
    anchor = f"case-{lib.case_key(product, case).replace('/', '-')}"
    url = f"{site_base.rstrip('/')}{version_url(product, version)}#{anchor}"
    title = f"Post-Quantum Index: {subject}"
    year = citation_year(snapshot_date)
    plain = _row_citation_plain(url, snapshot_date, short_sha, title)
    bib = row_bibtex(
        bibtex_key("pqindex", product["id"], version, role, config_name, variant),
        url,
        snapshot_date,
        short_sha,
        title=title,
        year=year,
        dataset_doi=dataset_doi,
        dataset_version_doi=dataset_version_doi,
        dataset_version=dataset_version,
    )
    return plain, bib




def case_row_id(product: dict[str, Any], case: dict[str, Any]) -> str:
    return f"case-{lib.case_key(product, case).replace('/', '-')}"


def build_citation_payload(
    product: dict[str, Any],
    version: str | None,
    results: dict[str, dict[str, Any]],
    site_base: str,
    config: dict[str, Any],
    *,
    row_cases: list[tuple[dict[str, Any], dict[str, Any]]] | None = None,
    default_scope: str = "version",
) -> dict[str, Any]:
    snapshot_date, short_sha = citation_snapshot()
    dataset_fields = dataset_citation_fields(config)
    dataset_doi = dataset_fields["doi"]
    dataset_url = f"{site_base.rstrip('/')}/data/"
    dataset_plain = dataset_citation(
        dataset_url,
        snapshot_date,
        short_sha,
        doi=dataset_doi,
        version_doi=dataset_fields["version_doi"],
        version=dataset_fields["version"],
    )
    dataset_bib = dataset_bibtex(
        "pqindex_dataset",
        dataset_url,
        snapshot_date,
        short_sha,
        doi=dataset_doi,
        version_doi=dataset_fields["version_doi"],
        version=dataset_fields["version"],
    )
    product_plain, product_bib = product_page_citation_values(
        product,
        site_base,
        dataset_doi=dataset_doi,
        dataset_version_doi=dataset_fields["version_doi"],
        dataset_version=dataset_fields["version"],
    )
    target_version = version or lib.latest_version(product)
    if target_version:
        version_cases = lib.cases_for_version(product, target_version)
        version_plain, version_bib = version_citation_values(
            product,
            target_version,
            version_cases,
            results,
            site_base,
            dataset_doi=dataset_doi,
            dataset_version_doi=dataset_fields["version_doi"],
            dataset_version=dataset_fields["version"],
        )
        version_label = f"{product['name']} {target_version}, all variants"
    else:
        version_plain, version_bib = dataset_plain, dataset_bib
        version_label = f"{product['name']}, all variants"
    def citation_item(plain: str, bib: str) -> dict[str, str]:
        plain_html, _ = highlight_code(plain, "text")
        bib_html, _ = highlight_code(bib, "bibtex")
        return {"plain": plain, "bibtex": bib, "plainHtml": plain_html, "bibtexHtml": bib_html}

    rows: dict[str, dict[str, str]] = {}
    if target_version:
        for case, result in row_cases or []:
            plain, bib = row_citation_values(
                product,
                target_version,
                case,
                site_base,
                dataset_doi=dataset_doi,
                dataset_version_doi=dataset_fields["version_doi"],
                dataset_version=dataset_fields["version"],
                result=result,
            )
            rows[case_row_id(product, case)] = {
                **citation_item(plain, bib),
                "label": variant_display_with_tls(result, lib.case_variant(case)),
            }
    return {
        "defaultScope": default_scope,
        "snapshotDate": snapshot_date,
        "snapshotSha256": short_sha,
        "pinned": (
            f"Pinned to snapshot {snapshot_date}, sha256 {short_sha}, "
            "so the reference always points at the data you saw."
        ),
        "howToCite": "https://fakiolinho.github.io/pq-doctor/how-to-cite/",
        "versionLabel": version_label,
        "productLabel": f"{product['name']}, all versions",
        "scopes": {
            "version": citation_item(version_plain, version_bib),
            "product": citation_item(product_plain, product_bib),
            "dataset": citation_item(dataset_plain, dataset_bib),
        },
        "rows": rows,
    }


def render_cite_dialog(payload: dict[str, Any]) -> str:
    data = json.dumps(payload, ensure_ascii=False, separators=(",", ":")).replace("</", "<\\/")
    checked_product = " checked" if payload.get("defaultScope") == "product" else ""
    checked_version = " checked" if payload.get("defaultScope") == "version" else ""
    return (
        '<dialog class="cite-dialog" id="cite-dialog" aria-labelledby="cite-dialog-title">'
        '<div class="cite-dialog-card">'
        '<div class="cite-dialog-head">'
        '<h2 id="cite-dialog-title">Cite this measurement</h2>'
        '<button type="button" class="cite-dialog-close" id="cite-dialog-close" aria-label="Close citation dialog">'
        '<svg viewBox="0 0 24 24" width="18" height="18" fill="none" stroke="currentColor" stroke-width="2.25" '
        'stroke-linecap="round" aria-hidden="true" focusable="false"><path d="M6 6l12 12"/><path d="M18 6 6 18"/></svg>'
        '</button>'
        '</div>'
        '<fieldset class="cite-scopes"><legend>Scope</legend>'
        '<div class="cite-scope-options">'
        '<label class="cite-scope-option cite-scope-row" id="cite-scope-row-option" hidden>'
        '<input type="radio" name="cite-scope" value="row" id="cite-scope-row" disabled>'
        '<span>This row</span></label>'
        f'<label class="cite-scope-option"><input type="radio" name="cite-scope" value="version" id="cite-scope-version"{checked_version}>'
        f'<span>{esc(payload["versionLabel"])}</span></label>'
        f'<label class="cite-scope-option"><input type="radio" name="cite-scope" value="product" id="cite-scope-product"{checked_product}>'
        f'<span>{esc(payload["productLabel"])}</span></label>'
        '<label class="cite-scope-option"><input type="radio" name="cite-scope" value="dataset" id="cite-scope-dataset">'
        '<span>The whole dataset</span></label>'
        '</div></fieldset>'
        '<div class="cite-dialog-tabs" role="tablist" aria-label="Citation format">'
        '<button type="button" class="cite-tab" role="tab" id="cite-tab-plain" aria-controls="cite-panel" aria-selected="true" data-cite-tab="plain">Plain text</button>'
        '<button type="button" class="cite-tab" role="tab" id="cite-tab-bibtex" aria-controls="cite-panel" aria-selected="false" data-cite-tab="bibtex">BibTeX</button>'
        '</div>'
        '<div class="cite-panel" id="cite-panel" role="tabpanel" aria-labelledby="cite-tab-plain" tabindex="0">'
        '<pre><code id="cite-dialog-text"></code></pre></div>'
        '<div class="cite-dialog-actions">'
        '<button type="button" class="button" id="cite-copy">Copy</button>'
        '<span class="visually-hidden" id="cite-copy-status" aria-live="polite"></span>'
        '</div>'
        f'<p class="cite-pinned">{esc(payload["pinned"])}</p>'
        f'<p class="small"><a href="{esc(payload["howToCite"])}">How to cite</a></p>'
        '</div></dialog>'
        f'<script type="application/json" id="cite-data">{data}</script>'
    )


def cite_h1_button(default_scope: str) -> str:
    return (
        '<button type="button" class="cite-h1-button" data-cite-open '
        f'data-cite-default-scope="{esc(default_scope)}" aria-haspopup="dialog" '
        'aria-controls="cite-dialog" aria-label="Cite this measurement">'
        '<svg viewBox="0 0 24 24" width="16" height="16" fill="none" stroke="currentColor" stroke-width="2" '
        'stroke-linecap="round" stroke-linejoin="round" aria-hidden="true" focusable="false">'
        '<path d="M4 20h16"/><path d="M6 16l9.5-9.5a2.1 2.1 0 0 1 3 3L9 19H6z"/><path d="M14 7l3 3"/></svg>'
        '<span>Cite</span></button>'
    )


def render_row_actions(product: dict[str, Any], case: dict[str, Any], *, has_result: bool) -> str:
    if not has_result:
        return '<td class="row-actions"></td>'
    row_id = case_row_id(product, case)
    link_icon = (
        '<svg viewBox="0 0 24 24" width="16" height="16" fill="none" stroke="currentColor" stroke-width="2" '
        'stroke-linecap="round" stroke-linejoin="round" aria-hidden="true" focusable="false">'
        '<path d="M10 13a5 5 0 0 0 7.5.5l2-2a5 5 0 0 0-7-7l-1.2 1.2"/>'
        '<path d="M14 11a5 5 0 0 0-7.5-.5l-2 2a5 5 0 0 0 7 7l1.2-1.2"/></svg>'
    )
    cite_icon = (
        '<svg viewBox="0 0 24 24" width="16" height="16" fill="none" stroke="currentColor" stroke-width="2" '
        'stroke-linecap="round" stroke-linejoin="round" aria-hidden="true" focusable="false">'
        '<path d="M5 7h6v6H8a3 3 0 0 1-3-3z"/><path d="M13 7h6v6h-3a3 3 0 0 1-3-3z"/>'
        '<path d="M5 13v2a2 2 0 0 0 2 2"/><path d="M13 13v2a2 2 0 0 0 2 2"/></svg>'
    )
    return (
        f'<td class="row-actions"><div class="row-actions-inner">'
        f'<button type="button" class="icon-action has-tooltip" data-tooltip="Copy link to this row" '
        f'title="Copy link to this row" aria-label="Copy link to this row" data-copy-row-link data-row-id="{esc(row_id)}">{link_icon}</button>'
        f'<button type="button" class="icon-action cite-row-action has-tooltip" data-tooltip="Cite this row" '
        f'title="Cite this row" aria-label="Cite this row" data-cite-open data-cite-row="{esc(row_id)}">{cite_icon}<span>Cite</span></button>'
        '</div></td>'
    )


def json_ld_script(graph: dict[str, Any]) -> str:
    payload = json.dumps(graph, ensure_ascii=False, separators=(",", ":")).replace("</", "<\\/")
    return f'<script type="application/ld+json">{payload}</script>'


def shell(
    *,
    title: str,
    description: str,
    products: list[dict[str, Any]],
    active: str,
    breadcrumbs: list[tuple[str, str | None]],
    body: str,
    toc: list[tuple[str, str]] | None = None,
    canonical: str = "",
    site_base: str = "https://postquantumindex.org/",
    page_class: str = "",
    feed_url: str = "",
    scripts: str = "",
    product_id: str = "",
    structured_data: list[dict[str, Any]] | None = None,
    robots: str = "index,follow,max-image-preview:large,max-snippet:-1,max-video-preview:-1",
    article_published: str = "",
    article_modified: str = "",
    og_type: str = "website",
    og_image: str = "",
    og_image_alt: str = "Post-Quantum Index",
    citation_title: str = "",
    citation_author: str = "",
    citation_publication_date: str = "",
    citation_doi: str = "",
) -> str:
    crumbs = []
    for index, (label, href) in enumerate(breadcrumbs):
        if href:
            crumbs.append(f'<a href="{esc(href)}">{esc(label)}</a>')
        else:
            crumbs.append(f'<span class="current" aria-current="page">{esc(label)}</span>')
        if index < len(breadcrumbs) - 1:
            crumbs.append('<span class="sep">/</span>')
    if toc:
        toc_html = '<aside class="toc" aria-label="On this page"><div class="toc-title">On this page</div>'
        toc_html += "".join(f'<a href="#{esc(anchor)}">{esc(label)}</a>' for anchor, label in toc)
        toc_html += "</aside>"
        content = f'<div class="page-grid"><article class="prose">{body}</article>{toc_html}</div>'
    else:
        content = f'<article class="prose {esc(page_class)}">{body}</article>'
    canonical_tag = (
        f'<link rel="canonical" href="{esc(canonical)}">' if canonical else ""
    )
    feed_tag = (
        f'<link rel="alternate" type="application/rss+xml" title="Post-Quantum Index product feed" href="{esc(feed_url)}">\n'
        if feed_url
        else ""
    )
    theme_script = (
        '<script>(function(){var r=document.documentElement,c="system",s=null;'
        'try{s=localStorage.getItem("pq-index-theme");}catch(e){}'
        'if(s==="light"||s==="dark"||s==="system"){c=s;}'
        'var t=c==="system"?(window.matchMedia&&window.matchMedia("(prefers-color-scheme: dark)").matches?"dark":"light"):c;'
        'r.setAttribute("data-theme",t);r.setAttribute("data-theme-choice",c);})();</script>'
    )
    social_image = absolute_site_url(site_base, og_image or SOCIAL_CARD_GENERIC)
    citation_doi_value = normalize_doi(citation_doi)
    citation_meta = (
        (f'<meta name="citation_title" content="{esc(citation_title)}">\n' if citation_title else "")
        + (f'<meta name="citation_author" content="{esc(citation_author)}">\n' if citation_author else "")
        + (
            f'<meta name="citation_publication_date" content="{esc(citation_publication_date)}">\n'
            if citation_publication_date
            else ""
        )
        + (
            f'<meta name="citation_doi" content="{esc(citation_doi_value)}">\n'
            if citation_doi_value
            else ""
        )
    )
    page = (
        "<!doctype html>\n"
        '<html lang="en" data-theme="light">\n<head>\n'
        '<meta charset="utf-8">\n'
        '<meta name="viewport" content="width=device-width,initial-scale=1">\n'
        f"<title>{esc(title)}</title>\n"
        f'<meta name="description" content="{esc(description)}">\n'
        f'<meta name="robots" content="{esc(robots)}">\n'
        '<meta name="author" content="HelloWorld PC">\n'
        '<meta name="publisher" content="HelloWorld PC">\n'
        '<link rel="author" href="https://helloworldpc.com/">\n'
        + citation_meta
        + f"{canonical_tag}\n"
        f'<meta property="og:title" content="{esc(title)}">\n'
        f'<meta property="og:description" content="{esc(description)}">\n'
        f'<meta property="og:type" content="{esc(og_type)}">\n'
        '<meta property="og:site_name" content="Post-Quantum Index">\n'
        f'<meta property="og:url" content="{esc(canonical or site_base)}">\n'
        '<meta property="og:locale" content="en_US">\n'
        f'<meta property="og:image" content="{esc(social_image)}">\n'
        '<meta property="og:image:width" content="1200">\n'
        '<meta property="og:image:height" content="630">\n'
        f'<meta property="og:image:alt" content="{esc(og_image_alt)}">\n'
        '<meta name="twitter:card" content="summary_large_image">\n'
        f'<meta name="twitter:title" content="{esc(title)}">\n'
        f'<meta name="twitter:description" content="{esc(description)}">\n'
        f'<meta name="twitter:image" content="{esc(social_image)}">\n'
        f'<meta name="twitter:image:alt" content="{esc(og_image_alt)}">\n'
        '<meta name="theme-color" media="(prefers-color-scheme: light)" content="#ffffff">\n'
        '<meta name="theme-color" media="(prefers-color-scheme: dark)" content="#030712">\n'
        '<link rel="icon" href="/assets/mark.svg" type="image/svg+xml">\n'
        '<link rel="manifest" href="/manifest.webmanifest">\n'
        '<link rel="sitemap" type="application/xml" href="/sitemap.xml">\n'
        '<link rel="llms" type="text/plain" href="/llms.txt">\n'
        '<link rel="alternate" type="text/plain" title="LLM summary" href="/llms.txt">\n'
        '<link rel="preconnect" href="https://fonts.googleapis.com">\n'
        '<link rel="preconnect" href="https://fonts.gstatic.com" crossorigin>\n'
        '<link rel="stylesheet" href="https://fonts.googleapis.com/css2?family=Geist+Mono:wght@400;500&family=Inter:wght@400;500;600;700&display=swap">\n'
        '<link rel="alternate" type="application/rss+xml" title="Post-Quantum Index changelog" href="/changelog.xml">\n'
        f"{feed_tag}"
        '<link rel="stylesheet" href="/assets/styles.css">\n'
        + (
            f'<meta property="article:published_time" content="{esc(article_published)}">\n'
            if article_published
            else ""
        )
        + (
            f'<meta property="article:modified_time" content="{esc(article_modified)}">\n'
            if article_modified
            else ""
        )
        + json_ld_script(structured_graph(
            title=title,
            description=description,
            canonical=canonical,
            site_base=site_base,
            breadcrumbs=breadcrumbs,
            extra=structured_data,
        )) + "\n"
        + f"{theme_script}\n"
        "</head>\n"
        + (f'<body data-product="{esc(product_id)}">\n' if product_id else "<body>\n")
        + '<a class="skip-link" href="#main">Skip to content</a>\n'
        '<div class="app">\n'
        + sidebar_html(products, active)
        + '<div class="main-wrap">\n'
        '<header class="topbar">'
        '<a class="mobile-brand" href="/" aria-label="Post-Quantum Index home">'
        '<img class="mobile-brand-logo" src="/assets/mark.svg" alt="" width="28" height="28">'
        '<span class="mobile-brand-name">Post-Quantum Index</span></a>'
        f'<nav class="breadcrumbs" aria-label="Breadcrumbs">{"".join(crumbs)}</nav>'
        '<div class="top-actions">'
        + theme_switcher_html() +
        '<a href="https://github.com/fakiolinho/pq-doctor" target="_blank" rel="noopener">Source</a>'
        '<a href="/methodology/">Method</a></div>'
        '<button class="icon-btn menu-btn" id="menu-btn" type="button" aria-label="Open navigation" aria-expanded="false" aria-controls="sidebar">'
        '<span class="menu-glyph" aria-hidden="true"><span></span><span></span><span></span></span>'
        '</button>'
        "</header>\n"
        f'<main class="content" id="main">{content}</main>\n'
        '<div class="fleet-slot" role="complementary" aria-label="Sponsor">'
        '<span class="fleet-label">Sponsor</span>'
        '<a class="fleet-sponsor" href="https://hammercontrol.com/?utm_source=pq-index&utm_medium=fleet-slot" target="_blank" rel="noopener" aria-label="Hammer Control">'
        '<img class="fleet-sponsor-logo" src="/assets/hammer-control.svg" alt="" width="30" height="30">'
        '<span class="fleet-sponsor-name">Hammer <span class="fleet-sponsor-name-sub">Control</span></span></a>'
        '<span class="fleet-sponsor-copy">Check your own fleet: scan your own hosts and CI.</span>'
        '</div>\n'
        '<footer class="site-footer">'
        '<span>Built and maintained by <a href="https://helloworldpc.com/" target="_blank" rel="noopener">HelloWorld PC</a>.</span>'
        '<span>Code MIT · Data <a href="https://creativecommons.org/licenses/by/4.0/" target="_blank" rel="noopener">CC BY 4.0</a></span>'
        '<span>Key-exchange verdicts; presented certificate and handshake signatures are measured separately per case.</span>'
        '<span>Post-Quantum Index · pq-doctor</span>'
        "</footer>\n"
        "</div>\n</div>\n"
        '<div class="sidebar-backdrop" id="sidebar-backdrop"></div>\n'
        f"{scripts}\n"
        '<script src="/assets/app.js" defer></script>\n'
        "</body>\n</html>\n"
    )
    return external_links_open_new_tab(page, site_base)


def check_endpoint_history_freshness(
    history_dir: Path | None = None,
    now: datetime | None = None,
    max_age_hours: int = 48,
) -> str:
    directory = history_dir or (ROOT / "index" / "endpoints" / "history")
    newest: datetime | None = None
    newest_name = ""
    if directory.exists():
        for path in sorted(directory.glob("*.json")):
            try:
                payload = json.loads(path.read_text(encoding="utf-8"))
            except (OSError, json.JSONDecodeError):
                payload = {}
            stamp = str(payload.get("generated_at") or path.stem)
            parsed = lib.parse_datetime(stamp if "T" in stamp else stamp + "T23:59:59Z")
            if parsed and (newest is None or parsed > newest):
                newest = parsed
                newest_name = path.name
    current = now or datetime.now(timezone.utc)
    if newest is None:
        raise SystemExit("endpoint history check failed: no endpoint history files found")
    age = current - newest
    if age > timedelta(hours=max_age_hours):
        raise SystemExit(
            f"endpoint history check failed: newest file {newest_name} is {age.total_seconds() / 3600:.1f} hours old "
            f"(limit {max_age_hours} hours)"
        )
    return newest_name


def enforce_endpoint_history_freshness(
    history_dir: Path | None = None,
    now: datetime | None = None,
    max_age_hours: int = 48,
    strict: bool | None = None,
) -> str | None:
    """Fail only where freshness is required; warn in generator/test builds."""
    if strict is None:
        strict = os.environ.get("PQ_REQUIRE_FRESH_ENDPOINTS", "").strip().lower() in ("1", "true", "yes")
    try:
        return check_endpoint_history_freshness(
            history_dir=history_dir, now=now, max_age_hours=max_age_hours,
        )
    except SystemExit as exc:
        if strict:
            raise
        print(f"warning: {exc}", file=sys.stderr)
        return None


def load_endpoints_data() -> dict[str, Any]:
    base = ROOT / "index" / "endpoints"
    latest_path = base / "latest.json"
    latest: dict[str, Any] = {"results": []}
    if latest_path.exists():
        try:
            loaded = json.loads(latest_path.read_text(encoding="utf-8"))
            if isinstance(loaded, dict):
                latest = loaded
        except (OSError, json.JSONDecodeError):
            latest = {"results": []}
    history: list[dict[str, Any]] = []
    history_dir = base / "history"
    if history_dir.exists():
        for path in sorted(history_dir.glob("*.json")):
            try:
                loaded = json.loads(path.read_text(encoding="utf-8"))
            except (OSError, json.JSONDecodeError):
                continue
            if isinstance(loaded, dict):
                history.append(loaded)
    return {"latest": latest, "history": history}


def render_endpoints_page(products: list[dict[str, Any]], base: str) -> str:
    data = load_endpoints_data()
    latest = data["latest"]
    results = [r for r in (latest.get("results") or []) if isinstance(r, dict)]
    history = data["history"]
    vantage = str(latest.get("vantage") or "GitHub Actions hosted runner (linux x64)")
    parts = [
        '<div class="eyebrow">Public endpoints</div>',
        "<h1>What do public TLS endpoints negotiate?</h1>",
        '<p class="lede">Live TLS handshakes against public service endpoints, run nightly by CI with '
        'pq-doctor. Each row links to its raw report and dated history. These are live third-party services, '
        'not pinned artifacts, so a result can change when the operator changes its TLS configuration.</p>',
        f'<div class="callout"><strong>Vantage point:</strong> {esc(vantage)}. '
        'A different network path, edge, load balancer or region can negotiate a different group.</div>',
        '<div class="callout"><strong>Scope:</strong> the verdict column grades transport key exchange. '
        'The Signatures column reports the presented certificate key, certificate signature and handshake signature separately. '
        'Results describe the endpoint as reached on the test date, not every edge or region of the service. '
        'A <strong>Varies by edge</strong> label requires at least two completed handshakes negotiating different groups; '
        'an incomplete handshake is recorded as an incomplete check, not as a different result.</div>',
    ]
    second_path = ROOT / "index" / "results" / "evidence" / "endpoints-second-tool.json"
    if second_path.exists():
        try:
            second = json.loads(second_path.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError):
            second = {}
        checks = [c for c in (second.get("checks") or []) if isinstance(c, dict)]
        if checks and all(c.get("confirmed_classical_x25519") for c in checks):
            names = ", ".join(str(c.get("host")) for c in checks)
            parts.append(
                '<div class="callout"><strong>Second tool check:</strong> '
                f'<code>{esc(second.get("openssl_version") or "OpenSSL")}</code> <code>s_client</code> '
                f'confirmed classical <code>X25519</code> and a rejected hybrid-only offer for {esc(names)} '
                f'on {esc(str(second.get("checked_at") or "")[:10])}. '
                '<a href="/data/evidence/endpoints-second-tool.json">Transcript</a>.</div>'
            )
    infra_path = ROOT / "index" / "results" / "evidence" / "endpoints-infura-second-tool.json"
    if infra_path.exists():
        try:
            infra = json.loads(infra_path.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError):
            infra = {}
        if infra.get("outcome") == "classical_confirmed":
            parts.append(
                '<div class="callout"><strong>Infura region check:</strong> '
                f'<code>{esc(infra.get("host") or "mainnet.infura.io")}</code> completed TLS 1.3 handshakes with '
                'classical <code>X25519</code> in CI, us-west-2 and us-east-1; the hybrid-only offer closed on those paths. '
                'TLS 1.3-only probes from Athens closed before ServerHello, while curl from Athens negotiated TLS 1.2 '
                'with <code>prime256v1</code>. The row remains <strong>Not PQ ready</strong>. '
                '<a href="/data/evidence/endpoints-infura-second-tool.json">Transcript</a>.</div>'
            )
        elif infra.get("outcome") == "varies_by_edge":
            parts.append(
                '<div class="callout"><strong>Infura region check:</strong> '
                f'<code>{esc(infra.get("host") or "mainnet.infura.io")}</code> varies by edge: '
                'completed handshakes from different locations negotiated different groups. '
                '<a href="/data/evidence/endpoints-infura-second-tool.json">Transcript</a>.</div>'
            )
    if not results:
        parts.append('<div class="empty-state">No public endpoint run has been published yet.</div>')
    else:
        counts = {"ready": 0, "not_ready": 0, "partial": 0, "unknown": 0, "varies_by_edge": 0}
        for row in results:
            verdict = str(row.get("verdict") or "unknown")
            counts[verdict] = counts.get(verdict, 0) + 1
        generated = str(latest.get("generated_at") or "")
        version = str(latest.get("pq_doctor_version") or "unknown")
        run_url = str(latest.get("run_url") or "")
        parts.append(
            '<div class="stats-grid">'
            f'<div class="stat-card"><div class="stat-value">{counts.get("ready", 0)}</div><div class="stat-label">PQ ready</div></div>'
            f'<div class="stat-card"><div class="stat-value">{counts.get("not_ready", 0)}</div><div class="stat-label">Not PQ ready</div></div>'
            f'<div class="stat-card"><div class="stat-value">{counts.get("unknown", 0)}</div><div class="stat-label">Could not test</div></div>'
            + (
                f'<div class="stat-card"><div class="stat-value">{counts["varies_by_edge"]}</div><div class="stat-label">Varies by edge</div></div>'
                if counts.get("varies_by_edge")
                else ""
            )
            + '</div>'
        )
        meta = [
            f'<span class="meta-chip">Last run <strong>{esc(generated[:16].replace("T", " ") + " UTC" if generated else "n/a")}</strong></span>',
            f'<span class="meta-chip">pq-doctor <strong>{esc(version)}</strong></span>',
            f'<span class="meta-chip"><strong>{len(results)}</strong> endpoints</span>',
        ]
        if run_url:
            meta.append(f'<span class="meta-chip"><a href="{esc(run_url)}" target="_blank" rel="noopener">CI run</a></span>')
        parts.append('<div class="meta-row">' + "".join(meta) + '</div>')
        parts.append('<h2 id="latest">Latest results</h2>')
        parts.append('<div class="table-wrap"><table><thead><tr><th>Endpoint</th><th>Category</th><th>Kind</th><th>Verdict</th><th>Key exchange</th><th>Signatures</th><th>Tested</th><th>Evidence</th></tr></thead><tbody>')
        history_by_id: dict[str, list[dict[str, Any]]] = {}
        for run in history:
            for row in run.get("results") or []:
                if isinstance(row, dict) and row.get("id"):
                    history_by_id.setdefault(str(row["id"]), []).append({
                        "tested_at": str(row.get("tested_at") or run.get("generated_at") or ""),
                        "verdict": str(row.get("verdict") or "unknown"),
                        "key_exchange": str(row.get("key_exchange") or ""),
                        "raw_report": str(row.get("raw_report") or ""),
                        "run_url": str(row.get("run_url") or run.get("run_url") or ""),
                    })
        for row in results:
            verdict = str(row.get("verdict") or "unknown")
            kex = str(row.get("key_exchange") or "")
            raw = str(row.get("raw_report") or "")
            raw_link = f'<a href="/data/{esc(raw)}">Raw report</a>' if raw else '<span class="muted">n/a</span>'
            run_link = (
                f' · <a href="{esc(row["run_url"])}" target="_blank" rel="noopener">CI run</a>'
                if row.get("run_url")
                else ""
            )
            parts.append(
                f'<tr><td><a href="{esc(row.get("target") or "#")}" target="_blank" rel="noopener"><strong>{esc(row.get("name") or row.get("id") or "")}</strong></a>'
                f'<div class="small muted"><code>{esc(row.get("target") or "")}</code></div></td>'
                f'<td>{esc(row.get("category") or "")}</td>'
                f'<td>{esc(row.get("kind") or "n/a")}</td>'
                f'<td>{status_pill(verdict, "Varies by edge" if verdict == "varies_by_edge" else None)}</td>'
                f'<td>{f"<code>{esc(kex)}</code>" if kex else "<span class=muted>none offered</span>"}</td>'
                f'<td>{status_pill(row.get("signature_verdict") or "not_measured")}</td>'
                f'<td>{esc(str(row.get("tested_at") or "")[:10])}</td>'
                f'<td>{raw_link}{run_link}</td></tr>'
            )
        parts.append('</tbody></table></div>')
        parts.append(
            '<p class="small muted">Machine-readable data: <a href="/data/endpoints.json"><code>/data/endpoints.json</code></a> '
            'and the signed snapshot. Each run also keeps a dated history file under <code>/data/endpoints/history/</code>.</p>'
        )
        parts.append('<h2 id="history">Dated history</h2>')
        parts.append('<p class="section-lead">Every nightly run stored in the index, newest first. Open an endpoint to see its timeline.</p>')
        for row in results:
            eid = str(row.get("id") or "")
            runs = sorted(history_by_id.get(eid, []), key=lambda r: r["tested_at"], reverse=True)
            if not runs:
                continue
            history_rows = []
            for item in runs:
                raw = item["raw_report"]
                raw_cell = f'<a href="/data/{esc(raw)}">Raw report</a>' if raw else '<span class="muted">n/a</span>'
                kex = f'<code>{esc(item["key_exchange"])}</code>' if item["key_exchange"] else '<span class="muted">n/a</span>'
                history_rows.append(
                    f'<tr><td>{esc(item["tested_at"][:10])}</td><td>{status_pill(item["verdict"], "Varies by edge" if item["verdict"] == "varies_by_edge" else None)}</td>'
                    f'<td>{kex}</td><td>{raw_cell}</td></tr>'
                )
            parts.append(
                f'<details class="endpoint-history"><summary><strong>{esc(row.get("name") or eid)}</strong> '
                f'<span class="muted">({len(runs)} run{"s" if len(runs) != 1 else ""})</span></summary>'
                '<div class="table-wrap"><table><thead><tr><th>Date</th><th>Verdict</th><th>Key exchange</th><th>Evidence</th></tr></thead><tbody>'
                + "".join(history_rows) + '</tbody></table></div></details>'
            )
    return shell(
        title="Public TLS endpoints: measured post-quantum readiness",
        description="Nightly TLS probes of public service endpoints, with dated history and raw pq-doctor reports.",
        products=products,
        active="endpoints",
        breadcrumbs=[("Overview", "/"), ("Public endpoints", None)],
        body="".join(parts),
        toc=[("latest", "Latest results"), ("history", "Dated history")] if results else [],
        canonical=f"{base}endpoints/",
        site_base=base,
    )


def render_overview(
    products: list[dict[str, Any]],
    latest: dict[str, Any],
    results: dict[str, dict[str, Any]],
    config: dict[str, Any],
    now: datetime,
    site_base: str,
) -> str:
    stale_days = int(config.get("stale_days", 30))
    generated = lib.parse_datetime(latest.get("generated_at"))
    if not generated:
        dates = [
            lib.parse_datetime(r.get("tested_at"))
            for r in results.values()
            if lib.parse_datetime(r.get("tested_at"))
        ]
        generated = max(dates) if dates else None
    pq_version = latest.get("pq_doctor_version") or config.get("pq_doctor_version") or "unknown"
    categories: dict[str, list[dict[str, Any]]] = {}
    for product in sorted(products, key=lib.category_sort_key):
        categories.setdefault(product["category"], []).append(product)
    roadmap = lib.load_roadmap()

    search_items: list[dict[str, Any]] = []
    measured_products: list[dict[str, Any]] = []
    for product in sorted(products, key=lib.category_sort_key):
        product_cases = product.get("cases") or []
        if not any(lib.case_key(product, c) in results for c in product_cases):
            continue
        measured_products.append(product)
        latest = lib.latest_version(product)
        for version in reversed(lib.product_versions(product)):
            cases = lib.cases_for_version(product, version)
            if not any(lib.case_key(product, c) in results for c in cases):
                continue
            info = lib.headline_for_version(product, version, results)
            rollup_headline = lib.version_rollup_headline(product, version, results)
            exact = version_exact_labels(product, version, results)
            category = lib.category_label(product["category"])
            meta_bits = [category]
            if lib.is_lts(product, version):
                meta_bits.append("LTS")
            if exact:
                meta_bits.append(f"tested as {exact}")
            if info.get("key_exchange"):
                meta_bits.append(str(info["key_exchange"]))
            elif info.get("signature"):
                meta_bits.append(str(info["signature"]))
            search_items.append({
                "product": product["id"],
                "name": product["name"],
                "version": version,
                "url": version_url(product, version),
                "headline": rollup_headline,
                "meta": " · ".join(meta_bits),
                "latest": version == latest,
                "search": " ".join([
                    product["id"], product["name"], version, category, rollup_headline, exact,
                    "lts" if lib.is_lts(product, version) else "",
                    str(info.get("key_exchange") or ""),
                    cnsa2_version_summary(product, version, results)["label"],
                ]).lower(),
            })

    parts: list[str] = []
    parts.append('<div class="eyebrow">Measured post-quantum readiness</div>')
    parts.append("<h1>Does your stack negotiate post-quantum key exchange?</h1>")
    parts.append(
        '<p class="lede">One verdict per product version, measured with real handshakes or signing tests against pinned artifacts. '
        "Each row names the exact image, base OS and library or signing scheme behind the result.</p>"
    )
    parts.append(
        '<section class="home-search-hero" aria-label="Search the index">'
        '<label class="search-hero-label" for="product-search">Search the index</label>'
        '<div class="search-box search-hero-box" id="product-search-box">'
        '<svg class="search-hero-icon" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true">'
        '<circle cx="11" cy="11" r="7"/><path d="m20 20-3.5-3.5"/></svg>'
        '<input id="product-search" type="search" role="combobox" aria-autocomplete="list" aria-controls="product-search-suggestions" aria-expanded="false" aria-haspopup="listbox" placeholder="Try nginx 1.31, Python, PostgreSQL, CentOS, Node.js LTS…" autocomplete="off">'
        '<span class="search-hint">/</span>'
        '<div class="search-suggestions" id="product-search-suggestions" role="listbox" hidden></div></div>'
        f'<p class="search-hero-hint">{len(search_items)} measured product versions across {len(measured_products)} products · every result links to evidence · '
        '<a href="/requests/">Request a product</a></p>'
        "</section>"
    )
    parts.append(
        '<div class="meta-row">'
        f'<span class="meta-chip">Last complete run <strong>{esc(fmt_datetime(generated) if generated else "Not yet run")}</strong></span>'
        f'<span class="meta-chip">pq-doctor <strong>{esc(pq_version)}</strong></span>'
        f'<span class="meta-chip"><strong>{len(measured_products)}</strong> products</span>'
        "</div>"
    )
    parts.append(
        '<div class="button-row">'
        '<a class="button" href="/summary/">Summary for decision makers</a>'
        '<a class="button secondary" href="/reports/">Reports and self-checks</a>'
        '<a class="button secondary" href="/methodology/">How verdicts are measured</a>'
        "</div>"
    )
    featured_reports = [r for r in load_reports() if r.get("featured")]
    if featured_reports:
        lead = featured_reports[0]
        if lead["slug"] == ENDPOINTS_REPORT_SLUG:
            ep_stats = endpoint_run_stats()
            missing_cases, standard_total = transport_case_counts(results)
            parts.append(
                f'<div class="callout"><strong>Public endpoints (latest run {esc(ep_stats["date"]) or "n/a"}):</strong> '
                f'<a href="/endpoints/">{ep_stats["ready"]} of {ep_stats["total"]} public TLS services are PQ ready</a>; '
                f'{missing_cases} of {standard_total} measured product cases are not PQ ready. '
                f'<a class="table-action" href="/reports/{esc(lead["slug"])}/">Dated report →</a></div>'
            )
        else:
            parts.append(
                f'<div class="callout"><strong>{esc(report_status_label(lead["status"]))}:</strong> '
                f'<a href="/reports/{esc(lead["slug"])}/">{esc(lead["title"])}</a> '
                f'<a class="table-action" href="/reports/{esc(lead["slug"])}/">Read →</a></div>'
            )
    parts.append(
        '<div class="callout"><strong>How to read a verdict.</strong> '
        "PQ ready means a real handshake negotiated hybrid ML-KEM (or sntrup761x25519 for SSH). "
        "Partly PQ ready means part of the path is PQ. Not PQ ready is a factual default, not a security verdict. "
        'Signatures and certificates are shown separately. <a href="/methodology/">Read the method</a>.</div>'
    )

    recent_added = sorted(
        products,
        key=lambda prod: (str(prod.get("added_at") or ""), str(prod.get("name") or "")),
        reverse=True,
    )[:6]
    latest_by_product: dict[str, tuple[str, str]] = {}
    for result in results.values():
        pid = str(result.get("id") or "")
        tested = str(result.get("tested_at") or "")
        if pid and tested and (pid not in latest_by_product or tested > latest_by_product[pid][0]):
            latest_by_product[pid] = (tested, str(result.get("version") or ""))
    recent_updated = sorted(
        [
            (latest_by_product[p["id"]][0], p)
            for p in products
            if p["id"] in latest_by_product
        ],
        key=lambda item: (item[0], str(item[1].get("name") or "")),
        reverse=True,
    )[:6]
    parts.append('<section class="home-recent" aria-label="Recent index activity">')
    parts.append('<div class="recent-col"><h2>Recently added</h2><ul class="recent-list">')
    for product in recent_added:
        added = str(product.get("added_at") or "")
        parts.append(
            f'<li><a class="recent-link" href="{esc(product_latest_url(product))}">'
            f'<span class="recent-check" aria-hidden="true">✓</span>'
            f'<span class="recent-name">{esc(product["name"])}</span>'
            f'<span class="recent-meta">{esc(added or "recent")}</span></a></li>'
        )
    parts.append('</ul><p class="small muted"><a href="/requests/">Request a product</a> or vote on open requests.</p></div>')
    parts.append('<div class="recent-col"><h2>Recently updated</h2><ul class="recent-list">')
    for tested, product in recent_updated:
        version = latest_by_product[product["id"]][1] or (lib.latest_version(product) or "")
        url = version_url(product, version) if version else product_latest_url(product)
        parts.append(
            f'<li><a class="recent-link" href="{esc(url)}">'
            f'<span class="recent-check" aria-hidden="true">✓</span>'
            f'<span class="recent-name">{esc(product["name"])} {esc(version)}</span>'
            f'<span class="recent-meta">{esc(tested[:10])}</span></a></li>'
        )
    parts.append('</ul></div>')
    parts.append('</section>')

    for category in sorted(
        categories,
        key=lambda c: lib.CATEGORY_ORDER.index(c) if c in lib.CATEGORY_ORDER else len(lib.CATEGORY_ORDER),
    ):
        cat_products = categories[category]
        parts.append(f'<section class="category-section" id="cat-{esc(category)}" data-category-section>')
        parts.append(
            f'<div class="category-head"><h2>{esc(lib.category_label(category))}</h2>'
            f"<span>{len(cat_products)} product{'s' if len(cat_products) != 1 else ''}</span></div>"
        )
        parts.append('<div class="product-list">')
        for product in cat_products:
            signing_product = lib.measurement_kind(product) == "transaction-signatures"
            version = lib.latest_version(product)
            info = (
                lib.headline_for_version(product, version, results)
                if version
                else {"headline": lib.HEADLINE_UNTESTED, "last_tested": None, "key_exchange": "", "signature": ""}
            )
            first_default, first_any = lib.first_ready_versions(product, results)
            last_tested = info.get("last_tested")
            if last_tested:
                stale = any(
                    r.get("id") == product["id"] and lib.is_stale(r, stale_days, now)
                    for r in results.values()
                )
                tested_markup = (
                    f'<span class="pq-stale">last tested {last_tested.strftime("%Y-%m-%d")}</span>'
                    if stale
                    else esc(last_tested.strftime("%Y-%m-%d"))
                )
            else:
                tested_markup = "Untested"
            exact = version_exact_labels(product, version, results) if version else ""
            measured_label = lib.artifact_label(product, version or "", exact) if version else product.get("summary", "")
            evidence_label = evidence_levels_for(product, version, results) if version else "n/a"
            product_results = [r for r in results.values() if r.get("id") == product["id"]]
            known_results = [r for r in product_results if r.get("verdict") not in ("unknown", None)]
            version_results = [
                results.get(lib.case_key(product, c))
                for c in (lib.cases_for_version(product, version) if version else [])
            ]
            version_results = [r for r in version_results if r]
            tls_label = (
                unique_result_values(version_results, lambda r: r.get("signature") or "")
                if signing_product and version_results
                else (unique_result_values(version_results, lib.tls_library_display) if not signing_product and version_results else "n/a")
            )
            if signing_product and not version_results and version:
                tls_label = str(info.get("signature") or "n/a")
            mixed_latest = bool(version and lib.default_variants_disagree(product, version, results))
            if mixed_latest:
                first_text = lib.HEADLINE_DEPENDS_ON_BASE_IMAGE
            elif signing_product:
                if info["headline"] == lib.HEADLINE_READY_DEFAULT:
                    first_text = "Signs test messages with a post-quantum signature"
                elif info["headline"] == lib.HEADLINE_NOT_READY:
                    first_text = "Signs test messages with classical signatures"
                elif info["headline"] == lib.HEADLINE_UNKNOWN:
                    first_text = "Could not test: harness failed"
                else:
                    first_text = "Untested"
            elif first_default:
                first_text = (
                    "Tested image PQ ready by default"
                    if first_default in ("latest", "rolling")
                    else f"Tested image PQ ready by default since {first_default}"
                )
            elif first_any:
                first_text = (
                    "Tested image PQ ready after configuration"
                    if first_any in ("latest", "rolling")
                    else f"Tested image PQ ready after configuration since {first_any}"
                )
            elif known_results:
                first_text = "Tested images are not PQ ready"
            elif product_results:
                first_text = "Could not test: harness failed"
            else:
                first_text = "Untested"
            kex = str(
                info.get("signature")
                if signing_product
                else (
                    unique_result_values(version_results, lambda r: r.get("key_exchange") or "")
                    if mixed_latest
                    else info.get("key_exchange") or ""
                )
            )
            meta_bits = [tls_label if tls_label != "n/a" else (kex or "n/a")]
            if tls_label != "n/a" and kex and kex != tls_label:
                meta_bits.append(kex)
            if signing_product:
                usage_line = ""
            else:
                usage_info = usage_for(product, results, load_usage())
                shares = usage_info["shares"]
                usage_line = (
                    f'<div class="product-usage" title="{esc("Usage-weighted share" if usage_info["weighted"] else "Share of measured versions, equal-weighted")}">'
                    f'{shares.get("ready", 0.0)}% ready · {shares.get("after_config", 0.0)}% after config · '
                    f'{shares.get("not_ready", 0.0)}% not ready</div>'
                )
            parts.append(
                f'<a class="product-row" data-search-item data-product="{esc(product["id"])}" href="{esc(product_latest_url(product))}">'
                f'<div><div class="product-name">{esc(product["name"])}'
                + (f' {lts_badge("Latest version is LTS")}' if version and lib.is_lts(product, version) else "")
                + '</div>'
                f'<div class="product-summary">Measured: {esc(measured_label)}</div>{usage_line}</div>'
                f'<div><div class="product-summary">{esc(first_text)}</div>'
                f'<div class="product-meta-line">{esc(" · ".join(meta_bits))}</div></div>'
                f'<div class="product-facts">{version_headline_pill(product, version, info, results)}'
                f'<span class="row-evidence">evidence: {esc(evidence_label)}</span>'
                f'<span>{tested_markup}</span></div></a>'
            )
        parts.append("</div>")
        pending = roadmap.get(category) or []
        if pending:
            parts.append('<div class="callout roadmap"><strong>Roadmap for this category:</strong> ')
            parts.append('<ul>')
            for entry in pending:
                if not isinstance(entry, dict):
                    continue
                name = str(entry.get("name") or "").strip()
                note = str(entry.get("note") or "").strip()
                status = str(entry.get("status") or "pending").replace("-", " ")
                parts.append(
                    f'<li><strong>{esc(name)}</strong> <span class="status status-unknown">{esc(status)}</span>'
                    + (f' <span class="muted">{esc(note)}</span>' if note else "")
                    + '</li>'
                )
            parts.append('</ul></div>')
        parts.append("</section>")
    parts.append(
        '<div class="empty-state" id="search-empty" hidden>No products match that search.</div>'
    )
    search_json = json.dumps(search_items, separators=(",", ":")).replace("</", "<\\/")
    parts.append(f'<script type="application/json" id="search-index">{search_json}</script>')
    snapshot_date, short_sha = citation_snapshot()
    home_url = site_base if site_base.endswith("/") else site_base + "/"
    dataset_fields = dataset_citation_fields(config)
    dataset_doi = dataset_fields["doi"]
    parts.append(render_cite_section(
        plain_text=dataset_citation(
            home_url,
            snapshot_date,
            short_sha,
            doi=dataset_doi,
            version_doi=dataset_fields["version_doi"],
            version=dataset_fields["version"],
        ),
        bibtex=dataset_bibtex(
            "pqindex_dataset",
            home_url,
            snapshot_date,
            short_sha,
            doi=dataset_doi,
            version_doi=dataset_fields["version_doi"],
            version=dataset_fields["version"],
        ),
        cff_href="/data/CITATION.cff",
        dataset_doi=dataset_doi,
        dataset_version_doi=dataset_fields["version_doi"],
        dataset_version=dataset_fields["version"],
        software_doi=config.get("software_doi"),
        copy_prefix="cite-home",
        include_software_link=True,
    ))
    body = "".join(parts)
    standard_results = {
        key: result for key, result in results.items()
        if result.get("evidence_level") != "protocol-defined"
    }
    total_cases = len(standard_results)
    ready_cases = sum(1 for r in standard_results.values() if r.get("verdict") == "ready")
    not_ready_cases = sum(1 for r in standard_results.values() if r.get("verdict") == "not_ready")
    return shell(
        title="Post-Quantum Index",
        description="Measured post-quantum key-exchange readiness for pinned software images and artifacts, naming the base OS and TLS library behind each result.",
        products=products,
        active="overview",
        breadcrumbs=[("Overview", None)],
        body=body,
        canonical=site_base,
        site_base=site_base,
        og_image=SOCIAL_CARD_HOME,
        og_image_alt=(
            f"Post-Quantum Index: {len(products)} products, {total_cases} measured cases, "
            f"{ready_cases} PQ ready by default and {not_ready_cases} not PQ ready."
        ),
    )


def raw_finding_for(result: dict[str, Any] | None, case: dict[str, Any]) -> tuple[dict[str, Any] | None, dict[str, Any] | None]:
    if not result or not result.get("raw_report"):
        return None, None
    path = ROOT / str(result["raw_report"]).lstrip("/")
    if not path.exists():
        return None, None
    try:
        report = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError):
        return None, None
    try:
        finding = lib.select_finding(report, case)
    except ValueError:
        findings = report.get("findings") if isinstance(report, dict) else None
        finding = findings[0] if isinstance(findings, list) and findings else None
    return finding, report


def unix_date(value: Any) -> str:
    try:
        return datetime.fromtimestamp(int(value), tz=timezone.utc).strftime("%Y-%m-%d")
    except (TypeError, ValueError, OSError):
        return ""


def raw_report_url(result: dict[str, Any] | None) -> str | None:
    """Publish raw reports from the Worker site so links never depend on a branch."""
    raw = str((result or {}).get("raw_report") or "").lstrip("/")
    if not raw:
        return None
    marker = "index/results/"
    if marker in raw:
        raw = raw.split(marker, 1)[1]
    return f"/data/{raw}"


def render_case_evidence(
    product: dict[str, Any],
    case: dict[str, Any],
    result: dict[str, Any] | None,
) -> str:
    key = lib.case_key(product, case)
    if not result:
        return (
            f'<div class="evidence-card evidence-empty"><div class="evidence-head"><code>{esc(key)}</code>'
            f'{status_pill(None, "Not run yet")}</div>'
            '<p class="small muted">No pq-doctor report yet. This case appears after the next CI run.</p></div>'
        )
    finding, report = raw_finding_for(result, case)
    evidence = (finding or {}).get("evidence") or {}
    cnsa_override = case.get("config") == "cnsa2" and result.get("cnsa2_verdict") == "ready"
    raw_detail = result.get("detail") if cnsa_override else ((finding or {}).get("detail") or result.get("detail") or "")
    if case.get("config") != "default":
        raw_detail = re.sub(r"\s+by default(?=\s*\(tested\)|\s*$)", " under the documented configuration", str(raw_detail or ""))
    detail = lib.clean_finding_detail(raw_detail)
    verdict = result.get("verdict")
    layer = (finding or {}).get("layer") or product["name"]
    protocol = evidence.get("protocol") or ("tls" if cnsa_override else "")
    protocol_version = evidence.get("version") or ("1.3" if cnsa_override else "")
    key_exchange = (result.get("key_exchange") if cnsa_override else evidence.get("key_exchange")) or result.get("key_exchange") or ""
    signature = evidence.get("signature") or result.get("signature_default") or result.get("signature") or ""
    signature_mldsa = result.get("signature_mldsa") or ""
    signature_verdict = result.get("signature_verdict") or "not_measured"
    signature_detail = result.get("signature_detail") or ""
    signature_algorithms = list(result.get("signature_algorithms") or [])
    mldsa_signature_algorithms = list(result.get("mldsa_signature_algorithms") or [])
    signature_algorithms_cert = result.get("signature_algorithms_cert")
    mldsa_signature_algorithms_cert = result.get("mldsa_signature_algorithms_cert")
    mldsa_chain = result.get("signature_mldsa_chain")
    mixed_chain = result.get("signature_mixed_chain")
    certificate_key = result.get("certificate_key") or ""
    certificate_signature = result.get("certificate_signature") or ""
    if signature_verdict == "unknown" or str(signature_detail).startswith("Could not test"):
        signature = ""
        signature_mldsa = ""
        certificate_key = ""
        certificate_signature = ""
    command = str(result.get("command") or "").strip() or str(
        product.get("check_command")
        or (f"pq-doctor probe {case.get('target')}" if case.get("target") else "pq-doctor scan")
    )
    platform = str(case.get("platform", ""))
    digest = str(result.get("platform_digest") or "")
    base_image_digest = str(result.get("base_image_digest") or "")
    base_os = str(result.get("base_os") or "")
    tls_display = lib.tls_library_display(result)
    test_certificate = bool(result.get("test_certificate"))
    artifact = lib.artifact_label(product, str(case["version"]), str(result.get("version_exact") or ""))
    links: list[str] = []
    if result.get("run_url"):
        links.append(f'<a href="{esc(result["run_url"])}" target="_blank" rel="noopener">CI run</a>')
    else:
        last_attempt = result.get("last_attempt") if isinstance(result.get("last_attempt"), dict) else None
        attempt_url = (last_attempt or {}).get("run_url")
        if attempt_url:
            links.append(f'<a href="{esc(attempt_url)}" target="_blank" rel="noopener">CI attempt</a>')
        links.append('<span class="run-note">Earlier result unchanged; latest CI retry did not produce a new verdict</span>')
    raw_url = raw_report_url(result)
    if raw_url:
        links.append(f'<a href="{esc(raw_url)}" target="_blank" rel="noopener">Raw report</a>')
    receipt_slug = key.replace("/", "-")
    links.append(f'<a href="/data/signed/results/{esc(receipt_slug)}.json">Signed receipt</a>')
    if result.get("report_url"):
        links.append(f'<a href="{esc(result["report_url"])}">Report</a>')

    signing_product = lib.measurement_kind(product) == "transaction-signatures"
    terminal = [f"$ {line}" for line in command.splitlines() if line.strip()]
    terminal += [
        f"[{verdict_label(verdict)}] {layer}",
        detail,
    ]
    if signing_product:
        terminal += [
            f"protocol={protocol or 'n/a'} signature={signature or 'n/a'} signature_verdict={signature_verdict}",
            f"base_os={base_os or 'n/a'}",
            f"platform={platform}",
            f"platform_image_id={result.get('platform_image_id') or base_image_digest or 'n/a'}",
            f"tls_stack_kind={result.get('tls_stack_kind') or 'n/a'}",
            f"tested_fixture={digest or 'n/a'}",
            f"pq_doctor_version={result.get('pq_doctor_version', 'n/a')} tested_at={result.get('tested_at', 'n/a')}",
        ]
    else:
        terminal += [
            f"protocol={protocol or 'n/a'} version={protocol_version or 'n/a'}",
            f"key_exchange={key_exchange or 'n/a'} signature={signature or 'n/a'} signature_verdict={signature_verdict}",
            *(
                [f"signature_algorithms={', '.join(signature_algorithms) if signature_algorithms else 'none'}",
                 "signature_algorithms_cert=" + ("absent" if signature_algorithms_cert is None else (", ".join(str(x) for x in signature_algorithms_cert) or "present (empty)"))]
                if case.get("role") == "client"
                else []
            ),
            f"base_os={base_os or 'n/a'}",
            f"tls_library={tls_display}",
            f"platform={platform}",
            f"upstream_image={base_image_digest or 'n/a'}",
            f"tested_fixture={digest or 'n/a'}",
            f"pq_doctor_version={result.get('pq_doctor_version', 'n/a')} tested_at={result.get('tested_at', 'n/a')}",
        ]
    terminal_id = f"term-{key.replace('/', '-')}"
    variant_label = variant_display_with_tls(result, lib.case_variant(case)) or base_os or "artifact"
    config_label = "default" if case.get("config") == "default" else str(case.get("config_label") or case.get("config"))
    role_label = str(case.get("role") or "case")
    summary_detail = " · ".join(part for part in [role_label, config_label] if part)
    summary_links = f'<span class="evidence-links">{" · ".join(links)}</span>' if links else ""
    parts = [
        f'<details class="evidence-card" id="evidence-case-{esc(key.replace("/", "-"))}">',
        f'<summary class="evidence-head"><div class="evidence-summary-main">'
        f'<span class="evidence-variant">{esc(variant_label)}</span>'
        f'<span class="evidence-config">{esc(summary_detail)}</span>'
        f'<code class="evidence-layer">{esc(layer)}</code>{summary_links}</div>'
        f'<div class="evidence-summary-side">{status_pill(verdict)}</div></summary>',
        '<div class="evidence-body">',
        f'<div class="terminal"><div class="terminal-bar">actual command and {"signing" if signing_product else "pq-doctor"} output</div>'
        f'<button class="copy-btn" type="button" data-copy-target="{esc(terminal_id)}" aria-label="Copy terminal output">Copy</button>'
        f'<pre><code id="{esc(terminal_id)}">{highlight_terminal(terminal)}</code></pre></div>',
    ]
    if signing_product:
        facts = [
            ("Measured artifact", artifact),
            ("Base OS", base_os or "n/a"),
            ("Protocol", protocol or "n/a"),
            ("Signature scheme", signature or "n/a"),
            ("Signature verdict", verdict_label(signature_verdict)),
            *(([("Signature detail", signature_detail)]) if signature_detail else []),
            ("Platform", platform),
            ("Base image", variant_label),
            ("Upstream image", base_image_digest or "n/a"),
            ("Tested fixture", digest or "n/a"),
            ("Evidence level", str(result.get("evidence_level") or "n/a")),
            ("Finding id", str(result.get("finding_id") or "n/a")),
            ("Tested", str(result.get("tested_at") or "n/a")),
        ]
    else:
        facts = [
            ("Measured artifact", artifact),
            ("Base OS", base_os or "n/a"),
            (
                "SSH implementation"
                if is_ssh_product(product, [case])
                else ("VPN implementation" if str(product.get("category") or "") == "vpn" else "TLS library"),
                tls_display,
            ),
            ("Key exchange", key_exchange or "n/a"),
            ("Protocol", (protocol + (" " + protocol_version if protocol_version else "")).strip() or "n/a"),
            ("Signature verdict", verdict_label(signature_verdict)),
            ("Handshake signature", signature_mldsa or "n/a"),
            *(
                [
                    ("ClientHello ML-DSA offered", ", ".join(mldsa_signature_algorithms) or "none"),
                    (
                        "ClientHello signature algorithms",
                        ", ".join(signature_algorithms) if signature_algorithms else "not captured (no ClientHello)",
                    ),
                ]
                if case.get("role") == "client"
                else []
            ),
            *(
                [
                    (
                        "ClientHello cert signature algorithms",
                        "absent"
                        if signature_algorithms_cert is None
                        else (", ".join(str(x) for x in signature_algorithms_cert) or "present (empty)"),
                    ),
                    (
                        "ClientHello cert ML-DSA algorithms",
                        "absent"
                        if mldsa_signature_algorithms_cert is None
                        else (", ".join(str(x) for x in mldsa_signature_algorithms_cert) or "none"),
                    ),
                ]
                if case.get("role") == "client"
                else []
            ),
            ("Certificate key", certificate_key or "n/a"),
            ("Certificate signature", certificate_signature or "n/a"),
            *(([("Signature detail", signature_detail)]) if signature_detail else []),
            *(
                [
                    ("Manual review", str(result["manual_review"].get("status") or "")),
                    ("Manual review reason", str(result["manual_review"].get("reason") or "")),
                    ("Manual review evidence", str(result["manual_review"].get("evidence") or "")),
                ]
                if isinstance(result.get("manual_review"), dict)
                else []
            ),
            *(
                [
                    (
                        "ML-DSA chain",
                        f"{verdict_label(mldsa_chain.get('signature_verdict'))}: {mldsa_chain.get('signature_detail') or ''}"
                        if isinstance(mldsa_chain, dict) else "n/a",
                    ),
                    (
                        "ML-DSA leaf, classical CA",
                        f"{verdict_label(mixed_chain.get('signature_verdict'))}: {mixed_chain.get('signature_detail') or ''}"
                        if isinstance(mixed_chain, dict) else "n/a",
                    ),
                ]
                if case.get("role") == "client"
                else []
            ),
            (
                "CNSA 2.0 key exchange",
                f"{cnsa2_result_summary(result)['label']}: {cnsa2_result_summary(result)['reason']}",
            ),
            ("Platform", platform),
            ("Base image", variant_label),
            *(
                [
                    ("Platform image ID", str(result.get("platform_image_id") or "n/a")),
                    ("TLS stack kind", str(result.get("tls_stack_kind") or "not decided")),
                    ("Android release", str(result.get("android_release") or "n/a")),
                    ("System image", str(result.get("system_image") or "n/a")),
                    ("Image flavor", str(result.get("image_flavor") or "n/a")),
                    ("Security patch", str(result.get("security_patch") or "n/a")),
                    ("Conscrypt module", str(result.get("conscrypt_module_version") or "n/a")),
                    ("WebView", f"{result.get('webview_package') or 'n/a'} {result.get('webview_version') or ''}".strip()),
                    ("Emulator", str(result.get("emulator_version") or "n/a")),
                    ("ABI", str(result.get("abi") or "n/a")),
                    ("iOS version", str(result.get("ios_version") or "n/a")),
                    ("Runtime build", str(result.get("runtime_build") or "n/a")),
                    ("Xcode", str(result.get("xcode_version") or "n/a")),
                    ("Simulator device", str(result.get("simulator_device_type") or "n/a")),
                    ("Host macOS", str(result.get("host_macos_version") or "n/a")),
                    ("Library version", str(result.get("library_version") or "n/a")),
                ]
                if lib.is_mobile_product(product)
                else []
            ),
            *(([("Build flags", str(result.get("build_flags")))]) if result.get("build_flags") else []),
            *(([("Runtime version", str(result.get("runtime_version")))]) if result.get("runtime_version") else []),
            ("Upstream image", base_image_digest or "n/a"),
            ("Tested fixture", digest or "n/a"),
            ("Evidence level", str(result.get("evidence_level") or "n/a")),
            ("Finding id", str(result.get("finding_id") or "n/a")),
            ("Tested", str(result.get("tested_at") or "n/a")),
        ]
    parts.append('<dl class="evidence-facts">')
    for label, value in facts:
        dd_class = ' class="digest-value"' if label in ("Upstream image", "Tested fixture") else ""
        parts.append(f'<div><dt>{esc(label)}</dt><dd{dd_class}>{esc(value)}</dd></div>')
    parts.append("</dl>")

    cert = evidence.get("cert") if isinstance(evidence.get("cert"), dict) else None
    if test_certificate and cert:
        cert_key = " ".join(
            str(x)
            for x in [cert.get("key_algorithm"), cert.get("key_size"), cert.get("curve")]
            if x not in (None, "")
        ) or "classical"
        cert_sig = str(cert.get("signature_algorithm") or "classical")
        parts.append(
            '<div class="test-cert-note"><strong>Test harness certificate.</strong> '
            f'Ephemeral self-signed {esc(cert_key)} certificate ({esc(cert_sig)}). '
            'Expiry and hostname checks are expected in the harness and are not part of this verdict.</div>'
        )

    reproduce_command = (
        "uvx --with-requirements docs/requirements.txt python index/harness/runner.py \\\n"
        f"  --product {product['id']} \\\n"
        f"  --case-key {key} \\\n"
        "  --pq-doctor-bin dist/pq-doctor"
    )
    verify_command = (
        "curl -fsSL https://postquantumindex.org/data/signed/verify_index_snapshot.py -o verify_index_snapshot.py\n"
        "python3 verify_index_snapshot.py --url https://postquantumindex.org/data/ \\\n"
        f"  --result {receipt_slug}"
    )
    parts.append(
        '<details class="verify-receipt"><summary>Verify this result</summary>'
        '<p class="small muted">This result is signed with Ed25519 and ML-DSA-65 in '
        f'<a href="/data/signed/results/{esc(receipt_slug)}.json">its receipt</a> and covered by the '
        '<a href="/data/#signed">signed snapshot</a>. Run the published verifier:</p>'
        + code_block(verify_command, copy_id=f"verify-{receipt_slug}", language="bash")
        + "</details>"
        '<div class="reproduce-block"><h4>Reproduce this case</h4>'
        + code_block(reproduce_command, copy_id=f"repro-{key.replace('/', '-')}", language="bash")
        + "</div>"
    )

    fix = None if (cnsa_override or verdict == "ready") else ((finding or {}).get("fix") if isinstance((finding or {}).get("fix"), dict) else None)
    if fix:
        parts.append('<div class="fix-block"><h4>Fix plan from pq-doctor</h4>')
        if fix.get("summary"):
            parts.append(f'<p><strong>{esc(fix.get("summary"))}</strong></p>')
        for step in fix.get("steps") or []:
            if not isinstance(step, dict):
                continue
            if step.get("text"):
                parts.append(f'<p>{esc(step.get("text"))}</p>')
            if step.get("code"):
                parts.append(code_block(str(step["code"])))
        if fix.get("verify"):
            parts.append(f'<p class="small muted">Verify: <code>{esc(fix["verify"])}</code></p>')
        parts.append("</div>")

    raw_payload = finding if finding is not None else report
    if raw_url:
        parts.append(
            '<details class="raw-json"><summary>Raw pq-doctor report JSON</summary>'
            f'<div class="raw-json-body" data-raw-url="{esc(raw_url)}">'
            f'<p class="small muted">Loaded from <a href="{esc(raw_url)}" target="_blank" rel="noopener">the raw report</a> when opened.</p>'
            '</div></details>'
        )
    elif raw_payload is not None:
        parts.append(
            '<details class="raw-json"><summary>Raw pq-doctor finding JSON</summary>'
            + code_block(
                json.dumps(raw_payload, indent=2, sort_keys=False),
                copy_id=f"raw-{key.replace('/', '-')}",
                language="json",
            )
            + "</details>"
        )
    parts.append("</div>")
    parts.append("</details>")
    return "".join(parts)


GRID_STATE_META = {
    "ready": ("✓", "PQ ready by default", "grid-ready"),
    "config": ("◐", "PQ ready after configuration", "grid-config"),
    "not_ready": ("✕", "Not PQ ready", "grid-not-ready"),
    "unknown": ("?", "Unknown or untested", "grid-unknown"),
}
def grid_icon(state: str) -> str:
    common = 'class="grid-icon" viewBox="0 0 24 24" aria-hidden="true" focusable="false"'
    if state == "ready":
        return (
            f'<svg {common} fill="none" stroke="currentColor" stroke-width="2.6" '
            'stroke-linecap="round" stroke-linejoin="round"><path d="M5 12.5l4.2 4.2L19 7"/>'
            "</svg>"
        )
    if state == "config":
        return (
            f'<svg {common} fill="none" stroke="currentColor" stroke-width="2.2" '
            'stroke-linecap="round" stroke-linejoin="round">'
            '<circle cx="12" cy="12" r="7"/>'
            '<path d="M12 5a7 7 0 0 0 0 14z" fill="currentColor" stroke="none"/></svg>'
        )
    if state == "not_ready":
        return (
            f'<svg {common} fill="none" stroke="currentColor" stroke-width="2.6" '
            'stroke-linecap="round" stroke-linejoin="round">'
            '<path d="M6.5 6.5l11 11M17.5 6.5l-11 11"/></svg>'
        )
    return (
        f'<svg {common} fill="none" stroke="currentColor" stroke-width="2.2" '
        'stroke-linecap="round" stroke-linejoin="round">'
        '<circle cx="12" cy="12" r="8"/>'
        '<path d="M9.7 9.1a2.4 2.4 0 1 1 3.9 1.9c-.9.7-1.6 1.2-1.6 2.4"/>'
        '<circle cx="12" cy="16.6" r="1" fill="currentColor" stroke="none"/></svg>'
    )


SHORT_NOTES = [
    ("supported, policy off", "The TLS library supports ML-KEM, but the default system crypto policy does not offer it."),
    ("needs setting", "Default is not ready; a documented configuration enables ML-KEM."),
    ("image no longer rebuilt", "The pinned image still carries an older base/OpenSSL without ML-KEM."),
    ("no ML-KEM in this release", "This release does not offer an ML-KEM key exchange."),
    ("untested", "No measurement exists for this version and variant yet."),
]
STALE_IMAGE_NOTES = {("python", "3.8"), ("node", "23"), ("php", "8.0"), ("ruby", "3.1")}


def grid_note_info(product, version, state, result):
    if state == "config":
        return ("needs setting", "Default is not ready; a documented configuration enables ML-KEM.")
    if state == "unknown":
        return ("untested", "No measurement exists for this version and variant yet.")
    if state == "not_ready" and result:
        if (product["id"], str(version)) in STALE_IMAGE_NOTES:
            return ("image no longer rebuilt", "The pinned image still carries an older base/OpenSSL without ML-KEM.")
        detail = str(result.get("detail") or "").lower()
        if "crypto policy" in detail or ("policy" in detail and "group list" in detail):
            return ("supported, policy off", "The TLS library supports ML-KEM, but the default system crypto policy does not offer it.")
        tls = lib.tls_library_display(result) or str(product.get("tls_library") or "The measured TLS library")
        if "accepts" in detail and "chose" in detail:
            kex = result.get("key_exchange") or "a classical group"
            return (
                f"{product['name']} accepts ML-KEM but prefers {kex}",
                f"{tls} accepts a hybrid ML-KEM group but {product['name']} selects {kex} when both are offered.",
            )
        if result_library_lacks_mlkem(product, result):
            return (
                f"{tls} does not offer an ML-KEM group",
                f"{tls} in the measured artifact does not offer an X25519MLKEM768 group.",
            )
        kex = result.get("key_exchange") or "a classical group"
        return (
            f"{product['name']} selects {kex} by default",
            f"{tls} supports ML-KEM, but {product['name']} selects {kex} in its default configuration.",
        )
    return ("", "")


def grid_note(product, version, state, result):
    return grid_note_info(product, version, state, result)[0]


def glance_cell(product, version, variant, results):
    cases = [c for c in lib.cases_for_version(product, version) if lib.case_variant(c) == variant]
    if not cases:
        return {"state": "unknown", "key": None, "note": "untested", "note_detail": "No measurement exists for this version and variant yet."}
    known = [(c, results.get(lib.case_key(product, c))) for c in cases]
    known = [(c, r) for c, r in known if r is not None]
    if not known:
        return {"state": "unknown", "key": None, "note": "untested", "note_detail": "No measurement exists for this version and variant yet."}
    default = [(c, r) for c, r in known if c.get("config") == "default"]
    named = [(c, r) for c, r in known if c.get("config") != "default"]
    if default:
        if all(r.get("verdict") == "ready" for _, r in default):
            c, r = default[0]
            note, detail = grid_note_info(product, version, "ready", r)
            return {"state": "ready", "key": lib.case_key(product, c), "note": note, "note_detail": detail}
        named_ready = [(c, r) for c, r in named if r.get("verdict") == "ready"]
        if named_ready:
            c, r = named_ready[0]
            note, detail = grid_note_info(product, version, "config", r)
            return {"state": "config", "key": lib.case_key(product, c), "note": note, "note_detail": detail}
        if all(r.get("verdict") == "unknown" for _, r in default):
            return {"state": "unknown", "key": lib.case_key(product, default[0][0]), "note": "untested", "note_detail": "No measurement exists for this version and variant yet."}
        c, r = next(((c, r) for c, r in default if r.get("verdict") in ("not_ready", "partial")), default[0])
        state = "not_ready" if r.get("verdict") in ("not_ready", "partial") else "unknown"
        note, detail = grid_note_info(product, version, state, r)
        return {"state": state, "key": lib.case_key(product, c), "note": note, "note_detail": detail}
    named_ready = [(c, r) for c, r in named if r.get("verdict") == "ready"]
    if named_ready:
        c, r = named_ready[0]
        note, detail = grid_note_info(product, version, "config", r)
        return {"state": "config", "key": lib.case_key(product, c), "note": note, "note_detail": detail}
    if all(r.get("verdict") == "unknown" for _, r in named):
        return {"state": "unknown", "key": lib.case_key(product, named[0][0]), "note": "untested", "note_detail": "No measurement exists for this version and variant yet."}
    c, r = named[0]
    state = "not_ready" if r.get("verdict") == "not_ready" else "unknown"
    note, detail = grid_note_info(product, version, state, r)
    return {"state": state, "key": lib.case_key(product, c), "note": note, "note_detail": detail}


def render_glance_grid(product, version, results, product_page: bool = False, today: datetime | None = None):
    today = today or datetime.now(timezone.utc)
    versions = list(reversed(lib.product_versions(product)))
    variants = list(dict.fromkeys(lib.case_variant(c) for c in product.get("cases") or [])) or ["default"]
    used_notes: list[tuple[str, str]] = []
    rows = []
    for listed in versions:
        cells = []
        for variant in variants:
            cell = glance_cell(product, listed, variant, results)
            symbol, label, css = GRID_STATE_META[cell["state"]]
            note = cell.get("note") or ""
            note_detail = cell.get("note_detail") or note
            if note and not any(text == note for text, _ in used_notes):
                used_notes.append((note, note_detail))
            note_index = next((i + 1 for i, (text, _) in enumerate(used_notes) if text == note), 0) if note else 0
            sup = f'<sup class="grid-note-ref" title="{esc(note)}">{note_index}</sup>' if note_index else ""
            current = " is-current-grid" if (not product_page and listed == version) else ""
            icon = grid_icon(cell["state"])
            if cell.get("key"):
                href = (
                    f"{version_url(product, listed)}#evidence-case-{cell['key'].replace('/', '-')}"
                    if product_page
                    else f"#evidence-case-{cell['key'].replace('/', '-')}"
                )
                aria = label + ((": " + note) if note else "")
                content = (
                    f'<a href="{esc(href)}" class="glance-link" '
                    f'aria-label="{esc(aria)}" title="{esc(aria)}">'
                    f'<span class="glance-symbol" aria-hidden="true">{icon}</span>{sup}</a>'
                )
            else:
                content = f'<span class="glance-symbol" aria-hidden="true">{icon}</span>{sup}'
            cells.append(f'<td class="glance-cell {css}{current}" data-state="{esc(cell["state"])}">{content}</td>')
        version_label = esc(version_rolling_label(product, listed, results)) + lts_badge_for(product, listed, today) + eol_badge_for(product, listed, today)
        if product_page:
            version_cell = f'<th scope="row" class="glance-version"><a href="{esc(version_url(product, listed))}">{version_label}</a></th>'
        elif listed == version:
            version_cell = f'<th scope="row" class="glance-version is-current">{version_label}</th>'
        else:
            version_cell = f'<th scope="row" class="glance-version"><a href="{esc(version_url(product, listed))}">{version_label}</a></th>'
        rows.append(f"<tr>{version_cell}{''.join(cells)}</tr>")
    header = "".join(
        f"<th>{esc(variant_display_for_product(product, v, results))}</th>"
        for v in variants
    )
    legend = (
        '<div class="glance-legend" aria-label="Legend">'
        f'<span><span class="glance-dot grid-ready">{grid_icon("ready")}</span> Ready by default</span>'
        f'<span><span class="glance-dot grid-config">{grid_icon("config")}</span> After configuration</span>'
        f'<span><span class="glance-dot grid-not-ready">{grid_icon("not_ready")}</span> Not ready</span>'
        f'<span><span class="glance-dot grid-unknown">{grid_icon("unknown")}</span> Unknown / untested</span>'
        '</div>'
    )
    notes_html = ""
    if used_notes:
        items = [
            f'<li value="{idx}"><strong>{esc(note)}</strong>: {esc(detail)}</li>'
            for idx, (note, detail) in enumerate(used_notes, start=1)
        ]
        notes_html = '<ol class="glance-notes">' + "".join(items) + "</ol>"
    return (
        '<section class="glance-section" id="glance">'
        '<div class="glance-head"><h2>At a glance</h2>'
        '<span class="glance-hint">Click any cell for evidence</span></div>'
        + legend
        + '<div class="table-wrap"><table class="glance-grid"><thead><tr>'
        + f'<th>Version</th>{header}</tr></thead><tbody>' + "".join(rows) + '</tbody></table></div>'
        + notes_html + '</section>'
    )


def version_url(product: dict[str, Any], version: str) -> str:
    return f"/{product['id']}/{version}/"


def is_ssh_product(product: dict[str, Any], cases: list[dict[str, Any]] | None = None) -> bool:
    if str(product.get("category") or "") == "ssh":
        return True
    if str(product.get("tls_library") or "").lower() == "openssh":
        return True
    return any(c.get("harness") == "server-ssh" for c in (cases if cases is not None else product.get("cases") or []))


def version_evidence_configured(
    product: dict[str, Any], version: str, results: dict[str, dict[str, Any]]
) -> bool:
    levels = []
    for case in lib.cases_for_version(product, version):
        result = results.get(lib.case_key(product, case))
        if result and result.get("evidence_level"):
            levels.append(str(result["evidence_level"]))
    return bool(levels) and all(level == "configured" for level in levels)


def next_ready_version(
    product: dict[str, Any],
    version: str,
    results: dict[str, dict[str, Any]] | None,
) -> str:
    if results is None:
        return ""
    versions = lib.product_versions(product)
    current = str(version)
    if current not in versions:
        return ""
    for candidate in versions[versions.index(current) + 1:]:
        headline = lib.headline_for_version(product, candidate, results).get("headline")
        if headline in (lib.HEADLINE_READY_DEFAULT, lib.HEADLINE_READY_CONFIG):
            return candidate
    return ""


def result_library_lacks_mlkem(product: dict[str, Any], result: dict[str, Any]) -> bool:
    """Whether the measured TLS/SSH library itself lacks a hybrid ML-KEM group.

    Only return True when the artifact's own detail or recorded library version
    shows the capability is absent. A server that merely defaults to a classical
    group keeps the "None tested" label unless a named configuration was tried.
    """
    detail = str(result.get("detail") or "").lower()
    negative = (
        "doesn't support",
        "does not support",
        "doesn't offer",
        "does not offer",
        "no ml-kem",
        "lacks",
        "without ml-kem",
        "contains no supported",
        "no supported named groups",
    )
    if any(token in detail for token in negative):
        return True
    library = str(result.get("tls_library") or product.get("tls_library") or "").lower()
    version_text = str(result.get("tls_version") or "").lower()
    version = str(result.get("version") or product.get("id") or "")
    if "openssl" in library:
        match = re.search(r"(\d+)\.(\d+)", version_text)
        if match and (int(match.group(1)), int(match.group(2))) < (3, 5):
            return True
    if "go crypto" in library:
        match = re.search(r"go1\.(\d+)", version_text)
        if match and int(match.group(1)) < 24:
            return True
    if library == "sunjssse" or product.get("id") == "java":
        match = re.search(r'version "(\d+)', version_text)
        major = int(match.group(1)) if match else int(str(version).split(".")[0]) if str(version).split(".")[0].isdigit() else 0
        if major and major < 25:
            return True
        if major == 26:
            return True
    if product.get("id") == "kafka" and "25.0.4.1" in version_text:
        return True
    if product.get("id") == "gnutls":
        return True
    if product.get("id") == "rust" and str(version) == "0.22":
        return True
    if product.get("id") == "envoy" and str(version) == "1.39":
        return True
    if product.get("id") == "openssh" and lib.version_sort_key(str(version)) < lib.version_sort_key("9.0"):
        return True
    return False


def after_configuration_label(
    product: dict[str, Any],
    version: str,
    info: dict[str, Any],
    version_results: list[dict[str, Any]],
    results: dict[str, dict[str, Any]] | None = None,
) -> str:
    headline = info.get("headline")
    if headline == lib.HEADLINE_READY_DEFAULT:
        return "Not needed"
    if info.get("config_verdict"):
        return verdict_label(info.get("config_verdict"))
    if headline == lib.HEADLINE_READY_CONFIG:
        return "PQ ready after configuration"
    if headline == lib.HEADLINE_NOT_READY:
        if version_results and all(result_library_lacks_mlkem(product, r) for r in version_results):
            if product.get("id") == "dotnet" or str(product.get("tls_stack_kind") or "").lower().startswith("follows the base image"):
                return "No setting helps, use a base image with OpenSSL 3.5 or newer"
            upgrade = next_ready_version(product, version, results)
            return f"No setting helps, upgrade to {upgrade}" if upgrade else "No setting helps, upgrade to a newer release"
        return "None tested"
    if headline == lib.HEADLINE_UNKNOWN:
        return "Could not test"
    return "Untested"


def reports_for_product(product_id: str) -> list[dict[str, Any]]:
    return [r for r in load_reports() if product_id in r.get("products", [])]


def tls_stack_callout(product: dict[str, Any]) -> str:
    kind = str(product.get("tls_stack_kind") or "").strip()
    if not kind:
        return ""
    return f'<div class="callout"><strong>TLS stack kind:</strong> {esc(kind)}.</div>'


def version_rolling_label(product: dict[str, Any], version: str, results: dict[str, dict[str, Any]]) -> str:
    if str(version) != "rolling":
        return str(version)
    info = lib.headline_for_version(product, version, results)
    tested = info.get("last_tested")
    if tested:
        return f"{version} (snapshot {tested.strftime('%Y-%m-%d')})"
    return str(version)


VARIANT_VERDICT_PHRASES = {
    "ready": "ready",
    "not_ready": "not ready",
    "partial": "partly ready",
    "unknown": "could not test",
    "interop_gap": "fails with some servers",
}
SIGNATURE_VERDICT_PHRASES = {
    "ready": "ready",
    "partial": "partly ready",
    "not_ready": "not ready",
    "interop_gap": "fails with some servers",
    "unknown": "could not test",
    "not_measured": "not measured",
}
VERDICT_ORDER = {
    "ready": 0,
    "partial": 1,
    "not_ready": 2,
    "interop_gap": 3,
    "unknown": 4,
    "not_measured": 5,
}


def human_variant_name(result: dict[str, Any], fallback: str) -> str:
    return lib.human_base_os_name(
        result.get("base_os"),
        variant=fallback or result.get("variant") or "",
        platform=result.get("platform"),
    )


def variant_display_with_tls(result: dict[str, Any], fallback: str) -> str:
    return lib.variant_display_from_result(result, fallback)


def variant_display_for_product(
    product: dict[str, Any],
    variant: str,
    results: dict[str, dict[str, Any]],
) -> str:
    cases = [c for c in product.get("cases") or [] if lib.case_variant(c) == variant]
    cases.sort(key=lambda c: lib.version_sort_key(str(c.get("version"))), reverse=True)
    for case in cases:
        result = results.get(lib.case_key(product, case))
        if result:
            return variant_display_with_tls(result, variant)
    return variant


def ordered_variant_status_parts(
    rows: list[tuple[str, dict[str, Any]]],
    phrases: dict[str, str],
    *,
    verdict_field: str,
) -> list[str]:
    indexed = list(enumerate(rows))
    indexed.sort(
        key=lambda item: (
            VERDICT_ORDER.get(str(item[1][1].get(verdict_field) or "unknown"), 99),
            item[0],
        )
    )
    parts: list[str] = []
    for index, (_, (variant, result)) in enumerate(indexed):
        verdict = str(result.get(verdict_field) or "unknown")
        phrase = phrases.get(verdict, verdict.replace("_", " "))
        if index == 0:
            phrase = phrase[:1].upper() + phrase[1:]
        parts.append(f"{phrase} on {variant_display_with_tls(result, variant)}")
    return parts


def mixed_default_variant_headline(
    product: dict[str, Any],
    version: str,
    results: dict[str, dict[str, Any]],
) -> str | None:
    rows = lib.default_variant_results(product, version, results)
    verdicts = {str(result.get("verdict") or "unknown") for _, result in rows}
    if len(rows) < 2 or len(verdicts) < 2:
        return None
    parts = ordered_variant_status_parts(rows, VARIANT_VERDICT_PHRASES, verdict_field="verdict")
    cause = (
        "depends on the base image"
        if lib.mixed_variant_cause_is_tls(product, version, results)
        else "differs between images"
    )
    return (
        f"{product['name']} {version} post-quantum key exchange {cause}. "
        f"{', '.join(parts)}."
    )


def mixed_variant_short_headline(
    product: dict[str, Any],
    version: str,
    results: dict[str, dict[str, Any]],
) -> str | None:
    if not lib.default_variants_disagree(product, version, results):
        return None
    cause = (
        "depends on the base image"
        if lib.mixed_variant_cause_is_tls(product, version, results)
        else "differs between images"
    )
    return f"{product['name']} {version}: post-quantum key exchange {cause}"


def mixed_make_ready_text(
    product: dict[str, Any],
    version: str,
    results: dict[str, dict[str, Any]],
    eol_status: dict[str, Any],
) -> str:
    rows = lib.default_variant_results(product, version, results)
    ready_displays = [
        variant_display_with_tls(result, variant)
        for variant, result in rows
        if str(result.get("verdict") or "") == "ready"
    ]
    later_version = None
    current_key = lib.version_sort_key(version)
    for candidate in sorted(lib.product_versions(product), key=lib.version_sort_key):
        if lib.version_sort_key(candidate) <= current_key:
            continue
        candidate_rows = lib.default_variant_results(product, candidate, results)
        if (
            candidate_rows
            and all(str(result.get("verdict") or "") == "ready" for _, result in candidate_rows)
            and not lib.version_confounded_with_base(product, candidate, results)
        ):
            later_version = candidate
            break
    pieces: list[str] = []
    if ready_displays:
        pieces.append(f"Use {' or '.join(ready_displays)}")
    if later_version:
        if ready_displays:
            pieces.append(f"or move to {product['name']} {later_version}+")
        else:
            pieces.append(f"Move to {product['name']} {later_version}+")
    if not pieces:
        pieces.append("No measured base image is ready yet")
    text = ", ".join(pieces) + "."
    if eol_status.get("eol"):
        date = str(eol_status.get("date") or "").strip()
        text += f" This version is end of life{f' ({date})' if date else ''}."
    return text


def version_signature_summary_text(
    product: dict[str, Any],
    version: str,
    results: dict[str, dict[str, Any]],
) -> str:
    rows = lib.default_variant_results(product, version, results)
    verdicts = {str(result.get("signature_verdict") or "not_measured") for _, result in rows}
    if len(rows) > 1 and len(verdicts) > 1:
        parts = ordered_variant_status_parts(rows, SIGNATURE_VERDICT_PHRASES, verdict_field="signature_verdict")
        return ", ".join(parts)
    return verdict_label(lib.signature_state_for_version(product, version, results))


def version_headline_pill(
    product: dict[str, Any],
    version: str,
    info: dict[str, Any],
    results: dict[str, dict[str, Any]],
) -> str:
    if lib.default_variants_disagree(product, version, results):
        message = lib.mixed_variant_rollup_message(product, version, results)
        return f'<span class="status status-unknown">{esc(message)}</span>'
    return headline_pill(info["headline"])


def version_sentence(product: dict[str, Any], version: str, results: dict[str, dict[str, Any]]) -> str:
    mixed = mixed_default_variant_headline(product, version, results)
    if mixed:
        return mixed
    info = lib.headline_for_version(product, version, results)
    exact = version_exact_labels(product, version, results)
    label = lib.artifact_label(product, version, exact)
    headline = info["headline"]
    if lib.measurement_kind(product) == "transaction-signatures":
        scheme = str(info.get("signature") or "").strip()
        if headline == lib.HEADLINE_READY_DEFAULT:
            return f"{label} signs test messages with a post-quantum signature scheme ({scheme or 'PQ signature'})."
        if headline == lib.HEADLINE_NOT_READY:
            return f"{label} signs test messages with {scheme or 'a classical signature scheme'}; not PQ ready."
        if headline == lib.HEADLINE_UNKNOWN:
            return f"{label} could not be tested; the harness did not produce a verdict."
        return f"{label} has not been measured yet."
    configured = any(
        str((results.get(lib.case_key(product, c)) or {}).get("evidence_level") or "") == "configured"
        for c in lib.cases_for_version(product, version)
    )
    if headline == lib.HEADLINE_READY_DEFAULT:
        if is_ssh_product(product) and "sntrup" in str(info.get("key_exchange") or "").lower():
            offered_mlkem = ""
            for case in lib.cases_for_version(product, version):
                result = results.get(lib.case_key(product, case)) or {}
                candidate = str(result.get("fips_key_exchange") or "")
                if candidate.lower().startswith("mlkem"):
                    offered_mlkem = candidate
                    break
            if offered_mlkem:
                return f"{label} negotiates post-quantum SSH key exchange by default using sntrup761 first, not ML-KEM; it also offers {offered_mlkem}."
            return f"{label} negotiates post-quantum SSH key exchange by default using sntrup761, not ML-KEM."
        return f"{label} negotiates post-quantum key exchange by default."
    if headline == lib.HEADLINE_READY_CONFIG:
        verb = "does not offer" if configured else "does not negotiate"
        return f"{label} {verb} post-quantum key exchange by default, but does after documented configuration."
    if headline == lib.HEADLINE_NOT_READY:
        verb = "does not offer" if configured else "does not negotiate"
        return f"{label} {verb} post-quantum key exchange in its default configuration."
    if headline == lib.HEADLINE_UNKNOWN:
        return f"{label} could not be tested; the harness did not produce a verdict."
    return f"{label} has not been measured yet."


def version_exact_labels(product: dict[str, Any], version: str, results: dict[str, dict[str, Any]]) -> str:
    exact: list[str] = []
    for case in lib.cases_for_version(product, version):
        result = results.get(lib.case_key(product, case))
        if result and result.get("version_exact") and str(result["version_exact"]) not in exact:
            exact.append(str(result["version_exact"]))
    return ", ".join(exact)


def render_make_ready(
    product: dict[str, Any],
    version: str,
    results: dict[str, dict[str, Any]],
) -> str:
    cases = lib.cases_for_version(product, version)
    named_cases = [c for c in cases if c.get("config") != "default"]
    default_ready = any(
        (results.get(lib.case_key(product, c)) or {}).get("verdict") == "ready"
        for c in cases
        if c.get("config") == "default"
    )
    parts: list[str] = []
    if not named_cases:
        if default_ready:
            parts.append('<div class="callout"><strong>PQ ready by default.</strong> No configuration change is needed.</div>')
        elif any(lib.case_key(product, c) in results for c in cases):
            parts.append('<div class="callout">No tested configuration makes this version ready yet.</div>')
        else:
            parts.append('<div class="callout">This version has not been tested yet. The method and raw evidence will appear here after the first run.</div>')
        return "".join(parts)
    ready_named = [
        c for c in named_cases
        if (results.get(lib.case_key(product, c)) or {}).get("verdict") == "ready"
    ]
    seen_configs: set[tuple[str, str]] = set()
    for case in (ready_named or named_cases):
        label = case.get("config_label") or case.get("config")
        config_key = (str(label), str(case.get("config_file", "")))
        if config_key in seen_configs:
            continue
        seen_configs.add(config_key)
        parts.append(f'<div class="card"><strong>{esc(label)}</strong>')
        try:
            cfg_path = lib.find_config_file(str(case.get("config_file", "")))
            cfg_text = cfg_path.read_text(encoding="utf-8")
            cfg_text = cfg_text.replace("/harness/tls/tls.crt", "/path/to/tls.crt")
            cfg_text = cfg_text.replace("/harness/tls/tls.key", "/path/to/tls.key")
            parts.append(code_block(cfg_text, copy_id=f"cfg-{product['id']}-{case['version']}-{case['config']}", language="nginx" if product["id"] == "apache-httpd" else None))
        except FileNotFoundError:
            parts.append(f'<p class="muted small">Configuration file <code>{esc(case.get("config_file"))}</code> is not in the repository yet.</p>')
        if case.get("config_doc"):
            parts.append(f'<a class="button secondary" href="{esc(case["config_doc"])}" target="_blank" rel="noopener">Upstream documentation</a>')
        parts.append("</div>")
    if not ready_named:
        parts.append('<div class="callout">The named configuration is recorded, but no tested configuration makes this version ready yet.</div>')
    return "".join(parts)


def next_ready_version(
    product: dict[str, Any],
    version: str,
    results: dict[str, dict[str, Any]],
) -> str | None:
    current = lib.version_sort_key(version)
    for candidate in lib.product_versions(product):
        if lib.version_sort_key(candidate) <= current:
            continue
        headline = lib.headline_for_version(product, candidate, results)["headline"]
        if headline in (lib.HEADLINE_READY_DEFAULT, lib.HEADLINE_READY_CONFIG):
            return candidate
    return None


def remediation_info(
    product: dict[str, Any],
    version: str,
    results: dict[str, dict[str, Any]],
) -> dict[str, Any] | None:
    info = lib.headline_for_version(product, version, results)
    if info["headline"] != lib.HEADLINE_NOT_READY:
        return None
    cases = lib.cases_for_version(product, version)
    not_ready_result = None
    finding = None
    for case in cases:
        result = results.get(lib.case_key(product, case))
        if result and result.get("verdict") == "not_ready":
            not_ready_result = result
            finding, _ = raw_finding_for(result, case)
            break
    if not_ready_result is None:
        return None
    fix = (finding or {}).get("fix") if isinstance((finding or {}).get("fix"), dict) else {}
    steps = [s for s in (fix.get("steps") or []) if isinstance(s, dict)]
    text = " ".join(
        [str(fix.get("summary") or "")]
        + [str(s.get("text") or "") + " " + str(s.get("code") or "") for s in steps]
    ).lower()
    newer = next_ready_version(product, version, results)
    if newer:
        kind = "Version upgrade"
        newer_cases = lib.cases_for_version(product, newer)
        newer_platform = str(newer_cases[0].get("platform")) if newer_cases else ""
        action = (
            f"Upgrade from {product['name']} {version} to {newer} or newer."
            + (f" Tested artifact: `{newer_platform}`" if newer_platform else "")
        )
        command = str(product.get("check_command") or "pq-doctor probe https://your-server:443")
        harness = str(cases[0].get("harness") or "") if cases else ""
        expected = "trace line kex=X25519MLKEM768" if harness == "client-tls" else "key_exchange=X25519MLKEM768"
    elif any(token in text for token in ("update-crypto-policies", "crypto policy", "sslopenopensslconfcmd", "ssl_ecdh_curve", "jdk.tls.namedgroups")):
        kind = "Configuration change"
        action_step = next((s for s in steps if "update-crypto-policies --set" in str(s.get("code") or "") or "crypto policy" in str(s.get("text") or "").lower()), steps[0] if steps else {})
        action = str(action_step.get("text") or fix.get("summary") or "Change the TLS group configuration.")
        command = str(action_step.get("code") or fix.get("verify") or product.get("check_command") or "pq-doctor scan")
        expected = "update-crypto-policies --show → DEFAULT:PQ; key_exchange=X25519MLKEM768"
    elif any(token in text for token in ("newer base", "upgrade", "rebuild", "openssl 3.5", "1.24+", "jdk 27+")):
        kind = "Version upgrade"
        action_step = next((s for s in steps if any(t in str(s.get("text") or "").lower() for t in ("newer base", "upgrade", "rebuild", "openssl 3.5"))), steps[0] if steps else {})
        action = str(action_step.get("text") or fix.get("summary") or f"Upgrade to a build with a post-quantum TLS stack.")
        command = str(action_step.get("code") or fix.get("verify") or product.get("check_command") or "pq-doctor scan")
        expected = "openssl version → 3.5+; key_exchange=X25519MLKEM768"
    else:
        kind = "Wait for upstream"
        action = str(fix.get("summary") or "Wait for the upstream maintainer to enable ML-KEM.")
        command = str(fix.get("verify") or product.get("check_command") or "pq-doctor probe https://your-server:443")
        expected = "key_exchange=X25519MLKEM768"
    verify = str(fix.get("verify") or "").strip()
    after_kex = "X25519MLKEM768"
    if newer:
        newer_info = lib.headline_for_version(product, newer, results)
        after_kex = str(newer_info.get("key_exchange") or after_kex)
    return {
        "kind": kind,
        "action": action,
        "command": command,
        "verify": verify,
        "expected": expected,
        "before": lib.clean_finding_detail(str(not_ready_result.get("detail") or "")) or str(not_ready_result.get("key_exchange") or "classical only"),
        "after_kex": after_kex,
        "newer": newer,
    }


def render_remediation_card(product: dict[str, Any], version: str, results: dict[str, dict[str, Any]]) -> str:
    remediation = remediation_info(product, version, results)
    if not remediation:
        return ""
    command = str(remediation["command"]).rstrip()
    verify = str(remediation.get("verify") or "").rstrip()
    if verify and verify != command:
        command_text = command + "\n\n# verify\n" + verify
    else:
        command_text = command
    return (
        '<div class="remediation-card">'
        '<div class="remediation-head"><span class="effort-pill">'
        f'{esc(remediation["kind"])}</span><strong>Smallest change to get ready</strong></div>'
        '<div class="before-after">'
        '<div class="ba-box"><span class="ba-label">Before</span>'
        f'{status_pill("not_ready")}<span class="ba-detail">{esc(remediation["before"])}</span></div>'
        '<span class="ba-arrow" aria-hidden="true">→</span>'
        '<div class="ba-box"><span class="ba-label">After</span>'
        f'{status_pill("ready")}<span class="ba-detail">Key exchange: {esc(remediation["after_kex"])}</span></div>'
        "</div>"
        f'<p class="remediation-action">{inline_md(remediation["action"])}</p>'
        '<div class="remediation-command"><span class="small muted">Apply / verify</span>'
        + code_block(command_text, copy_id=f"fix-{product['id']}-{version}", language="bash")
        + f'<p class="small expected-output">Expected: <code>{esc(remediation["expected"])}</code></p></div>'
        "</div>"
    )


def render_distro_packaging_table(
    product: dict[str, Any],
    products: list[dict[str, Any]],
    results: dict[str, dict[str, Any]],
) -> str:
    if product.get("category") == "linux":
        return ""
    if "openssl" not in str(product.get("tls_library") or "").lower():
        return ""
    linux_products = [p for p in products if p.get("category") == "linux"]
    rows: list[str] = []
    for distro in sorted(linux_products, key=lambda p: (int(p.get("usage_rank", 9999)), str(p.get("name", "")))):
        version = lib.latest_version(distro)
        if not version:
            continue
        result = None
        for case in lib.cases_for_version(distro, version):
            result = results.get(lib.case_key(distro, case))
            if result:
                break
        if not result or result.get("verdict") in (None, "unknown"):
            continue
        kex = str(result.get("key_exchange") or "")
        kex_markup = f'<code class="kex-value">{esc(kex)}</code>' if kex else '<span class="muted">n/a</span>'
        rows.append(
            f'<tr><td><a class="table-action" href="{esc(version_url(distro, version))}">'
            f'{esc(distro["name"])} {esc(version)}'
            + (f' {lts_badge()}' if lib.is_lts(distro, version) else "")
            + '</a><br><span class="row-evidence">inferred from the distribution\'s TLS library</span></td>'
            f'<td>{esc(lib.tls_library_display(result))}</td><td>{kex_markup}</td>'
            f'<td>{headline_pill(lib.headline_for_version(distro, version, results)["headline"])}</td></tr>'
        )
    if not rows:
        return ""
    return (
        '<h2 id="packaged">As packaged on Linux distributions</h2>'
        f'<p class="section-lead">If you install {esc(product["name"])} from a Linux distribution, '
        "it links that distribution&rsquo;s OpenSSL build instead of the official image above. "
        "These are our measured distribution TLS libraries, not separate rebuilds of the package.</p>"
        '<div class="table-wrap"><table><thead><tr>'
        "<th>Distribution</th><th>Distribution TLS library</th><th>Key exchange</th><th>Result</th>"
        "</tr></thead><tbody>" + "".join(rows) + "</tbody></table></div>"
    )


MOBILE_LIMITS_TEXT = (
    "Results come from emulator or simulator images unless marked device. "
    "Android devices receive Conscrypt updates through Google Play system updates; a real device on the same API level can run a newer module than the image measured, and the measured module version is shown. "
    "Manufacturer builds (Samsung, Xiaomi and others) are not measured. "
    "The iOS Simulator runs on macOS; rows are confirmed against one physical device per major version where a device row exists, and are unconfirmed otherwise. "
    "App level settings (pinned configurations, custom socket factories, minimum TLS versions) can change the result; defaults only. "
    "Certificates on the public web are classical; signature rows describe client capability against a test certificate."
)


def mobile_limits_html() -> str:
    return (
        '<section class="callout mobile-limits" id="limits"><strong>Limits</strong><ul>'
        "<li>Results come from emulator or simulator images unless marked <code>device</code>.</li>"
        "<li>Android devices receive Conscrypt updates through Google Play system updates. A real device on the same API level can run a newer module than the image measured. The module version measured is shown.</li>"
        "<li>Manufacturer builds (Samsung, Xiaomi and others) are not measured.</li>"
        "<li>The iOS Simulator runs on macOS. Rows are confirmed against one physical device per major version where a <code>device</code> row exists, and are unconfirmed otherwise.</li>"
        "<li>App level settings (pinned configurations, custom socket factories, minimum TLS versions) can change the result. Defaults only.</li>"
        "<li>Certificates on the public web are classical. Signature rows describe client capability against a test certificate.</li>"
        "</ul></section>"
    )


def mobile_decides_html(product: dict[str, Any], results: dict[str, dict[str, Any]]) -> str:
    kinds: list[str] = []
    captures = 0
    for case in product.get("cases") or []:
        result = results.get(lib.case_key(product, case))
        if not result:
            continue
        kind = str(result.get("tls_stack_kind") or "")
        if kind and kind not in kinds:
            kinds.append(kind)
        if isinstance(result.get("tls_stack_evidence"), dict) and result["tls_stack_evidence"].get("oldest") and result["tls_stack_evidence"].get("newest"):
            captures += 1
    if kinds:
        evidence = f" Decided from {captures} paired ClientHello capture(s)." if captures else ""
        text = f"<strong>What decides this:</strong> measured stack kind: {', '.join(kinds)}.{evidence} {esc(product.get('cause') or '')}"
    else:
        text = (
            "<strong>What decides this:</strong> platform stack or bundled stack. "
            "No mobile verdict has been published yet; the label will be decided from two captured ClientHellos "
            "(oldest and newest OS version for the same library). "
            + esc(product.get("cause") or "")
        )
    return f'<div class="callout mobile-decides"><p>{text}</p></div>'


def mobile_family(product: dict[str, Any]) -> str:
    return "android" if any(c.get("api_level") for c in (product.get("cases") or [])) else "ios"


def render_mobile_matrix(
    product: dict[str, Any],
    products: list[dict[str, Any]],
    results: dict[str, dict[str, Any]],
    site_base: str,
) -> str:
    family = mobile_family(product)
    clients = [p for p in products if lib.is_mobile_product(p) and mobile_family(p) == family]
    versions = lib.product_versions(product)
    if not clients or not versions:
        return ""
    parts = [
        '<h2 id="mobile-matrix">At a glance: OS version and client</h2>',
        '<p class="small muted">Rows are OS versions and columns are clients in this family. A cell is the measured '
        'default result, or Untested when the weekly mobile run has not measured it yet.</p>',
        '<div class="table-wrap"><table class="mobile-matrix"><thead><tr><th>OS version</th>',
    ]
    for client in clients:
        parts.append(f'<th><a href="/{esc(client["id"])}/">{esc(client["name"])}</a></th>')
    parts.append("</tr></thead><tbody>")
    for version in reversed(versions):
        parts.append(f"<tr><th>{esc(version)}</th>")
        for client in clients:
            match = None
            for case in client.get("cases") or []:
                if family == "android":
                    if str(case.get("api_level") or case.get("version")) == str(version):
                        match = case
                        break
                elif str(case.get("ios_version") or case.get("version")) == str(version):
                    match = case
                    break
            cell = '<span class="status status-untested">Untested</span>'
            if match:
                result = results.get(lib.case_key(client, match))
                link_version = str(match.get("version") or version)
                if result:
                    cell = status_pill(result.get("verdict"), verdict_label(result.get("verdict")))
                    cell += f' <span class="row-evidence">evidence: {esc(result.get("evidence_level") or "n/a")}</span>'
                cell = f'<a href="/{esc(client["id"])}/{esc(link_version)}/">{cell}</a>'
            parts.append(f"<td>{cell}</td>")
        parts.append("</tr>")
    parts.append("</tbody></table></div>")
    return "".join(parts)


def render_mobile_guide(products: list[dict[str, Any]], results: dict[str, dict[str, Any]], site_base: str) -> str:
    mobile = [p for p in products if lib.is_mobile_product(p)]
    rows = []
    for product in mobile:
        info = lib.product_status_summary(product, results)
        rows.append(
            f'<tr><td><a href="/{esc(product["id"])}/">{esc(product["name"])}</a></td>'
            f'<td>{esc(lib.category_label(product["category"]))}</td>'
            f'<td>{headline_pill(info.get("headline") or lib.HEADLINE_UNTESTED)}</td>'
            f'<td>{esc(product.get("tls_stack_kind") or "")}</td></tr>'
        )
    body = (
        '<div class="eyebrow">Guide</div><h1>Which of my users negotiate post-quantum?</h1>'
        '<p class="lede">Two users on the same app can get different key exchange: the minimum OS version decides the '
        'platform TLS stack, and a networking library can replace it with its own bundled stack. Read the measured '
        'rows for both before estimating coverage.</p>'
        '<h2>1. Start with the OS version</h2><p>For an app that uses the platform default (HttpsURLConnection on Android, '
        'URLSession or Network.framework on iOS), the OS version determines the offered groups. Find the lowest OS version '
        'your users run and check whether its measured row negotiated hybrid ML-KEM.</p>'
        '<h2>2. Then check the networking library</h2><p>OkHttp, Cronet and Flutter do not automatically follow the same '
        'path as the platform default. Compare the oldest and newest OS versions for the same library: if the offered '
        'groups change with the OS the row is labelled <code>platform</code>; if they stay identical across OS versions '
        'the library carries its own <code>bundled</code> stack. Both ClientHellos are linked as evidence.</p>'
        '<h2>3. Read the evidence level</h2><p><code>emulator</code> is Android Emulator, <code>simulator</code> is the iOS '
        'Simulator and <code>device</code> is a physical device. Emulator and simulator rows are not device results. '
        'Mobile verdicts are only published after the physical-device check for that major version.</p>'
        '<h2>4. Apply the limits</h2>' + mobile_limits_html() +
        '<h2>Measured mobile products</h2><div class="table-wrap"><table><thead><tr><th>Product</th><th>Category</th>'
        '<th>Headline</th><th>Stack</th></tr></thead><tbody>' + "".join(rows) + "</tbody></table></div>"
        '<p><a href="/requests/">Request another mobile library</a> · <a href="/methodology/">Methodology</a></p>'
    )
    return shell(
        title="Which of my users negotiate post-quantum?",
        description="How minimum OS version and networking library combine for mobile post-quantum key exchange.",
        products=products,
        active="mobile-guide",
        breadcrumbs=[("Overview", "/"), ("Which users negotiate PQ", None)],
        body=body,
        canonical=f"{site_base}guides/which-users-negotiate-pq/",
        site_base=site_base,
    )


def render_product_feed(
    product: dict[str, Any],
    results: dict[str, dict[str, Any]],
    changelog: list[dict[str, Any]],
    site_base: str,
) -> str:
    now = datetime.now(timezone.utc)
    name = product["name"]
    entries: list[tuple[datetime, str]] = []
    for version in lib.product_versions(product):
        cases = lib.cases_for_version(product, version)
        version_results = [results.get(lib.case_key(product, c)) for c in cases]
        version_results = [r for r in version_results if r]
        if not version_results:
            continue
        info = lib.headline_for_version(product, version, results)
        dates = [lib.parse_datetime(r.get("tested_at")) for r in version_results]
        dates = [d for d in dates if d]
        dt = max(dates) if dates else now
        exact = version_exact_labels(product, version, results)
        description = version_sentence(product, version, results)
        first = version_results[0]
        contributions = [
            f"Base OS: {first.get('base_os') or 'n/a'}",
            f"{'SSH implementation' if is_ssh_product(product, cases) else ('VPN implementation' if str(product.get('category') or '') == 'vpn' else 'TLS library')}: {lib.tls_library_display(first)}",
            f"Key exchange: {info.get('key_exchange') or 'n/a'}",
            f"Evidence: {first.get('evidence_level') or 'n/a'}",
            f"Tested as: {exact or version}",
        ]
        link = f"{site_base}{product['id']}/{version}/"
        item = (
            "    <item>\n"
            f"      <title>{esc(name)} {esc(version)}: {esc(info['headline'])}</title>\n"
            f"      <link>{esc(link)}</link>\n"
            f'      <guid isPermaLink="true">{esc(link)}</guid>\n'
            f"      <pubDate>{format_datetime(dt)}</pubDate>\n"
            f"      <description>{esc(description + ' ' + '; '.join(contributions))}</description>\n"
            "    </item>"
        )
        entries.append((dt, item))
    prefix = product["id"] + "/"
    for entry in changelog:
        if not str(entry.get("key", "")).startswith(prefix):
            continue
        date = str(entry.get("date", ""))
        try:
            dt = lib.parse_datetime(date + "T00:00:00Z" if len(date) == 10 else date) or now
        except ValueError:
            dt = now
        title = f"{name}: {entry.get('from', '')} → {entry.get('to', '')} ({entry.get('key', '')})"
        desc = " ".join(
            part for part in [
                f"Cause: {entry.get('cause') or 'pending'}.",
                str(entry.get("note") or ""),
                str(entry.get("run_url") or ""),
            ] if part
        )
        link = str(entry.get("run_url") or f"{site_base}{product['id']}/")
        item = (
            "    <item>\n"
            f"      <title>{esc(title)}</title>\n"
            f"      <link>{esc(link)}</link>\n"
            f'      <guid isPermaLink="false">{esc(str(entry.get("key", "")) + ":" + date)}</guid>\n'
            f"      <pubDate>{format_datetime(dt)}</pubDate>\n"
            f"      <description>{esc(desc)}</description>\n"
            "    </item>"
        )
        entries.append((dt, item))
    entries.sort(key=lambda pair: pair[0], reverse=True)
    latest = lib.latest_version(product)
    feed_link = f"{site_base}{product['id']}/{latest}/" if latest else f"{site_base}{product['id']}/"
    return (
        '<?xml version="1.0" encoding="UTF-8"?>\n<rss version="2.0">\n  <channel>\n'
        f"    <title>Post-Quantum Index: {esc(name)}</title>\n"
        f"    <link>{esc(feed_link)}</link>\n"
        f"    <description>Verdict changes and tested versions for {esc(name)}</description>\n"
        f"    <lastBuildDate>{format_datetime(now)}</lastBuildDate>\n"
        + ("\n".join(item for _, item in entries) + "\n" if entries else "")
        + "  </channel>\n</rss>\n"
    )


CNSA2_LABELS = {
    "ready": "CNSA 2.0: Yes",
    "not_ready": "CNSA 2.0: No",
    "unknown": "CNSA 2.0: Not measured",
    "not_measured": "CNSA 2.0: Not measured",
}


def cnsa2_result_summary(result: dict[str, Any] | None) -> dict[str, str]:
    verdict = str((result or {}).get("cnsa2_verdict") or "not_measured")
    if verdict not in CNSA2_LABELS:
        verdict = "unknown"
    key_exchange = str((result or {}).get("cnsa2_key_exchange") or "")
    detail = str((result or {}).get("cnsa2_detail") or "")
    if verdict == "ready":
        reason = "pure ML-KEM-1024 negotiated"
    elif verdict == "not_ready":
        reason = "requires pure ML-KEM-1024"
        if key_exchange:
            reason += f"; negotiates {key_exchange}"
    elif verdict == "unknown":
        clean = lib.clean_finding_detail(detail)[:160]
        reason = f"CNSA 2.0 probe did not complete: {clean}" if clean else "CNSA 2.0 probe did not complete"
    else:
        reason = detail or "not measured by this client harness"
    css = {
        "ready": "cnsa-yes",
        "not_ready": "cnsa-no",
        "unknown": "cnsa-unknown",
        "not_measured": "cnsa-unmeasured",
    }[verdict]
    return {
        "verdict": verdict,
        "label": CNSA2_LABELS[verdict],
        "class": css,
        "reason": reason,
    }


def cnsa2_version_summary(
    product: dict[str, Any],
    version: str,
    results: dict[str, dict[str, Any]],
) -> dict[str, str]:
    summaries = [
        cnsa2_result_summary(results.get(lib.case_key(product, case)))
        for case in lib.cases_for_version(product, version)
    ]
    if not summaries:
        return cnsa2_result_summary(None)
    ready = [item for item in summaries if item["verdict"] == "ready"]
    not_ready = [item for item in summaries if item["verdict"] == "not_ready"]
    unknown = [item for item in summaries if item["verdict"] == "unknown"]
    if ready and len(ready) == len(summaries):
        return ready[0]
    if ready:
        return {
            "verdict": "config_ready",
            "label": "CNSA 2.0: After configuration",
            "class": "cnsa-config",
            "reason": "a tested configuration negotiates pure ML-KEM-1024",
        }
    if not_ready:
        return not_ready[0]
    if unknown:
        return unknown[0]
    return summaries[0]


def fips_version_summary(version_results: list[dict[str, Any]]) -> dict[str, str] | None:
    measured = [r for r in version_results if r.get("fips_verdict") not in (None, "not_measured")]
    if not measured:
        return None
    labels = {"ready": "FIPS 203 ML-KEM", "not_ready": "Not FIPS 203 ML-KEM", "unknown": "FIPS 203: Not measured", "partial": "FIPS 203 partial"}
    states = [str(r.get("fips_verdict")) for r in measured]
    if all(s == "ready" for s in states):
        verdict = "ready"
    elif any(s == "ready" for s in states):
        verdict = "config_ready"
    elif any(s == "unknown" for s in states):
        verdict = "unknown"
    else:
        verdict = "not_ready"
    first = measured[0]
    kex = str(first.get("fips_key_exchange") or first.get("key_exchange") or "")
    reason = "final ML-KEM evidenced by handshake or configuration" if verdict in ("ready", "config_ready") else (lib.clean_finding_detail(str(first.get("fips_detail") or ""))[:180] or "no final FIPS 203 ML-KEM shown")
    css = {"ready": "cnsa-yes", "config_ready": "cnsa-config", "not_ready": "cnsa-no", "unknown": "cnsa-unknown"}[verdict]
    label = labels.get(verdict, "FIPS 203 ML-KEM") if verdict != "config_ready" else "FIPS 203: After configuration"
    return {"verdict": verdict, "label": label, "class": css, "reason": reason + (f" ({kex})" if kex else "")}


def evidence_levels_for(
    product: dict[str, Any],
    version: str,
    results: dict[str, dict[str, Any]],
) -> str:
    levels: list[str] = []
    for case in lib.cases_for_version(product, version):
        result = results.get(lib.case_key(product, case))
        if result and result.get("evidence_level"):
            level = str(result["evidence_level"])
            if level not in levels:
                levels.append(level)
    return ", ".join(levels) or "n/a"


def unique_result_values(version_results: list[dict[str, Any]], getter) -> str:
    values: list[str] = []
    for result in version_results:
        value = str(getter(result) or "").strip()
        if value and value not in values:
            values.append(value)
    return " / ".join(values) or "n/a"


def protocol_fact_markup(product: dict[str, Any]) -> str:
    protocol = product.get("protocol") or {}
    scheme = str(protocol.get("scheme") or "n/a")
    parts = [f'<div class="fact"><dt>Scheme</dt><dd>{esc(scheme)}</dd></div>']
    for proposal in protocol.get("proposals") or []:
        title = str(proposal.get("title") or "n/a")
        status = str(proposal.get("status") or "n/a")
        source = str(proposal.get("source") or "")
        source_html = (
            f'<a href="{esc(source)}" target="_blank" rel="noopener">{esc(source)}</a>'
            if source
            else "n/a"
        )
        title_html = (
            f'<a href="{esc(source)}" target="_blank" rel="noopener">{esc(title)}</a>'
            if source
            else esc(title)
        )
        checked = str(proposal.get("checked") or "n/a")
        parts.append(f'<div class="fact"><dt>Proposal</dt><dd>{title_html}</dd></div>')
        parts.append(f'<div class="fact"><dt>Proposal status</dt><dd>{esc(status)}</dd></div>')
        parts.append(f'<div class="fact"><dt>Proposal checked</dt><dd>{esc(checked)}</dd></div>')
        parts.append(f'<div class="fact"><dt>Source</dt><dd>{source_html}</dd></div>')
    return "".join(parts)


def node_transport_callout(product: dict[str, Any]) -> str:
    rows = product.get("node_transport") or []
    if not rows:
        return ""
    items = []
    for row in rows:
        transport = str(row.get("transport") or "n/a")
        scheme = str(row.get("scheme") or "n/a")
        proposal = str(row.get("proposal") or "n/a")
        status = str(row.get("proposal_status") or "n/a")
        checked = str(row.get("checked") or "n/a")
        source = str(row.get("source") or "")
        note = str(row.get("note") or "")
        source_html = (
            f'<a href="{esc(source)}" target="_blank" rel="noopener">{esc(source)}</a>'
            if source else "n/a"
        )
        items.append(
            f'<li><strong>{esc(transport)}</strong>: {esc(scheme)}. Proposal: {esc(proposal)} '
            f'({esc(status)}), checked {esc(checked)}. Source: {source_html}. {esc(note)}</li>'
        )
    return (
        '<div class="callout node-transport-callout"><strong>Node transport (protocol-defined):</strong>'
        f'<ul>{"".join(items)}</ul></div>'
    )


def upstream_callout(product: dict[str, Any]) -> str:
    items = product.get("upstream") or []
    if not items:
        return ""
    rows = []
    for item in items:
        label = str(item.get("label") or "Upstream")
        url = str(item.get("url") or "")
        note = str(item.get("note") or "")
        link = (
            f'<a href="{esc(url)}" target="_blank" rel="noopener">{esc(label)}</a>'
            if url
            else esc(label)
        )
        suffix = f": {esc(note)}" if note else ""
        rows.append(f"<li>{link}{suffix}</li>")
    return (
        '<div class="callout upstream-callout"><strong>Upstream:</strong>'
        f'<ul>{"".join(rows)}</ul></div>'
    )


CHECK_LABELS = {
    "pass": "Pass",
    "fail": "Fail",
    "not_tested": "Not tested",
    "not_applicable": "Not applicable",
    "could_not_test": "Could not test",
    "interop_gap": "Interop gap",
    "not_evaluated": "Not evaluated",
}


def check_grid_html(result: dict[str, Any]) -> str:
    checks = result.get("checks") if isinstance(result.get("checks"), dict) else {}
    if not checks:
        return ""
    try:
        import index_profile
        checks_def = index_profile.load_checks()
    except Exception:
        checks_def = []
    order = [str(item.get("id")) for item in checks_def] or ["K1", "K2", "K3", "K4", "A1", "A2", "A3", "A4", "A5", "A6", "R1"]
    titles = {str(item.get("id")): str(item.get("title") or "") for item in checks_def}
    chips = []
    for cid in order:
        payload = checks.get(cid) if isinstance(checks.get(cid), dict) else {}
        value = str(payload.get("result") or "not_tested")
        label = CHECK_LABELS.get(value, value.replace("_", " ").capitalize())
        title = titles.get(cid, "")
        chips.append(
            f'<span class="check-chip check-{esc(value)}" data-check="{esc(cid)}" '
            f'data-result="{esc(value)}" title="{esc(cid + ": " + title)}"><strong>{esc(cid)}</strong> {esc(label)}</span>'
        )
    return '<div class="check-grid" aria-label="Profile checks">' + "".join(chips) + "</div>"


def level_summary_html(result: dict[str, Any]) -> str:
    levels = result.get("levels") if isinstance(result.get("levels"), dict) else {}
    if not levels:
        return ""
    parts = []
    for level in ("1", "2"):
        value = str(levels.get(level) or "incomplete")
        label = value.replace("_", " ")
        parts.append(
            f'<span class="level-chip level-{esc(value)}" data-level="{level}">'
            f'Level {level}: {esc(label)}</span>'
        )
    higher = result.get("higher_parameter_sets")
    if higher is None:
        checks = result.get("checks") if isinstance(result.get("checks"), dict) else {}
        k4 = checks.get("K4") if isinstance(checks.get("K4"), dict) else {}
        higher = k4.get("result")
    if higher is not None:
        value = str(higher)
        label = CHECK_LABELS.get(value, value.replace("_", " ").capitalize())
        parts.append(
            f'<span class="level-chip level-{esc(value)} higher-parameter-sets" '
            f'data-higher-parameter-sets="{esc(value)}" title="Higher parameter sets">'
            f'Higher parameter sets: {esc(label)}</span>'
        )
    return '<div class="level-summary" aria-label="Profile level summary">' + "".join(parts) + "</div>"


def render_coverage_100_page(
    manifest: dict[str, Any],
    config: dict[str, Any],
    site_base: str,
    products: list[dict[str, Any]] | None = None,
) -> str:
    base = site_base if site_base.endswith("/") else site_base + "/"
    rows_data = manifest.get("products") or []
    try:
        import check_coverage_100
    except Exception:
        check_coverage_100 = None
    counts = {"measured": 0, "defined_not_measured": 0, "new": 0}
    for item in rows_data:
        counts[item.get("status")] = counts.get(item.get("status"), 0) + 1
    table_rows = []
    product_ids = {str(p.get("id") or "") for p in (products or [])}
    for item in rows_data:
        status = str(item.get("status") or "")
        status_label = {
            "measured": "Measured",
            "defined_not_measured": "Defined, not measured",
            "new": "New — not tested",
        }.get(status, status)
        source = "open" if item.get("verification_required") else "checked"
        product_id = str(item.get("product_id") or "")
        name = esc(item.get("name"))
        if product_id and product_id in product_ids:
            href = f"/{esc(product_id)}/"
            row_open = '<tr class="is-clickable">'
            product_cell = f'<td><a class="row-link" href="{href}"><strong>{name}</strong></a></td>'
        else:
            row_open = "<tr>"
            product_cell = f'<td><strong>{name}</strong></td>'
        table_rows.append(
            f'{row_open}<td>{esc(item.get("rank"))}</td>{product_cell}'
            f'<td>{esc(item.get("category"))}</td><td>{esc(status_label)}</td>'
            f'<td><code>{esc(product_id)}</code></td>'
            f'<td>{esc(item.get("tls_stack_expected") or "")}</td>'
            f'<td>{esc(source)}</td></tr>'
        )
    snapshot_date, short_sha = citation_snapshot()
    dataset_fields = dataset_citation_fields(config)
    dataset_doi = dataset_fields["doi"]
    plain = (
        f"Fakiolas, M. ({citation_year(snapshot_date)}). Post-Quantum Index: coverage of 100 products. "
        f"Snapshot {snapshot_date}, sha256 {short_sha}. {base}coverage/"
    )
    bib = (
        "@misc{pqindex_coverage_100,\n"
        "  author = {Fakiolas, Marios},\n"
        "  title = {Post-Quantum Index: coverage of 100 products},\n"
        f"  year = {{{citation_year(snapshot_date)}}},\n"
        f"  publisher = {{{dataset_publisher(dataset_doi)}}},\n"
        f"  url = {{{base}coverage/}},\n"
        f"  note = {{{citation_note(snapshot_date, short_sha, dataset_doi, dataset_fields['version_doi'], dataset_fields['version'])}}}\n"
        "}"
    )
    body = (
        '<div class="eyebrow">Coverage</div>'
        "<h1>The 100-product coverage list</h1>"
        f'<p class="lede">{counts.get("measured", 0)} measured products, {counts.get("defined_not_measured", 0)} defined but not measured mobile products, '
        f'and {counts.get("new", 0)} new products on the working list. New products have no verdict until a proper test and evidence exist.</p>'
        '<div class="callout"><strong>Working list:</strong> the list is not frozen while workbook source checks marked <em>To verify</em> remain open. '
        'New rows are shown as <strong>not tested</strong>, never as ready or not ready. Evidence rules and the eleven checks are on '
        '<a href="/profile/">the profile page</a> and <a href="/methodology/">methodology</a>.</div>'
        '<div class="table-wrap"><table><thead><tr><th>#</th><th>Product</th><th>Category</th><th>Status</th>'
        '<th>Product id</th><th>Expected / measured TLS stack</th><th>Source check</th></tr></thead><tbody>'
        + "".join(table_rows)
        + "</tbody></table></div>"
        + render_cite_section(
            plain_text=plain,
            bibtex=bib,
            cff_href="/data/CITATION.cff",
            dataset_doi=dataset_doi,
            dataset_version_doi=dataset_fields["version_doi"],
            dataset_version=dataset_fields["version"],
            software_doi=config.get("software_doi"),
            copy_prefix="cite-coverage",
            include_software_link=True,
        )
    )
    return shell(
        title="Coverage of the 100 products | Post-Quantum Index",
        description="The working 100-product coverage list behind the Post-Quantum Index paper, with measured, defined-not-measured and not-tested status.",
        products=products or [],
        active="coverage",
        breadcrumbs=[("Overview", "/"), ("100 products", None)],
        body=body,
        canonical=f"{base}coverage/",
        site_base=site_base,
    )


def render_profile_page(
    checks: list[dict[str, Any]],
    config: dict[str, Any],
    site_base: str,
    products: list[dict[str, Any]] | None = None,
) -> str:
    base = site_base if site_base.endswith("/") else site_base + "/"
    rows = []
    for item in checks:
        level_text = str(item.get("level") or "")
        if level_text == "higher_parameter_sets":
            level_text = "Higher parameter sets"
        rows.append(
            f'<tr id="check-{esc(item["id"])}"><td><code>{esc(item["id"])}</code></td>'
            f'<td>{esc(level_text)}</td>'
            f'<td><strong>{esc(str(item.get("title") or ""))}</strong></td>'
            f'<td>{esc(str(item.get("applies_to") or ""))}</td>'
            f'<td>{esc(str(item.get("pass_condition") or ""))}</td>'
            f'<td>{esc(str(item.get("required_evidence") or ""))}</td>'
            f'<td><code>{esc(", ".join(str(x) for x in (item.get("source_fields") or [])))}</code></td></tr>'
        )
    snapshot_date, short_sha = citation_snapshot()
    dataset_fields = dataset_citation_fields(config)
    dataset_doi = dataset_fields["doi"]
    profile_plain = (
        f"Fakiolas, M. ({citation_year(snapshot_date)}). Post-Quantum Index: measurement profile 1.2. "
        f"Snapshot {snapshot_date}, sha256 {short_sha}. {base}profile/"
    )
    profile_bib = (
        "@misc{pqindex_profile_1_2,\n"
        "  author = {Fakiolas, Marios},\n"
        "  title = {Post-Quantum Index: measurement profile 1.2},\n"
        f"  year = {{{citation_year(snapshot_date)}}},\n"
        f"  publisher = {{{dataset_publisher(dataset_doi)}}},\n"
        f"  url = {{{base}profile/}},\n"
        f"  note = {{{citation_note(snapshot_date, short_sha, dataset_doi, dataset_fields['version_doi'], dataset_fields['version'])}}}\n"
        "}"
    )
    body = (
        '<div class="eyebrow">Measurement profile 1.2</div>'
        "<h1>Post-Quantum Index measurement profile</h1>"
        '<p class="lede">The fixed checks behind each measured row: key-exchange checks, authentication checks, robustness and the separate groups C, S and M. '
        'Each check is pass, fail or not tested only from stored evidence; there is no single combined rating.</p>'
        '<div class="callout"><strong>How to read a row:</strong> a check without the required handshake evidence is shown as <em>Not tested</em>, never as a fail. '
        'Level 1 covers K1–K3. Level 2 covers A1–A6 and is judged only when level 1 passes; otherwise it reads <em>not evaluated</em>. '
        'K4 is reported separately as <strong>Higher parameter sets</strong> and is never folded into a level. '
        'A level passes only when every applicable check passes, fails if any applicable check fails, and is otherwise incomplete.</div>'
        '<div class="table-wrap"><table><thead><tr><th>ID</th><th>Level</th><th>Check</th><th>Applies to</th>'
        '<th>Pass condition</th><th>Required evidence</th><th>Source fields</th></tr></thead><tbody>'
        + "".join(rows)
        + "</tbody></table></div>"
        + render_cite_section(
            plain_text=profile_plain,
            bibtex=profile_bib,
            cff_href="/data/CITATION.cff",
            dataset_doi=dataset_doi,
            dataset_version_doi=dataset_fields["version_doi"],
            dataset_version=dataset_fields["version"],
            software_doi=config.get("software_doi"),
            copy_prefix="cite-profile",
            include_software_link=True,
        )
    )
    return shell(
        title="Measurement profile | Post-Quantum Index",
        description="The eleven fixed checks used by the Post-Quantum Index: pass conditions, required evidence and source fields.",
        products=products or [],
        active="profile",
        breadcrumbs=[("Overview", "/"), ("Profile", None)],
        body=body,
        canonical=f"{base}profile/",
        site_base=site_base,
    )


def render_version(
    product: dict[str, Any],
    version: str,
    products: list[dict[str, Any]],
    results: dict[str, dict[str, Any]],
    changelog: list[dict[str, Any]],
    config: dict[str, Any],
    now: datetime,
    site_base: str,
) -> str:
    stale_days = int(config.get("stale_days", 30))
    signing_product = lib.measurement_kind(product) == "transaction-signatures"
    name = product["name"]
    pq_version = str(config.get("pq_doctor_version", ""))
    info = lib.headline_for_version(product, version, results)
    versions = lib.product_versions(product)
    boundary = lib.readiness_boundary(product, results)
    ready_since = lib.ready_since_version(product, boundary, results)
    cases = lib.cases_for_version(product, version)
    exact = version_exact_labels(product, version, results)
    mixed_headline = mixed_default_variant_headline(product, version, results)
    mixed_short = mixed_variant_short_headline(product, version, results)
    sentence = version_sentence(product, version, results)
    headline_text = mixed_short or f"Is {name} {version} post-quantum ready?"
    version_results = [
        result for result in (results.get(lib.case_key(product, c)) for c in cases) if result
    ]
    measured_versions = []
    for result in version_results:
        ver = str(result.get("pq_doctor_version") or "").strip()
        if ver and ver not in measured_versions:
            measured_versions.append(ver)
    checked_version = " / ".join(measured_versions) if measured_versions else pq_version
    last_tested = info.get("last_tested")
    if last_tested and any(lib.is_stale(r, stale_days, now) for r in version_results):
        tested_fact = f'<span class="pq-stale">last tested {fmt_datetime(last_tested)}</span>'
    else:
        tested_fact = esc(fmt_datetime(last_tested)) if last_tested else "Untested"
    base_os = unique_result_values(version_results, lambda r: r.get("base_os"))
    runtime_display = unique_result_values(version_results, lambda r: r.get("runtime_version"))
    tls_display = unique_result_values(version_results, lib.tls_library_display)
    after_config = after_configuration_label(product, version, info, version_results, results)
    ssh_product = is_ssh_product(product, cases)
    vpn_product = str(product.get("category") or "") == "vpn"
    wireguard_product = vpn_product and str(product.get("tls_library") or "").lower() == "wireguard"
    stack_label = "SSH implementation" if ssh_product else ("VPN implementation" if vpn_product else "TLS library")
    if signing_product:
        stack_label = "Signature scheme"
        scope_text = "Transaction-signature verdict; the harness generates a throwaway key and signs a test message with the product."
    elif ssh_product:
        scope_text = "SSH key exchange verdict; offered host-key signature algorithms are measured separately."
    elif wireguard_product:
        scope_text = "WireGuard handshake key exchange only. WireGuard does not use certificates or signatures."
    elif vpn_product:
        scope_text = "IKEv2 key exchange verdict; authentication signatures are measured separately where certificates are presented."
    else:
        scope_text = "TLS key exchange verdict; presented certificate and handshake signature algorithms are measured separately."
    latest_display = (
        f"{version} (snapshot {last_tested.strftime('%Y-%m-%d')})"
        if version == "rolling" and last_tested
        else version
    )
    cnsa2 = cnsa2_version_summary(product, version, results)
    fips = fips_version_summary(version_results)
    eol_status = version_eol_status(product, version, now)

    packaged_html = render_distro_packaging_table(product, products, results)
    remediation_html = "" if signing_product else render_remediation_card(product, version, results)
    toc = [("glance", "At a glance"), ("versions", "Versions")]
    if packaged_html:
        toc.append(("packaged", "Distro packages"))
    toc += [
        ("cases", "Measured cases"),
        ("evidence", "Evidence"),
        ("make-it-ready", "Make it ready"),
        ("check-your-own", "Check your own"),
        ("watch", "Watch this product"),
        ("changes", "Verdict changes"),
    ]
    if signing_product:
        fact_markup = (
            f'<div class="fact"><dt>Tested as</dt><dd>{esc(exact or version)}</dd></div>'
            f'<div class="fact"><dt>Base OS</dt><dd>{esc(base_os)}</dd></div>'
            f'<div class="fact"><dt>Support</dt><dd>{esc(eol_status["label"] if eol_status["known"] else "not recorded")}</dd></div>'
            + protocol_fact_markup(product)
            + f'<div class="fact"><dt>Last tested</dt><dd>{tested_fact}</dd></div>'
        )
        extra_strips = ""
    else:
        fact_markup = (
            f'<div class="fact"><dt>Tested as</dt><dd>{esc(exact or version)}</dd></div>'
            f'<div class="fact"><dt>Base OS</dt><dd>{esc(base_os)}</dd></div>'
            + (
                f'<div class="fact"><dt>Runtime</dt><dd>{esc(runtime_display)}</dd></div>'
                if runtime_display != "n/a"
                else ""
            )
            + f'<div class="fact"><dt>Support</dt><dd>{esc(eol_status["label"] if eol_status["known"] else "not recorded")}</dd></div>'
            f'<div class="fact"><dt>{esc(stack_label)}</dt><dd>{esc(tls_display)}</dd></div>'
            f'<div class="fact"><dt>Key exchange</dt><dd>{esc(unique_result_values(version_results, lambda r: r.get("key_exchange") or "") if mixed_headline else (info.get("key_exchange") or ("none offered" if info.get("headline") == lib.HEADLINE_NOT_READY else "n/a")))}</dd></div>'
            f'<div class="fact"><dt>Signatures</dt><dd>{esc(version_signature_summary_text(product, version, results))}</dd></div>'
            f'<div class="fact"><dt>After configuration</dt><dd>{esc(after_config)}</dd></div>'
            + (f'<div class="fact"><dt>Evidence level</dt><dd>{esc(evidence_levels_for(product, version, results))}</dd></div>' if lib.is_mobile_product(product) else "")
            + f'<div class="fact"><dt>Last tested</dt><dd>{tested_fact}</dd></div>'
        )
        extra_strips = (
            '<div class="cnsa-strip">'
            '<span class="cnsa-strip-label">CNSA 2.0 key exchange</span>'
            f'<span class="cnsa-tag {esc(cnsa2["class"])}">{esc(cnsa2["label"])}</span>'
            f'<span class="cnsa-strip-reason">{esc(cnsa2["reason"])}</span>'
            "</div>"
            + (
                '<div class="cnsa-strip">'
                '<span class="cnsa-strip-label">FIPS 203 profile</span>'
                f'<span class="cnsa-tag {esc(fips["class"])}">{esc(fips["label"])}</span>'
                f'<span class="cnsa-strip-reason">{esc(fips["reason"])}; not a CMVP certification</span>'
                "</div>"
                if fips
                else ""
            )
        )
    parts: list[str] = [
        f'<div class="eyebrow">{esc(lib.category_label(product["category"]))} · version {esc(latest_display)}'
        + lts_badge_for(product, version, now)
        + eol_badge_for(product, version, now)
        + "</div>",
        '<div class="page-title-row">'
        f"<h1>{esc(mixed_short if mixed_short else f'Is {name} {latest_display} post-quantum ready?')}</h1>"
        + cite_h1_button("version")
        + "</div>",
        f'<div class="answer-card"><p class="answer-sentence">{esc(sentence)}</p>'
        f'<p class="scope-line"><strong>Scope:</strong> {esc(scope_text)}</p>'
        f'<dl class="fact-grid">{fact_markup}</dl>'
        + extra_strips
        + f'<p class="checked-line">Checked with pq-doctor {esc(checked_version)}</p>'
        "</div>",
    ]
    if version_results:
        parts.append(
            '<p class="small muted receipt-note">Every measured case on this page has an Ed25519 and ML-DSA-65 '
            'signed receipt. <a href="/data/#verify-result">Verify a result</a>.</p>'
        )
    if lib.is_mobile_product(product):
        parts.append(mobile_decides_html(product, results))
        parts.append(mobile_limits_html())
        matrix = render_mobile_matrix(product, products, results, site_base)
        if matrix:
            parts.append(matrix)
    if product.get("cause"):
        parts.append(
            f'<div class="callout cause-callout"><strong>What decides this:</strong> '
            f'{inline_md(product["cause"])}</div>'
        )
    parts.append(upstream_callout(product))
    parts.append(node_transport_callout(product))
    if tls_stack_callout(product):
        parts.append(tls_stack_callout(product))
    related = reports_for_product(product["id"])
    if related:
        links = " · ".join(
            f'<a href="/reports/{esc(r["slug"])}/">{esc(r["title"])}</a>' for r in related
        )
        parts.append(f'<div class="callout"><strong>Related verified report{"s" if len(related) != 1 else ""}:</strong> {links}</div>')
    if any(
        str(r.get("role") or "") == "client"
        and r.get("verdict") == "not_ready"
        and str(r.get("key_exchange") or "") == "secp384r1"
        for r in version_results
    ):
        parts.append(
            '<div class="callout"><strong>Client fallback note:</strong> the test reference TLS server prefers '
            '<code>secp384r1</code> when a client does not offer a hybrid ML-KEM group; a current TLS 1.3 client would '
            'normally select X25519. The client is Not PQ ready because it offered no ML-KEM group.</div>'
        )
    if any("fatal alert" in str(r.get("detail") or "").lower() for r in version_results):
        parts.append(
            '<div class="callout"><strong>Fatal-alert note:</strong> the alert text comes from the harness client&rsquo;s '
            'extra probe restricted to X25519MLKEM768 only; the completed default handshake negotiates classical X25519, as confirmed independently in the related report.</div>'
        )
    if not signing_product:
        parts.append(usage_share_block(product, results, load_usage()))
        parts.append(render_glance_grid(product, version, results, today=now))
    if remediation_html:
        parts.append(remediation_html)

    parts.append('<h2 id="versions">Versions</h2>')
    if signing_product:
        pass
    elif boundary and ready_since:
        ready_lines = [
            v for v in reversed(versions)
            if lib.headline_for_version(product, v, results)["headline"] == lib.HEADLINE_READY_DEFAULT
        ]
        parts.append(
            f'<div class="callout"><strong>Ready on measured lines: {esc(", ".join(ready_lines))}.</strong> '
            f'The newest tested line that is not ready by default is {esc(boundary)}; '
            'earlier measured versions stay listed below.</div>'
        )
    elif boundary:
        parts.append(
            f'<div class="callout"><strong>Not ready at {esc(boundary)}.</strong> '
            'This is the newest tested version that does not negotiate post-quantum key exchange by default.</div>'
        )
    elif not any(r.get("verdict") not in ("unknown", None) for r in version_results):
        parts.append(
            '<div class="callout"><strong>Could not test.</strong> '
            'No completed measurement is available for this version yet, so it is not rendered as ready or not ready.</div>'
        )
    elif any(
        lib.headline_for_version(product, v, results)["headline"] == lib.HEADLINE_READY_CONFIG
        for v in versions
    ):
        parts.append(
            '<div class="callout"><strong>PQ ready after configuration.</strong> '
            'The default configuration is not PQ ready; a documented named configuration is measured ready.</div>'
        )
    else:
        parts.append(
            '<div class="callout">All tested versions are ready by default. '
            'The history walk continues into older versions as they are measured.</div>'
        )
    parts.append('<div class="table-wrap"><table class="version-table"><thead><tr>'
                 '<th>Version</th><th>Result</th>'
                 + ('<th>Signature scheme</th>' if signing_product else '<th>Key exchange</th>')
                 + '<th>Page</th>'
                 '</tr></thead><tbody>')
    for listed in reversed(versions):
        listed_info = lib.headline_for_version(product, listed, results)
        if listed == version:
            link = '<span class="current-page-mark">This page</span>'
        else:
            link = f'<a class="table-action row-link" href="{esc(version_url(product, listed))}">Open →</a>'
        lts_mark = lts_badge_for(product, listed, now)
        eol_mark = eol_badge_for(product, listed, now)
        ready_mark = ' <span class="version-ready-tag">Ready since</span>' if listed == ready_since else ""
        row_class = ' class="is-current-row"' if listed == version else ' class="is-clickable"'
        evidence = evidence_levels_for(product, listed, results)
        listed_exact = version_exact_labels(product, listed, results)
        exact_line = f'<span class="version-exact">tested {esc(listed_exact)}</span>' if listed_exact else ""
        kex = str((listed_info.get("signature") if signing_product else listed_info.get("key_exchange")) or "")
        kex_markup = f'<code class="kex-value">{esc(kex)}</code>' if kex else '<span class="muted">n/a</span>'
        effort = ""
        if listed_info["headline"] == lib.HEADLINE_NOT_READY:
            rem = remediation_info(product, listed, results)
            if rem:
                effort = f'<span class="effort-pill small">{esc(rem["kind"])}</span>'
        listed_cnsa = cnsa2_version_summary(product, listed, results)
        listed_cnsa_html = (
            "" if signing_product
            else f'<span class="cnsa-tag {esc(listed_cnsa["class"])}">{esc(listed_cnsa["label"])}</span>'
        )
        parts.append(
            f'<tr{row_class}><td><div class="version-main">'
            f'<div class="version-head"><span class="version-number">{esc(version_rolling_label(product, listed, results))}</span>{lts_mark}{eol_mark}</div>'
            f'{ready_mark}{exact_line}</div></td>'
            f'<td><div class="status-stack">{version_headline_pill(product, listed, listed_info, results)}'
            f'<span class="row-evidence">evidence: {esc(evidence)}</span>{effort}'
            f'{listed_cnsa_html}</div></td>'
            f'<td>{kex_markup}</td>'
            f'<td>{link}</td></tr>'
        )
    parts.append("</tbody></table></div>")
    parts.append(f'<p class="small muted floor-remark">{esc(lib.floor_remark_text(product, results))}</p>')
    if not signing_product:
        parts.append(
            '<p class="small muted cnsa-note">CNSA 2.0 uses pq-doctor&rsquo;s strict '
            '<code>--profile cnsa2</code>: key establishment must use pure ML-KEM-1024, not the common '
            'X25519MLKEM768 hybrid. Client-side runtimes are tested against a server restricted to pure ML-KEM-1024. This is not a certification.</p>'
        )
    if packaged_html:
        parts.append(packaged_html)

    parts.append('<h2 id="cases">Measured cases</h2>')
    parts.append(
        f'<p class="section-lead">Cases measured for {esc(name)} {esc(version)}. '
        'Each row jumps to the command, output and raw JSON in Evidence.</p>'
    )
    parts.append('<div class="table-wrap"><table><thead><tr>'
                 '<th>Test</th><th>Case verdict</th>'
                 + ('<th>Signature</th>' if signing_product else '<th>Key exchange</th>')
                 + '<th>Evidence</th><th class="row-actions-head">Actions</th>'
                 '</tr></thead><tbody>')
    for case in cases:
        key = lib.case_key(product, case)
        result = results.get(key)
        verdict = result.get("verdict") if result else None
        config_label = "default" if case.get("config") == "default" else str(case.get("config_label") or case.get("config"))
        variant = lib.case_variant(case)
        anchor = f"case-{key.replace('/', '-')}"
        variant_text = variant_display_with_tls(result or {}, variant) if result else variant_display_for_product(product, variant, results)
        case_label = (
            f'<div class="test-main"><strong>{esc(case["role"])}</strong>'
            f'<span class="test-meta">{esc(config_label)} · {esc(variant_text)}</span></div>'
        )
        details = (
            f'<a class="table-action" href="#evidence-{esc(anchor)}">Jump to evidence ↓</a>'
            if result else '<span class="muted">Not run yet</span>'
        )
        evidence = f'<span class="row-evidence">evidence: {esc(result.get("evidence_level") if result else "n/a")}</span>'
        kex = str(((result or {}).get("signature") if signing_product else (result or {}).get("key_exchange")) or "")
        kex_markup = f'<code class="kex-value">{esc(kex)}</code>' if kex else '<span class="muted">n/a</span>'
        case_cnsa = cnsa2_result_summary(result)
        case_cnsa_html = (
            "" if signing_product
            else f'<span class="cnsa-tag {esc(case_cnsa["class"])}" title="{esc(case_cnsa["reason"])}">{esc(case_cnsa["label"])}</span>'
        )
        parts.append(
            f'<tr id="{esc(anchor)}" class="case-row" data-case-row="{esc(anchor)}"><td>{case_label}</td>'
            f'<td><div class="status-stack">{status_pill(verdict)}'
            + (level_summary_html(result) if result else "")
            + evidence
            + case_cnsa_html
            + (check_grid_html(result) if result else "")
            + '</div></td>'
            f'<td>{kex_markup}</td>'
            f'<td>{details}</td>'
            + render_row_actions(product, case, has_result=bool(result))
            + '</tr>'
        )
    parts.append("</tbody></table></div>")

    parts.append('<h2 id="evidence">Evidence</h2>')
    if signing_product:
        parts.append(
            f'<p class="section-lead">Each card shows the actual harness command, signing output and raw JSON for {esc(name)} {esc(version)}. '
            'The test key is generated inside the container for each run and is not part of the verdict.</p>'
        )
    else:
        parts.append(
            f'<p class="section-lead">Each card shows the actual harness command, pq-doctor output and raw JSON for {esc(name)} {esc(version)}. '
            'The harness certificate is ephemeral and not part of the verdict.</p>'
        )
    parts.append('<div class="evidence-list">')
    for case in cases:
        parts.append(render_case_evidence(product, case, results.get(lib.case_key(product, case))))
    parts.append("</div>")

    parts.append('<h2 id="make-it-ready">Make it ready</h2>')
    if signing_product:
        parts.append(
            '<div class="callout"><strong>Signature scheme:</strong> this test measures the signature produced by the product itself. '
            'A different signature scheme requires protocol or implementation support in the product; no configuration switch is claimed here.</div>'
        )
    elif mixed_headline:
        parts.append(
            '<div class="callout"><strong>Make it ready from the measured rows:</strong> '
            f'{esc(mixed_make_ready_text(product, version, results, eol_status))}</div>'
        )
    else:
        parts.append(render_make_ready(product, version, results))

    parts.append('<h2 id="check-your-own">Check your own</h2>')
    command = product.get("check_command")
    if not command:
        default_case = next((c for c in cases if c.get("config") == "default"), cases[0] if cases else {})
        command = f"pq-doctor probe {default_case['target']}" if default_case.get("target") else "pq-doctor scan"
    parts.append(code_block(str(command), copy_id=f"cmd-{product['id']}-{version}", language="bash"))

    parts.append('<h2 id="watch">Watch this product</h2>')
    feed_href = f"/{product['id']}/feed.xml"
    parts.append(
        '<div class="watch-card"><p>Get notified when a verdict changes or a new version is tested.</p>'
        '<div class="watch-options">'
        f'<div><strong>RSS</strong><a href="{esc(feed_href)}">{esc(feed_href)}</a>. Add it to any feed reader.</div>'
        '<div><strong>Email</strong>Subscribe to the RSS feed with any RSS-to-email service.</div>'
        '<div><strong>Webhook</strong>Watch pushes to <code>index/results/latest.json</code> in the '
        '<a href="https://github.com/fakiolinho/pq-doctor" target="_blank" rel="noopener">repository</a>, '
        'or poll <a href="/data/latest.json"><code>/data/latest.json</code></a>.</div>'
        "</div></div>"
    )

    parts.append('<h2 id="changes">Verdict changes</h2>')
    prefix = f"{product['id']}/{version}/"
    version_changes = [e for e in changelog if str(e.get("key", "")).startswith(prefix)]
    version_changes.sort(key=lambda e: (str(e.get("date", "")), str(e.get("key", ""))), reverse=True)
    if version_changes:
        parts.append('<div class="timeline">')
        for entry in version_changes:
            cause = entry.get("cause") or "pending"
            run = f'<a href="{esc(entry["run_url"])}" target="_blank" rel="noopener">CI run</a>' if entry.get("run_url") else ""
            parts.append(
                '<div class="timeline-item">'
                f'<div class="timeline-date">{esc(entry.get("date", ""))}</div>'
                f'<div class="timeline-title">{esc(entry.get("from", ""))} → {esc(entry.get("to", ""))}</div>'
                f'<div class="timeline-body"><code>{esc(entry.get("key", ""))}</code> · cause: {esc(cause)}'
                f'{(" · " + esc(entry.get("note"))) if entry.get("note") else ""} {run}</div></div>'
            )
        parts.append("</div>")
    else:
        parts.append('<div class="empty-state">No verdict changes since this version was first measured.</div>')

    parts.append(
        '<div class="fleet-line">Disagree with this verdict? '
        f'<a href="https://github.com/fakiolinho/pq-doctor/issues/new?template=6_index_dispute.yml&product={esc(product["id"])}&version={esc(version)}" target="_blank" rel="noopener">Open an Index dispute</a> with a reproduction.</div>'
    )
    badge_url = f"{site_base}badges/{product['id']}-{version}.json"
    badge_message = lib.mixed_variant_rollup_message(product, version, results) if mixed_headline else info["headline"]
    parts.append(
        '<h3 style="margin-top:2rem">Badge for this version</h3>'
        '<p class="small muted">Show the measured headline for this version on your own project page.</p>'
        + code_block(
            f"![post-quantum: {badge_message}](https://img.shields.io/endpoint?url={badge_url})",
            copy_id=f"badge-{product['id']}-{version}",
            language="markdown",
            wrap=True,
        )
    )

    version_dataset_fields = dataset_citation_fields(config)
    version_dataset_doi = version_dataset_fields["doi"]
    cite_plain, cite_bibtex = version_citation_values(
        product,
        version,
        cases,
        results,
        site_base,
        dataset_doi=version_dataset_doi,
        dataset_version_doi=version_dataset_fields["version_doi"],
        dataset_version=version_dataset_fields["version"],
    )
    citation_payload = build_citation_payload(
        product,
        version,
        results,
        site_base,
        config,
        row_cases=[(case, results.get(lib.case_key(product, case))) for case in cases if results.get(lib.case_key(product, case))],
        default_scope="version",
    )
    parts.append(render_cite_dialog(citation_payload))
    parts.append(render_cite_section(
        plain_text=cite_plain,
        bibtex=cite_bibtex,
        cff_href="/data/CITATION.cff",
        dataset_doi=version_dataset_doi,
        dataset_version_doi=version_dataset_fields["version_doi"],
        dataset_version=version_dataset_fields["version"],
        software_doi=config.get("software_doi"),
        copy_prefix=f"cite-{product['id']}-{version}",
        include_software_link=True,
        collapsible=True,
    ))
    description_text = (
        f"{mixed_short}. Scope: transaction signatures; the probe signs a test message with a throwaway key."
        if mixed_short and signing_product
        else (
            f"{mixed_short}. Scope: key exchange; presented signatures are measured separately."
            if mixed_short
            else (
                f"{sentence} Scope: transaction signatures; the probe signs a test message with a throwaway key."
                if signing_product
                else f"{sentence} Scope: key exchange; presented signatures are measured separately."
            )
        )
    )
    title_text = f"{mixed_short} | Post-Quantum Index" if mixed_short else headline_text
    return shell(
        title=title_text,
        description=description_text,
        products=products,
        active=product["id"],
        breadcrumbs=[
            ("Overview", "/"),
            (lib.category_label(product["category"]), "/#cat-" + product["category"]),
            (name, product_latest_url(product)),
            (version, None),
        ],
        body="".join(parts),
        toc=toc,
        canonical=f"{site_base}{product['id']}/{version}/",
        site_base=site_base,
        feed_url=f"/{product['id']}/feed.xml",
        product_id=product["id"],
        article_modified=(last_tested.isoformat().replace("+00:00", "Z") if last_tested else ""),
        og_type="article",
        structured_data=[{
            "@type": "TechArticle",
            "@id": f"{site_base}{product['id']}/{version}/#article",
            "headline": headline_text,
            "description": mixed_short if mixed_short else sentence,
            "dateModified": (last_tested.isoformat().replace("+00:00", "Z") if last_tested else ""),
            "inLanguage": "en",
            "author": {"@type": "Organization", "name": "HelloWorld PC", "url": "https://helloworldpc.com/"},
            "publisher": {"@id": f"{site_base.rstrip('/')}/#organization"},
            "mainEntityOfPage": f"{site_base}{product['id']}/{version}/",
            "isAccessibleForFree": True,
            "about": {
                "@type": "SoftwareApplication",
                "name": name,
                "softwareVersion": str(version),
                "applicationCategory": lib.category_label(product["category"]),
            },
            "keywords": [
                product["id"], str(version), "post-quantum", "ML-KEM", "X25519MLKEM768",
                lib.mixed_variant_rollup_message(product, version, results) if mixed_headline else info["headline"],
            ],
        }],
    )




def render_product_page(
    product: dict[str, Any],
    products: list[dict[str, Any]],
    results: dict[str, dict[str, Any]],
    config: dict[str, Any],
    now: datetime,
    site_base: str,
) -> str:
    name = product["name"]
    signing_product = lib.measurement_kind(product) == "transaction-signatures"
    versions = lib.product_versions(product)
    latest_version = lib.latest_version(product)
    latest_info = lib.headline_for_version(product, latest_version, results) if latest_version else {"headline": lib.HEADLINE_UNTESTED, "key_exchange": "", "last_tested": None}
    first_default, first_any = lib.first_ready_versions(product, results)
    latest_results = [
        results.get(lib.case_key(product, c))
        for c in (lib.cases_for_version(product, latest_version) if latest_version else [])
    ]
    latest_results = [r for r in latest_results if r]
    parts: list[str] = [
        f'<div class="eyebrow">{esc(lib.category_label(product["category"]))}</div>',
        '<div class="page-title-row">'
        f"<h1>{esc(name)} post-quantum readiness</h1>"
        + cite_h1_button("product")
        + "</div>",
        f'<p class="lede">{esc(product.get("summary") or "")}</p>',
        '<div class="button-row">'
        + (f'<a class="button" href="{esc(version_url(product, latest_version))}">Latest measured version {esc(version_rolling_label(product, latest_version, results))}</a>' if latest_version else "")
        + '<a class="button secondary" href="#versions">All versions</a>'
        + '</div>',
    ]
    if latest_version:
        sentence = version_sentence(product, latest_version, results)
        after_config = after_configuration_label(product, latest_version, latest_info, latest_results, results)
        mixed_latest = mixed_default_variant_headline(product, latest_version, results) is not None
        kex = (
            unique_result_values(latest_results, lambda r: r.get("key_exchange") or "")
            if mixed_latest
            else str(latest_info.get("key_exchange") or ("none offered" if latest_info.get("headline") == lib.HEADLINE_NOT_READY else "n/a"))
        )
        last_tested = latest_info.get("last_tested")
        if signing_product:
            facts = (
                f'<div class="fact"><dt>Latest measured</dt><dd><a href="{esc(version_url(product, latest_version))}">{esc(version_rolling_label(product, latest_version, results))}</a>'
                + lts_badge_for(product, latest_version, now) + eol_badge_for(product, latest_version, now) + '</dd></div>'
                + protocol_fact_markup(product)
                + f'<div class="fact"><dt>Last tested</dt><dd>{esc(fmt_datetime(last_tested) if last_tested else "Untested")}</dd></div>'
            )
        else:
            facts = (
                f'<div class="fact"><dt>Latest measured</dt><dd><a href="{esc(version_url(product, latest_version))}">{esc(version_rolling_label(product, latest_version, results))}</a>'
                + lts_badge_for(product, latest_version, now) + eol_badge_for(product, latest_version, now) + '</dd></div>'
                f'<div class="fact"><dt>Verdict</dt><dd>{version_headline_pill(product, latest_version, latest_info, results)}</dd></div>'
                f'<div class="fact"><dt>Key exchange</dt><dd>{esc(kex)}</dd></div>'
                f'<div class="fact"><dt>After configuration</dt><dd>{esc(after_config)}</dd></div>'
                f'<div class="fact"><dt>Last tested</dt><dd>{esc(fmt_datetime(last_tested) if last_tested else "Untested")}</dd></div>'
            )
        if lib.is_mobile_product(product):
            facts += (
                f'<div class="fact"><dt>Evidence level</dt><dd>{esc(evidence_levels_for(product, latest_version, results))}</dd></div>'
            )
        parts.append(
            '<div class="answer-card">'
            f'<p class="answer-sentence">{esc(sentence)}</p>'
            f'<dl class="fact-grid">{facts}</dl></div>'
        )
    if lib.is_mobile_product(product):
        parts.append(mobile_decides_html(product, results))
        parts.append(mobile_limits_html())
        matrix = render_mobile_matrix(product, products, results, site_base)
        if matrix:
            parts.append(matrix)
    if product.get("cause"):
        parts.append(
            f'<div class="callout cause-callout"><strong>What decides this:</strong> {inline_md(product["cause"])}</div>'
        )
    parts.append(upstream_callout(product))
    parts.append(node_transport_callout(product))
    if tls_stack_callout(product):
        parts.append(tls_stack_callout(product))
    related = reports_for_product(product["id"])
    if related:
        links = " · ".join(f'<a href="/reports/{esc(r["slug"])}/">{esc(r["title"])}</a>' for r in related)
        parts.append(f'<div class="callout"><strong>Related verified reports:</strong> {links}</div>')
    if any(
        str(r.get("role") or "") == "client"
        and r.get("verdict") == "not_ready"
        and str(r.get("key_exchange") or "") == "secp384r1"
        for r in latest_results
    ):
        parts.append(
            '<div class="callout"><strong>Client fallback note:</strong> the test reference TLS server prefers '
            '<code>secp384r1</code> when a client does not offer a hybrid ML-KEM group; a current TLS 1.3 client would '
            'normally select X25519. The client is Not PQ ready because it offered no ML-KEM group.</div>'
        )
    if first_default or first_any:
        first_text = (
            f"PQ ready by default since {esc(first_default)}."
            if first_default
            else f"PQ ready after configuration since {esc(first_any)}."
        )
        parts.append(f'<div class="callout"><strong>First ready version:</strong> {first_text}</div>')
    if latest_version and not signing_product:
        parts.append(render_glance_grid(product, None, results, product_page=True, today=now))
    parts.append('<h2 id="versions">Versions</h2>')
    parts.append(
        '<div class="table-wrap"><table class="version-table"><thead><tr><th>Version</th><th>Result</th>'
        + ('<th>Signature scheme</th>' if signing_product else '<th>Key exchange</th>')
        + '<th>Page</th></tr></thead><tbody>'
    )
    for listed in reversed(versions):
        info = lib.headline_for_version(product, listed, results)
        exact = version_exact_labels(product, listed, results)
        kex = str((info.get("signature") if signing_product else info.get("key_exchange")) or "")
        kex_markup = f'<code class="kex-value">{esc(kex)}</code>' if kex else '<span class="muted">none offered</span>'
        lts_mark = lts_badge_for(product, listed, now)
        eol_mark = eol_badge_for(product, listed, now)
        parts.append(
            f'<tr class="is-clickable"><td><div class="version-main"><div class="version-head">'
            f'<a class="version-number" href="{esc(version_url(product, listed))}">{esc(version_rolling_label(product, listed, results))}</a>{lts_mark}{eol_mark}</div>'
            + (f'<span class="version-exact">tested {esc(exact)}</span>' if exact else "")
            + '</div></td>'
            f'<td><div class="status-stack">{version_headline_pill(product, listed, info, results)}'
            f'<span class="row-evidence">evidence: {esc(evidence_levels_for(product, listed, results))}</span></div></td>'
            f'<td>{kex_markup}</td>'
            f'<td><a class="table-action row-link" href="{esc(version_url(product, listed))}">Open →</a></td></tr>'
        )
    parts.append("</tbody></table></div>")
    parts.append(f'<p class="small muted floor-remark">{esc(lib.floor_remark_text(product, results))}</p>')
    command = product.get("check_command")
    if not command:
        cases = product.get("cases") or []
        default_case = next((c for c in cases if c.get("config") == "default"), cases[0] if cases else {})
        command = f"pq-doctor probe {default_case['target']}" if default_case.get("target") else "pq-doctor scan"
    parts.append('<h2 id="check-your-own">Check your own</h2>')
    parts.append(code_block(str(command), copy_id=f"cmd-{product['id']}", language="bash"))
    parts.append(
        '<div class="watch-card"><p>Watch this product: '
        f'<a href="/{esc(product["id"])}/feed.xml">RSS feed</a> · '
        '<a href="/data/latest.json">JSON API</a>.</p></div>'
    )
    product_dataset_fields = dataset_citation_fields(config)
    product_dataset_doi = product_dataset_fields["doi"]
    cite_plain, cite_bibtex = product_page_citation_values(
        product,
        site_base,
        dataset_doi=product_dataset_doi,
        dataset_version_doi=product_dataset_fields["version_doi"],
        dataset_version=product_dataset_fields["version"],
    )
    citation_payload = build_citation_payload(
        product,
        latest_version,
        results,
        site_base,
        config,
        default_scope="product",
    )
    parts.append(render_cite_dialog(citation_payload))
    parts.append(render_cite_section(
        plain_text=cite_plain,
        bibtex=cite_bibtex,
        cff_href="/data/CITATION.cff",
        dataset_doi=product_dataset_doi,
        dataset_version_doi=product_dataset_fields["version_doi"],
        dataset_version=product_dataset_fields["version"],
        software_doi=config.get("software_doi"),
        copy_prefix=f"cite-{product['id']}",
        include_software_link=True,
        collapsible=True,
    ))
    latest_dates = [str(r.get("tested_at") or "")[:10] for r in latest_results if r.get("tested_at")]
    description_text = (
        f"Measured post-quantum transaction-signature readiness for {name} across {len(versions)} version line(s), with raw evidence and signed receipts."
        if signing_product
        else f"Measured post-quantum key-exchange readiness for {name} across {len(versions)} version line(s), with raw evidence and signed receipts."
    )
    return shell(
        title=f"{name} post-quantum readiness and measured versions",
        description=description_text,
        products=products,
        active=product["id"],
        breadcrumbs=[
            ("Overview", "/"),
            (lib.category_label(product["category"]), "/#cat-" + product["category"]),
            (name, None),
        ],
        body="".join(parts),
        toc=[("glance", "At a glance"), ("versions", "Versions"), ("check-your-own", "Check your own")],
        canonical=f"{site_base}{product['id']}/",
        site_base=site_base,
        feed_url=f"/{product['id']}/feed.xml",
        product_id=product["id"],
        article_modified=(max(latest_dates) if latest_dates else ""),
        structured_data=[{
            "@type": "TechArticle",
            "@id": f"{site_base}{product['id']}/#article",
            "headline": f"{name} post-quantum readiness",
            "description": product.get("summary") or "",
            "inLanguage": "en",
            "author": {"@type": "Organization", "name": "HelloWorld PC", "url": "https://helloworldpc.com/"},
            "publisher": {"@id": f"{site_base.rstrip('/')}/#organization"},
            "mainEntityOfPage": f"{site_base}{product['id']}/",
            "isAccessibleForFree": True,
            "about": {"@type": "SoftwareApplication", "name": name, "applicationCategory": lib.category_label(product["category"])},
        }],
    )


def render_summary(
    products: list[dict[str, Any]],
    results: dict[str, dict[str, Any]],
    site_base: str,
) -> str:
    all_standard_products = [
        p for p in products if lib.measurement_kind(p) != "transaction-signatures"
    ]
    mobile_products = [p for p in all_standard_products if lib.is_mobile_product(p)]
    standard_products = [p for p in all_standard_products if not lib.is_mobile_product(p)]
    rows: dict[str, dict[str, int]] = {}
    for product in standard_products:
        category = product["category"]
        rows.setdefault(category, {"ready_default": 0, "ready_config": 0, "not_ready": 0, "untested": 0})
        info = lib.product_status_summary(product, results)
        headline = info.get("headline", lib.HEADLINE_UNTESTED)
        if headline == lib.HEADLINE_READY_DEFAULT:
            rows[category]["ready_default"] += 1
        elif headline == lib.HEADLINE_READY_CONFIG:
            rows[category]["ready_config"] += 1
        elif headline == lib.HEADLINE_NOT_READY:
            rows[category]["not_ready"] += 1
        else:
            rows[category]["untested"] += 1
    totals = {"ready_default": 0, "ready_config": 0, "not_ready": 0, "untested": 0}
    for vals in rows.values():
        for key in totals:
            totals[key] += vals[key]
    parts: list[str] = []
    parts.append('<div class="eyebrow">For decision makers</div>')
    parts.append("<h1>Post-Quantum Index: summary</h1>")
    parts.append('<p class="lede">Counts of measured headlines by category for <strong>data in motion</strong>: TLS, SSH and VPN key exchange. The index reports facts; it does not score or rank vendors by security. The <strong>Usage rank</strong> column below is an editorial usage-frequency rank (1 = most used; ties are allowed), used only to prioritize which products to list; it is not a readiness score.</p>')
    mobile_ids = {p["id"] for p in mobile_products}
    case_counts = {"ready": 0, "partial": 0, "not_ready": 0, "unknown": 0, "interop_gap": 0}
    for result in results.values():
        if result.get("evidence_level") == "protocol-defined" or str(result.get("id") or "") in mobile_ids:
            continue
        verdict = str(result.get("verdict") or "unknown")
        case_counts[verdict] = case_counts.get(verdict, 0) + 1
    case_total = sum(case_counts.values())
    parts.append(
        '<div class="stats-grid">'
        f'<div class="stat-card"><div class="stat-value">{totals["ready_default"]}</div><div class="stat-label">Products ready by default (latest version)</div></div>'
        f'<div class="stat-card"><div class="stat-value">{totals["ready_config"]}</div><div class="stat-label">Products ready after configuration (latest version)</div></div>'
        f'<div class="stat-card"><div class="stat-value">{totals["not_ready"]}</div><div class="stat-label">Products not ready (latest version)</div></div>'
        "</div>"
    )
    parts.append(
        '<div class="callout"><strong>Latest version vs all measured cases:</strong> '
        f'The cards above count one latest version for each of the {len(standard_products)} transport products. '
        f'Across all {case_total} measured cases (every measured version, configuration and image variant), '
        f'<strong>{case_counts.get("ready", 0)}</strong> are PQ ready, <strong>{case_counts.get("partial", 0)}</strong> partly ready, '
        f'<strong>{case_counts.get("not_ready", 0)}</strong> not ready, '
        f'<strong>{case_counts.get("interop_gap", 0)}</strong> fails with some servers (interop_gap) and '
        f'<strong>{case_counts.get("unknown", 0)}</strong> could not be judged. '
        'Use the case counts when judging the installed base rather than the product headline. Blockchain transaction signatures are reported separately below and are excluded from these counts; mobile platforms and clients are counted separately below so these totals do not move silently.</div>'
    )
    parts.append(
        '<div class="callout"><strong>Signature verdicts:</strong> '
        f'{esc(signature_counts_text(standard_products, results))} '
        'A client that fails against one server implementation but completes against another is counted separately as '
        '<strong>Fails with some servers</strong> and is neither ready nor not ready.</div>'
    )
    parts.append('<h2>Readiness by category</h2><div class="table-wrap"><table><thead><tr>'
                 '<th>Category</th><th>PQ ready by default</th><th>PQ ready after configuration</th><th>Not PQ ready</th></tr></thead><tbody>')
    for category in sorted(rows, key=lambda c: lib.CATEGORY_ORDER.index(c) if c in lib.CATEGORY_ORDER else len(lib.CATEGORY_ORDER)):
        vals = rows[category]
        untested = f'<br><span class="muted small">{vals["untested"]} untested</span>' if vals["untested"] else ""
        parts.append(
            f'<tr><td><strong>{esc(lib.category_label(category))}</strong>{untested}</td>'
            f'<td>{vals["ready_default"]}</td><td>{vals["ready_config"]}</td>'
            f'<td>{vals["not_ready"]}</td></tr>'
        )
    parts.append(f'<tr><td><strong>Total</strong>'
                 + (f'<br><span class="muted small">{totals["untested"]} untested</span>' if totals["untested"] else "")
                 + f'</td><td><strong>{totals["ready_default"]}</strong></td>'
                 f'<td><strong>{totals["ready_config"]}</strong></td><td><strong>{totals["not_ready"]}</strong></td></tr></tbody></table></div>')
    if mobile_products:
        mobile_counts = {"ready_default": 0, "ready_config": 0, "not_ready": 0, "untested": 0}
        for product in mobile_products:
            info = lib.product_status_summary(product, results)
            headline = info.get("headline", lib.HEADLINE_UNTESTED)
            if headline == lib.HEADLINE_READY_DEFAULT:
                mobile_counts["ready_default"] += 1
            elif headline == lib.HEADLINE_READY_CONFIG:
                mobile_counts["ready_config"] += 1
            elif headline == lib.HEADLINE_NOT_READY:
                mobile_counts["not_ready"] += 1
            else:
                mobile_counts["untested"] += 1
        parts.append(
            '<h2 id="mobile">Mobile platforms and clients (counted separately)</h2>'
            '<div class="callout"><strong>Separate from the transport totals above.</strong> '
            f'{len(mobile_products)} mobile products: {mobile_counts["ready_default"]} PQ ready by default, '
            f'{mobile_counts["ready_config"]} ready after configuration, {mobile_counts["not_ready"]} not PQ ready, '
            f'{mobile_counts["untested"]} untested. Emulator and simulator results are not device results and are '
            'not published until the physical-device check for the major version is complete. '
            '<a href="/guides/which-users-negotiate-pq/">Read the mobile guide</a>.</div>'
        )
        parts.append('<div class="table-wrap"><table><thead><tr><th>Product</th><th>Headline</th><th>Evidence</th></tr></thead><tbody>')
        for product in mobile_products:
            info = lib.product_status_summary(product, results)
            levels = evidence_levels_for(product, lib.latest_version(product), results) if lib.latest_version(product) else "n/a"
            parts.append(
                f'<tr><td><a href="/{esc(product["id"])}/">{esc(product["name"])}</a></td>'
                f'<td>{headline_pill(info.get("headline") or lib.HEADLINE_UNTESTED)}</td>'
                f'<td>{esc(levels)}</td></tr>'
            )
        parts.append("</tbody></table></div>")
    not_ready = []
    for product in standard_products:
        info = lib.product_status_summary(product, results)
        if info.get("headline") in (lib.HEADLINE_NOT_READY, lib.HEADLINE_READY_CONFIG):
            not_ready.append((product.get("usage_rank", 10**9), product, info))
    not_ready.sort(key=lambda item: (item[0], item[1]["name"].lower()))
    if not_ready:
        shown = not_ready[:10]
        if len(not_ready) > len(shown):
            label = f"{len(shown)} of {len(not_ready)} most used products not ready by default"
        else:
            label = f"{len(not_ready)} most used product{'s' if len(not_ready) != 1 else ''} not ready by default"
        parts.append(f'<h2>{esc(label)}</h2>')
        parts.append('<div class="table-wrap"><table><thead><tr><th>Product</th><th>Latest</th><th>Headline</th><th>Usage rank</th></tr></thead><tbody>')
        for rank, product, info in shown:
            parts.append(
                f'<tr class="is-clickable"><td><a class="row-link" href="{esc(product_latest_url(product))}"><strong>{esc(product["name"])}</strong></a></td>'
                f'<td>{esc(info.get("latest_version") or "n/a")}'
                + (f' {lts_badge()}' if info.get("latest_version") and lib.is_lts(product, info["latest_version"]) else "")
                + f'</td><td>{headline_pill(info.get("headline", ""))}</td>'
                f'<td>{str(rank) if rank < 10**9 else "n/a"}</td></tr>'
            )
        parts.append("</tbody></table></div>")
    else:
        parts.append('<h2>Most used products not ready by default</h2>')
        parts.append('<div class="empty-state">No ranked non-ready products yet.</div>')
    blockchain_products = [
        p for p in products if lib.measurement_kind(p) == "transaction-signatures"
    ]
    if blockchain_products:
        parts.append('<div class="page-break"></div>')
        parts.append('<h2 id="blockchain">Blockchain transaction signatures</h2>')
        parts.append(
            '<p class="section-lead">Separate from the key-exchange counts above: each row is a local signing probe '
            'in which the product signs a fixed test message with a throwaway key. These rows use evidence level '
            '<code>protocol-defined</code> and are excluded from the transport summary cards and totals.</p>'
        )
        parts.append('<div class="table-wrap"><table><thead><tr><th>Product</th><th>Version</th><th>Signature scheme</th><th>Signature verdict</th><th>Detail</th></tr></thead><tbody>')
        for product in sorted(blockchain_products, key=lambda p: p.get("name", p["id"]).lower()):
            for case in product.get("cases") or []:
                result = results.get(lib.case_key(product, case))
                if not result:
                    continue
                parts.append(
                    f'<tr><td><a href="{esc(product_latest_url(product))}"><strong>{esc(product["name"])}</strong></a></td>'
                    f'<td>{esc(str(case.get("version") or ""))}</td>'
                    f'<td><code>{esc(str(result.get("signature") or "n/a"))}</code></td>'
                    f'<td>{status_pill(result.get("signature_verdict") or "not_measured")}</td>'
                    f'<td>{esc(str(result.get("signature_detail") or result.get("detail") or ""))}</td></tr>'
                )
        parts.append('</tbody></table></div>')
        transport_rows = []
        for product in sorted(blockchain_products, key=lambda p: p.get("name", p["id"]).lower()):
            for row in product.get("node_transport") or []:
                source = str(row.get("source") or "")
                source_html = (
                    f'<a href="{esc(source)}" target="_blank" rel="noopener">source</a>'
                    if source else "n/a"
                )
                transport_rows.append(
                    f'<tr><td><a href="{esc(product_latest_url(product))}"><strong>{esc(product["name"])}</strong></a></td>'
                    f'<td>{esc(str(row.get("transport") or "n/a"))}</td>'
                    f'<td><code>{esc(str(row.get("scheme") or "n/a"))}</code></td>'
                    f'<td>{esc(str(row.get("proposal") or "n/a"))}</td>'
                    f'<td>{esc(str(row.get("proposal_status") or "n/a"))}</td>'
                    f'<td>{esc(str(row.get("checked") or "n/a"))}</td>'
                    f'<td>{source_html}</td></tr>'
                )
        if transport_rows:
            parts.append('<h3>Node transports (protocol-defined)</h3>')
            parts.append('<p class="section-lead">Protocol-defined rows from linked specifications, checked on the shown date. They are not handshake measurements and are excluded from the transport totals.</p>')
            parts.append('<div class="table-wrap"><table><thead><tr><th>Product</th><th>Transport</th><th>Scheme</th><th>Proposal</th><th>Proposal status</th><th>Checked</th><th>Source</th></tr></thead><tbody>')
            parts.extend(transport_rows)
            parts.append('</tbody></table></div>')
    parts.append('<div class="page-break"></div>')
    parts.append('<h2>Five questions to ask a vendor</h2>')
    parts.append(
        '<ol>'
        "<li>Which TLS key-exchange groups does the product negotiate by default, and does it prefer X25519MLKEM768 in TLS 1.3?</li>"
        "<li>Which TLS library and version does it link, including in container images and bundled runtimes?</li>"
        "<li>Which option enables hybrid ML-KEM when the default is classical, and does that option affect outbound as well as inbound connections?</li>"
        "<li>How do you verify the negotiated group on a running deployment, and which version changed the default?</li>"
        "<li>What is your policy for SSH key exchange, certificates and signatures, and when will you move them to post-quantum algorithms?</li>"
        "</ol>"
    )
    return shell(
        title="Summary for decision makers",
        description="Counts of ready by default, ready after configuration and not ready products, plus five questions to ask a vendor.",
        products=products,
        active="summary",
        breadcrumbs=[("Overview", "/"), ("Summary", None)],
        body="".join(parts),
        canonical=f"{site_base}summary/",
        site_base=site_base,
    )


def load_deadlines_data() -> dict[str, Any]:
    path = ROOT / "index" / "deadlines.yaml"
    if not path.exists():
        return {"deadlines": [], "checked_at": ""}
    return yaml.safe_load(path.read_text(encoding="utf-8")) or {"deadlines": []}


def load_appliances_data() -> dict[str, Any]:
    path = ROOT / "index" / "appliances.yaml"
    if not path.exists():
        return {"appliances": []}
    return yaml.safe_load(path.read_text(encoding="utf-8")) or {"appliances": []}


def load_sectors_data() -> dict[str, Any]:
    path = ROOT / "index" / "sectors.yaml"
    if not path.exists():
        return {"sectors": {}}
    return yaml.safe_load(path.read_text(encoding="utf-8")) or {"sectors": {}}


def deadline_rows_html(rows: list[dict[str, Any]]) -> str:
    if not rows:
        return '<div class="empty-state">No matching deadlines were recorded.</div>'
    parts = ['<div class="table-wrap"><table><thead><tr><th>Who</th><th>What</th><th>When</th><th>Source</th><th>Checked</th></tr></thead><tbody>']
    for row in rows:
        parts.append(
            f'<tr><td><strong>{esc(row.get("who", ""))}</strong></td>'
            f'<td>{esc(row.get("what", ""))}</td>'
            f'<td>{esc(row.get("when", ""))}</td>'
            f'<td><a href="{esc(row.get("url", ""))}" target="_blank" rel="noopener">{esc(row.get("source_label", "source"))}</a></td>'
            f'<td>{esc(row.get("checked_at", ""))}</td></tr>'
        )
    parts.append("</tbody></table></div>")
    return "".join(parts)


def render_deadlines(products: list[dict[str, Any]], site_base: str) -> str:
    data = load_deadlines_data()
    rows = data.get("deadlines", [])
    parts = [
        '<div class="eyebrow">Migration deadlines</div>',
        "<h1>Post-quantum cryptography deadlines</h1>",
        '<p class="lede">Who requires what, and by when, with a link to the primary source and the date the source was checked. '
        'Guidance and corporate targets are labelled in the text. This page lists requirements, not forecasts.</p>',
        f'<div class="callout"><strong>Sources checked:</strong> {esc(data.get("checked_at", ""))}. '
        'The index does not set these deadlines; follow the linked source and your own regulator.</div>',
        '<h2 id="requirements">Requirements and guidance</h2>',
        deadline_rows_html(rows),
        '<div class="callout"><strong>How to use this:</strong> check what applies to your organisation, then use the '
        '<a href="/summary/">summary</a> and <a href="/sectors/">sector pages</a> to see the measured readiness of a typical stack. '
        '<code>pq-doctor</code> gives you a dated record of your own systems.</div>',
    ]
    return shell(
        title="Post-quantum cryptography deadlines",
        description="Table of post-quantum cryptography deadlines and guidance from primary sources, with the date each source was checked.",
        products=products,
        active="deadlines",
        breadcrumbs=[("Overview", "/"), ("Deadlines", None)],
        body="".join(parts),
        toc=[("requirements", "Requirements and guidance")],
        canonical=f"{site_base}deadlines/",
        site_base=site_base,
    )


def render_sectors_index(products: list[dict[str, Any]], site_base: str) -> str:
    data = load_sectors_data().get("sectors") or {}
    parts = [
        '<div class="eyebrow">Sector views</div>',
        "<h1>Post-quantum readiness by sector</h1>",
        '<p class="lede">Each sector page shows the measured readiness of a typical stack drawn only from existing index data, plus the deadlines that apply. No forecasts or sector scores.</p>',
    ]
    for slug, info in data.items():
        parts.append(
            f'<div class="callout"><strong><a href="/sectors/{esc(slug)}/">{esc(info.get("name", slug))}</a></strong> '
            f'{esc(info.get("summary", ""))}</div>'
        )
    parts.append('<div class="callout">Sector pages use measured rows only. Vendor appliance statements are shown separately on the <a href="/appliances/">appliances page</a>.</div>')
    return shell(
        title="Post-quantum readiness by sector",
        description="Measured post-quantum readiness of typical stacks for financial services, insurance, healthcare, government, critical infrastructure and manufacturing.",
        products=products,
        active="sectors",
        breadcrumbs=[("Overview", "/"), ("By sector", None)],
        body="".join(parts),
        canonical=f"{site_base}sectors/",
        site_base=site_base,
    )


def render_sector_page(
    slug: str,
    info: dict[str, Any],
    products: list[dict[str, Any]],
    results: dict[str, dict[str, Any]],
    site_base: str,
    typical_versions: dict[str, str] | None = None,
) -> str:
    by_id = {p["id"]: p for p in products}
    product_ids = [str(x) for x in info.get("products") or []]
    table_ids = [pid for pid in product_ids if pid in by_id]
    counts = {"ready_default": 0, "ready_config": 0, "not_ready": 0, "untested": 0}
    rows_html: list[str] = []
    typical_versions = typical_versions or {}
    for pid in table_ids:
        product = by_id[pid]
        versions = lib.product_versions(product)
        preferred = str(typical_versions.get(pid) or "")
        if not preferred or preferred not in versions:
            lts = [str(v) for v in (product.get("lts_versions") or []) if str(v) in versions]
            if lts:
                preferred = sorted(lts, key=lib.version_sort_key)[-1]
            else:
                preferred = lib.latest_version(product) or ""
        version = preferred or (lib.latest_version(product) or "")
        info_p = lib.headline_for_version(product, version, results) if version else {"headline": lib.HEADLINE_UNTESTED}
        headline = info_p.get("headline", lib.HEADLINE_UNTESTED)
        key = "ready_default" if headline == lib.HEADLINE_READY_DEFAULT else "ready_config" if headline == lib.HEADLINE_READY_CONFIG else "not_ready" if headline == lib.HEADLINE_NOT_READY else "untested"
        counts[key] += 1
        kex = str(info_p.get("key_exchange") or "")
        lts_mark = lts_badge() if version and lib.is_lts(product, version) else ""
        version_html = f'{esc(version_rolling_label(product, version, results) if version else "n/a")}{lts_mark}'
        product_url = version_url(product, version) if version else product_latest_url(product)
        rows_html.append(
            f'<tr class="is-clickable"><td><a class="row-link" href="{esc(product_url)}"><strong>{esc(product["name"])}</strong></a></td>'
            f'<td>{version_html}</td>'
            f'<td>{headline_pill(headline)}</td>'
            f'<td>{f"<code>{esc(kex)}</code>" if kex else "<span class=muted>none</span>"}</td></tr>'
        )
    deadlines = load_deadlines_data().get("deadlines", [])
    applicable = [r for r in deadlines if "all" in (r.get("sectors") or []) or slug in (r.get("sectors") or [])]
    specific = [r for r in deadlines if slug in (r.get("sectors") or [])]
    stack_names = ", ".join(by_id[pid]["name"] for pid in table_ids)
    sector_note = str(info.get("sector_note") or "").strip()
    if sector_note.startswith("Sector-specific rows:"):
        sector_note = sector_note[len("Sector-specific rows:"):].strip()
    parts = [
        f'<div class="eyebrow">Sector view</div>',
        f"<h1>{esc(info.get('name', slug))}: measured post-quantum readiness</h1>",
        f'<p class="lede">{esc(info.get("summary", ""))}</p>',
        f'<div class="callout"><strong>Typical stack:</strong> {esc(stack_names)}.</div>',
    ]
    if sector_note:
        parts.append(f'<div class="callout"><strong>Sector note:</strong> {esc(sector_note)}</div>')
    parts += [
        '<div class="stats-grid">'
        f'<div class="stat-card"><div class="stat-value">{counts["ready_default"]}</div><div class="stat-label">PQ ready by default</div></div>'
        f'<div class="stat-card"><div class="stat-value">{counts["ready_config"]}</div><div class="stat-label">PQ ready after configuration</div></div>'
        f'<div class="stat-card"><div class="stat-value">{counts["not_ready"]}</div><div class="stat-label">Not PQ ready</div></div>'
        '</div>',
        f'<div class="callout"><strong>Signature verdicts:</strong> {esc(signature_counts_text([by_id[pid] for pid in table_ids], results, include_cases=False))}</div>',
        '<h2 id="typical">Typical stack measured readiness</h2>',
        '<p class="section-lead">Rows use an LTS version where the product defines one, otherwise a conservative supported line. LTS badges follow the product definition. Click a product version for evidence and signed receipt.</p>',
        '<div class="table-wrap"><table><thead><tr><th>Product</th><th>Typical version</th><th>Headline</th><th>Key exchange</th></tr></thead><tbody>'
        + "".join(rows_html) + "</tbody></table></div>",
        '<h2 id="deadlines">Deadlines that apply</h2>',
        f'<p class="section-lead">{len(applicable)} row(s) from the <a href="/deadlines/">deadlines page</a> apply to all sectors or specifically to this sector. '
        + (f'{len(specific)} sector-specific row(s) are included.' if specific else 'No sector-specific deadline was found in the official sources checked; general requirements are shown.')
        + '</p>',
        deadline_rows_html(applicable),
        '<div class="callout"><strong>Related:</strong> <a href="/sectors/">All sector pages</a> · '
        '<a href="/summary/">Summary for decision makers</a> · <a href="/deadlines/">Deadlines and sources</a> · '
        '<a href="/appliances/">Documented network appliances</a></div>',
    ]
    return shell(
        title=f"{info.get('name', slug)} post-quantum readiness",
        description=f"Measured post-quantum readiness of a typical {info.get('name', slug)} stack and the deadlines that apply.",
        products=products,
        active="sectors",
        breadcrumbs=[("Overview", "/"), ("By sector", "/sectors/"), (info.get("name", slug), None)],
        body="".join(parts),
        toc=[("typical", "Typical stack"), ("deadlines", "Deadlines")],
        canonical=f"{site_base}sectors/{slug}/",
        site_base=site_base,
    )


def render_appliances(products: list[dict[str, Any]], site_base: str) -> str:
    data = load_appliances_data()
    rows = data.get("appliances", [])
    parts = [
        '<div class="eyebrow">Documented evidence</div>',
        "<h1>Network appliances: documented vendor statements</h1>",
        '<p class="lede">Firewalls, VPN gateways and SD-WAN products from major vendors. These products cannot run in the index CI harness. '
        'Each row is recorded at evidence level <strong>documented</strong> and links to the vendor&rsquo;s own documentation for the claim. '
        'These are not measured verdicts.</p>',
        '<div class="callout"><strong>Separate from measured rows:</strong> the index never turns a vendor statement into a measured verdict. '
        'A product appears here only with a link to the vendor source. See <a href="/appliances/submit/">how a vendor submits reproducible evidence</a>.</div>',
        '<h2>Documented appliance statements</h2>',
        '<div class="table-wrap"><table><thead><tr><th>Vendor</th><th>Product</th><th>Category</th><th>Claim</th><th>Source</th><th>Checked</th><th>Evidence</th></tr></thead><tbody>',
    ]
    for row in rows:
        parts.append(
            f'<tr><td><strong>{esc(row.get("vendor", ""))}</strong></td>'
            f'<td>{esc(row.get("product", ""))}</td>'
            f'<td>{esc(str(row.get("category", "")).replace("-", " "))}</td>'
            f'<td>{esc(row.get("claim", ""))}</td>'
            f'<td><a href="{esc(row.get("url", ""))}" target="_blank" rel="noopener">Vendor documentation</a></td>'
            f'<td>{esc(row.get("checked_at", ""))}</td>'
            f'<td><span class="status status-unknown">{esc(row.get("evidence_level", "documented"))}</span></td></tr>'
        )
    parts.append("</tbody></table></div>")
    parts.append('<div class="callout">Measured products with real handshakes are on the <a href="/">overview</a>. '
                 'OpenVPN and WireGuard product definitions are listed where measured; missing probes are documented on the methodology page and in the project issues.</div>')
    return shell(
        title="Network appliances: documented post-quantum statements",
        description="Documented vendor statements for post-quantum cryptography in firewalls, VPN gateways and SD-WAN products, shown separately from measured index rows.",
        products=products,
        active="appliances",
        breadcrumbs=[("Overview", "/"), ("Appliances", None)],
        body="".join(parts),
        canonical=f"{site_base}appliances/",
        site_base=site_base,
    )


def render_appliance_submit(products: list[dict[str, Any]], site_base: str) -> str:
    parts = [
        '<div class="eyebrow">Vendor evidence</div>',
        "<h1>Submit reproducible evidence for a network appliance</h1>",
        '<p class="lede">The index accepts evidence that a reviewer can rerun. Documented vendor statements are shown apart from measured rows; measured rows require a reproducible harness run.</p>',
        '<h2>What to include</h2>',
        '<ol>'
        '<li><strong>Artifact identity:</strong> vendor, product family, exact firmware or software version, build, and hardware model if relevant.</li>'
        '<li><strong>Claim:</strong> one factual sentence about the negotiated key exchange or documented support for a named algorithm, with no marketing wording.</li>'
        '<li><strong>Vendor source:</strong> a public documentation, release note or administration guide URL. For a documented row, the claim must be supported by that page.</li>'
        '<li><strong>Reproduction:</strong> exact commands, configuration snippet (redact keys and secrets), and raw output from a real handshake or protocol exchange.</li>'
        '<li><strong>Run link:</strong> a public CI run, script or test image digest. Every measured index case links a CI run and a raw pq-doctor report.</li>'
        '<li><strong>Scope limits:</strong> what was not tested, which model or mode differs, and any required licence or feature flag.</li>'
        '</ol>',
        '<h2>How to submit</h2>',
        '<p>Open a public issue in the repository using the <a href="https://github.com/fakiolinho/pq-doctor/issues/new?template=8_vendor_evidence.yml" target="_blank" rel="noopener">vendor evidence issue template</a>. '
        'Do not send credentials, private keys or vulnerability details; those go through the security process in <a href="/.well-known/security.txt">security.txt</a>.</p>',
        '<h2>What happens next</h2>',
        '<p>A maintainer checks the source link, asks for a harness case when the product can be measured, and records either a measured case with CI evidence or a documented row with the vendor link. '
        'Claims without a reproducible source are not published.</p>',
        '<div class="callout"><strong>Current documented rows:</strong> <a href="/appliances/">network appliances</a>. '
        '<strong>Measured products:</strong> <a href="/">overview</a>.</div>',
    ]
    return shell(
        title="Submit vendor evidence",
        description="How a network appliance vendor submits reproducible post-quantum evidence to the Post-Quantum Index.",
        products=products,
        active="appliances",
        breadcrumbs=[("Overview", "/"), ("Appliances", "/appliances/"), ("Submit evidence", None)],
        body="".join(parts),
        canonical=f"{site_base}appliances/submit/",
        site_base=site_base,
    )


def render_changelog(products: list[dict[str, Any]], entries: list[dict[str, Any]], site_base: str) -> tuple[str, str]:
    sorted_entries = sorted(entries, key=lambda e: (str(e.get("date", "")), str(e.get("key", ""))), reverse=True)
    parts = [
        '<div class="eyebrow">Change log</div>',
        "<h1>Every verdict change, with its cause</h1>",
        '<p class="lede">Corrections stay visible. A software change, a pq-doctor fix and a harness correction are recorded separately. '
        '<a class="button secondary" href="/changelog.xml">RSS feed</a></p>',
        '<div class="callout"><strong>Why case dates differ on 2026-12-30:</strong> 170 server cases kept their '
        '2026-12-29 results because server images and configuration did not change; 126 client cases were rerun on '
        '2026-12-30 to add the ML-DSA chain controls and certificate-extension capture. The two dates are intentional.</div>',
    ]
    if not sorted_entries:
        parts.append('<div class="empty-state">No verdict changes recorded yet.</div>')
    else:
        parts.append('<div class="timeline">')
        for entry in sorted_entries:
            key = str(entry.get("key", ""))
            product_id = key.split("/", 1)[0]
            product_name = next((p["name"] for p in products if p["id"] == product_id), product_id)
            run = f'<a href="{esc(entry["run_url"])}" target="_blank" rel="noopener">CI run</a>' if entry.get("run_url") else ""
            parts.append(
                '<div class="timeline-item">'
                f'<div class="timeline-date">{esc(entry.get("date", ""))}</div>'
                f'<div class="timeline-title"><a href="/{esc(product_id)}/{esc(str(entry.get("key", "")).split("/")[1] if "/" in str(entry.get("key", "")) else "")}/">{esc(product_name)}</a>: {esc(entry.get("from", ""))} → {esc(entry.get("to", ""))}</div>'
                f'<div class="timeline-body"><code>{esc(key)}</code> · cause: {esc(entry.get("cause") or "pending")}'
                f'{(" · " + esc(entry.get("note"))) if entry.get("note") else ""} {run}</div></div>'
            )
        parts.append("</div>")
    body = "".join(parts)
    page = shell(
        title="Changelog",
        description="Every verdict change in the Post-Quantum Index, with its cause and run link.",
        products=products,
        active="changelog",
        breadcrumbs=[("Overview", "/"), ("Changelog", None)],
        body=body,
        canonical=f"{site_base}changelog/",
        site_base=site_base,
    )
    now = datetime.now(timezone.utc)
    items = []
    for entry in sorted_entries:
        key = str(entry.get("key", ""))
        date = str(entry.get("date", ""))
        try:
            dt = lib.parse_datetime(date + "T00:00:00Z" if len(date) == 10 else date) or now
        except ValueError:
            dt = now
        title = f"{key}: {entry.get('from', '')} → {entry.get('to', '')}"
        desc = " ".join(p for p in [f"Cause: {entry.get('cause') or 'pending'}.", str(entry.get("note") or ""), str(entry.get("run_url") or "")] if p)
        items.append(
            "    <item>\n"
            f"      <title>{esc(title)}</title>\n"
            f"      <link>{esc(str(entry.get('run_url') or site_base + 'changelog/'))}</link>\n"
            f'      <guid isPermaLink="false">{esc(key + ":" + date)}</guid>\n'
            f"      <pubDate>{format_datetime(dt)}</pubDate>\n"
            f"      <description>{esc(desc)}</description>\n"
            "    </item>"
        )
    rss = (
        '<?xml version="1.0" encoding="UTF-8"?>\n<rss version="2.0">\n  <channel>\n'
        "    <title>Post-Quantum Index changelog</title>\n"
        f"    <link>{esc(site_base)}changelog/</link>\n"
        "    <description>Verdict changes in the Post-Quantum Index</description>\n"
        f"    <lastBuildDate>{format_datetime(now)}</lastBuildDate>\n"
        + ("\n".join(items) + "\n" if items else "")
        + "  </channel>\n</rss>\n"
    )
    return page, rss


def load_reports() -> list[dict[str, Any]]:
    reports: list[dict[str, Any]] = []
    if not REPORTS_DIR.exists():
        return reports
    for path in sorted(REPORTS_DIR.glob("*.md")):
        text = path.read_text(encoding="utf-8")
        meta: dict[str, Any] = {}
        body = text
        if text.startswith("---"):
            parts = text.split("---", 2)
            if len(parts) == 3:
                meta = yaml.safe_load(parts[1]) or {}
                body = parts[2].lstrip("\n")
        reports.append({
            "slug": path.stem,
            "title": str(meta.get("title") or path.stem),
            "description": str(meta.get("description") or ""),
            "published_at": str(meta.get("published_at") or ""),
            "status": str(meta.get("status") or "verified"),
            "products": [str(x) for x in (meta.get("products") or [])],
            "cases": [str(x) for x in (meta.get("cases") or [])],
            "verification": str(meta.get("verification") or ""),
            "featured": bool(meta.get("featured")),
            "body": body,
        })
    reports.sort(key=lambda r: (bool(r["featured"]), r["published_at"], r["slug"]), reverse=True)
    return reports


REPORT_STATUS_LABELS = {
    "verified": "Verified report",
    "self-check": "Self-check",
}


def report_status_label(status: str) -> str:
    return REPORT_STATUS_LABELS.get(str(status or "verified"), str(status or "verified").replace("-", " ").capitalize())


def render_markdown_with_engine(body: str):
    md = markdown.Markdown(extensions=["tables", "fenced_code", "toc"])
    rendered = md.convert(body)

    def replace_code(match):
        lang = match.group(1) or ""
        code = html.unescape(match.group(2))
        if lang in ("", "text", "txt", "console", "output", "terminal"):
            lang = "console"
        return code_block(code, language=lang)

    rendered = re.sub(
        r'<pre><code(?:\s+class="language-([^"]+)")?>(.*?)</code></pre>',
        replace_code,
        rendered,
        flags=re.S,
    )
    rendered = re.sub(
        r'(<table>.*?</table>)',
        r'<div class="table-wrap">\1</div>',
        rendered,
        flags=re.S,
    )
    return rendered, md


def render_markdown_body(body: str) -> str:
    return render_markdown_with_engine(body)[0]


def render_report_evidence(slug: str, cases: list[str], results: dict[str, dict[str, Any]]) -> str:
    rows: list[str] = []
    for key in cases:
        result = results.get(key)
        if not result:
            continue
        product_id = str(result.get("id") or key.split("/", 1)[0])
        version = str(result.get("version") or "")
        page = f"/{product_id}/{version}/" if version else f"/{product_id}/"
        raw_url = raw_report_url(result)
        links = [f'<a href="{esc(page)}">Version page</a>']
        if raw_url:
            links.append(f'<a href="{esc(raw_url)}" target="_blank" rel="noopener">Raw report</a>')
        if result.get("run_url"):
            links.append(f'<a href="{esc(result["run_url"])}" target="_blank" rel="noopener">CI run</a>')
        kex_value = str(result.get("key_exchange") or "")
        kex_cell = f'<code class="kex-value">{esc(kex_value)}</code>' if kex_value else '<span class="muted">n/a</span>'
        rows.append(
            f'<tr><td><code>{esc(key)}</code></td>'
            f'<td>{status_pill(result.get("verdict"))}'
            f'<span class="row-evidence">evidence: {esc(result.get("evidence_level") or "n/a")}</span></td>'
            f'<td>{kex_cell}</td>'
            f'<td><span class="table-links">{" · ".join(links)}</span></td></tr>'
        )
    if not rows:
        return ""
    return (
        '<h2 id="evidence">Evidence</h2>'
        '<p class="section-lead">Measured cases and raw pq-doctor reports behind this report. '
        'Every row is covered by the signed data snapshot.</p>'
        '<div class="table-wrap"><table><thead><tr>'
        '<th>Case</th><th>Verdict</th><th>Key exchange</th><th>Evidence</th>'
        '</tr></thead><tbody>' + "".join(rows) + '</tbody></table></div>'
        f'<p class="small muted">Independent verification transcript: '
        f'<a href="/data/evidence/{esc(slug)}.json"><code>/data/evidence/{esc(slug)}.json</code></a>. '
        'Verify the published dataset and this evidence transcript yourself: '
        '<a href="/data/#signed">signed snapshot and verifier</a>.</p>'
    )


def render_reports_index(
    products: list[dict[str, Any]],
    reports: list[dict[str, Any]],
    base: str,
) -> str:
    parts = [
        '<div class="eyebrow">Reports</div>',
        '<h1>Verified reports and developer self-checks</h1>',
        '<p class="lede">Verified reports start from measured index cases, link the raw pq-doctor reports, '
        'and add an independent verification with a second tool where applicable. Self-checks are run by the '
        'pq-doctor developers against external datasets and carry their own label. Reports describe the exact '
        'pinned artifacts tested, not every build of the software.</p>',
    ]
    if not reports:
        parts.append('<div class="empty-state">No reports published yet.</div>')
    else:
        verified = [r for r in reports if str(r.get("status") or "verified") == "verified"]
        selfchecks = [r for r in reports if str(r.get("status") or "verified") != "verified"]
        for label, group in (("Verified reports", verified), ("Self-checks by the pq-doctor developers", selfchecks)):
            if not group:
                continue
            parts.append(f'<h2>{esc(label)}</h2><div class="report-list">')
            for report in group:
                product_names = []
                for pid in report["products"]:
                    product = next((p for p in products if p["id"] == pid), None)
                    product_names.append(product["name"] if product else pid)
                featured = ' <span class="lts-badge">Featured</span>' if report.get("featured") else ""
                meta_parts = [str(report["published_at"])]
                if product_names:
                    meta_parts.append(", ".join(product_names))
                meta_parts.append(report_status_label(str(report.get("status") or "verified")))
                parts.append(
                    f'<a class="report-card" href="/reports/{esc(report["slug"])}/">'
                    f'<div class="report-title">{esc(report["title"])}{featured}</div>'
                    f'<div class="report-summary">{esc(report["description"])}</div>'
                    f'<div class="report-meta">{esc(" · ".join(meta_parts))}</div></a>'
                )
            parts.append('</div>')
    return shell(
        title="Reports",
        description="Verified post-quantum findings backed by measured cases, raw reports and independent verification, plus developer self-checks labelled separately.",
        products=products,
        active="reports",
        breadcrumbs=[("Overview", "/"), ("Reports", None)],
        body="".join(parts),
        canonical=f"{base}reports/",
        site_base=base,
    )


def render_requests(products: list[dict[str, Any]], base: str) -> str:
    data = yaml.safe_load((ROOT / "index" / "requests.yaml").read_text(encoding="utf-8")) or {}
    suggestions = data.get("suggestions") or []
    sources = data.get("sources") or {}
    new_issue = "https://github.com/fakiolinho/pq-doctor/issues/new?template=7_product_request.yml"
    parts = [
        '<div class="eyebrow">Product requests</div>',
        '<h1>Request a product or vote on what comes next</h1>',
        '<p class="lede">Coverage is driven by real deployments. Open a request with the product and artifact '
        'you run, or add a thumbs up reaction to an existing request on GitHub.</p>',
        '<div class="button-row">'
        f'<a class="button" href="{esc(new_issue)}" target="_blank" rel="noopener">Request a product</a>'
        '<a class="button secondary" href="https://github.com/fakiolinho/pq-doctor/issues?q=label%3Aproduct-request" target="_blank" rel="noopener">Open requests on GitHub</a>'
        '</div>',
        '<h2>Open requests</h2>',
        '<p class="small muted">Votes are the number of thumbs up reactions on each GitHub issue. '
        'The list is loaded from GitHub in your browser.</p>',
        '<div id="request-issues"><p class="small muted">Loading requests from GitHub…</p></div>',
        '<h2>Suggested products not measured yet</h2>',
        '<p class="small muted">Candidates from public usage rankings where available. These are usage signals for '
        'prioritizing coverage, not readiness verdicts or security scores.</p>',
    ]
    if sources:
        parts.append('<ul class="request-sources">')
        for source_id, source in sources.items():
            if not isinstance(source, dict):
                continue
            name = str(source.get("name") or source_id)
            url = str(source.get("url") or "")
            metric = str(source.get("metric") or "")
            coverage = str(source.get("coverage") or "")
            captured = str(source.get("captured_at") or "")
            link = f'<a href="{esc(url)}" target="_blank" rel="noopener"><strong>{esc(name)}</strong></a>' if url else f'<strong>{esc(name)}</strong>'
            detail = " ".join(part for part in (metric, coverage) if part)
            captured_html = f' <span class="recent-meta">captured {esc(captured)}</span>' if captured else ""
            parts.append(f'<li>{link}: {esc(detail)}{captured_html}</li>')
        parts.append('</ul>')
        popularity_path = ROOT / "index" / "popularity.json"
        if popularity_path.exists():
            parts.append(
                '<p class="small muted">Full source snapshot with ranked entries: '
                '<a href="/data/popularity.json"><code>/data/popularity.json</code></a>. '
                'Use the source rankings to expand the backlog toward the top 500 products and services.</p>'
            )
    parts.append('<div class="request-list">')
    for item in suggestions:
        name = str(item.get("name") or item.get("id") or "")
        category = str(item.get("category") or "")
        reason = str(item.get("reason") or "")
        homepage = str(item.get("homepage") or "")
        title = f"[Product request] {name}"
        body = f"Product and version line: {name}\n"
        link = new_issue + "&" + urlencode({"title": title, "body": body})
        home_html = (
            f'<a href="{esc(homepage)}" target="_blank" rel="noopener">Project site</a>'
            if homepage
            else ""
        )
        usage_html = ""
        usage_source_id = str(item.get("usage_source") or "")
        source = sources.get(usage_source_id) if isinstance(sources, dict) else None
        if usage_source_id and isinstance(source, dict):
            source_name = str(source.get("name") or usage_source_id)
            rank = item.get("usage_rank")
            detail = str(item.get("usage_detail") or "")
            label = f"{source_name} #{rank}" if rank is not None else source_name
            usage_url = str(item.get("usage_url") or source.get("url") or "")
            label_html = (
                f'<a href="{esc(usage_url)}" target="_blank" rel="noopener">{esc(label)}</a>'
                if usage_url
                else esc(label)
            )
            detail_html = f' <span class="muted">({esc(detail)})</span>' if detail else ""
            usage_html = f' <span class="request-rank">{label_html}{detail_html}</span>'
        parts.append(
            '<div class="request-item request-suggestion">'
            f'<div class="request-main"><strong>{esc(name)}</strong> '
            f'<span class="recent-meta">{esc(category)}{usage_html}</span>'
            f'<span class="request-excerpt">{esc(reason)}</span></div>'
            f'<div class="request-actions">{home_html}'
            f'<a href="{esc(link)}" target="_blank" rel="noopener">Open request</a></div></div>'
        )
    parts.append('</div>')
    return shell(
        title="Request a product",
        description="Request a product or version for the Post-Quantum Index and vote on open requests.",
        products=products,
        active="requests",
        breadcrumbs=[("Overview", "/"), ("Requests", None)],
        body="".join(parts),
        canonical=f"{base}requests/",
        site_base=base,
        scripts='<script src="/assets/requests.js" defer></script>',
    )


def plain_notice_text(markdown_text: str) -> str:
    text = re.sub(r"```[a-zA-Z0-9_-]*\n(.*?)```", lambda m: m.group(1), markdown_text, flags=re.S)
    text = re.sub(r"`([^`]+)`", lambda m: m.group(1), text)
    text = re.sub(r"\[([^\]]+)\]\(([^)]+)\)", lambda m: f"{m.group(1)} ({m.group(2)})", text)
    text = re.sub(r"^#+\s*", "", text, flags=re.M)
    return text.strip()


def render_notices(products: list[dict[str, Any]], base: str) -> str:
    drafts = lib.load_notice_drafts()
    parts = [
        '<div class="eyebrow">Notices</div>',
        '<h1>Prepared notices for verified findings</h1>',
        f'<p class="lede">{len(drafts)} plain-language notices for products with a verified finding. Records stay marked '
        '<strong>prepared</strong> until the maintainer sends them; nothing on this page claims a notice was sent.</p>',
    ]
    if not drafts:
        parts.append('<div class="empty-state">No notice drafts yet.</div>')
    for draft in drafts:
        report = draft.get("report", "")
        links = []
        for contact in draft.get("contacts", []):
            product = next((p for p in products if p["id"] == contact["product"]), None)
            name = esc(product["name"] if product else contact.get("name") or contact["product"])
            url = str(contact.get("contact") or "")
            href = url if url.startswith(("http://", "https://")) else (f"mailto:{url}" if url else "")
            contact_html = f'<a href="{esc(href)}" target="_blank" rel="noopener">{esc(url)}</a>' if href else "n/a"
            notified = contact.get("notified_at")
            state = "notified " + esc(notified) if notified else "prepared, not sent"
            public = ""
            if contact.get("public_thread"):
                public = (
                    f' <span class="muted">Public thread: '
                    f'<a href="{esc(contact["public_thread"])}" target="_blank" rel="noopener">{esc(contact["public_thread"])}</a>'
                    + (f' ({esc(contact["public_answer"])})' if contact.get("public_answer") else "")
                    + '</span>'
                )
            links.append(f'<li><strong>{name}</strong>: {contact_html} <span class="muted">({state})</span>{public}</li>')
        parts.append(
            f'<section class="notice-card" id="{esc(draft["slug"])}">'
            f'<div class="notice-head"><h2>{esc(draft["subject"])}</h2>'
            f'<span class="status status-unknown">{esc(draft["status"])}</span></div>'
            f'<p class="small muted">Report: <a href="/reports/{esc(report)}/">{esc(report)}</a></p>'
            f'<ul class="notice-contacts">{"".join(links)}</ul>'
            + render_markdown_body(draft["body"])
            + '<details class="notice-plain"><summary>Plain-text version for sending</summary>'
            + code_block(plain_notice_text(draft["body"]), copy_id=f"notice-{draft['slug']}", language="text")
            + '</details></section>'
        )
    return shell(
        title="Notices",
        description="Prepared notices for verified Post-Quantum Index findings with real defects or configuration limits.",
        products=products,
        active="notices",
        breadcrumbs=[("Overview", "/"), ("Notices", None)],
        body="".join(parts),
        canonical=f"{base}notices/",
        site_base=base,
    )


def render_report(
    products: list[dict[str, Any]],
    report: dict[str, Any],
    results: dict[str, dict[str, Any]],
    base: str,
    config: dict[str, Any] | None = None,
) -> str:
    report_config = config or {}
    dataset_fields = dataset_citation_fields(report_config)
    dataset_doi = dataset_fields["doi"]
    software_doi = normalize_doi(report_config.get("software_doi"))
    status = str(report.get("status") or "verified")
    status_label = report_status_label(status)
    status_class = "status-ready" if status == "verified" else "status-unknown"
    snapshot_date, short_sha = citation_snapshot()
    report_url = f"{base}reports/{report['slug']}/"
    report_title = f"Post-Quantum Index report: {report['title']}"
    report_year = citation_year(str(report.get("published_at") or snapshot_date))
    cite_plain = (
        f"{AUTHOR_CITE} ({report_year}). {report_title}. "
        f"Snapshot {snapshot_date}, sha256 {short_sha}. {report_url}"
    )
    cite_bibtex = row_bibtex(
        bibtex_key("pqindex_report", report["slug"]),
        report_url,
        snapshot_date,
        short_sha,
        title=report_title,
        year=report_year,
        dataset_doi=dataset_doi,
        dataset_version_doi=dataset_fields["version_doi"],
        dataset_version=dataset_fields["version"],
    )
    body = (
        f'<div class="eyebrow">{esc(status_label)} · {esc(report["published_at"])}</div>'
        f'<h1>{esc(report["title"])}</h1>'
        f'<p class="lede">{esc(report["description"])}</p>'
        '<div class="meta-row">'
        f'<span class="status {status_class}">{esc(status_label)}</span>'
        f'<span class="meta-chip">Verification: <strong>{esc(report["verification"])}</strong></span>'
        '</div>'
        + (
            f'<div class="callout"><strong>Prepared notice:</strong> '
            f'<a href="/notices/#{esc(report["slug"])}">notice draft</a> for the affected product.</div>'
            if any(d.get("report") == report["slug"] for d in lib.load_notice_drafts())
            else ""
        )
        + render_markdown_body(report["body"])
        + render_report_evidence(report["slug"], report["cases"], results)
        + render_cite_section(
            plain_text=cite_plain,
            bibtex=cite_bibtex,
            cff_href="/data/CITATION.cff",
            dataset_doi=dataset_doi,
            dataset_version_doi=dataset_fields["version_doi"],
            dataset_version=dataset_fields["version"],
            software_doi=software_doi,
            copy_prefix=f"cite-report-{report['slug']}",
            include_software_link=True,
        )
    )
    return shell(
        title=report["title"],
        description=report["description"],
        products=products,
        active="reports",
        breadcrumbs=[("Overview", "/"), ("Reports", "/reports/"), (report["title"], None)],
        body=body,
        toc=[],
        canonical=f"{base}reports/{report['slug']}/",
        site_base=base,
        article_published=report["published_at"],
        article_modified=report["published_at"],
        og_type="article",
        citation_title=report["title"],
        citation_author="Fakiolas, Marios",
        citation_publication_date=str(report["published_at"]),
        og_image=(
            SOCIAL_CARD_REPORT_CRYPTO_POLICY
            if report["slug"] == CRYPTO_POLICY_REPORT_SLUG
            else (SOCIAL_CARD_REPORT_ENDPOINTS if report["slug"] == ENDPOINTS_REPORT_SLUG else "")
        ),
        og_image_alt=(
            "Verified report: Amazon Linux 2023, CentOS Stream 9 and Rocky Linux 9 leave ML-KEM off by default in the crypto policy."
            if report["slug"] == CRYPTO_POLICY_REPORT_SLUG
            else (
                (lambda stats, counts: (
                    f"Verified report: {stats['ready']} of {stats['total']} public TLS services are PQ ready "
                    f"in the {stats['date']} run; {counts[0]} of {counts[1]} measured product cases are not."
                ))(endpoint_run_stats(), transport_case_counts(results))
                if report["slug"] == ENDPOINTS_REPORT_SLUG
                else ("Post-Quantum Index self-check" if status == "self-check" else "Post-Quantum Index verified report")
            )
        ),
        structured_data=[{
            "@type": "TechArticle",
            "@id": f"{base}reports/{report['slug']}/#article",
            "headline": report["title"],
            "description": report["description"],
            "datePublished": report["published_at"],
            "dateModified": report["published_at"],
            "inLanguage": "en",
            "author": {"@type": "Organization", "name": "HelloWorld PC", "url": "https://helloworldpc.com/"},
            "publisher": {"@id": f"{base.rstrip('/')}/#organization"},
            "mainEntityOfPage": f"{base}reports/{report['slug']}/",
            "isAccessibleForFree": True,
            "about": [{"@type": "SoftwareApplication", "name": p} for p in report.get("products", [])],
        }],
    )


def render_methodology(products: list[dict[str, Any]], site_base: str) -> str:
    source = (ROOT / "docs" / "pq-index" / "methodology.md").read_text(encoding="utf-8")
    if source.startswith("---"):
        source = source.split("---", 2)[2]
    rendered, md = render_markdown_with_engine(source)
    rendered = rendered.replace('href="data.md"', 'href="/data/"')
    rendered = rendered.replace('href="index.md"', 'href="/"')
    rendered = rendered.replace('href="methodology.md"', 'href="/methodology/"')
    toc = [(token["id"], token["name"]) for token in md.toc_tokens]
    return shell(
        title="Methodology",
        description="How the Post-Quantum Index defines, measures, ages and disputes each verdict.",
        products=products,
        active="methodology",
        breadcrumbs=[("Overview", "/"), ("Methodology", None)],
        body=rendered,
        toc=toc,
        canonical=f"{site_base}methodology/",
        site_base=site_base,
    )


def signed_snapshot_section(site_base: str) -> str:
    manifest_path = snapshot.SIGNED_DIR / snapshot.MANIFEST_NAME
    sig_path = snapshot.SIGNED_DIR / snapshot.SIGNATURE_NAME
    if not manifest_path.exists() or not sig_path.exists():
        return ""
    manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    sig_meta = json.loads(sig_path.read_text(encoding="utf-8"))
    live = snapshot.build_manifest()
    matches = live.get("tree_sha256") == manifest.get("tree_sha256")
    status = (
        '<div class="callout"><strong>Current dataset matches the signed snapshot.</strong> '
        "Every published data file verified against this manifest.</div>"
        if matches
        else '<div class="callout"><strong>Signed snapshot is older than the current dataset.</strong> '
        "Re-sign with the operator keys to update it.</div>"
    )
    sigs = {item.get("algorithm"): item for item in sig_meta.get("signatures", [])}
    rows = [
        ("Snapshot generated", esc(manifest.get("generated_at") or "n/a")),
        ("Files / bytes", f"{manifest.get('file_count', 0)} files · {manifest.get('total_bytes', 0)} bytes"),
        ("Tree SHA-256", f'<code class="digest-value">{esc(manifest.get("tree_sha256", ""))}</code>'),
    ]
    for algo in ("Ed25519", "ML-DSA-65"):
        item = sigs.get(algo, {})
        rows.append((algo, f'<code class="digest-value">{esc(item.get("public_key_sha256", "n/a"))}</code>'))
    table = '<div class="table-wrap"><table><thead><tr><th>Signed snapshot</th><th>Value</th></tr></thead><tbody>'
    table += "".join(f"<tr><td>{label}</td><td>{value}</td></tr>" for label, value in rows)
    table += "</tbody></table></div>"
    links = (
        '<div class="button-row">'
        '<a class="button secondary" href="/data/signed/snapshot.json">snapshot.json</a>'
        '<a class="button secondary" href="/data/signed/snapshot.sig.json">snapshot.sig.json</a>'
        '<a class="button secondary" href="/data/signed/public-ed25519.pem">Ed25519 key</a>'
        '<a class="button secondary" href="/data/signed/public-mldsa65.pem">ML-DSA-65 key</a>'
        '<a class="button secondary" href="/data/signed/verify_index_snapshot.py">Verifier</a>'
        "</div>"
    )
    verify_cmd = (
        "curl -fsSLO https://postquantumindex.org/data/signed/verify_index_snapshot.py\n"
        "python3 verify_index_snapshot.py \\\n"
        "  --url https://postquantumindex.org/data/ \\\n"
        "  --openssl /path/to/openssl-3.5-or-newer"
    )
    return (
        '<h2 id="signed">Signed snapshot</h2>'
        '<p class="section-lead">The published dataset is hashed into a deterministic manifest '
        "and signed with both Ed25519 and the post-quantum ML-DSA-65 signature. "
        "The private keys stay with the operator; only the public keys and signatures are published.</p>"
        + status
        + table
        + links
        + '<p class="small muted">Verify the whole snapshot with OpenSSL 3.5+ (ML-DSA-65):</p>'
        + code_block(verify_cmd, copy_id="verify-snapshot", language="bash")
    )


def embed_state_css() -> str:
    return (
        "<style>body{font:14px/1.4 Inter,system-ui,sans-serif;margin:14px;color:#111827;background:#fff}"
        "a{color:inherit}table{border-collapse:collapse}th,td{padding:6px 9px;text-align:center;border:1px solid #e5e7eb}"
        "th:first-child,td:first-child{text-align:left;font-family:ui-monospace,Menlo,monospace;font-size:12px}"
        ".cell{display:inline-grid;place-items:center;width:24px;height:24px;border-radius:6px;font-weight:800;text-decoration:none}"
        ".s-ready{background:#dcfce7;color:#166534}.s-config{background:#fef9c3;color:#854d0e}"
        ".s-not_ready{background:#fee2e2;color:#991b1b}.s-partial{background:#fef3c7;color:#92400e}.s-unknown,.s-depends_on_base{background:#f3f4f6;color:#374151}"
        ".meta{color:#6b7280;font-size:12px;margin:0 0 8px}"
        ".rollup{display:block;margin-top:2px;padding:1px 4px;border-radius:4px;font-size:10px;font-weight:600}"
        "</style>"
    )


def render_embed_page(product: dict[str, Any], data_product: dict[str, Any], base: str) -> str:
    symbols = {"ready": "✓", "after_config": "◐", "partial": "◑", "not_ready": "✕", "unknown": "?", "depends_on_base": "~"}
    labels = {"ready": "PQ ready by default", "after_config": "PQ ready after configuration",
              "partial": "Partly PQ ready", "not_ready": "Not PQ ready", "unknown": "Unknown / untested",
              "depends_on_base": lib.HEADLINE_DEPENDS_ON_BASE_IMAGE}
    versions = data_product.get("versions") or []
    variants = []
    variant_labels: dict[str, str] = {}
    for version in versions:
        for cell in version.get("variants") or []:
            slug = str(cell.get("variant") or "")
            if slug not in variants:
                variants.append(slug)
            if slug and slug not in variant_labels:
                base_os = str(cell.get("base_os") or "")
                tls_library = str(cell.get("tls_library") or "")
                tls_version = str(cell.get("tls_library_version") or "")
                label = lib.human_base_os_name(base_os, variant=slug) if base_os else slug
                if tls_version:
                    label = f"{label} ({f'{tls_library} {tls_version}'.strip()})"
                variant_labels[slug] = label
    header = "".join(f"<th>{esc(variant_labels.get(v, v))}</th>" for v in variants)
    rows = []
    for version in versions:
        by_variant = {str(c.get("variant") or ""): c for c in version.get("variants") or []}
        cells = []
        for variant in variants:
            cell = by_variant.get(variant) or {"state": "unknown", "evidence_url": None}
            state = cell["state"]
            symbol = symbols.get(state, "?")
            if cell.get("evidence_url"):
                content = f'<a class="cell s-{esc(state)}" href="{esc(cell["evidence_url"])}" target="_blank" rel="noopener" title="{esc(labels.get(state, state))}" aria-label="{esc(labels.get(state, state))}">{symbol}</a>'
            else:
                content = f'<span class="cell s-{esc(state)}" title="{esc(labels.get(state, state))}">{symbol}</span>'
            cells.append(f"<td>{content}</td>")
        lts = " LTS" if version.get("lts") else ""
        rollup_note = ""
        if version.get("state") == "depends_on_base":
            message = str(version.get("headline") or lib.HEADLINE_DEPENDS_ON_BASE_IMAGE)
            rollup_note = (
                f'<span class="rollup s-depends_on_base" title="{esc(message)}">'
                f'{esc(message)}</span>'
            )
        rows.append(
            f'<tr><td><a href="{esc(version.get("url", ""))}" target="_blank" rel="noopener">{esc(version["version"])}{lts}</a>{rollup_note}</td>'
            + "".join(cells) + "</tr>"
        )
    title = f"{product['name']} post-quantum readiness"
    return (
        "<!doctype html>\n<html lang=\"en\"><head><meta charset=\"utf-8\">"
        "<meta name=\"viewport\" content=\"width=device-width,initial-scale=1\">"
        f"<meta name=\"robots\" content=\"noindex,follow\"><link rel=\"canonical\" href=\"{esc(base)}{esc(product['id'])}/\">"
        f"<title>{esc(title)}</title>{embed_state_css()}</head><body>"
        f'<p><strong><a href="{esc(base)}{esc(product["id"])}/" target="_blank" rel="noopener">{esc(product["name"])}</a></strong> '
        f'<span class="meta">{"usage-weighted share" if data_product.get("usage", {}).get("weighted") else "share of measured versions"}: {data_product.get("usage", {}).get("shares", {}).get("ready", 0)}% ready</span></p>'
        f'<table><thead><tr><th>Version</th>{header}</tr></thead><tbody>'
        + "".join(rows) + "</tbody></table>"
        '<p class="meta">✓ ready · ◐ after configuration · ◑ partly ready · ✕ not ready · ~ depends on base image · ? unknown · '
        f'<a href="{esc(base)}" target="_blank" rel="noopener">Post-Quantum Index</a></p>'
        "</body></html>\n"
    )


def render_test_your_client_page(products: list[dict[str, Any]], base: str) -> str:
    import json as _json
    shared = _json.loads((ROOT / "lab" / "hostnames.json").read_text(encoding="utf-8"))
    rows = []
    for h in shared["hostnames"]:
        rows.append(
            "<tr>"
            f"<td><code>{esc(h['hostname'])}</code></td>"
            f"<td>{esc(h['certificate'])}</td>"
            f"<td><code>{esc(', '.join(h['groups']))}</code></td>"
            f"<td>{esc(h['purpose'])}</td>"
            f"<td>{esc(', '.join(h['checks']))}</td>"
            "</tr>"
        )
    table = (
        "<div class=\"table-wrap\"><table><thead><tr>"
        "<th>Hostname</th><th>Certificate</th><th>Groups</th><th>Purpose</th><th>Checks</th>"
        "</tr></thead><tbody>" + "".join(rows) + "</tbody></table></div>"
    )
    openssl = (
        "# public hosts use the default trust store (no -CAfile)\n"
        "# hello: read back your ClientHello and the negotiated handshake\n"
        "printf 'GET /hello.json HTTP/1.1\\r\\nHost: hello.lab.postquantumindex.org\\r\\nConnection: close\\r\\n\\r\\n' | \\\n"
        "  openssl s_client -connect hello.lab.postquantumindex.org:443 \\\n"
        "    -servername hello.lab.postquantumindex.org -tls1_3 -groups X25519MLKEM768 -quiet\n\n"
        "# K3 retry path: hybrid in supported_groups, classical key share only\n"
        "openssl s_client -connect hello.lab.postquantumindex.org:443 \\\n"
        "  -servername hello.lab.postquantumindex.org -tls1_3 -groups X25519:X25519MLKEM768\n\n"
        "# K2: classical-only client against pq-only gets handshake_failure (alert 40)\n"
        "openssl s_client -connect pq-only.lab.postquantumindex.org:443 \\\n"
        "  -servername pq-only.lab.postquantumindex.org -tls1_3 -groups X25519\n\n"
        "# A2/A6: all ML-DSA-65 chain from the test CA; download its root, then use the local file\n"
        "curl -sS https://lab.postquantumindex.org/roots/mldsa65.pem -o mldsa65.pem\n"
        "printf 'GET /hello.json HTTP/1.1\\r\\nHost: mldsa65.lab.postquantumindex.org\\r\\nConnection: close\\r\\n\\r\\n' | \\\n"
        "  openssl s_client -connect mldsa65.lab.postquantumindex.org:443 \\\n"
        "    -servername mldsa65.lab.postquantumindex.org -tls1_3 \\\n"
        "    -CAfile mldsa65.pem -groups X25519MLKEM768 -quiet"
    )
    curl = (
        "# public hostnames use the default trust store (a public CA certificate)\n"
        "curl -sS --tlsv1.3 --tls-max 1.3 https://hello.lab.postquantumindex.org/hello.json | jq .\n\n"
        "# ML-DSA host: download that test root, then trust the local file for this request only\n"
        "curl -sS https://lab.postquantumindex.org/roots/mldsa65.pem -o mldsa65.pem\n"
        "curl -sS --tlsv1.3 --tls-max 1.3 --cacert mldsa65.pem \\\n"
        "  https://mldsa65.lab.postquantumindex.org/hello.json | jq .\n\n"
        "# mldsa87 only accepts SecP384r1MLKEM1024 and MLKEM1024\n"
        "curl -sS https://lab.postquantumindex.org/roots/mldsa87.pem -o mldsa87.pem\n"
        "curl -sS --tlsv1.3 --tls-max 1.3 --curves SecP384r1MLKEM1024 --cacert mldsa87.pem \\\n"
        "  https://mldsa87.lab.postquantumindex.org/hello.json | jq .\n\n"
        "# front door docs, OpenAPI, roots and status\n"
        "curl -sS https://lab.postquantumindex.org/status | jq .\n"
        "curl -sS https://lab.postquantumindex.org/openapi.json | jq ."
    )
    go = (
        "package main\n\nimport (\n\t\"crypto/tls\"\n\t\"crypto/x509\"\n\t\"fmt\"\n\t\"io\"\n\t\"net\"\n\t\"os\"\n)\n\n"
        "func main() {\n"
        "\troot, _ := os.ReadFile(\"mldsa65.pem\")\n"
        "\tpool := x509.NewCertPool(); pool.AppendCertsFromPEM(root)\n"
        "\tconn, err := tls.DialWithDialer(&net.Dialer{}, \"tcp\", \"mldsa65.lab.postquantumindex.org:443\", &tls.Config{\n"
        "\t\tServerName: \"mldsa65.lab.postquantumindex.org\", RootCAs: pool, MinVersion: tls.VersionTLS13,\n"
        "\t})\n"
        "\tif err != nil { panic(err) }\n\tdefer conn.Close()\n"
        "\tfmt.Fprintf(conn, \"GET /hello.json HTTP/1.1\\r\\nHost: mldsa65.lab.postquantumindex.org\\r\\nConnection: close\\r\\n\\r\\n\")\n"
        "\tbody, _ := io.ReadAll(conn); fmt.Println(string(body))\n}\n\n"
        "// Go 1.27 omits ML-DSA from signature_algorithms_cert (go.dev/issue/82536), so\n"
        "// it currently fails the ML-DSA hosts with handshake_failure; public hosts pass."
    )
    java = (
        "// Minimal JDK client: trust a test root, SNI, TLS 1.3, GET /hello.json\n"
        "CertificateFactory cf = CertificateFactory.getInstance(\"X.509\");\n"
        "KeyStore ks = KeyStore.getInstance(KeyStore.getDefaultType()); ks.load(null, null);\n"
        "try (InputStream in = Files.newInputStream(Path.of(\"mldsa65.pem\"))) {\n"
        "  int i = 0; for (Certificate c : cf.generateCertificates(in)) ks.setCertificateEntry(\"root\" + i++, c);\n"
        "}\n"
        "TrustManagerFactory tmf = TrustManagerFactory.getInstance(TrustManagerFactory.getDefaultAlgorithm());\n"
        "tmf.init(ks);\n"
        "SSLContext ctx = SSLContext.getInstance(\"TLSv1.3\"); ctx.init(null, tmf.getTrustManagers(), null);\n"
        "SSLSocket s = (SSLSocket) ctx.getSocketFactory().createSocket(\"mldsa65.lab.postquantumindex.org\", 443);\n"
        "SSLParameters p = s.getSSLParameters();\n"
        "p.setServerNames(Collections.singletonList(new SNIHostName(\"mldsa65.lab.postquantumindex.org\")));\n"
        "p.setProtocols(new String[]{\"TLSv1.3\"}); s.setSSLParameters(p); s.startHandshake();\n\n"
        "// JDK 21 has no ML-KEM groups and no ML-DSA certificate verification: the public\n"
        "// hosts complete TLS 1.3, pq-only and the ML-DSA/mixed hosts return handshake_failure."
    )
    python = (
        "import ssl, socket\n\n"
        "ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)\n"
        "ctx.minimum_version = ssl.TLSVersion.TLSv1_3\n"
        "ctx.load_verify_locations(cafile=\"mldsa65.pem\")\n"
        "with socket.create_connection((\"mldsa65.lab.postquantumindex.org\", 443), timeout=5) as raw:\n"
        "    with ctx.wrap_socket(raw, server_hostname=\"mldsa65.lab.postquantumindex.org\") as s:\n"
        "        s.sendall(b\"GET /hello.json HTTP/1.1\\r\\nHost: mldsa65.lab.postquantumindex.org\\r\\nConnection: close\\r\\n\\r\\n\")\n"
        "        data = b\"\"\n"
        "        while chunk := s.recv(65536):\n"
        "            data += chunk\n"
        "print(data.split(b\"\\r\\n\\r\\n\", 1)[1].decode())\n\n"
        "# Python uses the OpenSSL it is linked against; 3.13+ / OpenSSL 3.5+ is needed\n"
        "# for ML-KEM groups and ML-DSA verification. With an older OpenSSL the ML-DSA\n"
        "# hosts and pq-only fail with handshake_failure."
    )
    node = (
        "const https = require('https');\n"
        "const fs = require('fs');\n"
        "https.get({\n"
        "  host: 'mldsa65.lab.postquantumindex.org', servername: 'mldsa65.lab.postquantumindex.org',\n"
        "  path: '/hello.json', minVersion: 'TLSv1.3', ca: fs.readFileSync('mldsa65.pem')\n"
        "}, (res) => { let b = ''; res.on('data', (c) => b += c); res.on('end', () => console.log(b)); });\n\n"
        "// Node uses its bundled OpenSSL. Node 24+ built with OpenSSL 3.5 completes the\n"
        "// ML-DSA hosts and can offer X25519MLKEM768; older Node fails pq-only/ML-DSA\n"
        "// with handshake_failure."
    )
    fields = (
        "<ul>"
        "<li><code>service</code>, <code>version</code>, <code>commit</code> — what answered.</li>"
        "<li><code>endpoint</code> — base, hello, pq-only, p384-only, classical, mldsa44, mldsa65, mldsa87 or mixed.</li>"
        "<li><code>time</code> — UTC time of the handshake.</li>"
        "<li><code>negotiated</code> — <code>tls_version</code> (always 1.3), <code>group</code>, "
        "<code>cipher_suite</code>, <code>hello_retry_request</code> and <code>server_signature_algorithm</code>.</li>"
        "<li><code>client_hello</code> — <code>supported_groups</code>, <code>key_share_groups</code>, "
        "<code>signature_algorithms</code>, <code>signature_algorithms_cert</code> (or null), "
        "<code>supported_versions</code>, <code>cipher_suites</code> and <code>alpn</code>, read from the "
        "first TLS record before OpenSSL sees it. Code points are given as <code>Name (0xhex)</code>.</li>"
        "<li><code>pq_only_offer</code> — true when the caller's <code>supported_groups</code> contained "
        "at least one group and every non-GREASE group was PQ or hybrid; false for a mixed offer.</li>"
        "<li><code>classical</code> — NIST classical-tier view: <code>negotiated_group</code> "
        "(<code>identifier</code>, <code>status</code>, <code>changes_on</code>, "
        "<code>classical_component</code>), <code>server_signature</code> (<code>identifier</code>, "
        "<code>status</code>, <code>changes_on</code>), <code>client_fallback</code>, "
        "<code>fallback_exercised</code> (on p384-only only: false when a hybrid or ML-KEM group was "
        "negotiated, true when secp384r1 was negotiated), <code>client_signature_offers</code> (each with "
        "<code>status</code>, <code>changes_on</code> and the sign-timeline note), <code>nist_catalog</code> "
        "(<code>dataset_version</code>, <code>sha256</code>) and <code>as_of</code> (today UTC). Unknown "
        "code points report <code>unknown_identifier</code>, never a status.</li>"
        "<li><code>checks</code> — only the checks this endpoint can decide: K1/K3/A1 on hello and lab; "
        "K2/A1 on pq-only; C6/A1 on p384-only; C4/A1 on classical; A1/A2/A6 on the ML-DSA hosts (A6 reports pass for the "
        "parameter set that host serves); A1/A3 on mixed; K4 on mldsa87. K2: Server: accepts a ClientHello that offers only post-quantum groups. Client: completes against a server that accepts only post-quantum groups. `pq_only_offer` records whether the client's own ClientHello offered only post-quantum groups. Values are "
        "<code>pass</code>, <code>fail</code>, <code>not_applicable</code> or <code>not_triggered</code> "
        "(K3 is <code>not_triggered</code> with a one-line reason in <code>check_notes</code> when the "
        "client did not send a hybrid in supported_groups with only a classical key share; on classical "
        "<code>check_notes.C4</code> records the client's supported_groups order and the group chosen). C6 "
        "passes when the handshake completes on p384-only and fails when the client gets handshake_failure; "
        "K4 exists only on mldsa87; see the <a href=\"https://postquantumindex.org/profile/\">profile page</a> and "
        "dataset DOI <a href=\"https://doi.org/10.5281/zenodo.25835401\">10.5281/zenodo.25835401</a>.</li>"
        "<li><code>chain</code> — <code>kind</code> and SHA-256 fingerprints of the served chain, leaf first.</li>"
        "</ul>"
    )
    return (
        '<div class="eyebrow">PQ LAB v1</div>'
        '<h1>Test your client</h1>'
        '<p class="lede">Public post-quantum TLS endpoints at '
        '<a class="button lab-url-link" href="https://lab.postquantumindex.org/" target="_blank" rel="noopener">https://lab.postquantumindex.org/ '
        '<span aria-hidden="true">↗</span></a> '
        'Run the profile client-side checks K1, K2, K3, K4 (key exchange), C4, C6 (classical fallback '
        'and interim path) and A1, A2, A3, A6 (authentication) without building a server. Mutual TLS (A5) '
        'is the next milestone after lab-v0.2.0.</p>'
        '<p><strong>The JSON describes the handshake of the client that requested it.</strong> A browser, '
        'curl or Postman sees its own handshake in the JSON, not your application\'s. Use your client or '
        'application to make the request, or point it at an endpoint.</p>'
        '<h2>Hostnames</h2>'
        + table
        + '<p class="small muted">This table is generated from the same shared data file '
        '(<code>lab/hostnames.json</code>) that generates the OpenAPI description and <code>/docs</code> on '
        '<a href="https://lab.postquantumindex.org/docs">lab.postquantumindex.org/docs</a>.</p>'
        '<h2>Trusting the test roots</h2>'
        '<p>The ML-DSA and mixed hostnames use the PQ LAB test CA. Its public roots and SHA-256 fingerprints are '
        'committed under <code>lab/testca/roots/</code> and served at '
        '<a href="https://lab.postquantumindex.org/roots/">https://lab.postquantumindex.org/roots/</a>; direct PEM downloads are mldsa44.pem, mldsa65.pem, mldsa87.pem and classical.pem at /roots/<name>.pem. '
        'Every root and intermediate carries a critical <code>nameConstraints</code> extension permitting only '
        '<code>lab.postquantumindex.org</code> and its subdomains, so trusting a test root cannot be used to '
        'impersonate any other site. Root private keys stay offline with the owner, intermediates sign 30-day '
        'leaves on the server, and the dev CA is never the production CA.</p>'
        '<p>Prefer trusting a root for one request or one process: download it from '
        '<code>https://lab.postquantumindex.org/roots/&lt;name&gt;.pem</code>, use the local file (for example '
        '<code>--cacert mldsa65.pem</code>) and remove it afterwards. Every fingerprint is SHA-256 over the '
        'DER-encoded certificate, not the PEM text; reproduce one with '
        '<code>openssl x509 -in &lt;file&gt;.pem -outform DER | openssl dgst -sha256 -r</code>. Do not add a '
        'test root to your system trust store for general browsing.</p>'
        '<h2>Copy-paste commands</h2>'
        '<h3>curl</h3>' + code_block(curl, language="bash")
        + '<h3>openssl s_client</h3>' + code_block(openssl, language="bash")
        + '<h3>Go</h3>' + code_block(go, language="go")
        + '<h3>Java</h3>' + code_block(java, language="java")
        + '<h3>Python</h3>' + code_block(python, language="python")
        + '<h3>Node.js</h3>' + code_block(node, language="javascript")
        + '<h2>The handshake JSON</h2>' + fields
        + '<p>Machine-readable description: <a href="https://lab.postquantumindex.org/openapi.json">OpenAPI 3.1</a>, '
        'rendered at <a href="https://lab.postquantumindex.org/docs">/docs</a>; Postman collection at '
        '<a href="https://lab.postquantumindex.org/postman.json">/postman.json</a>.</p>'
        '<h2>Limits</h2><ul>'
        '<li>One TLS stack: the endpoints run OpenSSL 3.5+ on Debian 13 with one configuration. A pass here is '
        'a pass against this server, not proof about another server, CDN, proxy or path.</li>'
        '<li>One location: one Hetzner Cloud VM in the EU.</li>'
        '<li>TLS 1.3 only. Unknown or missing SNI receives <code>handshake_failure</code>; there is no default '
        'certificate. No request bodies are read; GET and HEAD only.</li>'
        '<li>Limits: 360 connections per 60 s per IPv4 address or IPv6 /64 prefix (one measured full '
        'pq-doctor profile run is 102 connections; three runs fit per minute); 429 carries Retry-After '
        'seconds; /healthz and loopback are exempt; per-source concurrency cap 32; 2 s handshake timeout; '
        '5 s total connection; 2,000 concurrent connections. HTTP/1.1 only (HTTP/2 is not served); port 80 '
        'is closed by design.</li></ul>'
        '<h2>Privacy</h2><p>Nothing per visitor is stored: no IP addresses, no ClientHello contents, '
        'no fingerprints, no user agents. Only aggregate counters are kept in memory and flushed hourly to one '
        'file. Full text: <a href="https://lab.postquantumindex.org/privacy.txt">/privacy.txt</a>.</p>'
        '<h2>Changelog</h2><p>Behaviour changes, newest first: '
        '<a href="https://lab.postquantumindex.org/changelog">https://lab.postquantumindex.org/changelog</a>. '
        'A behaviour change is a new hostname or a changelog entry, never silent.</p>'
    )


def render_developers_page(products: list[dict[str, Any]], base: str) -> str:
    examples = (
        "# JSON API\n"
        "curl -fsSL https://postquantumindex.org/data/v1/index.json | jq '.products[] | select(.id == \"nginx\")'\n\n"
        "# Then fetch the exact version record\n"
        "curl -fsSL https://postquantumindex.org/data/v1/index.json | jq '.products[] | select(.id == \"nginx\") | .versions[0]'"
    )
    embed_snippet = (
        "<iframe src=\"https://postquantumindex.org/embed/nginx/\"\n"
        "  title=\"nginx post-quantum readiness\" width=\"560\" height=\"320\"\n"
        "  style=\"border:0\" loading=\"lazy\"></iframe>"
    )
    return (
        '<div class="eyebrow">Build on the index</div>'
        '<h1>Data other tools can consume</h1>'
        '<p class="lede">The compact verdict dataset is published at a stable, versioned URL and reshaped for an embed and a browser-only stack checker.</p>'
        '<h2>Versioned JSON API</h2>'
        '<p><a href="/data/v1/index.json"><code>https://postquantumindex.org/data/v1/index.json</code></a> '
        '(<a href="/data/v1/schema.json">JSON Schema</a>). Schema <code>postquantumindex.verdicts</code> version <code>1.1</code>. '
        'It contains compact verdicts, per-version states (including <code>depends_on_base</code>), variant base images with TLS library versions, case keys and usage shares, without raw reports.</p>'
        + code_block(examples, copy_id="developers-examples", language="bash")
        + '<h2>Embed one product</h2>'
        '<p>Iframe any product grid, or link directly to the page. Nothing needs an API key.</p>'
        + code_block(embed_snippet, copy_id="embed-iframe", language="html")
        + '<h2>Packages</h2>'
        '<p>The same dataset is published on npm and PyPI as <code>postquantumindex-data</code>.</p>'
        + code_block(
            "npm install postquantumindex-data\n"
            "pip install postquantumindex-data\n"
            "pq-index-query python 3.15",
            copy_id="packages-install",
            language="bash",
        )
        + '<p class="small muted">The package versions track the index data version; the source is under '
        '<code>packages/npm</code> and <code>packages/pypi</code>.</p>'
        '<h2>Three examples</h2>'
        '<ul>'
        '<li><a href="/data/#signed">Verify the signed snapshot</a> and load <code>/data/v1/index.json</code> in a CI check.</li>'
        '<li><a href="/embed/nginx/">Embed the nginx grid</a> with an iframe.</li>'
        '<li><a href="/stack/">Check your own stack</a> by pasting a Dockerfile or pq-doctor report. Everything is parsed locally in the browser.</li>'
        '</ul>'
        '<h2>Query from pq-doctor</h2>'
        '<p>The pq-doctor CLI can query the public dataset directly and print the evidence and signed receipt links:</p>'
        + code_block(
            "pq-doctor index nginx 1.31\n"
            "pq-doctor index python 3.14 --json\n"
            "pq-doctor index postgresql 19 --source ./index.json",
            copy_id="developers-cli-query",
            language="bash",
        )
        + '<h2 id="mcp">MCP for AI agents</h2>'
        '<p>The hosted MCP endpoint at <code>https://postquantumindex.org/mcp</code> uses stateless Streamable HTTP JSON-RPC 2.0 with no API key. '
        'It exposes <code>pq_index_search</code>, <code>pq_index_lookup</code>, <code>pq_index_catalog</code> and <code>pq_index_reports</code>.</p>'
        + code_block(
            "{\n"
            "  \"mcpServers\": {\n"
            "    \"postquantum-index\": {\n"
            "      \"type\": \"http\",\n"
            "      \"url\": \"https://postquantumindex.org/mcp\"\n"
            "    }\n"
            "  }\n"
            "}",
            copy_id="developers-mcp-config",
            language="json",
        )
        + '<p class="small muted">Metadata: <a href="/mcp.json"><code>/mcp.json</code></a>. '
        'Locally, <code>pq-doctor mcp</code> provides a stdio MCP server including <code>pq_doctor_index</code>.</p>'
        + '<h2>Usage weights</h2>'
        '<p>Per-product weights and provenance live in <a href="/data/usage.json"><code>usage.json</code></a>. '
        'See the <a href="/methodology/#share-of-measured-versions">method and limits</a>.</p>'
    )


def render_stack_page(products: list[dict[str, Any]], base: str) -> str:
    return (
        '<div class="eyebrow">Your own stack</div>'
        '<h1>Check my stack</h1>'
        '<p class="lede">Paste a Dockerfile, a dependency manifest or lockfile, a list of image references, or a pq-doctor report JSON. '
        'The page matches it against the index in your browser. Nothing is uploaded.</p>'
        '<div class="stack-app" id="stack-app">'
        '<label class="small muted" for="stack-input">Dockerfile, image list, manifest/lockfile or pq-doctor JSON</label>'
        '<textarea id="stack-input" rows="9" placeholder="FROM nginx:1.31.11&#10;FROM python:3.14-slim&#10;# or one image per line: redis:8.4.10&#10;# or a lockfile: package.json, package-lock.json, requirements.txt, go.mod, Cargo.lock&#10;# or paste pq-doctor --json output"></textarea>'
        '<div class="button-row"><button class="button" type="button" id="stack-check">Check my stack</button>'
        '<label class="button secondary stack-file-button" for="stack-file">Load file'
        '<input type="file" id="stack-file" aria-label="Load a file"></label></div>'
        '<p class="small muted stack-file-hint">Load a <code>Dockerfile</code> (extensionless filenames are fine), <code>docker-compose.yml</code>, '
        '<code>package.json</code>, <code>package-lock.json</code>, <code>requirements.txt</code>, <code>pyproject.toml</code>, '
        '<code>go.mod</code>, <code>Cargo.lock</code>, <code>composer.json</code>, <code>Gemfile</code>, '
        'a plain list with one image reference per line such as <code>nginx:1.31.11</code>, '
        'or a pq-doctor <code>--json</code> report. You can also drag a file onto this area.</p>'
        '<p class="small muted" id="stack-status" aria-live="polite">Nothing leaves your browser.</p>'
        '<div id="stack-results"></div>'
        '</div>'
    )


def render_about_page(products: list[dict[str, Any]], base: str) -> str:
    return (
        '<div class="eyebrow">About</div>'
        '<h1>Post-Quantum Index</h1>'
        '<p class="lede">Measured post-quantum key-exchange readiness for the software people actually deploy, '
        'with reproducible evidence behind every verdict.</p>'
        '<h2>Built by</h2>'
        '<p>The Post-Quantum Index is maintained by <strong>Marios Fakiolas</strong> at '
        '<a href="https://helloworldpc.com/" target="_blank" rel="noopener"><strong>HelloWorld PC</strong></a>, '
        'which also builds the measurement tooling. The index is a long-running public research project: it reports measured facts, never vendor scores.</p>'
        '<h2>Sponsorship</h2>'
        '<p><strong>Hammer Control</strong> is a HelloWorld product. It funds the Post-Quantum Index through the labelled sponsor slot. '
        'Hammer Control has no say in measurements, verdicts, product selection, rankings or editorial decisions.</p>'
        '<h2>How the data works</h2>'
        '<ul>'
        '<li><a href="/methodology/">Methodology</a>: how verdicts are measured, aged and disputed.</li>'
        '<li><a href="/data/">Open data</a>: JSON, schemas, usage weights and the signed snapshot.</li>'
        '<li><a href="/reports/">Reports and self-checks</a>: verified findings with independent verification transcripts, plus developer self-checks.</li>'
        '<li><a href="/developers/">Build on this data</a>: versioned API, embed and packages.</li>'
        '</ul>'
        '<h2>For agents and machines</h2>'
        '<ul>'
        '<li><a href="/llms.txt">llms.txt</a>: concise map of this site, products, reports and data for LLM and agent tools.</li>'
        '<li><a href="/llms-full.txt">llms-full.txt</a>: every product version and case verdict in plain Markdown.</li>'
        '<li><a href="/data/v1/index.json">v1/index.json</a>: compact versioned JSON dataset; <a href="/data/v1/schema.json">JSON Schema</a>.</li>'
        '<li><a href="/mcp">Remote MCP endpoint</a> (<code>https://postquantumindex.org/mcp</code>): read-only tools for searching, looking up, cataloging and reading reports.</li>'
        '<li><a href="/sitemap.xml">sitemap.xml</a>, <a href="/robots.txt">robots.txt</a> and <a href="/.well-known/security.txt">security.txt</a>.</li>'
        '</ul>'
        '<h2>Scope</h2>'
        '<p>Key-exchange verdicts. Presented certificate and handshake signatures are measured separately per case. '
        'Verdicts describe the pinned artifacts tested and are not a certification.</p>'
    )


def render_robots_txt(site_base: str) -> str:
    ai_bots = [
        "GPTBot", "OAI-SearchBot", "ChatGPT-User",
        "ClaudeBot", "Claude-SearchBot", "Claude-User",
        "PerplexityBot", "Perplexity-User", "Google-Extended", "Applebot-Extended",
        "CCBot", "Amazonbot", "Bytespider", "cohere-ai", "meta-externalagent",
    ]
    lines = [
        "# Post-Quantum Index robots.txt",
        "# Public research. Search engines and AI agents are welcome; data is CC BY 4.0.",
        "",
        "User-agent: *",
        "Allow: /",
        "",
    ]
    for bot in ai_bots:
        lines += [f"User-agent: {bot}", "Allow: /", ""]
    lines += [
        f"Sitemap: {site_base}sitemap.xml",
        f"# LLM-friendly summary: {site_base}llms.txt",
        f"# Full LLM text: {site_base}llms-full.txt",
        "",
    ]
    return "\n".join(lines)


def render_manifest() -> str:
    return json.dumps({
        "name": "Post-Quantum Index",
        "short_name": "PQ Index",
        "description": "Measured post-quantum key-exchange readiness for software versions, with signed evidence and open data.",
        "start_url": "/",
        "scope": "/",
        "display": "browser",
        "background_color": "#ffffff",
        "theme_color": "#9575cd",
        "icons": [
            {"src": "/assets/mark.svg", "sizes": "any", "type": "image/svg+xml", "purpose": "any"}
        ],
    }, indent=2) + "\n"


def render_security_txt(site_base: str) -> str:
    return (
        "Contact: https://github.com/fakiolinho/pq-doctor/security/advisories/new\n"
        "Expires: 2027-12-31T00:00:00.000Z\n"
        f"Canonical: {site_base}.well-known/security.txt\n"
        "Preferred-Languages: en\n"
        f"Policy: {site_base}methodology/\n"
    )


def markdown_label(value: Any) -> str:
    return " ".join(str(value or "").split()).replace("[", "(").replace("]", ")")


def render_llms_txt(
    products: list[dict[str, Any]],
    results: dict[str, dict[str, Any]],
    reports: list[dict[str, Any]],
    latest: dict[str, Any],
    site_base: str,
    config: dict[str, Any] | None = None,
) -> str:
    base = site_base.rstrip("/") + "/"
    cfg = config or {}
    dataset_fields = dataset_citation_fields(cfg)
    software_doi = normalize_doi(cfg.get("software_doi"))
    cite_suffix = f"; software DOI https://doi.org/{software_doi}" if software_doi else ""
    dataset_citation_line = ""
    if dataset_fields["doi"]:
        dataset_citation_line = f"; dataset concept DOI https://doi.org/{dataset_fields['doi']}"
        if dataset_fields["version_doi"]:
            version_label = f" {dataset_fields['version']}" if dataset_fields["version"] else ""
            dataset_citation_line += f" (version{version_label}: https://doi.org/{dataset_fields['version_doi']})"
    lines = [
        "# Post-Quantum Index",
        "",
        "> Measured post-quantum key-exchange readiness for software versions, with editable definitions, raw pq-doctor reports, signed receipts and an open JSON API. Verdicts cover TLS/SSH key exchange; presented certificate and handshake signatures are measured separately. Not a certification.",
        "",
        f"Updated: {str(latest.get('generated_at') or '')[:10]} · pq-doctor {latest.get('pq_doctor_version') or ''} · {len(products)} products · {len(results)} measured cases",
        "",
        signature_counts_text(products, results),
        "",
        "## Start here",
        "",
        f"- [Overview]({base}): searchable at-a-glance verdict grid and product list",
        f"- [Summary for decision makers]({base}summary/): share of measured versions and upgrade boundaries",
        f"- [Methodology]({base}methodology/): evidence levels, version history, usage-share limits and dispute process",
        f"- [Reports and self-checks]({base}reports/): verified findings with independent verification transcripts, plus developer self-checks",
        f"- [Deadlines]({base}deadlines/): post-quantum deadlines with primary sources and dates checked",
        f"- [By sector]({base}sectors/): measured readiness of typical stacks for six sectors",
        f"- [Appliances]({base}appliances/): documented vendor statements shown apart from measured rows",
        f"- [Notices]({base}notices/): prepared notices for verified findings",
        f"- [Requests]({base}requests/): request and vote on products to measure",
        f"- [Check my stack]({base}stack/): browser-only Dockerfile, image list and pq-doctor JSON checker",
        "",
        "## Data and APIs",
        "",
        f"- [v1 index JSON]({base}data/v1/index.json): compact versioned dataset (schema `postquantumindex.verdicts` v1)",
        f"- [Data page]({base}data/): raw reports, history, usage weights, signed snapshot and verification commands",
        f"- [Citation]({base}data/#cite): cite one measured row",
        f"- Software citation: https://github.com/fakiolinho/pq-doctor/blob/main/CITATION.cff{cite_suffix}",
        f"- Dataset citation: {base}data/CITATION.cff{dataset_citation_line}; CC BY 4.0",
        f"- [JSON Schema]({base}data/v1/schema.json): schema for the compact v1 dataset",
        f"- [Signed snapshot]({base}data/signed/snapshot.json): manifest of every published data file; Ed25519 and ML-DSA-65 signatures",
        f"- [pqstatus cross-check]({base}reports/pqstatus-cross-check/): independent comparison dataset",
        f"- [Reports and self-checks dataset]({base}data/reports.json): report metadata and Markdown bodies",
        f"- [Remote MCP endpoint]({base}mcp): JSON-RPC 2.0 tools for agents (Streamable HTTP, no API key)",
        f"- [Build on this data]({base}developers/#mcp): JSON API, embed, MCP and CLI examples",
        "",
        "## Products",
        "",
    ]
    for product in sorted(products, key=lib.category_sort_key):
        latest_version = lib.latest_version(product)
        info = lib.headline_for_version(product, latest_version, results) if latest_version else {"headline": "Untested", "key_exchange": ""}
        rollup_headline = lib.version_rollup_headline(product, latest_version, results) if latest_version else "Untested"
        versions = lib.product_versions(product)
        label = markdown_label(product["name"])
        lines.append(
            f"- [{label}]({base}{product['id']}/{latest_version}/): {len(versions)} measured version line(s); "
            f"latest {latest_version or 'n/a'}: {rollup_headline} ({info.get('key_exchange') or 'no key exchange'})"
        )
    lines += ["", "## Reports", ""]
    for report in reports:
        lines.append(f"- [{markdown_label(report['title'])}]({base}reports/{report['slug']}/): {markdown_label(report['description'])}")
    lines += [
        "",
        "## Optional",
        "",
        f"- [Public endpoints]({base}endpoints/): nightly TLS probes of public service endpoints, with dated history and raw reports",
        f"- [Full index text]({base}llms-full.txt): every product version and case verdict in plain Markdown",
        f"- [Changelog RSS]({base}changelog.xml): verdict-change feed",
        f"- [Sitemap]({base}sitemap.xml): all canonical pages",
        f"- [Robots]({base}robots.txt): crawling and AI indexing policy",
        f"- [Security]({base}.well-known/security.txt): vulnerability reporting contact",
        f"- [MCP metadata]({base}mcp.json): remote MCP endpoint and tool list",
        "",
        "License: data CC BY 4.0; code MIT. Attribution: Post-Quantum Index, pq-doctor and HelloWorld PC.",
    ]
    return "\n".join(lines) + "\n"


def render_llms_full(
    products: list[dict[str, Any]],
    results: dict[str, dict[str, Any]],
    reports: list[dict[str, Any]],
    latest: dict[str, Any],
    site_base: str,
) -> str:
    base = site_base.rstrip("/") + "/"
    lines = [
        "# Post-Quantum Index: full dataset",
        "",
        "> Complete plain-text index of measured post-quantum key-exchange readiness. Each version line lists its verdict, key exchange and measured cases with evidence links. Signatures and certificates are shown separately and are not part of the verdict.",
        "",
        f"Generated: {latest.get('generated_at') or ''} · pq-doctor {latest.get('pq_doctor_version') or ''}",
        f"Methodology: {base}methodology/ · Machine-readable data: {base}data/v1/index.json · License: CC BY 4.0",
        "",
        signature_counts_text(products, results),
        "",
        "## Products",
        "",
    ]
    for product in sorted(products, key=lib.category_sort_key):
        lines += [f"### {markdown_label(product['name'])} (`{product['id']}`)", ""]
        lines.append(f"Category: {lib.category_label(product['category'])} · Source: {product.get('homepage', '')}")
        if product.get("summary"):
            lines.append(f"Summary: {markdown_label(product['summary'])}")
        lines.append("")
        for version in lib.product_versions(product):
            info = lib.headline_for_version(product, version, results)
            rollup_headline = lib.version_rollup_headline(product, version, results)
            exact = version_exact_labels(product, version, results)
            lts = " · LTS" if lib.is_lts(product, version) else ""
            last_tested = info.get("last_tested")
            tested = last_tested.strftime("%Y-%m-%d") if last_tested else "untested"
            version_url = f"{base}{product['id']}/{version}/"
            lines.append(
                f"- [{version}]({version_url}){lts}: {rollup_headline} · "
                f"key exchange: {info.get('key_exchange') or 'n/a'} · tested as {exact or 'n/a'} · last tested {tested}"
            )
            for case in lib.cases_for_version(product, version):
                result = results.get(lib.case_key(product, case))
                if not result:
                    continue
                role = case.get("role") or "case"
                config = case.get("config") or "default"
                verdict = result.get("verdict") or "unknown"
                kex = result.get("key_exchange") or "n/a"
                case_anchor = f"#case-{lib.case_key(product, case).replace('/', '-')}"
                sig_verdict = result.get("signature_verdict") or "not_measured"
                sig_detail = markdown_label(result.get("signature_detail") or "")
                lines.append(
                    f"  - {role}/{config}/{variant_display_with_tls(result, lib.case_variant(case))}: {verdict} ({kex}); "
                    f"signature {sig_verdict}" + (f" ({sig_detail})" if sig_detail else "") +
                    f"; evidence {version_url}{case_anchor}"
                )
        lines.append("")
    lines += ["## Reports and self-checks", ""]
    for report in reports:
        lines.append(f"- [{markdown_label(report['title'])}]({base}reports/{report['slug']}/): {markdown_label(report['description'])}")
    lines += [
        "",
        "## Related pages",
        "",
        f"- Overview: {base}",
        f"- Summary: {base}summary/",
        f"- Methodology: {base}methodology/",
        f"- Data: {base}data/",
        f"- Developers: {base}developers/",
        f"- Stack checker: {base}stack/",
        f"- Notices: {base}notices/",
        f"- Requests: {base}requests/",
        f"- About: {base}about/",
        f"- Remote MCP endpoint: {base}mcp",
        f"- MCP metadata: {base}mcp.json",
        "",
    ]
    return "\n".join(lines) + "\n"


def render_data(products: list[dict[str, Any]], site_base: str, config: dict[str, Any], latest: dict[str, Any]) -> str:
    attribution = config.get("attribution", "Post-Quantum Index, pq-doctor and HelloWorld PC")
    license_name = config.get("data_license", "CC BY 4.0")
    history = sorted((lib.RESULTS_DIR / "history").glob("*.json"), reverse=True) if (lib.RESULTS_DIR / "history").exists() else []
    parts = [
        '<div class="eyebrow">Open data</div>',
        "<h1>Download and cite the index</h1>",
        f'<p class="lede">Results are published under <strong>{esc(license_name)}</strong>. The code that builds the index stays MIT.</p>',
        '<div class="data-grid">',
        '<a class="data-card" href="/data/latest.json"><strong>latest.json</strong><span>Every test case\'s newest result</span></a>',
        '<a class="data-card" href="/data/schema/result.schema.json"><strong>Result schema</strong><span>JSON Schema for results</span></a>',
        '<a class="data-card" href="/data/usage.json"><strong>usage.json</strong><span>Per-version usage weights with sources and dates</span></a>',
        '<a class="data-card" href="/data/v1/index.json"><strong>v1/index.json</strong><span>Compact versioned verdict API for tools</span></a>',
        '<a class="data-card" href="/data/notices.json"><strong>notices.json</strong><span>Prepared notices and public contacts</span></a>',
        '<a class="data-card" href="/data/reports.json"><strong>reports.json</strong><span>Reports and self-checks with Markdown bodies</span></a>',
        '<a class="data-card" href="/data/endpoints.json"><strong>endpoints.json</strong><span>Nightly public endpoint probes and dated history</span></a>',
        '<a class="data-card" href="/data/crosscheck/pqstatus.json"><strong>pqstatus cross-check</strong><span>Independent comparison dataset</span></a>',
        '<a class="data-card" href="/developers/"><strong>Build on this data</strong><span>API, embed, packages and examples</span></a>',
        '<a class="data-card" href="/data/schema/product.schema.json"><strong>Product schema</strong><span>JSON Schema for product definitions</span></a>',
        '<a class="data-card" href="/changelog/"><strong>Changelog + RSS</strong><span>Every verdict change and reason</span></a>',
        "</div>",
        "<h2>Histories</h2>",
    ]
    if history:
        parts.append('<div class="table-wrap"><table><thead><tr><th>Date</th><th>File</th></tr></thead><tbody>')
        for path in history:
            parts.append(f'<tr><td>{esc(path.stem)}</td><td><a href="/data/history/{esc(path.name)}">{esc(path.name)}</a></td></tr>')
        parts.append("</tbody></table></div>")
    else:
        parts.append('<div class="empty-state">No history files yet. The first CI run creates one.</div>')
    parts.append(
        '<h2 id="verify-result">Verify one result</h2>'
        '<p>Every measured case has a signed receipt at <code>/data/signed/results/&lt;result-slug&gt;.json</code>. '
        'The receipt binds the result JSON to its raw pq-doctor report hash and carries Ed25519 and ML-DSA-65 signatures. '
        'Each evidence card links its receipt and the exact command.</p>'
        + code_block(
            "curl -fsSL https://postquantumindex.org/data/signed/verify_index_snapshot.py -o verify_index_snapshot.py\n"
            "python3 verify_index_snapshot.py --url https://postquantumindex.org/data/ \\\n"
            "  --result nginx-1.31-server-default-debian",
            copy_id="verify-result-command",
            language="bash",
        )
    )
    signed_html = signed_snapshot_section(site_base)
    if signed_html:
        parts.append(signed_html)
    snapshot_date, short_sha = citation_snapshot()
    data_url = f"{site_base}data/"
    dataset_fields = dataset_citation_fields(config)
    dataset_doi = dataset_fields["doi"]
    parts.append(render_cite_section(
        plain_text=dataset_citation(
            data_url,
            snapshot_date,
            short_sha,
            doi=dataset_doi,
            version_doi=dataset_fields["version_doi"],
            version=dataset_fields["version"],
        ),
        bibtex=dataset_bibtex(
            "pqindex_dataset",
            data_url,
            snapshot_date,
            short_sha,
            doi=dataset_doi,
            version_doi=dataset_fields["version_doi"],
            version=dataset_fields["version"],
        ),
        cff_href="/data/CITATION.cff",
        dataset_doi=dataset_doi,
        dataset_version_doi=dataset_fields["version_doi"],
        dataset_version=dataset_fields["version"],
        software_doi=config.get("software_doi"),
        copy_prefix="cite-data",
        include_software_link=True,
    ))
    parts.append(
        f'<p class="small muted">Attribution: {esc(attribution)}. License: {esc(license_name)}. '
        f'Raw pq-doctor reports are published with the site under <code>/data/raw/</code>, stored in the repository '
        'under <code>index/results/raw/</code>, and linked from every measured version page.</p>'
    )
    latest_bytes = (json.dumps(latest, indent=2, sort_keys=False) + "\n").encode("utf-8")
    v1_bytes = (json.dumps(lib.current_data_v1(), indent=2, sort_keys=False) + "\n").encode("utf-8")
    latest_sha256 = hashlib.sha256(latest_bytes).hexdigest()
    v1_sha256 = hashlib.sha256(v1_bytes).hexdigest()
    dataset_ld: dict[str, Any] = {
        "@type": "Dataset",
        "@id": f"{site_base}data/#dataset",
        "name": DATASET_TITLE,
        "description": "Measured post-quantum key-exchange readiness verdicts with evidence, raw pq-doctor reports, usage weights and a signed snapshot. Methodology: https://postquantumindex.org/methodology/",
        "url": f"{site_base}data/",
        "license": "https://creativecommons.org/licenses/by/4.0/",
        "creator": {
            "@type": "Person",
            "@id": ORCID_URL,
            "name": AUTHOR_NAME,
            "url": ORCID_URL,
            "affiliation": {"@type": "Organization", "name": "HelloWorld PC", "url": "https://helloworldpc.com/"},
        },
        "publisher": (
            {"@type": "Organization", "name": "Zenodo", "url": "https://zenodo.org/"}
            if dataset_doi
            else {"@id": f"{site_base.rstrip('/')}/#organization"}
        ),
        "isAccessibleForFree": True,
        "dateModified": str(latest.get("generated_at") or snapshot_date),
        "keywords": ["post-quantum cryptography", "ML-KEM", "ML-DSA", "TLS", "SSH", "cryptographic inventory"],
        "distribution": [
            {
                "@type": "DataDownload",
                "encodingFormat": "application/json",
                "contentUrl": f"{site_base}data/v1/index.json",
                "sha256": v1_sha256,
            },
            {
                "@type": "DataDownload",
                "encodingFormat": "application/json",
                "contentUrl": f"{site_base}data/latest.json",
                "sha256": latest_sha256,
            },
        ],
        "variableMeasured": ["PQ ready by default", "PQ ready after configuration", "Not PQ ready", "Could not test"],
    }
    if dataset_doi:
        dataset_ld["identifier"] = f"https://doi.org/{dataset_doi}"
    if dataset_fields["version"]:
        dataset_ld["version"] = dataset_fields["version"]
    if dataset_fields["version_doi"]:
        dataset_ld["sameAs"] = f"https://doi.org/{dataset_fields['version_doi']}"
    return shell(
        title="Data",
        description="Download the Post-Quantum Index data, schemas and citation.",
        products=products,
        active="data",
        breadcrumbs=[("Overview", "/"), ("Data", None)],
        body="".join(parts),
        canonical=f"{site_base}data/",
        site_base=site_base,
        structured_data=[dataset_ld],
    )


def render_product_redirect(product: dict[str, Any], site_base: str) -> str:
    target = product_latest_url(product)
    name = product["name"]
    canonical = site_base.rstrip("/") + target
    return (
        "<!doctype html>\n"
        '<html lang="en">\n<head>\n<meta charset="utf-8">\n'
        f"<title>Redirecting to {esc(name)} latest version</title>\n"
        f'<link rel="canonical" href="{esc(canonical)}">\n'
        '<meta name="robots" content="noindex">\n'
        f'<meta http-equiv="refresh" content="0; url={esc(target)}">\n'
        f'<script>location.replace({json.dumps(target)});</script>\n'
        "</head>\n<body>\n"
        f'<p>Redirecting to <a href="{esc(target)}">{esc(name)} latest version</a>.</p>\n'
        "</body>\n</html>\n"
    )


def write_file(path: Path, content: str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(content, encoding="utf-8")


def main() -> int:
    now = datetime.now(timezone.utc)
    enforce_endpoint_history_freshness(now=now)
    config = lib.load_config()
    products = [p for p in lib.load_products() if p.get("published", True) is not False]
    lib.all_case_keys(products)
    latest = lib.load_results()
    results = lib.result_map(latest.get("results", []))
    entries = lib.load_changelog()
    global EOL_DATA
    EOL_DATA = load_eol_data()
    base = site_url(config)

    if STAGE.exists():
        shutil.rmtree(STAGE)
    (SITE / "assets").mkdir(parents=True, exist_ok=True)
    (SITE / "data").mkdir(parents=True, exist_ok=True)
    shutil.copy2(ROOT / "CITATION.cff", SITE / "CITATION.cff")
    shutil.copy2(ROOT / "index" / "CITATION.cff", SITE / "data" / "CITATION.cff")
    shutil.copy2(ROOT / "index" / "site" / "styles.css", SITE / "assets" / "styles.css")
    shutil.copy2(ROOT / "index" / "site" / "app.js", SITE / "assets" / "app.js")
    shutil.copy2(ROOT / "docs" / "assets" / "mark.svg", SITE / "assets" / "mark.svg")
    shutil.copy2(ROOT / "docs" / "assets" / "hammer-control.svg", SITE / "assets" / "hammer-control.svg")

    write_social_cards(SITE / "assets", products, results)
    overview = render_overview(products, latest, results, config, now, base)
    write_file(SITE / "index.html", overview)
    write_file(SITE / "summary" / "index.html", render_summary(products, results, base))
    changelog_page, rss = render_changelog(products, entries, base)
    write_file(SITE / "changelog" / "index.html", changelog_page)
    write_file(SITE / "changelog.xml", rss)
    write_file(SITE / "methodology" / "index.html", render_methodology(products, base))
    write_file(SITE / "data" / "index.html", render_data(products, base, config, latest))
    try:
        import index_profile
        write_file(
            SITE / "profile" / "index.html",
            render_profile_page(index_profile.load_checks(), config, base, products),
        )
    except Exception:
        pass
    try:
        import check_coverage_100
        write_file(
            SITE / "coverage" / "index.html",
            render_coverage_100_page(check_coverage_100.load_manifest(), config, base, products),
        )
    except Exception:
        pass
    reports = load_reports()
    write_file(SITE / "reports" / "index.html", render_reports_index(products, reports, base))
    write_file(SITE / "endpoints" / "index.html", render_endpoints_page(products, base))
    write_file(SITE / "test-your-client" / "index.html", shell(
        title="Test your client: post-quantum TLS endpoints",
        description="PQ LAB v1 public post-quantum TLS endpoints: hostnames, checks K1-K4 and A1/A2/A3/A6, copy-paste commands for curl, OpenSSL, Go, Java, Python and Node, test roots, JSON fields, limits and privacy.",
        products=products, active="client",
        breadcrumbs=[("Overview", "/"), ("Test your client", None)],
        body=render_test_your_client_page(products, base),
        canonical=f"{base}test-your-client/", site_base=base,
    ))
    write_file(SITE / "deadlines" / "index.html", render_deadlines(products, base))
    write_file(SITE / "sectors" / "index.html", render_sectors_index(products, base))
    sectors_data = (load_sectors_data().get("sectors") or {})
    typical_versions = load_sectors_data().get("typical_versions") or {}
    for slug, sector_info in sectors_data.items():
        write_file(SITE / "sectors" / slug / "index.html", render_sector_page(slug, sector_info, products, results, base, typical_versions))
    write_file(SITE / "appliances" / "index.html", render_appliances(products, base))
    write_file(SITE / "appliances" / "submit" / "index.html", render_appliance_submit(products, base))
    write_file(SITE / "notices" / "index.html", render_notices(products, base))
    write_file(SITE / "requests" / "index.html", render_requests(products, base))
    if any(lib.is_mobile_product(p) for p in products):
        write_file(SITE / "guides" / "which-users-negotiate-pq" / "index.html", render_mobile_guide(products, results, base))
    write_file(SITE / "developers" / "index.html", shell(
        title="Build on this data",
        description="Versioned JSON API, embeddable grids and a browser-only stack checker for the Post-Quantum Index.",
        products=products, active="developers",
        breadcrumbs=[("Overview", "/"), ("Build on data", None)],
        body=render_developers_page(products, base), canonical=f"{base}developers/", site_base=base,
    ))
    write_file(SITE / "stack" / "index.html", shell(
        title="Check my stack",
        description="Match a Dockerfile, image list or pq-doctor fleet report against the Post-Quantum Index in your browser; nothing is uploaded.",
        products=products, active="stack",
        breadcrumbs=[("Overview", "/"), ("Check my stack", None)],
        body=render_stack_page(products, base), canonical=f"{base}stack/", site_base=base,
        scripts='<script src="/assets/stack.js" defer></script>',
    ))
    write_file(SITE / "about" / "index.html", shell(
        title="About",
        description="Post-Quantum Index is built and maintained by HelloWorld PC with reproducible, open evidence.",
        products=products, active="",
        breadcrumbs=[("Overview", "/"), ("About", None)],
        body=render_about_page(products, base), canonical=f"{base}about/", site_base=base,
    ))
    data_v1 = lib.current_data_v1()
    write_file(SITE / "data" / "v1" / "index.json", json.dumps(data_v1, indent=2, sort_keys=False) + "\n")
    write_file(SITE / "data" / "notices.json", json.dumps(lib.notice_records(), indent=2, sort_keys=False) + "\n")
    write_file(SITE / "data" / "reports.json", json.dumps(lib.reports_payload(), indent=2, sort_keys=False) + "\n")
    eol_path = lib.INDEX_DIR / "eol.json"
    if eol_path.exists():
        write_file(SITE / "data" / "eol.json", eol_path.read_text(encoding="utf-8"))
    endpoints_dir = lib.INDEX_DIR / "endpoints"
    endpoints_latest = endpoints_dir / "latest.json"
    if endpoints_latest.exists():
        write_file(SITE / "data" / "endpoints.json", endpoints_latest.read_text(encoding="utf-8"))
    for subdir in ("history", "raw"):
        src_dir = endpoints_dir / subdir
        if src_dir.exists():
            shutil.copytree(src_dir, SITE / "data" / "endpoints" / subdir, dirs_exist_ok=True)
    write_file(SITE / "mcp.json", json.dumps({
        "name": "postquantum-index",
        "title": "Post-Quantum Index",
        "description": "Measured post-quantum key-exchange readiness with evidence and open data.",
        "transport": "streamable-http",
        "url": f"{base}mcp",
        "tools": ["pq_index_search", "pq_index_lookup", "pq_index_catalog", "pq_index_reports"],
        "docs": f"{base}developers/#mcp",
    }, indent=2) + "\n")
    crosscheck_src = lib.RESULTS_DIR / "crosscheck" / "pqstatus.json"
    if crosscheck_src.exists():
        write_file(SITE / "data" / "crosscheck" / "pqstatus.json", crosscheck_src.read_text(encoding="utf-8"))
    for report in reports:
        write_file(
            SITE / "reports" / report["slug"] / "index.html",
            render_report(products, report, results, base, config),
        )
    for product in products:
        write_file(
            SITE / product["id"] / "index.html",
            render_product_page(product, products, results, config, now, base),
        )
        write_file(
            SITE / product["id"] / "feed.xml",
            render_product_feed(product, results, entries, base),
        )
        for version in lib.product_versions(product):
            write_file(
                SITE / product["id"] / version / "index.html",
                render_version(product, version, products, results, entries, config, now, base),
            )
            headline = lib.version_rollup_headline(product, version, results)
            colors = {
                lib.HEADLINE_DEPENDS_ON_BASE_IMAGE: "lightgrey",
                lib.HEADLINE_DIFFERS_BETWEEN_IMAGES: "lightgrey",
                lib.HEADLINE_READY_DEFAULT: "brightgreen",
                lib.HEADLINE_READY_CONFIG: "yellow",
                lib.HEADLINE_NOT_READY: "red",
                lib.HEADLINE_UNKNOWN: "lightgrey",
                lib.HEADLINE_UNTESTED: "lightgrey",
            }
            payload = {"schemaVersion": 1, "label": "post-quantum", "message": headline, "color": colors.get(headline, "lightgrey")}
            write_file(SITE / "badges" / f"{product['id']}-{version}.json", json.dumps(payload, separators=(",", ":")) + "\n")

    write_file(SITE / "data" / "latest.json", json.dumps(latest, indent=2, sort_keys=False) + "\n")
    schema_dir = SITE / "data" / "schema"
    schema_dir.mkdir(parents=True, exist_ok=True)
    for path in sorted((lib.INDEX_DIR / "schema").glob("*.json")):
        shutil.copy2(path, schema_dir / path.name)
    (SITE / "data" / "v1").mkdir(parents=True, exist_ok=True)
    shutil.copy2(lib.INDEX_DIR / "schema" / "data_v1.schema.json", SITE / "data" / "v1" / "schema.json")
    shutil.copy2(ROOT / "index" / "site" / "stack.js", SITE / "assets" / "stack.js")
    shutil.copy2(ROOT / "index" / "site" / "requests.js", SITE / "assets" / "requests.js")
    data_by_id = {item["id"]: item for item in data_v1.get("products", [])}
    for product in products:
        write_file(
            SITE / "embed" / product["id"] / "index.html",
            render_embed_page(product, data_by_id.get(product["id"], {"versions": [], "usage": {}}), base),
        )
    history_src = lib.RESULTS_DIR / "history"
    if history_src.exists():
        history_dst = SITE / "data" / "history"
        history_dst.mkdir(parents=True, exist_ok=True)
        for path in sorted(history_src.glob("*.json")):
            shutil.copy2(path, history_dst / path.name)
    usage_src = ROOT / "index" / "usage" / "weights.json"
    if usage_src.exists():
        shutil.copy2(usage_src, SITE / "data" / "usage.json")
    popularity_src = ROOT / "index" / "popularity.json"
    if popularity_src.exists():
        shutil.copy2(popularity_src, SITE / "data" / "popularity.json")
    raw_src = lib.RESULTS_DIR / "raw"
    if raw_src.exists():
        for path in sorted(raw_src.rglob("*.json")):
            rel = path.relative_to(raw_src)
            write_file(SITE / "data" / "raw" / rel, path.read_text(encoding="utf-8"))
    evidence_src = lib.RESULTS_DIR / "evidence"
    if evidence_src.exists():
        evidence_dst = SITE / "data" / "evidence"
        evidence_dst.mkdir(parents=True, exist_ok=True)
        for path in sorted(evidence_src.rglob("*")):
            if path.is_file():
                target = evidence_dst / path.relative_to(evidence_src)
                target.parent.mkdir(parents=True, exist_ok=True)
                shutil.copy2(path, target)

    signed_src = snapshot.SIGNED_DIR
    if signed_src.exists():
        signed_dst = SITE / "data" / "signed"
        signed_dst.mkdir(parents=True, exist_ok=True)
        for path in sorted(signed_src.rglob("*")):
            if path.is_file():
                rel = path.relative_to(signed_src)
                dest = signed_dst / rel
                dest.parent.mkdir(parents=True, exist_ok=True)
                shutil.copy2(path, dest)
        shutil.copy2(ROOT / "scripts" / "verify_index_snapshot.py", signed_dst / "verify_index_snapshot.py")

    # 404
    not_found = shell(
        title="Not found",
        description="The page was not found in the Post-Quantum Index.",
        products=products,
        active="",
        breadcrumbs=[("Overview", "/"), ("Not found", None)],
        body='<div class="eyebrow">404</div><h1>Page not found</h1>'
             '<p class="lede">That address is not part of the index. Try the overview or search for a product.</p>'
             '<div class="button-row"><a class="button" href="/">Back to overview</a></div>',
        site_base=base,
        robots="noindex,follow",
    )
    write_file(SITE / "404.html", not_found)
    write_file(SITE / "robots.txt", render_robots_txt(base))
    write_file(SITE / "manifest.webmanifest", render_manifest())
    write_file(SITE / ".well-known" / "security.txt", render_security_txt(base))
    write_file(SITE / "llms.txt", render_llms_txt(products, results, reports, latest, base, config))
    write_file(SITE / "llms-full.txt", render_llms_full(products, results, reports, latest, base))
    latest_date = str(latest.get("generated_at") or now.isoformat())[:10]
    sitemap_entries: list[tuple[str, str]] = []
    sitemap_paths = ["", "summary/", "reports/", "endpoints/", "test-your-client/", "notices/", "requests/", "developers/", "stack/", "about/", "changelog/", "methodology/", "data/", "deadlines/", "sectors/", "appliances/", "appliances/submit/", "profile/", "coverage/"]
    if any(lib.is_mobile_product(p) for p in products):
        sitemap_paths.append("guides/which-users-negotiate-pq/")
    for path in sitemap_paths:
        sitemap_entries.append((f"{base}{path}", latest_date))
    for slug in (load_sectors_data().get("sectors") or {}):
        sitemap_entries.append((f"{base}sectors/{slug}/", latest_date))
    for report in reports:
        sitemap_entries.append((f"{base}reports/{report['slug']}/", str(report.get("published_at") or latest_date)))
    for product in products:
        product_dates = [
            str(result.get("tested_at") or "")[:10]
            for result in results.values()
            if result.get("id") == product["id"] and result.get("tested_at")
        ]
        sitemap_entries.append((f"{base}{product['id']}/", max(product_dates) if product_dates else latest_date))
        for version in lib.product_versions(product):
            dates = [
                str(result.get("tested_at") or "")[:10]
                for case in lib.cases_for_version(product, version)
                for result in [results.get(lib.case_key(product, case))]
                if result and result.get("tested_at")
            ]
            lastmod = max(dates) if dates else latest_date
            sitemap_entries.append((f"{base}{product['id']}/{version}/", lastmod))
    seen: set[str] = set()
    sitemap_lines = ['<?xml version="1.0" encoding="UTF-8"?>', '<urlset xmlns="http://www.sitemaps.org/schemas/sitemap/0.9">']
    for loc, lastmod in sitemap_entries:
        if loc in seen:
            continue
        seen.add(loc)
        sitemap_lines.append(f"  <url><loc>{esc(loc)}</loc>" + (f"<lastmod>{esc(lastmod)}</lastmod>" if lastmod else "") + "</url>")
    sitemap_lines.append("</urlset>")
    write_file(SITE / "sitemap.xml", "\n".join(sitemap_lines) + "\n")

    write_file(
        STAGE / "wrangler.toml",
        'name = "postquantumindex"\n'
        'main = "../scripts/index_worker.js"\n'
        'compatibility_date = "2026-12-25"\n\n'
        "[assets]\n"
        'directory = "./site"\n'
        'binding = "ASSETS"\n'
        "run_worker_first = true\n\n"
        "[[kv_namespaces]]\n"
        'binding = "PQ_INDEX_VIEWS"\n'
        'id = "3715c56710a042b984789218c668b991"\n',
    )
    print(f"built fresh index site: {len(products)} products -> {SITE}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
