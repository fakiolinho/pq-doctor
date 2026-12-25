#!/usr/bin/env python3
"""Build the fresh, standalone Compass-themed PQ readiness index site.

This does not use MkDocs or its templates. It writes plain HTML, CSS and JS
into .index-site/site for Cloudflare Workers static assets.
"""

from __future__ import annotations

import html
import json
import re
import shutil
import sys
from datetime import datetime, timezone
from email.utils import format_datetime
from pathlib import Path
from typing import Any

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

STAGE = ROOT / ".index-site"
SITE = STAGE / "site"


def esc(value: Any) -> str:
    return html.escape("" if value is None else str(value), quote=True)


def fmt_date(dt: datetime | None) -> str:
    return dt.strftime("%Y-%m-%d") if dt else "Untested"


def verdict_label(verdict: str | None) -> str:
    return lib.VERDICT_LABELS.get(verdict or "", "Untested")


def status_class(verdict: str | None) -> str:
    return {
        "ready": "status-ready",
        "partial": "status-partial",
        "not_ready": "status-not-ready",
        "unknown": "status-unknown",
    }.get(verdict or "", "status-untested")


def status_pill(verdict: str | None, label: str | None = None) -> str:
    return f'<span class="status {status_class(verdict)}">{esc(label or verdict_label(verdict))}</span>'


def headline_class(headline: str) -> str:
    return {
        lib.HEADLINE_READY_DEFAULT: "status-ready",
        lib.HEADLINE_READY_CONFIG: "status-config",
        lib.HEADLINE_NOT_READY: "status-not-ready",
        lib.HEADLINE_UNTESTED: "status-untested",
    }.get(headline, "status-untested")


def headline_pill(headline: str) -> str:
    return f'<span class="status {headline_class(headline)}">{esc(headline)}</span>'


def site_url(config: dict[str, Any]) -> str:
    url = str(config.get("site_url") or "https://postquantumindex.org/")
    return url if url.endswith("/") else url + "/"


def stale_markup(result: dict[str, Any], stale_days: int, now: datetime) -> str:
    tested = lib.parse_datetime(result.get("tested_at"))
    if not tested:
        return "Untested"
    date = tested.strftime("%Y-%m-%d")
    if lib.is_stale(result, stale_days, now):
        return f'<span class="pq-stale">last tested {date}</span>'
    return esc(date)


def one_sentence(product: dict[str, Any], results: dict[str, dict[str, Any]]) -> str:
    name = product["name"]
    first_default, first_any = lib.first_ready_versions(product, results)
    dates = [
        lib.parse_datetime(r.get("tested_at"))
        for r in results.values()
        if r.get("id") == product["id"] and lib.parse_datetime(r.get("tested_at"))
    ]
    tested = fmt_date(max(dates)) if dates else None
    if first_default:
        return f"{name} is post-quantum ready by default from version {first_default} (tested {tested})."
    if first_any:
        return (
            f"{name} is not post-quantum ready by default, but is ready after "
            f"configuration from version {first_any} (tested {tested})."
        )
    if dates:
        return f"{name} is not post-quantum ready in the tested versions (tested {tested})."
    return f"{name} has not been tested yet."


def highlight_code(code: str, language: str | None = None) -> tuple[str, str]:
    """Return (highlighted HTML, language name). Falls back to escaped text."""
    text = code.rstrip()
    if pygments_highlight is None or HtmlFormatter is None or TextLexer is None:
        return esc(text), language or "text"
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


def code_block(code: str, *, copy_id: str | None = None, language: str | None = None) -> str:
    ident = f' id="{esc(copy_id)}"' if copy_id else ""
    target = f' data-copy-target="{esc(copy_id)}"' if copy_id else ""
    highlighted, language_name = highlight_code(code, language)
    return (
        '<div class="code-block">'
        f'<button class="copy-btn" type="button"{target} aria-label="Copy code">Copy</button>'
        f'<pre><code{ident} class="language-{esc(language_name.lower().replace(" ", "-"))}">'
        f"{highlighted}</code></pre>"
        "</div>"
    )


def product_latest_url(product: dict[str, Any]) -> str:
    version = lib.latest_version(product)
    if version:
        return f"/pq-index/{product['id']}/{version}/"
    return f"/pq-index/{product['id']}/"


def sidebar_html(products: list[dict[str, Any]], active: str, root: str = "") -> str:
    nav_items = [
        ("overview", "Overview", f"{root}/"),
        ("summary", "Summary", f"{root}/pq-index/summary/"),
        ("changelog", "Changelog", f"{root}/pq-index/changelog/"),
        ("methodology", "Methodology", f"{root}/pq-index/methodology/"),
        ("data", "Data", f"{root}/pq-index/data/"),
    ]
    parts = ['<aside class="sidebar" id="sidebar" aria-label="Site navigation">']
    parts.append(
        '<div class="brand">'
        f'<a href="{root}/"><span class="brand-mark">PQ</span>'
        'PQ Index <span class="brand-sub">/ readiness</span></a>'
        '<button class="icon-btn" id="sidebar-close" type="button" aria-label="Close navigation">✕</button>'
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
    parts.append(
        '<div class="sidebar-foot">'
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
        "</div>"
        '<a href="https://github.com/fakiolinho/pq-doctor" target="_blank" rel="noopener">GitHub</a>'
        "</div>"
    )
    parts.append("</aside>")
    return "".join(parts)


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
    theme_script = (
        '<script>(function(){var r=document.documentElement,c="system",s=null;'
        'try{s=localStorage.getItem("pq-index-theme");}catch(e){}'
        'if(s==="light"||s==="dark"||s==="system"){c=s;}'
        'var t=c==="system"?(window.matchMedia&&window.matchMedia("(prefers-color-scheme: dark)").matches?"dark":"light"):c;'
        'r.setAttribute("data-theme",t);r.setAttribute("data-theme-choice",c);})();</script>'
    )
    return (
        "<!doctype html>\n"
        '<html lang="en" data-theme="light">\n<head>\n'
        '<meta charset="utf-8">\n'
        '<meta name="viewport" content="width=device-width,initial-scale=1">\n'
        f"<title>{esc(title)}</title>\n"
        f'<meta name="description" content="{esc(description)}">\n'
        f"{canonical_tag}\n"
        f'<meta property="og:title" content="{esc(title)}">\n'
        f'<meta property="og:description" content="{esc(description)}">\n'
        f'<meta property="og:type" content="website">\n'
        f'<meta property="og:image" content="{esc(site_base)}assets/social-card.png">\n'
        '<meta name="twitter:card" content="summary_large_image">\n'
        '<link rel="icon" href="/assets/mark.svg" type="image/svg+xml">\n'
        '<link rel="alternate" type="application/rss+xml" title="PQ readiness index changelog" href="/pq-index/changelog.xml">\n'
        '<link rel="stylesheet" href="/assets/styles.css">\n'
        f"{theme_script}\n"
        "</head>\n<body>\n"
        '<a class="skip-link" href="#main">Skip to content</a>\n'
        '<div class="app">\n'
        + sidebar_html(products, active)
        + '<div class="main-wrap">\n'
        '<header class="topbar">'
        '<button class="icon-btn" id="menu-btn" type="button" aria-label="Open navigation" aria-expanded="false">☰</button>'
        f'<nav class="breadcrumbs" aria-label="Breadcrumbs">{"".join(crumbs)}</nav>'
        '<div class="top-actions"><a href="https://github.com/fakiolinho/pq-doctor" target="_blank" rel="noopener">Source</a>'
        '<a href="/pq-index/methodology/">Method</a></div>'
        "</header>\n"
        f'<main class="content" id="main">{content}</main>\n'
        '<footer class="site-footer">'
        '<span>PQ readiness index, pq-doctor, Marios Fakiolas and HelloWorld.</span>'
        '<span>Code MIT · Data <a href="https://creativecommons.org/licenses/by/4.0/" target="_blank" rel="noopener">CC BY 4.0</a></span>'
        "</footer>\n"
        "</div>\n</div>\n"
        '<div class="sidebar-backdrop" id="sidebar-backdrop"></div>\n'
        '<script src="/assets/app.js" defer></script>\n'
        "</body>\n</html>\n"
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

    parts: list[str] = []
    parts.append('<div class="eyebrow">Measured post-quantum readiness</div>')
    parts.append("<h1>Does your stack negotiate post-quantum key exchange?</h1>")
    parts.append(
        '<p class="lede">One verdict per product and version, measured with real handshakes in CI. '
        "See what is ready out of the box, what needs a documented setting, and the exact evidence behind it.</p>"
    )
    parts.append(
        '<div class="meta-row">'
        f'<span class="meta-chip">Last complete run <strong>{esc(fmt_date(generated) if generated else "Not yet run")}</strong></span>'
        f'<span class="meta-chip">pq-doctor <strong>{esc(pq_version)}</strong></span>'
        f'<span class="meta-chip"><strong>{len(products)}</strong> products</span>'
        "</div>"
    )
    parts.append(
        '<div class="button-row">'
        '<a class="button" href="/pq-index/summary/">Summary for decision makers</a>'
        '<a class="button secondary" href="/pq-index/methodology/">How verdicts are measured</a>'
        "</div>"
    )
    parts.append(
        '<div class="search-box"><label class="sr-only" for="product-search" style="position:absolute;left:-9999px">Search products</label>'
        '<input id="product-search" type="search" placeholder="Search products, categories or verdicts…" autocomplete="off">'
        '<span class="search-hint">/</span></div>'
    )
    parts.append(
        '<div class="callout"><strong>How to read a verdict.</strong> '
        "PQ ready means a real handshake negotiated hybrid ML-KEM (or sntrup761x25519 for SSH). "
        "Partly ready means part of the path is PQ. Not PQ ready is a factual default, not a security verdict. "
        'Signatures and certificates are shown separately. <a href="/pq-index/methodology/">Read the method</a>.</div>'
    )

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
            version = lib.latest_version(product)
            info = (
                lib.headline_for_version(product, version, results)
                if version
                else {"headline": lib.HEADLINE_UNTESTED, "last_tested": None, "key_exchange": ""}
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
            summary_text = product.get("summary", "")
            first_text = (
                f"Ready by default from {first_default}"
                if first_default
                else (f"Ready after config from {first_any}" if first_any else "None tested")
            )
            parts.append(
                f'<a class="product-row" data-search-item href="{esc(product_latest_url(product))}">'
                f'<div><div class="product-name">{esc(product["name"])}</div>'
                f'<div class="product-summary">{esc(summary_text)}</div></div>'
                f'<div class="product-summary">{esc(first_text)}'
                f'{(" · " + esc(info.get("key_exchange"))) if info.get("key_exchange") else ""}</div>'
                f'<div class="product-facts">{headline_pill(info["headline"])}'
                f'<span>{tested_markup}</span></div></a>'
            )
        parts.append("</div></section>")
    parts.append(
        '<div class="empty-state" id="search-empty" hidden>No products match that search.</div>'
    )
    body = "".join(parts)
    return shell(
        title="PQ Readiness Index",
        description="Measured post-quantum key-exchange readiness for real software versions, with the setting that makes each one ready.",
        products=products,
        active="overview",
        breadcrumbs=[("Overview", None)],
        body=body,
        canonical=site_base,
        site_base=site_base,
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
    return f"/pq-index/data/{raw}"


def render_case_evidence(
    product: dict[str, Any],
    case: dict[str, Any],
    result: dict[str, Any] | None,
) -> str:
    key = lib.case_key(product, case)
    if not result:
        return (
            f'<div class="evidence-card"><div class="evidence-head"><code>{esc(key)}</code>'
            f'{status_pill(None, "Not run yet")}</div>'
            '<p class="small muted">No pq-doctor report yet. This case appears after the next CI run.</p></div>'
        )
    finding, report = raw_finding_for(result, case)
    evidence = (finding or {}).get("evidence") or {}
    detail = (finding or {}).get("detail") or result.get("detail") or ""
    verdict = result.get("verdict")
    layer = (finding or {}).get("layer") or product["name"]
    protocol = evidence.get("protocol") or ""
    version = evidence.get("version") or ""
    key_exchange = evidence.get("key_exchange") or result.get("key_exchange") or ""
    signature = evidence.get("signature") or result.get("signature") or ""
    command = product.get("check_command") or (
        f"pq-doctor probe {case.get('target')}" if case.get("target") else "pq-doctor scan"
    )
    platform = str(case.get("platform", ""))
    digest = str(result.get("platform_digest") or "")
    links: list[str] = []
    if result.get("run_url"):
        links.append(f'<a href="{esc(result["run_url"])}" target="_blank" rel="noopener">CI run</a>')
    raw_url = raw_report_url(result)
    if raw_url:
        links.append(f'<a href="{esc(raw_url)}" target="_blank" rel="noopener">Raw report</a>')

    terminal = [
        f"$ {command}",
        f"[{verdict_label(verdict)}] {layer}",
        detail,
        f"protocol={protocol or '—'} version={version or '—'}",
        f"key_exchange={key_exchange or '—'} signature={signature or '—'}",
        f"platform={platform}",
        f"digest={digest or '—'}",
        f"pq_doctor_version={result.get('pq_doctor_version', '—')} tested_at={result.get('tested_at', '—')}",
    ]
    terminal_id = f"term-{key.replace('/', '-')}"
    parts = [
        f'<div class="evidence-card" id="case-{esc(key.replace("/", "-"))}">',
        f'<div class="evidence-head"><div><code>{esc(key)}</code>'
        f'{(" · " + " · ".join(links)) if links else ""}</div>{status_pill(verdict)}</div>',
        f'<div class="terminal"><div class="terminal-bar">pq-doctor · {esc(layer)}</div>'
        f'<button class="copy-btn" type="button" data-copy-target="{esc(terminal_id)}" aria-label="Copy terminal output">Copy</button>'
        f'<pre><code id="{esc(terminal_id)}">{esc(chr(10).join(terminal))}</code></pre></div>',
    ]
    facts = [
        ("Key exchange", key_exchange or "—"),
        ("Signature", signature or "—"),
        ("Protocol", (protocol + (" " + version if version else "")).strip() or "—"),
        ("Evidence level", str(result.get("evidence_level") or "—")),
        ("Finding id", str(result.get("finding_id") or "—")),
        ("Tested", str(result.get("tested_at") or "—")),
    ]
    cert = evidence.get("cert") if isinstance(evidence.get("cert"), dict) else None
    if cert:
        facts.extend(
            [
                ("Certificate subject", str(cert.get("subject") or "—")),
                ("Certificate issuer", str(cert.get("issuer") or "—")),
                (
                    "Certificate key",
                    " ".join(
                        str(x)
                        for x in [cert.get("key_algorithm"), cert.get("key_size"), cert.get("curve")]
                        if x not in (None, "")
                    ) or "—",
                ),
                ("Certificate signature", str(cert.get("signature_algorithm") or "—")),
                ("Certificate expires", unix_date(cert.get("not_after_unix")) or "—"),
            ]
        )
    chain = evidence.get("chain") if isinstance(evidence.get("chain"), list) else None
    if chain:
        verified = sum(1 for link in chain if isinstance(link, dict) and link.get("signature_verified"))
        facts.append(("Certificate chain", f"{len(chain)} certificate(s), {verified} verified link(s)"))
    parts.append('<dl class="evidence-facts">')
    for label, value in facts:
        parts.append(f'<div><dt>{esc(label)}</dt><dd>{esc(value)}</dd></div>')
    parts.append("</dl>")

    fix = (finding or {}).get("fix") if isinstance((finding or {}).get("fix"), dict) else None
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
    if raw_payload is not None:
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
    return "".join(parts)


def version_url(product: dict[str, Any], version: str) -> str:
    return f"/pq-index/{product['id']}/{version}/"


def version_sentence(product: dict[str, Any], version: str, results: dict[str, dict[str, Any]]) -> str:
    info = lib.headline_for_version(product, version, results)
    name = product["name"]
    headline = info["headline"]
    if headline == lib.HEADLINE_READY_DEFAULT:
        return f"{name} {version} is post-quantum ready by default."
    if headline == lib.HEADLINE_READY_CONFIG:
        return f"{name} {version} is not post-quantum ready by default, but is ready after configuration."
    if headline == lib.HEADLINE_NOT_READY:
        return f"{name} {version} is not post-quantum ready in the tested configuration."
    return f"{name} {version} has not been tested yet."


def version_exact_labels(product: dict[str, Any], version: str, results: dict[str, dict[str, Any]]) -> str:
    exact: list[str] = []
    for case in lib.cases_for_version(product, version):
        result = results.get(lib.case_key(product, case))
        if result and result.get("version_exact") and str(result["version_exact"]) not in exact:
            exact.append(str(result["version_exact"]))
    return ", ".join(exact)


def version_chip(
    product: dict[str, Any],
    version: str,
    results: dict[str, dict[str, Any]],
    *,
    current: str | None = None,
    boundary: str | None = None,
) -> str:
    info = lib.headline_for_version(product, version, results)
    classes = "version-chip"
    if version == current:
        classes += " is-current"
    current_attr = ' aria-current="page"' if version == current else ""
    boundary_tag = '<span class="version-boundary-tag">first not ready</span>' if version == boundary else ""
    return (
        f'<a class="{classes}" href="{esc(version_url(product, version))}"{current_attr}>'
        f'<span class="version-chip-name">{esc(version)}{boundary_tag}</span>'
        f'{headline_pill(info["headline"])}</a>'
    )


def render_version_switcher(
    product: dict[str, Any],
    results: dict[str, dict[str, Any]],
    *,
    current: str | None = None,
    boundary: str | None = None,
) -> str:
    parts = [
        f'<nav class="version-switcher" aria-label="Versions of {esc(product["name"])}">'
        '<span class="version-switcher-label">Versions</span>'
    ]
    for version in reversed(lib.product_versions(product)):
        parts.append(version_chip(product, version, results, current=current, boundary=boundary))
    parts.append("</nav>")
    return "".join(parts)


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
            parts.append('<div class="callout"><strong>Ready by default.</strong> No configuration change is needed.</div>')
        elif any(lib.case_key(product, c) in results for c in cases):
            parts.append('<div class="callout">No tested configuration makes this version ready yet.</div>')
        else:
            parts.append('<div class="callout">This version has not been tested yet. The method and raw evidence will appear here after the first run.</div>')
        return "".join(parts)
    ready_named = [
        c for c in named_cases
        if (results.get(lib.case_key(product, c)) or {}).get("verdict") == "ready"
    ]
    for case in (ready_named or named_cases):
        label = case.get("config_label") or case.get("config")
        parts.append(f'<div class="card"><strong>{esc(label)}</strong>')
        try:
            cfg_path = lib.find_config_file(str(case.get("config_file", "")))
            parts.append(code_block(cfg_path.read_text(encoding="utf-8"), copy_id=f"cfg-{product['id']}-{case['version']}-{case['config']}"))
        except FileNotFoundError:
            parts.append(f'<p class="muted small">Configuration file <code>{esc(case.get("config_file"))}</code> is not in the repository yet.</p>')
        if case.get("config_doc"):
            parts.append(f'<a class="button secondary" href="{esc(case["config_doc"])}" target="_blank" rel="noopener">Upstream documentation</a>')
        parts.append("</div>")
    if not ready_named:
        parts.append('<div class="callout">The named configuration is recorded, but no tested configuration makes this version ready yet.</div>')
    return "".join(parts)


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
    name = product["name"]
    pq_version = str(config.get("pq_doctor_version", ""))
    info = lib.headline_for_version(product, version, results)
    versions = lib.product_versions(product)
    boundary = lib.readiness_boundary(product, results)
    cases = lib.cases_for_version(product, version)
    exact = version_exact_labels(product, version, results)
    sentence = version_sentence(product, version, results)
    version_results = [
        result for result in (results.get(lib.case_key(product, c)) for c in cases) if result
    ]
    last_tested = info.get("last_tested")
    if last_tested and any(lib.is_stale(r, stale_days, now) for r in version_results):
        tested_fact = f'<span class="pq-stale">last tested {last_tested.strftime("%Y-%m-%d")}</span>'
    else:
        tested_fact = esc(last_tested.strftime("%Y-%m-%d")) if last_tested else "Untested"

    toc = [
        ("cases", "Measured cases"),
        ("evidence", "Evidence"),
        ("make-it-ready", "Make it ready"),
        ("check-your-own", "Check your own"),
        ("history", "Version history"),
    ]
    parts: list[str] = [
        f'<div class="eyebrow">{esc(lib.category_label(product["category"]))} · version {esc(version)}</div>',
        f"<h1>Is {esc(name)} {esc(version)} post-quantum ready?</h1>",
        f'<div class="answer-card"><p>{esc(sentence)}</p>'
        f'<div style="margin-top:0.75rem">{headline_pill(info["headline"])}</div>'
        '<dl class="fact-row">'
        f'<div class="fact"><dt>Tested as</dt><dd>{esc(exact or version)}</dd></div>'
        f'<div class="fact"><dt>Default verdict</dt><dd>{esc(verdict_label(info.get("default_verdict")))}</dd></div>'
        f'<div class="fact"><dt>After configuration</dt><dd>{esc(verdict_label(info["config_verdict"]) if info.get("config_verdict") else "—")}</dd></div>'
        f'<div class="fact"><dt>Key exchange</dt><dd>{esc(info.get("key_exchange") or "—")}</dd></div>'
        f'<div class="fact"><dt>Signature</dt><dd>{esc(info.get("signature") or "—")}</dd></div>'
        f'<div class="fact"><dt>Last tested</dt><dd>{tested_fact}</dd></div>'
        f'<div class="fact"><dt>Checked with</dt><dd>pq-doctor {esc(pq_version)}</dd></div>'
        "</dl></div>",
        render_version_switcher(product, results, current=version, boundary=boundary),
    ]

    parts.append('<h2 id="cases">Measured cases</h2>')
    parts.append('<div class="table-wrap"><table><thead><tr>'
                 '<th>Case</th><th>Verdict</th><th>Key exchange</th><th>Evidence</th>'
                 '</tr></thead><tbody>')
    for case in cases:
        key = lib.case_key(product, case)
        result = results.get(key)
        verdict = result.get("verdict") if result else None
        config_label = "default" if case.get("config") == "default" else str(case.get("config_label") or case.get("config"))
        anchor = f"case-{key.replace('/', '-')}"
        case_label = f'<strong>{esc(case["role"])}</strong><br><span class="muted small">{esc(config_label)}</span>'
        details = f'<a href="#{esc(anchor)}">Evidence ↓</a>' if result else '<span class="muted">Not run yet</span>'
        parts.append(
            f'<tr><td>{case_label}</td>'
            f'<td>{status_pill(verdict)}</td>'
            f'<td>{esc((result or {}).get("key_exchange") or "—")}</td>'
            f'<td>{details}</td></tr>'
        )
    parts.append("</tbody></table></div>")

    parts.append('<h2 id="evidence">Evidence</h2>')
    parts.append(
        f'<p class="section-lead">Each card is the actual pq-doctor finding for {esc(name)} {esc(version)}: '
        'what negotiated, the certificate, and the fix plan printed by pq-doctor.</p>'
    )
    for case in cases:
        parts.append(render_case_evidence(product, case, results.get(lib.case_key(product, case))))

    parts.append('<h2 id="make-it-ready">Make it ready</h2>')
    parts.append(render_make_ready(product, version, results))

    parts.append('<h2 id="check-your-own">Check your own</h2>')
    command = product.get("check_command")
    if not command:
        default_case = next((c for c in cases if c.get("config") == "default"), cases[0] if cases else {})
        command = f"pq-doctor probe {default_case['target']}" if default_case.get("target") else "pq-doctor scan"
    parts.append(code_block(str(command), copy_id=f"cmd-{product['id']}-{version}"))

    parts.append('<h2 id="history">Version history</h2>')
    if boundary:
        parts.append(
            f'<div class="callout"><strong>History stops at {esc(boundary)}.</strong> '
            f'Walking back from the newest tested version, {esc(boundary)} is the first version '
            'that is not post-quantum ready. Older versions are not listed.</div>'
        )
    else:
        parts.append(
            '<div class="callout">All tested versions are ready by default. '
            'The history walk continues into older versions as they are measured.</div>'
        )
    parts.append(render_version_switcher(product, results, current=version, boundary=boundary))
    parts.append('<div class="table-wrap"><table><thead><tr>'
                 '<th>Version</th><th>Headline</th><th>Tested as</th><th>Page</th>'
                 '</tr></thead><tbody>')
    for listed in reversed(versions):
        listed_info = lib.headline_for_version(product, listed, results)
        if listed == version:
            link = '<span class="muted small">This page</span>'
        else:
            link = f'<a href="{esc(version_url(product, listed))}">Open →</a>'
        boundary_mark = ' <span class="version-boundary-tag">first not ready</span>' if listed == boundary else ""
        parts.append(
            f'<tr><td><strong>{esc(listed)}</strong>{boundary_mark}</td>'
            f'<td>{headline_pill(listed_info["headline"])}</td>'
            f'<td>{esc(version_exact_labels(product, listed, results) or "—")}</td>'
            f'<td>{link}</td></tr>'
        )
    parts.append("</tbody></table></div>")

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

    parts.append(
        '<div class="fleet-line">Disagree with this verdict? '
        f'<a href="https://github.com/fakiolinho/pq-doctor/issues/new?template=6_index_dispute.yml&product={esc(product["id"])}&version={esc(version)}" target="_blank" rel="noopener">Open an Index dispute</a> with a reproduction. '
        'Tracking this across a fleet: <a href="https://hammercontrol.com/?utm_source=pq-index&utm_medium=version" target="_blank" rel="noopener">Hammer Control</a>.</div>'
    )
    badge_url = f"{site_base}pq-index/badges/{product['id']}-{version}.json"
    parts.append(
        '<h3 style="margin-top:2rem">Badge for this version</h3>'
        '<p class="small muted">Show the measured headline for this version on your own project page.</p>'
        + code_block(
            f"![post-quantum: {info['headline']}](https://img.shields.io/endpoint?url={badge_url})",
            copy_id=f"badge-{product['id']}-{version}",
        )
    )

    return shell(
        title=f"Is {name} {version} post-quantum ready?",
        description=f"{name} {version}: {sentence}",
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
        canonical=f"{site_base}pq-index/{product['id']}/{version}/",
        site_base=site_base,
    )


def render_product(
    product: dict[str, Any],
    products: list[dict[str, Any]],
    results: dict[str, dict[str, Any]],
    changelog: list[dict[str, Any]],
    config: dict[str, Any],
    now: datetime,
    site_base: str,
) -> str:
    stale_days = int(config.get("stale_days", 30))
    name = product["name"]
    sentence = one_sentence(product, results)
    first_default, first_any = lib.first_ready_versions(product, results)
    pq_version = str(config.get("pq_doctor_version", ""))
    versions = lib.product_versions(product)
    boundary = lib.readiness_boundary(product, results)
    toc: list[tuple[str, str]] = []
    parts: list[str] = []
    parts.append(f'<div class="eyebrow">{esc(lib.category_label(product["category"]))} · measured verdict</div>')
    parts.append(f"<h1>Is {esc(name)} post-quantum ready?</h1>")
    parts.append(
        f'<div class="answer-card"><p>{esc(sentence)}</p>'
        '<dl class="fact-row">'
        f'<div class="fact"><dt>First ready by default</dt><dd>{esc(first_default or "None tested")}</dd></div>'
        f'<div class="fact"><dt>With configuration</dt><dd>{esc(first_any or "None tested")}</dd></div>'
        f'<div class="fact"><dt>Checked with</dt><dd>pq-doctor {esc(pq_version)}</dd></div>'
        "</dl></div>"
    )
    if product.get("summary"):
        parts.append(f"<p>{esc(product['summary'])}</p>")

    toc.append(("versions", "Tested versions"))
    parts.append('<h2 id="versions">Tested versions</h2>')
    parts.append('<div class="table-wrap"><table><thead><tr>'
                 "<th>Version</th><th>Role</th><th>Default verdict</th>"
                 "<th>After configuration</th><th>Key exchange</th>"
                 "<th>Signature</th><th>Last tested</th><th>Details</th></tr></thead><tbody>")
    has_rows = False
    for version in reversed(versions):
        cases = lib.cases_for_version(product, version)
        roles: list[str] = []
        for case in cases:
            if case["role"] not in roles:
                roles.append(case["role"])
        for role in roles:
            role_cases = [c for c in cases if c["role"] == role]
            default_cases = [c for c in role_cases if c.get("config") == "default"]
            named_cases = [c for c in role_cases if c.get("config") != "default"]
            default_result = results.get(lib.case_key(product, default_cases[0])) if default_cases else None
            named_results = [(c, results.get(lib.case_key(product, c))) for c in named_cases]
            if not default_result and not any(r for _, r in named_results):
                continue
            has_rows = True
            exact = sorted({r.get("version_exact") for r in ([default_result] if default_result else []) + [r for _, r in named_results if r] if r and r.get("version_exact")})
            version_label = (
                f'<a href="{esc(version_url(product, version))}"><strong>{esc(version)}</strong></a>'
                + (f"<br><span class=\"muted small\">tested as {esc(', '.join(exact))}</span>" if exact else "")
            )
            default_cell = status_pill(default_result.get("verdict")) if default_result else status_pill(None, "Untested")
            config_parts = []
            for c, r in named_results:
                label = c.get("config_label") or c.get("config")
                config_parts.append(f'<div><strong>{esc(label)}</strong><br>{status_pill(r.get("verdict") if r else None)}</div>')
            config_cell = "".join(config_parts) if config_parts else "—"
            seen = default_result or next((r for _, r in named_results if r), None)
            dates = []
            for r in ([default_result] if default_result else []) + [r for _, r in named_results if r]:
                tested = lib.parse_datetime(r.get("tested_at")) if r else None
                if tested:
                    dates.append(tested)
            if dates:
                newest = max(dates)
                if any(lib.is_stale(r, stale_days, now) for r in ([default_result] if default_result else []) + [r for _, r in named_results if r] if r):
                    tested_cell = f'<span class="pq-stale">last tested {newest.strftime("%Y-%m-%d")}</span>'
                else:
                    tested_cell = esc(newest.strftime("%Y-%m-%d"))
            else:
                tested_cell = "Untested"
            parts.append(
                f"<tr><td>{version_label}</td><td>{esc(role)}</td>"
                f"<td>{default_cell}</td><td>{config_cell}</td>"
                f"<td>{esc((seen or {}).get('key_exchange') or '—')}</td>"
                f"<td>{esc((seen or {}).get('signature') or '—')}</td>"
                f"<td>{tested_cell}</td>"
                f'<td><a href="{esc(version_url(product, version))}">Evidence →</a></td></tr>'
            )
    if not has_rows:
        parts.append('<tr><td colspan="8" class="muted">Untested — no case has run yet.</td></tr>')
    parts.append("</tbody></table></div>")
    if boundary:
        parts.append(
            f'<div class="callout"><strong>History boundary.</strong> Walking back from the newest '
            f'tested version, <strong>{esc(boundary)}</strong> is the first version that is not '
            'post-quantum ready. The history stops there; older versions are not listed.</div>'
        )
    elif versions:
        parts.append(
            '<div class="callout"><strong>History boundary.</strong> All tested versions are ready by '
            'default. The history walk continues into older versions as they are measured.</div>'
        )

    toc.append(("evidence", "Evidence"))
    parts.append('<h2 id="evidence">Evidence by version</h2>')
    parts.append(
        '<p class="section-lead">Every version has its own page with the complete pq-doctor report, '
        'certificate details, fix plan and raw finding JSON for that version.</p>'
    )
    parts.append('<div class="version-grid">')
    for version in reversed(versions):
        info = lib.headline_for_version(product, version, results)
        exact = version_exact_labels(product, version, results)
        boundary_tag = '<span class="version-boundary-tag">first not ready</span>' if version == boundary else ""
        parts.append(
            '<div class="card version-card">'
            f'<div class="version-card-head"><strong>{esc(version)}</strong>{boundary_tag}{headline_pill(info["headline"])}</div>'
            f'<p class="small muted">Tested as {esc(exact or version)} · '
            f'{info.get("tested_count", 0)}/{info.get("total_count", 0)} case(s) measured</p>'
            f'<a class="button secondary" href="{esc(version_url(product, version))}">Open {esc(version)} evidence →</a>'
            "</div>"
        )
    parts.append("</div>")

    toc.append(("make-it-ready", "Make it ready"))
    parts.append('<h2 id="make-it-ready">Make it ready</h2>')
    latest_version = lib.latest_version(product)
    if latest_version:
        parts.append(f'<p class="section-lead">Configuration guidance for the newest version, {esc(latest_version)}. Each version page has its own guidance.</p>')
        parts.append(render_make_ready(product, latest_version, results))
    if product.get("asserted"):
        parts.append('<div class="notice"><strong>Asserted by upstream, untested.</strong><ul>')
        for item in product["asserted"]:
            parts.append(f'<li>{esc(item.get("claim"))} — <a href="{esc(item.get("source"))}" target="_blank" rel="noopener">source</a> (untested)</li>')
        parts.append("</ul></div>")

    toc.append(("check-your-own", "Check your own"))
    parts.append('<h2 id="check-your-own">Check your own</h2>')
    command = product.get("check_command")
    if not command:
        default_case = next((c for c in product.get("cases") or [] if c.get("config") == "default"), (product.get("cases") or [{}])[0])
        command = f"pq-doctor probe {default_case['target']}" if default_case.get("target") else "pq-doctor scan"
    parts.append(code_block(str(command), copy_id=f"cmd-{product['id']}"))

    product_changes = [e for e in changelog if str(e.get("key", "")).startswith(product["id"] + "/")]
    product_changes.sort(key=lambda e: (str(e.get("date", "")), str(e.get("key", ""))), reverse=True)
    toc.append(("history", "History"))
    parts.append('<h2 id="history">History</h2>')
    if not product_changes:
        parts.append('<div class="empty-state">No verdict changes recorded.</div>')
    else:
        parts.append('<div class="timeline">')
        for entry in product_changes:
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

    parts.append('<div class="fleet-line">Disagree with this verdict? '
                 f'<a href="https://github.com/fakiolinho/pq-doctor/issues/new?template=6_index_dispute.yml&product={esc(product["id"])}" target="_blank" rel="noopener">Open an Index dispute</a> with a reproduction. '
                 'Tracking this across a fleet: <a href="https://hammercontrol.com/?utm_source=pq-index&utm_medium=product" target="_blank" rel="noopener">Hammer Control</a>.</div>')
    if latest_version:
        latest_headline = lib.headline_for_version(product, latest_version, results)["headline"]
        badge_url = f"{site_base}pq-index/badges/{product['id']}-{latest_version}.json"
        parts.append(
            '<h3 style="margin-top:2rem">Badge</h3>'
            '<p class="small muted">Show the measured headline on your own project page.</p>'
            + code_block(
                f"![post-quantum: {latest_headline}](https://img.shields.io/endpoint?url={badge_url})",
                copy_id=f"badge-{product['id']}",
            )
        )

    body = "".join(parts)
    desc = sentence
    return shell(
        title=f"Is {name} post-quantum ready?",
        description=desc,
        products=products,
        active=product["id"],
        breadcrumbs=[("Overview", "/"), (lib.category_label(product["category"]), "/#cat-" + product["category"]), (name, None)],
        body=body,
        toc=toc,
        canonical=f"{site_base}pq-index/{product['id']}/",
        site_base=site_base,
    )


def render_summary(
    products: list[dict[str, Any]],
    results: dict[str, dict[str, Any]],
    site_base: str,
) -> str:
    rows: dict[str, dict[str, int]] = {}
    for product in products:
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
    parts.append("<h1>PQ readiness index: summary</h1>")
    parts.append('<p class="lede">Counts of measured headlines by category. The index reports facts; it does not score or rank vendors.</p>')
    parts.append(
        '<div class="stats-grid">'
        f'<div class="stat-card"><div class="stat-value">{totals["ready_default"]}</div><div class="stat-label">Ready by default</div></div>'
        f'<div class="stat-card"><div class="stat-value">{totals["ready_config"]}</div><div class="stat-label">Ready after configuration</div></div>'
        f'<div class="stat-card"><div class="stat-value">{totals["not_ready"]}</div><div class="stat-label">Not ready</div></div>'
        "</div>"
    )
    parts.append('<h2>Readiness by category</h2><div class="table-wrap"><table><thead><tr>'
                 '<th>Category</th><th>Ready by default</th><th>Ready after configuration</th><th>Not ready</th></tr></thead><tbody>')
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
    parts.append('<h2>Ten most used products not ready by default</h2>')
    not_ready = []
    for product in products:
        info = lib.product_status_summary(product, results)
        if info.get("headline") in (lib.HEADLINE_NOT_READY, lib.HEADLINE_READY_CONFIG):
            not_ready.append((product.get("usage_rank", 10**9), product, info))
    not_ready.sort(key=lambda item: (item[0], item[1]["name"].lower()))
    if not_ready:
        parts.append('<div class="table-wrap"><table><thead><tr><th>Product</th><th>Latest</th><th>Headline</th><th>Rank</th></tr></thead><tbody>')
        for rank, product, info in not_ready[:10]:
            parts.append(
                f'<tr><td><a href="{esc(product_latest_url(product))}"><strong>{esc(product["name"])}</strong></a></td>'
                f'<td>{esc(info.get("latest_version") or "—")}</td><td>{headline_pill(info.get("headline", ""))}</td>'
                f'<td>{str(rank) if rank < 10**9 else "—"}</td></tr>'
            )
        parts.append("</tbody></table></div>")
    else:
        parts.append('<div class="empty-state">No ranked non-ready products yet.</div>')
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
    parts.append('<p class="fleet-line">Tracking this across a fleet: <a href="https://hammercontrol.com/?utm_source=pq-index&utm_medium=summary" target="_blank" rel="noopener">Hammer Control</a>.</p>')
    return shell(
        title="Summary for decision makers",
        description="Counts of ready by default, ready after configuration and not ready products, plus five questions to ask a vendor.",
        products=products,
        active="summary",
        breadcrumbs=[("Overview", "/"), ("Summary", None)],
        body="".join(parts),
        canonical=f"{site_base}pq-index/summary/",
        site_base=site_base,
    )


def render_changelog(products: list[dict[str, Any]], entries: list[dict[str, Any]], site_base: str) -> tuple[str, str]:
    sorted_entries = sorted(entries, key=lambda e: (str(e.get("date", "")), str(e.get("key", ""))), reverse=True)
    parts = [
        '<div class="eyebrow">Change log</div>',
        "<h1>Every verdict change, with its cause</h1>",
        '<p class="lede">Corrections stay visible. A software change, a pq-doctor fix and a harness correction are recorded separately. '
        '<a class="button secondary" href="/pq-index/changelog.xml">RSS feed</a></p>',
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
                f'<div class="timeline-title"><a href="/pq-index/{esc(product_id)}/{esc(str(entry.get("key", "")).split("/")[1] if "/" in str(entry.get("key", "")) else "")}/">{esc(product_name)}</a>: {esc(entry.get("from", ""))} → {esc(entry.get("to", ""))}</div>'
                f'<div class="timeline-body"><code>{esc(key)}</code> · cause: {esc(entry.get("cause") or "pending")}'
                f'{(" · " + esc(entry.get("note"))) if entry.get("note") else ""} {run}</div></div>'
            )
        parts.append("</div>")
    body = "".join(parts)
    page = shell(
        title="Changelog",
        description="Every verdict change in the PQ readiness index, with its cause and run link.",
        products=products,
        active="changelog",
        breadcrumbs=[("Overview", "/"), ("Changelog", None)],
        body=body,
        canonical=f"{site_base}pq-index/changelog/",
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
            f"      <link>{esc(str(entry.get('run_url') or site_base + 'pq-index/changelog/'))}</link>\n"
            f'      <guid isPermaLink="false">{esc(key + ":" + date)}</guid>\n'
            f"      <pubDate>{format_datetime(dt)}</pubDate>\n"
            f"      <description>{esc(desc)}</description>\n"
            "    </item>"
        )
    rss = (
        '<?xml version="1.0" encoding="UTF-8"?>\n<rss version="2.0">\n  <channel>\n'
        "    <title>PQ readiness index changelog</title>\n"
        f"    <link>{esc(site_base)}pq-index/changelog/</link>\n"
        "    <description>Verdict changes in the PQ readiness index</description>\n"
        f"    <lastBuildDate>{format_datetime(now)}</lastBuildDate>\n"
        + ("\n".join(items) + "\n" if items else "")
        + "  </channel>\n</rss>\n"
    )
    return page, rss


def render_methodology(products: list[dict[str, Any]], site_base: str) -> str:
    source = (ROOT / "docs" / "pq-index" / "methodology.md").read_text(encoding="utf-8")
    if source.startswith("---"):
        source = source.split("---", 2)[2]
    md = markdown.Markdown(
        extensions=["tables", "fenced_code", "toc", "codehilite"],
        extension_configs={"codehilite": {"guess_lang": True, "css_class": "highlight"}},
    )
    rendered = md.convert(source)
    rendered = rendered.replace('href="data.md"', 'href="/pq-index/data/"')
    rendered = rendered.replace('href="index.md"', 'href="/"')
    rendered = rendered.replace('href="methodology.md"', 'href="/pq-index/methodology/"')
    toc = [(token["id"], token["name"]) for token in md.toc_tokens]
    return shell(
        title="Methodology",
        description="How the PQ readiness index defines, measures, ages and disputes each verdict.",
        products=products,
        active="methodology",
        breadcrumbs=[("Overview", "/"), ("Methodology", None)],
        body=rendered,
        toc=toc,
        canonical=f"{site_base}pq-index/methodology/",
        site_base=site_base,
    )


def render_data(products: list[dict[str, Any]], site_base: str, config: dict[str, Any]) -> str:
    attribution = config.get("attribution", "PQ readiness index, pq-doctor, Marios Fakiolas and HelloWorld")
    license_name = config.get("data_license", "CC BY 4.0")
    history = sorted((lib.RESULTS_DIR / "history").glob("*.json")) if (lib.RESULTS_DIR / "history").exists() else []
    parts = [
        '<div class="eyebrow">Open data</div>',
        "<h1>Download and cite the index</h1>",
        f'<p class="lede">Results are published under <strong>{esc(license_name)}</strong>. The code that builds the index stays MIT.</p>',
        '<div class="data-grid">',
        '<a class="data-card" href="/pq-index/data/latest.json"><strong>latest.json</strong><span>Every test case\'s newest result</span></a>',
        '<a class="data-card" href="/pq-index/data/schema/result.schema.json"><strong>Result schema</strong><span>JSON Schema for results</span></a>',
        '<a class="data-card" href="/pq-index/data/schema/product.schema.json"><strong>Product schema</strong><span>JSON Schema for product definitions</span></a>',
        '<a class="data-card" href="/pq-index/changelog/"><strong>Changelog + RSS</strong><span>Every verdict change and reason</span></a>',
        "</div>",
        "<h2>Histories</h2>",
    ]
    if history:
        parts.append('<div class="table-wrap"><table><thead><tr><th>Date</th><th>File</th></tr></thead><tbody>')
        for path in history:
            parts.append(f'<tr><td>{esc(path.stem)}</td><td><a href="/pq-index/data/history/{esc(path.name)}">{esc(path.name)}</a></td></tr>')
        parts.append("</tbody></table></div>")
    else:
        parts.append('<div class="empty-state">No history files yet. The first CI run creates one.</div>')
    parts.append('<h2>Cite</h2>')
    parts.append(code_block(f"{attribution}. {license_name}. {site_base}pq-index/data/", copy_id="cite"))
    parts.append('<p class="small muted">Raw pq-doctor reports are published with the site under <code>/pq-index/data/raw/</code>, stored in the repository under <code>index/results/raw/</code>, and linked from every measured version page.</p>')
    parts.append('<p class="fleet-line">Tracking this across a fleet: <a href="https://hammercontrol.com/?utm_source=pq-index&utm_medium=data" target="_blank" rel="noopener">Hammer Control</a>.</p>')
    return shell(
        title="Data",
        description="Download the PQ readiness index data, schemas and citation.",
        products=products,
        active="data",
        breadcrumbs=[("Overview", "/"), ("Data", None)],
        body="".join(parts),
        canonical=f"{site_base}pq-index/data/",
        site_base=site_base,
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
    config = lib.load_config()
    products = [p for p in lib.load_products() if p.get("published", True) is not False]
    lib.all_case_keys(products)
    latest = lib.load_results()
    results = lib.result_map(latest.get("results", []))
    entries = lib.load_changelog()
    base = site_url(config)

    if STAGE.exists():
        shutil.rmtree(STAGE)
    (SITE / "assets").mkdir(parents=True, exist_ok=True)
    shutil.copy2(ROOT / "index" / "site" / "styles.css", SITE / "assets" / "styles.css")
    shutil.copy2(ROOT / "index" / "site" / "app.js", SITE / "assets" / "app.js")
    shutil.copy2(ROOT / "docs" / "assets" / "mark.svg", SITE / "assets" / "mark.svg")
    shutil.copy2(ROOT / "docs" / "assets" / "social-card.png", SITE / "assets" / "social-card.png")

    overview = render_overview(products, latest, results, config, now, base)
    write_file(SITE / "index.html", overview)
    write_file(SITE / "pq-index" / "index.html", overview)
    write_file(SITE / "pq-index" / "summary" / "index.html", render_summary(products, results, base))
    changelog_page, rss = render_changelog(products, entries, base)
    write_file(SITE / "pq-index" / "changelog" / "index.html", changelog_page)
    write_file(SITE / "pq-index" / "changelog.xml", rss)
    write_file(SITE / "pq-index" / "methodology" / "index.html", render_methodology(products, base))
    write_file(SITE / "pq-index" / "data" / "index.html", render_data(products, base, config))
    for product in products:
        write_file(
            SITE / "pq-index" / product["id"] / "index.html",
            render_product_redirect(product, base),
        )
        for version in lib.product_versions(product):
            write_file(
                SITE / "pq-index" / product["id"] / version / "index.html",
                render_version(product, version, products, results, entries, config, now, base),
            )
            headline = lib.headline_for_version(product, version, results)["headline"]
            colors = {
                lib.HEADLINE_READY_DEFAULT: "brightgreen",
                lib.HEADLINE_READY_CONFIG: "yellow",
                lib.HEADLINE_NOT_READY: "red",
                lib.HEADLINE_UNTESTED: "lightgrey",
            }
            payload = {"schemaVersion": 1, "label": "post-quantum", "message": headline, "color": colors.get(headline, "lightgrey")}
            write_file(SITE / "pq-index" / "badges" / f"{product['id']}-{version}.json", json.dumps(payload, separators=(",", ":")) + "\n")

    write_file(SITE / "pq-index" / "data" / "latest.json", json.dumps(latest, indent=2, sort_keys=False) + "\n")
    schema_dir = SITE / "pq-index" / "data" / "schema"
    schema_dir.mkdir(parents=True, exist_ok=True)
    for path in sorted((lib.INDEX_DIR / "schema").glob("*.json")):
        shutil.copy2(path, schema_dir / path.name)
    history_src = lib.RESULTS_DIR / "history"
    if history_src.exists():
        history_dst = SITE / "pq-index" / "data" / "history"
        history_dst.mkdir(parents=True, exist_ok=True)
        for path in sorted(history_src.glob("*.json")):
            shutil.copy2(path, history_dst / path.name)
    raw_src = lib.RESULTS_DIR / "raw"
    if raw_src.exists():
        for path in sorted(raw_src.rglob("*.json")):
            rel = path.relative_to(raw_src)
            write_file(SITE / "pq-index" / "data" / "raw" / rel, path.read_text(encoding="utf-8"))

    # 404
    not_found = shell(
        title="Not found",
        description="The page was not found in the PQ readiness index.",
        products=products,
        active="",
        breadcrumbs=[("Overview", "/"), ("Not found", None)],
        body='<div class="eyebrow">404</div><h1>Page not found</h1>'
             '<p class="lede">That address is not part of the index. Try the overview or search for a product.</p>'
             '<div class="button-row"><a class="button" href="/">Back to overview</a></div>',
        site_base=base,
    )
    write_file(SITE / "404.html", not_found)
    write_file(SITE / "robots.txt", "User-agent: *\nAllow: /\nSitemap: https://postquantumindex.org/sitemap.xml\n")
    urls = [base, f"{base}pq-index/summary/", f"{base}pq-index/changelog/", f"{base}pq-index/methodology/", f"{base}pq-index/data/"]
    for product in products:
        urls += [f"{base}pq-index/{product['id']}/{version}/" for version in lib.product_versions(product)]
    sitemap = '<?xml version="1.0" encoding="UTF-8"?>\n<urlset xmlns="http://www.sitemaps.org/schemas/sitemap/0.9">\n'
    sitemap += "".join(f"  <url><loc>{esc(u)}</loc></url>\n" for u in urls)
    sitemap += "</urlset>\n"
    write_file(SITE / "sitemap.xml", sitemap)

    write_file(
        STAGE / "wrangler.toml",
        'name = "postquantumindex"\n'
        'main = "../scripts/index_worker.js"\n'
        'compatibility_date = "2026-12-25"\n\n'
        "[assets]\n"
        'directory = "./site"\n'
        'binding = "ASSETS"\n'
        "run_worker_first = true\n",
    )
    print(f"built fresh index site: {len(products)} products -> {SITE}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
