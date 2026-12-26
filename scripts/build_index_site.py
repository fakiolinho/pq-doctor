#!/usr/bin/env python3
"""Build the fresh, standalone Compass-themed Post-Quantum Index site.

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
import index_snapshot as snapshot  # noqa: E402

STAGE = ROOT / ".index-site"
SITE = STAGE / "site"
REPORTS_DIR = ROOT / "index" / "reports"


def esc(value: Any) -> str:
    return html.escape("" if value is None else str(value), quote=True)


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
        basis = f"Usage-weighted by {info['basis']} (captured {info['captured_at'] or 'n/a'})"
    else:
        reason = info.get("note") or "per-version usage counts are not available for every measured line"
        basis = f"Equal-weighted across measured versions ({reason})"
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
        '<div class="usage-head"><span class="usage-title">Usage-weighted share</span>'
        f'<span class="usage-basis">{esc(basis)}</span></div>'
        '<div class="usage-bar" role="img" aria-label="Usage share by readiness state">'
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
    "httpd", "ssh", "sudo", "update-crypto-policies", "cat", "grep", "sed",
    "awk", "redis-server", "valkey-server", "haproxy", "caddy", "printf",
    "echo", "tests", "sh", "bash", "bunx", "npx", "npm", "cargo", "dotnet",
}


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
            elif part in ("|", "||", "&&", ">", ">>", "<", ";", "="):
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
        if stripped.startswith("#"):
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
        rendered.append(esc(line))
    return "\n".join(rendered)


def highlight_code(code: str, language: str | None = None) -> tuple[str, str]:
    """Return (highlighted HTML, language name). Falls back to escaped text."""
    text = code.rstrip()
    if language in ("console", "terminal", "output", "text"):
        return highlight_terminal(text.splitlines()), "bash"
    if language in ("bash", "sh", "shell", "zsh") or (language is None and looks_like_shell(text)):
        return shell_highlight(text), "bash"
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
    version = lib.latest_version(product)
    if version:
        return f"/{product['id']}/{version}/"
    return f"/{product['id']}/"


def sidebar_html(products: list[dict[str, Any]], active: str, root: str = "") -> str:
    nav_items = [
        ("overview", "Overview", f"{root}/"),
        ("summary", "Summary", f"{root}/summary/"),
        ("reports", "Reports", f"{root}/reports/"),
        ("developers", "Build on data", f"{root}/developers/"),
        ("stack", "Check my stack", f"{root}/stack/"),
        ("changelog", "Changelog", f"{root}/changelog/"),
        ("methodology", "Methodology", f"{root}/methodology/"),
        ("data", "Data", f"{root}/data/"),
    ]
    parts = ['<aside class="sidebar" id="sidebar" aria-label="Site navigation">']
    parts.append(
        '<div class="brand">'
        f'<a href="{root}/"><img class="brand-logo" src="{root}/assets/mark.svg" alt="" width="34" height="34">'
        'Post-Quantum Index</a>'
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
    feed_url: str = "",
    scripts: str = "",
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
        '<link rel="alternate" type="application/rss+xml" title="Post-Quantum Index changelog" href="/changelog.xml">\n'
        f"{feed_tag}"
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
        '<div class="top-actions">'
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
        '<a href="https://github.com/fakiolinho/pq-doctor" target="_blank" rel="noopener">Source</a>'
        '<a href="/methodology/">Method</a></div>'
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
        '<span>Post-Quantum Index · pq-doctor</span>'
        "</footer>\n"
        "</div>\n</div>\n"
        '<div class="sidebar-backdrop" id="sidebar-backdrop"></div>\n'
        f"{scripts}\n"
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

    search_items: list[dict[str, Any]] = []
    for product in sorted(products, key=lib.category_sort_key):
        latest = lib.latest_version(product)
        for version in reversed(lib.product_versions(product)):
            info = lib.headline_for_version(product, version, results)
            exact = version_exact_labels(product, version, results)
            category = lib.category_label(product["category"])
            meta_bits = [category]
            if lib.is_lts(product, version):
                meta_bits.append("LTS")
            if exact:
                meta_bits.append(f"tested as {exact}")
            if info.get("key_exchange"):
                meta_bits.append(str(info["key_exchange"]))
            search_items.append({
                "product": product["id"],
                "name": product["name"],
                "version": version,
                "url": version_url(product, version),
                "headline": info["headline"],
                "meta": " · ".join(meta_bits),
                "latest": version == latest,
                "search": " ".join([
                    product["id"], product["name"], version, category, info["headline"], exact,
                    "lts" if lib.is_lts(product, version) else "",
                    str(info.get("key_exchange") or ""),
                    cnsa2_version_summary(product, version, results)["label"],
                ]).lower(),
            })

    parts: list[str] = []
    parts.append('<div class="eyebrow">Measured post-quantum readiness</div>')
    parts.append("<h1>Does your stack negotiate post-quantum key exchange?</h1>")
    parts.append(
        '<p class="lede">One verdict per product version, measured with real handshakes against pinned artifacts. '
        "Each row names the exact image, base OS and TLS library behind the result.</p>"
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
        f'<p class="search-hero-hint">{len(search_items)} measured product versions across {len(products)} products · every result links to evidence</p>'
        "</section>"
    )
    parts.append(
        '<div class="meta-row">'
        f'<span class="meta-chip">Last complete run <strong>{esc(fmt_datetime(generated) if generated else "Not yet run")}</strong></span>'
        f'<span class="meta-chip">pq-doctor <strong>{esc(pq_version)}</strong></span>'
        f'<span class="meta-chip"><strong>{len(products)}</strong> products</span>'
        "</div>"
    )
    parts.append(
        '<div class="button-row">'
        '<a class="button" href="/summary/">Summary for decision makers</a>'
        '<a class="button secondary" href="/reports/">Verified reports</a>'
        '<a class="button secondary" href="/methodology/">How verdicts are measured</a>'
        "</div>"
    )
    featured_reports = [r for r in load_reports() if r.get("featured")]
    if featured_reports:
        lead = featured_reports[0]
        parts.append(
            '<div class="callout"><strong>Verified report:</strong> '
            f'<a href="/reports/{esc(lead["slug"])}/">{esc(lead["title"])}</a> '
            f'<a class="table-action" href="/reports/{esc(lead["slug"])}/">Read →</a></div>'
        )
    parts.append(
        '<div class="callout"><strong>How to read a verdict.</strong> '
        "PQ ready means a real handshake negotiated hybrid ML-KEM (or sntrup761x25519 for SSH). "
        "Partly PQ ready means part of the path is PQ. Not PQ ready is a factual default, not a security verdict. "
        'Signatures and certificates are shown separately. <a href="/methodology/">Read the method</a>.</div>'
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
            tls_label = unique_result_values(version_results, lib.tls_library_display) if version_results else "n/a"
            if first_default:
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
            kex = str(info.get("key_exchange") or "")
            meta_bits = [tls_label]
            if kex:
                meta_bits.append(kex)
            if version:
                meta_bits.append(cnsa2_version_summary(product, version, results)["label"])
            usage_info = usage_for(product, results, load_usage())
            shares = usage_info["shares"]
            usage_line = (
                f'<div class="product-usage" title="{esc("Usage-weighted" if usage_info["weighted"] else "Equal-weighted across measured versions")}">'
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
                f'<div class="product-facts">{headline_pill(info["headline"])}'
                f'<span class="row-evidence">evidence: {esc(evidence_label)}</span>'
                f'<span>{tested_markup}</span></div></a>'
            )
        parts.append("</div></section>")
    parts.append(
        '<div class="empty-state" id="search-empty" hidden>No products match that search.</div>'
    )
    search_json = json.dumps(search_items, separators=(",", ":")).replace("</", "<\\/")
    parts.append(f'<script type="application/json" id="search-index">{search_json}</script>')
    body = "".join(parts)
    return shell(
        title="Post-Quantum Index",
        description="Measured post-quantum key-exchange readiness for pinned software images and artifacts, naming the base OS and TLS library behind each result.",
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
    detail = lib.clean_finding_detail(raw_detail)
    verdict = result.get("verdict")
    layer = (finding or {}).get("layer") or product["name"]
    protocol = evidence.get("protocol") or ("tls" if cnsa_override else "")
    protocol_version = evidence.get("version") or ("1.3" if cnsa_override else "")
    key_exchange = (result.get("key_exchange") if cnsa_override else evidence.get("key_exchange")) or result.get("key_exchange") or ""
    signature = evidence.get("signature") or result.get("signature") or ""
    command = str(result.get("command") or "").strip() or str(
        product.get("check_command")
        or (f"pq-doctor probe {case.get('target')}" if case.get("target") else "pq-doctor scan")
    )
    platform = str(case.get("platform", ""))
    digest = str(result.get("platform_digest") or "")
    base_os = str(result.get("base_os") or "")
    tls_display = lib.tls_library_display(result)
    test_certificate = bool(result.get("test_certificate"))
    artifact = lib.artifact_label(product, str(case["version"]), str(result.get("version_exact") or ""))
    links: list[str] = []
    if result.get("run_url"):
        links.append(f'<a href="{esc(result["run_url"])}" target="_blank" rel="noopener">CI run</a>')
    else:
        links.append('<span class="run-note">Local Docker harness run; CI link pending</span>')
    raw_url = raw_report_url(result)
    if raw_url:
        links.append(f'<a href="{esc(raw_url)}" target="_blank" rel="noopener">Raw report</a>')

    terminal = [f"$ {line}" for line in command.splitlines() if line.strip()]
    terminal += [
        f"[{verdict_label(verdict)}] {layer}",
        detail,
        f"protocol={protocol or 'n/a'} version={protocol_version or 'n/a'}",
        f"key_exchange={key_exchange or 'n/a'} signature={signature or 'n/a'}",
        f"base_os={base_os or 'n/a'}",
        f"tls_library={tls_display}",
        f"platform={platform}",
        f"digest={digest or 'n/a'}",
        f"pq_doctor_version={result.get('pq_doctor_version', 'n/a')} tested_at={result.get('tested_at', 'n/a')}",
    ]
    terminal_id = f"term-{key.replace('/', '-')}"
    variant_label = base_os or str(result.get("variant") or lib.case_variant(case)) or "artifact"
    config_label = "default" if case.get("config") == "default" else str(case.get("config_label") or case.get("config"))
    role_label = str(case.get("role") or "case")
    summary_detail = " · ".join(part for part in [role_label, config_label] if part)
    summary_links = f'<span class="evidence-links">{" · ".join(links)}</span>' if links else ""
    parts = [
        f'<details class="evidence-card" id="case-{esc(key.replace("/", "-"))}">',
        f'<summary class="evidence-head"><div class="evidence-summary-main">'
        f'<span class="evidence-variant">{esc(variant_label)}</span>'
        f'<span class="evidence-config">{esc(summary_detail)}</span>'
        f'<code class="evidence-layer">{esc(layer)}</code>{summary_links}</div>'
        f'<div class="evidence-summary-side">{status_pill(verdict)}</div></summary>',
        '<div class="evidence-body">',
        f'<div class="terminal"><div class="terminal-bar">actual command and pq-doctor output</div>'
        f'<button class="copy-btn" type="button" data-copy-target="{esc(terminal_id)}" aria-label="Copy terminal output">Copy</button>'
        f'<pre><code id="{esc(terminal_id)}">{highlight_terminal(terminal)}</code></pre></div>',
    ]
    facts = [
        ("Measured artifact", artifact),
        ("Base OS", base_os or "n/a"),
        ("TLS library", tls_display),
        ("Key exchange", key_exchange or "n/a"),
        ("Protocol", (protocol + (" " + protocol_version if protocol_version else "")).strip() or "n/a"),
        ("Handshake signature", f"{signature or 'n/a'} (not part of verdict)"),
        (
            "CNSA 2.0 key exchange",
            f"{cnsa2_result_summary(result)['label']}: {cnsa2_result_summary(result)['reason']}",
        ),
        ("Platform", platform),
        ("Image variant", str(result.get("variant") or lib.case_variant(case))),
        ("Digest", digest or "n/a"),
        ("Evidence level", str(result.get("evidence_level") or "n/a")),
        ("Finding id", str(result.get("finding_id") or "n/a")),
        ("Tested", str(result.get("tested_at") or "n/a")),
    ]
    parts.append('<dl class="evidence-facts">')
    for label, value in facts:
        dd_class = ' class="digest-value"' if label == "Digest" else ""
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
    parts.append(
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


def grid_note(product, version, state, result):
    if state == "config":
        return "needs setting"
    if state == "unknown":
        return "untested"
    if state == "not_ready" and result:
        if (product["id"], str(version)) in STALE_IMAGE_NOTES:
            return "image no longer rebuilt"
        detail = str(result.get("detail") or "").lower()
        if "crypto policy" in detail or ("policy" in detail and "group list" in detail):
            return "supported, policy off"
        return "no ML-KEM in this release"
    return ""


def glance_cell(product, version, variant, results):
    cases = [c for c in lib.cases_for_version(product, version) if lib.case_variant(c) == variant]
    if not cases:
        return {"state": "unknown", "key": None, "note": "untested"}
    known = [(c, results.get(lib.case_key(product, c))) for c in cases]
    known = [(c, r) for c, r in known if r is not None]
    if not known:
        return {"state": "unknown", "key": None, "note": "untested"}
    default = [(c, r) for c, r in known if c.get("config") == "default"]
    named = [(c, r) for c, r in known if c.get("config") != "default"]
    if default:
        if all(r.get("verdict") == "ready" for _, r in default):
            c, r = default[0]
            return {"state": "ready", "key": lib.case_key(product, c), "note": grid_note(product, version, "ready", r)}
        named_ready = [(c, r) for c, r in named if r.get("verdict") == "ready"]
        if named_ready:
            c, r = named_ready[0]
            return {"state": "config", "key": lib.case_key(product, c), "note": grid_note(product, version, "config", r)}
        if all(r.get("verdict") == "unknown" for _, r in default):
            return {"state": "unknown", "key": lib.case_key(product, default[0][0]), "note": "untested"}
        c, r = next(((c, r) for c, r in default if r.get("verdict") == "not_ready"), default[0])
        state = "not_ready" if r.get("verdict") == "not_ready" else "unknown"
        return {"state": state, "key": lib.case_key(product, c), "note": grid_note(product, version, state, r)}
    named_ready = [(c, r) for c, r in named if r.get("verdict") == "ready"]
    if named_ready:
        c, r = named_ready[0]
        return {"state": "config", "key": lib.case_key(product, c), "note": grid_note(product, version, "config", r)}
    if all(r.get("verdict") == "unknown" for _, r in named):
        return {"state": "unknown", "key": lib.case_key(product, named[0][0]), "note": "untested"}
    c, r = named[0]
    state = "not_ready" if r.get("verdict") == "not_ready" else "unknown"
    return {"state": state, "key": lib.case_key(product, c), "note": grid_note(product, version, state, r)}


def render_glance_grid(product, version, results):
    versions = list(reversed(lib.product_versions(product)))
    variants = list(dict.fromkeys(lib.case_variant(c) for c in product.get("cases") or [])) or ["default"]
    used_notes, rows = [], []
    for listed in versions:
        cells = []
        for variant in variants:
            cell = glance_cell(product, listed, variant, results)
            symbol, label, css = GRID_STATE_META[cell["state"]]
            note = cell.get("note") or ""
            note_index = next((i + 1 for i, (text, _) in enumerate(SHORT_NOTES) if text == note), 0)
            if note and note not in used_notes:
                used_notes.append(note)
            sup = f'<sup class="grid-note-ref" title="{esc(note)}">{note_index}</sup>' if note_index else ""
            current = " is-current-grid" if listed == version else ""
            icon = grid_icon(cell["state"])
            if cell.get("key"):
                aria = label + ((": " + note) if note else "")
                content = (
                    f'<a href="#case-{esc(cell["key"].replace("/", "-"))}" class="glance-link" '
                    f'aria-label="{esc(aria)}" title="{esc(aria)}">'
                    f'<span class="glance-symbol" aria-hidden="true">{icon}</span>{sup}</a>'
                )
            else:
                content = f'<span class="glance-symbol" aria-hidden="true">{icon}</span>{sup}'
            cells.append(f'<td class="glance-cell {css}{current}" data-state="{esc(cell["state"])}">{content}</td>')
        version_label = esc(listed) + (f" {lts_badge()}" if lib.is_lts(product, listed) else "")
        if listed == version:
            version_cell = f'<th scope="row" class="glance-version is-current">{version_label}</th>'
        else:
            version_cell = f'<th scope="row" class="glance-version"><a href="{esc(version_url(product, listed))}">{version_label}</a></th>'
        rows.append(f"<tr>{version_cell}{''.join(cells)}</tr>")
    header = "".join(f"<th>{esc(v)}</th>" for v in variants)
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
        note_map = dict(SHORT_NOTES)
        items = []
        for note in used_notes:
            idx = next((i + 1 for i, (text, _) in enumerate(SHORT_NOTES) if text == note), 0)
            items.append(f'<li value="{idx}"><strong>{esc(note)}</strong>: {esc(note_map.get(note, ""))}</li>')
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


def version_sentence(product: dict[str, Any], version: str, results: dict[str, dict[str, Any]]) -> str:
    info = lib.headline_for_version(product, version, results)
    exact = version_exact_labels(product, version, results)
    label = lib.artifact_label(product, version, exact)
    headline = info["headline"]
    if headline == lib.HEADLINE_READY_DEFAULT:
        return f"{label} negotiates post-quantum key exchange by default."
    if headline == lib.HEADLINE_READY_CONFIG:
        return f"{label} does not negotiate post-quantum key exchange by default, but does after documented configuration."
    if headline == lib.HEADLINE_NOT_READY:
        return f"{label} does not negotiate post-quantum key exchange by default."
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
            f"TLS library: {lib.tls_library_display(first)}",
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
    "unknown": "CNSA 2.0: Could not judge",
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
        reason = lib.clean_finding_detail(detail)[:160] or "handshake did not complete"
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
    ready_since = lib.ready_since_version(product, boundary, results)
    cases = lib.cases_for_version(product, version)
    exact = version_exact_labels(product, version, results)
    sentence = version_sentence(product, version, results)
    version_results = [
        result for result in (results.get(lib.case_key(product, c)) for c in cases) if result
    ]
    last_tested = info.get("last_tested")
    if last_tested and any(lib.is_stale(r, stale_days, now) for r in version_results):
        tested_fact = f'<span class="pq-stale">last tested {fmt_datetime(last_tested)}</span>'
    else:
        tested_fact = esc(fmt_datetime(last_tested)) if last_tested else "Untested"
    base_os = unique_result_values(version_results, lambda r: r.get("base_os"))
    tls_display = unique_result_values(version_results, lib.tls_library_display)
    after_config = "Not needed" if info.get("config_verdict") is None else verdict_label(info.get("config_verdict"))
    cnsa2 = cnsa2_version_summary(product, version, results)

    packaged_html = render_distro_packaging_table(product, products, results)
    remediation_html = render_remediation_card(product, version, results)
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
    parts: list[str] = [
        f'<div class="eyebrow">{esc(lib.category_label(product["category"]))} · version {esc(version)}'
        + (f' {lts_badge()}' if lib.is_lts(product, version) else "")
        + "</div>",
        f"<h1>Is {esc(name)} {esc(version)} post-quantum ready?</h1>",
        f'<div class="answer-card"><p class="answer-sentence">{esc(sentence)}</p>'
        '<p class="scope-line"><strong>Scope:</strong> TLS key exchange only. Certificate signatures remain classical and are not counted.</p>'
        '<dl class="fact-grid">'
        f'<div class="fact"><dt>Tested as</dt><dd>{esc(exact or version)}</dd></div>'
        f'<div class="fact"><dt>Base OS</dt><dd>{esc(base_os)}</dd></div>'
        f'<div class="fact"><dt>TLS library</dt><dd>{esc(tls_display)}</dd></div>'
        f'<div class="fact"><dt>Key exchange</dt><dd>{esc(info.get("key_exchange") or "n/a")}</dd></div>'
        f'<div class="fact"><dt>After configuration</dt><dd>{esc(after_config)}</dd></div>'
        f'<div class="fact"><dt>Last tested</dt><dd>{tested_fact}</dd></div>'
        "</dl>"
        '<div class="cnsa-strip">'
        '<span class="cnsa-strip-label">CNSA 2.0 key exchange</span>'
        f'<span class="cnsa-tag {esc(cnsa2["class"])}">{esc(cnsa2["label"])}</span>'
        f'<span class="cnsa-strip-reason">{esc(cnsa2["reason"])}</span>'
        "</div>"
        f'<p class="checked-line">Checked with pq-doctor {esc(pq_version)}</p>'
        "</div>",
    ]
    if product.get("cause"):
        parts.append(
            f'<div class="callout cause-callout"><strong>What decides this:</strong> '
            f'{inline_md(product["cause"])}</div>'
        )
    parts.append(usage_share_block(product, results, load_usage()))
    parts.append(render_glance_grid(product, version, results))
    if remediation_html:
        parts.append(remediation_html)

    parts.append('<h2 id="versions">Versions</h2>')
    if boundary and ready_since:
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
                 '<th>Version</th><th>Result</th><th>Key exchange</th><th>Page</th>'
                 '</tr></thead><tbody>')
    for listed in reversed(versions):
        listed_info = lib.headline_for_version(product, listed, results)
        if listed == version:
            link = '<span class="current-page-mark">This page</span>'
        else:
            link = f'<a class="table-action row-link" href="{esc(version_url(product, listed))}">Open →</a>'
        lts_mark = f' {lts_badge()}' if lib.is_lts(product, listed) else ""
        ready_mark = ' <span class="version-ready-tag">Ready since</span>' if listed == ready_since else ""
        row_class = ' class="is-current-row"' if listed == version else ' class="is-clickable"'
        evidence = evidence_levels_for(product, listed, results)
        listed_exact = version_exact_labels(product, listed, results)
        exact_line = f'<span class="version-exact">tested {esc(listed_exact)}</span>' if listed_exact else ""
        kex = str(listed_info.get("key_exchange") or "")
        kex_markup = f'<code class="kex-value">{esc(kex)}</code>' if kex else '<span class="muted">n/a</span>'
        effort = ""
        if listed_info["headline"] == lib.HEADLINE_NOT_READY:
            rem = remediation_info(product, listed, results)
            if rem:
                effort = f'<span class="effort-pill small">{esc(rem["kind"])}</span>'
        listed_cnsa = cnsa2_version_summary(product, listed, results)
        parts.append(
            f'<tr{row_class}><td><div class="version-main">'
            f'<div class="version-head"><span class="version-number">{esc(listed)}</span>{lts_mark}</div>'
            f'{ready_mark}{exact_line}</div></td>'
            f'<td><div class="status-stack">{headline_pill(listed_info["headline"])}'
            f'<span class="row-evidence">evidence: {esc(evidence)}</span>{effort}'
            f'<span class="cnsa-tag {esc(listed_cnsa["class"])}">{esc(listed_cnsa["label"])}</span></div></td>'
            f'<td>{kex_markup}</td>'
            f'<td>{link}</td></tr>'
        )
    parts.append("</tbody></table></div>")
    parts.append(
        '<p class="small muted cnsa-note">CNSA 2.0 uses pq-doctor&rsquo;s strict '
        '<code>--profile cnsa2</code>: key establishment must use pure ML-KEM-1024, not the common '
        'X25519MLKEM768 hybrid. Client-side runtimes are marked not measured. This is not a certification.</p>'
    )
    if packaged_html:
        parts.append(packaged_html)

    parts.append('<h2 id="cases">Measured cases</h2>')
    parts.append(
        f'<p class="section-lead">Cases measured for {esc(name)} {esc(version)}. '
        'Each row jumps to the command, output and raw JSON in Evidence.</p>'
    )
    parts.append('<div class="table-wrap"><table><thead><tr>'
                 '<th>Test</th><th>Case verdict</th><th>Key exchange</th><th>Evidence</th>'
                 '</tr></thead><tbody>')
    for case in cases:
        key = lib.case_key(product, case)
        result = results.get(key)
        verdict = result.get("verdict") if result else None
        config_label = "default" if case.get("config") == "default" else str(case.get("config_label") or case.get("config"))
        variant = lib.case_variant(case)
        anchor = f"case-{key.replace('/', '-')}"
        case_label = (
            f'<div class="test-main"><strong>{esc(case["role"])}</strong>'
            f'<span class="test-meta">{esc(config_label)} · {esc(variant)}</span></div>'
        )
        details = (
            f'<a class="table-action" href="#{esc(anchor)}">Jump to evidence ↓</a>'
            if result else '<span class="muted">Not run yet</span>'
        )
        evidence = f'<span class="row-evidence">evidence: {esc(result.get("evidence_level") if result else "n/a")}</span>'
        kex = str((result or {}).get("key_exchange") or "")
        kex_markup = f'<code class="kex-value">{esc(kex)}</code>' if kex else '<span class="muted">n/a</span>'
        case_cnsa = cnsa2_result_summary(result)
        parts.append(
            f'<tr><td>{case_label}</td>'
            f'<td><div class="status-stack">{status_pill(verdict)}{evidence}'
            f'<span class="cnsa-tag {esc(case_cnsa["class"])}" title="{esc(case_cnsa["reason"])}">{esc(case_cnsa["label"])}</span></div></td>'
            f'<td>{kex_markup}</td>'
            f'<td>{details}</td></tr>'
        )
    parts.append("</tbody></table></div>")

    parts.append('<h2 id="evidence">Evidence</h2>')
    parts.append(
        f'<p class="section-lead">Each card shows the actual harness command, pq-doctor output and raw JSON for {esc(name)} {esc(version)}. '
        'The harness certificate is ephemeral and not part of the verdict.</p>'
    )
    parts.append('<div class="evidence-list">')
    for case in cases:
        parts.append(render_case_evidence(product, case, results.get(lib.case_key(product, case))))
    parts.append("</div>")

    parts.append('<h2 id="make-it-ready">Make it ready</h2>')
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
    parts.append(
        '<h3 style="margin-top:2rem">Badge for this version</h3>'
        '<p class="small muted">Show the measured headline for this version on your own project page.</p>'
        + code_block(
            f"![post-quantum: {info['headline']}](https://img.shields.io/endpoint?url={badge_url})",
            copy_id=f"badge-{product['id']}-{version}",
            language="markdown",
            wrap=True,
        )
    )

    return shell(
        title=f"Is {name} {version} post-quantum ready?",
        description=f"{sentence} Scope: key exchange only.",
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
    parts.append("<h1>Post-Quantum Index: summary</h1>")
    parts.append('<p class="lede">Counts of measured headlines by category. The index reports facts; it does not score or rank vendors by security. The <strong>Usage rank</strong> column below is an editorial usage-frequency rank (1 = most used), used only to prioritize which products to list; it is not a readiness score.</p>')
    parts.append(
        '<div class="stats-grid">'
        f'<div class="stat-card"><div class="stat-value">{totals["ready_default"]}</div><div class="stat-label">PQ ready by default</div></div>'
        f'<div class="stat-card"><div class="stat-value">{totals["ready_config"]}</div><div class="stat-label">PQ ready after configuration</div></div>'
        f'<div class="stat-card"><div class="stat-value">{totals["not_ready"]}</div><div class="stat-label">Not PQ ready</div></div>'
        "</div>"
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
    not_ready = []
    for product in products:
        info = lib.product_status_summary(product, results)
        if info.get("headline") in (lib.HEADLINE_NOT_READY, lib.HEADLINE_READY_CONFIG):
            not_ready.append((product.get("usage_rank", 10**9), product, info))
    not_ready.sort(key=lambda item: (item[0], item[1]["name"].lower()))
    if not_ready:
        shown = not_ready[:10]
        label = f"{len(shown)} most used product{'s' if len(shown) != 1 else ''} not ready by default"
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


def render_changelog(products: list[dict[str, Any]], entries: list[dict[str, Any]], site_base: str) -> tuple[str, str]:
    sorted_entries = sorted(entries, key=lambda e: (str(e.get("date", "")), str(e.get("key", ""))), reverse=True)
    parts = [
        '<div class="eyebrow">Change log</div>',
        "<h1>Every verdict change, with its cause</h1>",
        '<p class="lede">Corrections stay visible. A software change, a pq-doctor fix and a harness correction are recorded separately. '
        '<a class="button secondary" href="/changelog.xml">RSS feed</a></p>',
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
        '<div class="eyebrow">Verified reports</div>',
        '<h1>Findings backed by measurements</h1>',
        '<p class="lede">Each report starts from measured index cases, links the raw pq-doctor reports, '
        'and adds an independent verification with a second tool where applicable. '
        'Reports describe the exact pinned artifacts tested, not every build of the software.</p>',
    ]
    if not reports:
        parts.append('<div class="empty-state">No reports published yet.</div>')
    else:
        parts.append('<div class="report-list">')
        for report in reports:
            product_names = []
            for pid in report["products"]:
                product = next((p for p in products if p["id"] == pid), None)
                product_names.append(product["name"] if product else pid)
            featured = ' <span class="lts-badge">Featured</span>' if report.get("featured") else ""
            parts.append(
                f'<a class="report-card" href="/reports/{esc(report["slug"])}/">'
                f'<div class="report-title">{esc(report["title"])}{featured}</div>'
                f'<div class="report-summary">{esc(report["description"])}</div>'
                f'<div class="report-meta">{esc(report["published_at"])} · '
                f'{esc(", ".join(product_names))} · {esc(report["status"])}</div></a>'
            )
        parts.append('</div>')
    return shell(
        title="Reports",
        description="Verified post-quantum findings backed by measured cases, raw reports and independent verification.",
        products=products,
        active="reports",
        breadcrumbs=[("Overview", "/"), ("Reports", None)],
        body="".join(parts),
        canonical=f"{base}reports/",
        site_base=base,
    )


def render_report(
    products: list[dict[str, Any]],
    report: dict[str, Any],
    results: dict[str, dict[str, Any]],
    base: str,
) -> str:
    body = (
        f'<div class="eyebrow">Verified report · {esc(report["published_at"])}</div>'
        f'<h1>{esc(report["title"])}</h1>'
        f'<p class="lede">{esc(report["description"])}</p>'
        '<div class="meta-row">'
        f'<span class="status status-ready">{esc(report["status"])}</span>'
        f'<span class="meta-chip">Verification: <strong>{esc(report["verification"])}</strong></span>'
        '</div>'
        + render_markdown_body(report["body"])
        + render_report_evidence(report["slug"], report["cases"], results)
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
        ".s-not_ready{background:#fee2e2;color:#991b1b}.s-unknown{background:#f3f4f6;color:#374151}"
        ".meta{color:#6b7280;font-size:12px;margin:0 0 8px}"
        "</style>"
    )


def render_embed_page(product: dict[str, Any], data_product: dict[str, Any], base: str) -> str:
    symbols = {"ready": "✓", "after_config": "◐", "not_ready": "✕", "unknown": "?"}
    labels = {"ready": "PQ ready by default", "after_config": "PQ ready after configuration",
              "not_ready": "Not PQ ready", "unknown": "Unknown / untested"}
    versions = data_product.get("versions") or []
    variants = []
    for version in versions:
        for cell in version.get("variants") or []:
            if cell["variant"] not in variants:
                variants.append(cell["variant"])
    header = "".join(f"<th>{esc(v)}</th>" for v in variants)
    rows = []
    for version in versions:
        by_variant = {c["variant"]: c for c in version.get("variants") or []}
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
        rows.append(
            f'<tr><td><a href="{esc(version.get("url", ""))}" target="_blank" rel="noopener">{esc(version["version"])}{lts}</a></td>'
            + "".join(cells) + "</tr>"
        )
    title = f"{product['name']} post-quantum readiness"
    return (
        "<!doctype html>\n<html lang=\"en\"><head><meta charset=\"utf-8\">"
        "<meta name=\"viewport\" content=\"width=device-width,initial-scale=1\">"
        f"<title>{esc(title)}</title>{embed_state_css()}</head><body>"
        f'<p><strong><a href="{esc(base)}{esc(product["id"])}/" target="_blank" rel="noopener">{esc(product["name"])}</a></strong> '
        f'<span class="meta">usage-weighted share: {data_product.get("usage", {}).get("shares", {}).get("ready", 0)}% ready</span></p>'
        f'<table><thead><tr><th>Version</th>{header}</tr></thead><tbody>'
        + "".join(rows) + "</tbody></table>"
        '<p class="meta">✓ ready · ◐ after configuration · ✕ not ready · ? unknown · '
        f'<a href="{esc(base)}" target="_blank" rel="noopener">Post-Quantum Index</a></p>'
        "</body></html>\n"
    )


def render_developers_page(products: list[dict[str, Any]], base: str) -> str:
    examples = (
        "# JSON API\n"
        "curl -fsSL https://postquantumindex.org/data/v1/index.json | jq '.products[] | select(.id == \"nginx\")'\n\n"
        "# Python package (from packages/pypi)\n"
        "from pq_index_data import get\n"
        "print(get(\"nginx\", \"1.31\"))\n\n"
        "# npm package (from packages/npm)\n"
        "const data = require(\"postquantumindex-data\");\n"
        "console.log(data.products.find(p => p.id === \"python\"));"
    )
    embed_snippet = (
        "<iframe src=\"https://postquantumindex.org/embed/nginx/\"\n"
        "  title=\"nginx post-quantum readiness\" width=\"560\" height=\"320\"\n"
        "  style=\"border:0\" loading=\"lazy\"></iframe>"
    )
    return (
        '<div class="eyebrow">Build on the index</div>'
        '<h1>Data other tools can consume</h1>'
        '<p class="lede">The compact verdict dataset is published at a stable, versioned URL and reshaped for an embed, npm, PyPI and a browser-only stack checker.</p>'
        '<h2>Versioned JSON API</h2>'
        '<p><a href="/data/v1/index.json"><code>https://postquantumindex.org/data/v1/index.json</code></a> '
        '(<a href="/data/v1/schema.json">JSON Schema</a>). Schema <code>postquantumindex.verdicts</code> version <code>1.0</code>. '
        'It contains compact verdicts, per-version states, variant grid cells, case keys and usage shares, without raw reports.</p>'
        + code_block(examples, copy_id="developers-examples", language="bash")
        + '<h2>Embed one product</h2>'
        '<p>Iframe any product grid, or link directly to the page. Nothing needs an API key.</p>'
        + code_block(embed_snippet, copy_id="embed-iframe", language="html")
        + '<h2>Packages</h2>'
        '<p>Version <code>1.0.0</code> package sources are in the repository under <code>packages/npm</code> '
        '(<code>postquantumindex-data</code>) and <code>packages/pypi</code> (<code>postquantumindex-data</code>). '
        'Both ship only the compact JSON above. The repository also includes <code>scripts/build_packages.py</code> '
        'to rebuild them from a fresh dataset.</p>'
        '<h2>Three examples</h2>'
        '<ul>'
        '<li><a href="/data/#signed">Verify the signed snapshot</a> and load <code>/data/v1/index.json</code> in a CI check.</li>'
        '<li><a href="/embed/nginx/">Embed the nginx grid</a> with an iframe.</li>'
        '<li><a href="/stack/">Check your own stack</a> by pasting a Dockerfile or pq-doctor report. Everything is parsed locally in the browser.</li>'
        '</ul>'
        '<h2>Usage weights</h2>'
        '<p>Per-product weights and provenance live in <a href="/data/usage.json"><code>usage.json</code></a>. '
        'See the <a href="/methodology/#usage-weighted-share">method and limits</a>.</p>'
    )


def render_stack_page(products: list[dict[str, Any]], base: str) -> str:
    return (
        '<div class="eyebrow">Your own stack</div>'
        '<h1>Check my stack</h1>'
        '<p class="lede">Paste a Dockerfile, a list of image references, or a pq-doctor report JSON. '
        'The page matches it against the index in your browser. Nothing is uploaded.</p>'
        '<div class="stack-app" id="stack-app">'
        '<label class="small muted" for="stack-input">Dockerfile, image list or pq-doctor JSON</label>'
        '<textarea id="stack-input" rows="9" placeholder="FROM nginx:1.31.11&#10;FROM python:3.14-slim&#10;# or one image per line: redis:8.4.10&#10;# or paste pq-doctor --json output"></textarea>'
        '<div class="button-row"><button class="button" type="button" id="stack-check">Check my stack</button>'
        '<label class="button secondary stack-file-button" for="stack-file">Load file'
        '<input type="file" id="stack-file" accept=".txt,.json,.yaml,.yml,.env,Dockerfile,docker-compose*" aria-label="Load a file"></label></div>'
        '<p class="small muted stack-file-hint">Accepted files: <code>Dockerfile</code>, <code>docker-compose.yml</code>, '
        'a plain <code>.txt</code> list with one image reference per line such as <code>nginx:1.31.11</code>, '
        'or a pq-doctor <code>--json</code> report or fleet report (<code>.json</code>).</p>'
        '<p class="small muted" id="stack-status">Nothing leaves your browser.</p>'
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
        '<p><strong>HelloWorld PC</strong> builds and maintains the Post-Quantum Index and its measurement tooling. '
        'The index is a long-running public research project: it reports measured facts, never vendor scores.</p>'
        '<h2>How the data works</h2>'
        '<ul>'
        '<li><a href="/methodology/">Methodology</a>: how verdicts are measured, aged and disputed.</li>'
        '<li><a href="/data/">Open data</a>: JSON, schemas, usage weights and the signed snapshot.</li>'
        '<li><a href="/reports/">Verified reports</a>: findings with independent verification transcripts.</li>'
        '<li><a href="/developers/">Build on this data</a>: versioned API, embed and packages.</li>'
        '</ul>'
        '<h2>Scope</h2>'
        '<p>Transport key exchange only. Certificate signatures remain classical and are not counted. '
        'Verdicts describe the pinned artifacts tested and are not a certification.</p>'
    )


def render_data(products: list[dict[str, Any]], site_base: str, config: dict[str, Any]) -> str:
    attribution = config.get("attribution", "Post-Quantum Index, pq-doctor and HelloWorld PC")
    license_name = config.get("data_license", "CC BY 4.0")
    history = sorted((lib.RESULTS_DIR / "history").glob("*.json")) if (lib.RESULTS_DIR / "history").exists() else []
    parts = [
        '<div class="eyebrow">Open data</div>',
        "<h1>Download and cite the index</h1>",
        f'<p class="lede">Results are published under <strong>{esc(license_name)}</strong>. The code that builds the index stays MIT.</p>',
        '<div class="data-grid">',
        '<a class="data-card" href="/data/latest.json"><strong>latest.json</strong><span>Every test case\'s newest result</span></a>',
        '<a class="data-card" href="/data/schema/result.schema.json"><strong>Result schema</strong><span>JSON Schema for results</span></a>',
        '<a class="data-card" href="/data/usage.json"><strong>usage.json</strong><span>Per-version usage weights with sources and dates</span></a>',
        '<a class="data-card" href="/data/v1/index.json"><strong>v1/index.json</strong><span>Compact versioned verdict API for tools</span></a>',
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
    signed_html = signed_snapshot_section(site_base)
    if signed_html:
        parts.append(signed_html)
    parts.append('<h2>Cite</h2>')
    parts.append(code_block(f"{attribution}. {license_name}. {site_base}data/", copy_id="cite"))
    parts.append('<p class="small muted">Raw pq-doctor reports are published with the site under <code>/data/raw/</code>, stored in the repository under <code>index/results/raw/</code>, and linked from every measured version page.</p>')
    return shell(
        title="Data",
        description="Download the Post-Quantum Index data, schemas and citation.",
        products=products,
        active="data",
        breadcrumbs=[("Overview", "/"), ("Data", None)],
        body="".join(parts),
        canonical=f"{site_base}data/",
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
    shutil.copy2(ROOT / "docs" / "assets" / "hammer-control.svg", SITE / "assets" / "hammer-control.svg")
    shutil.copy2(ROOT / "docs" / "assets" / "social-card.png", SITE / "assets" / "social-card.png")

    overview = render_overview(products, latest, results, config, now, base)
    write_file(SITE / "index.html", overview)
    write_file(SITE / "summary" / "index.html", render_summary(products, results, base))
    changelog_page, rss = render_changelog(products, entries, base)
    write_file(SITE / "changelog" / "index.html", changelog_page)
    write_file(SITE / "changelog.xml", rss)
    write_file(SITE / "methodology" / "index.html", render_methodology(products, base))
    write_file(SITE / "data" / "index.html", render_data(products, base, config))
    reports = load_reports()
    write_file(SITE / "reports" / "index.html", render_reports_index(products, reports, base))
    write_file(SITE / "developers" / "index.html", shell(
        title="Build on this data",
        description="Versioned JSON API, embeddable grids, npm/PyPI packages and a browser-only stack checker for the Post-Quantum Index.",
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
    for report in reports:
        write_file(
            SITE / "reports" / report["slug"] / "index.html",
            render_report(products, report, results, base),
        )
    for product in products:
        write_file(
            SITE / product["id"] / "index.html",
            render_product_redirect(product, base),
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
            headline = lib.headline_for_version(product, version, results)["headline"]
            colors = {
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
    raw_src = lib.RESULTS_DIR / "raw"
    if raw_src.exists():
        for path in sorted(raw_src.rglob("*.json")):
            rel = path.relative_to(raw_src)
            write_file(SITE / "data" / "raw" / rel, path.read_text(encoding="utf-8"))
    evidence_src = lib.RESULTS_DIR / "evidence"
    if evidence_src.exists():
        evidence_dst = SITE / "data" / "evidence"
        evidence_dst.mkdir(parents=True, exist_ok=True)
        for path in sorted(evidence_src.glob("*.json")):
            shutil.copy2(path, evidence_dst / path.name)

    signed_src = snapshot.SIGNED_DIR
    if signed_src.exists():
        signed_dst = SITE / "data" / "signed"
        signed_dst.mkdir(parents=True, exist_ok=True)
        for path in sorted(signed_src.iterdir()):
            if path.is_file():
                shutil.copy2(path, signed_dst / path.name)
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
    )
    write_file(SITE / "404.html", not_found)
    write_file(SITE / "robots.txt", "User-agent: *\nAllow: /\nSitemap: https://postquantumindex.org/sitemap.xml\n")
    urls = [base, f"{base}summary/", f"{base}reports/", f"{base}developers/", f"{base}stack/", f"{base}about/", f"{base}changelog/", f"{base}methodology/", f"{base}data/"]
    urls += [f"{base}reports/{report['slug']}/" for report in reports]
    urls += [f"{base}embed/{product['id']}/" for product in products]
    for product in products:
        urls += [f"{base}{product['id']}/{version}/" for version in lib.product_versions(product)]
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
