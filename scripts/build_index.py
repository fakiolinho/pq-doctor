#!/usr/bin/env python3
"""Generate the Post-Quantum Index Markdown pages from index/products and results.

The generated pages live in docs/pq-index/ and are ignored by git, except for
the hand-written methodology page. Run before `mkdocs build --strict`.
"""

from __future__ import annotations

import argparse
import html
import json
import os
import shutil
import sys
from datetime import datetime, timezone
from email.utils import format_datetime
from pathlib import Path
from typing import Any
from urllib.parse import quote

import yaml

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT / "scripts"))

import index_lib as lib  # noqa: E402

SITE_URL = "https://postquantumindex.org/"
REPO_URL = "https://github.com/fakiolinho/pq-doctor/"


def site_url(config: dict[str, Any]) -> str:
    url = str(config.get("site_url") or SITE_URL)
    return url if url.endswith("/") else url + "/"


def escape_code(text: str) -> str:
    fences = "````" if "```" in text else "```"
    return f"{fences}\n{text.rstrip()}\n{fences}"


def fmt_date(dt: datetime | None) -> str:
    return dt.strftime("%Y-%m-%d") if dt else "Untested"


def verdict_label(verdict: str | None) -> str:
    if not verdict:
        return "Untested"
    return lib.VERDICT_LABELS.get(verdict, verdict)


def stale_text(result: dict[str, Any], stale_days: int, now: datetime) -> str:
    tested = lib.parse_datetime(result.get("tested_at"))
    if not tested:
        return "Untested"
    date = tested.strftime("%Y-%m-%d")
    if lib.is_stale(result, stale_days, now):
        return f'<span class="pq-stale">last tested {date}</span>'
    return date


def product_evidence_url(path: str | None) -> str | None:
    if not path:
        return None
    if path.startswith("http://") or path.startswith("https://"):
        return path
    return REPO_URL + "blob/main/" + quote(path.lstrip("/"))


def one_sentence(product: dict[str, Any], results: dict[str, dict[str, Any]], now: datetime) -> str:
    name = product["name"]
    if lib.measurement_kind(product) == "transaction-signatures":
        tested_dates = [
            lib.parse_datetime(r.get("tested_at"))
            for r in results.values()
            if r.get("id") == product["id"] and lib.parse_datetime(r.get("tested_at"))
        ]
        tested = fmt_date(max(tested_dates)) if tested_dates else None
        latest = lib.latest_version(product)
        info = lib.headline_for_version(product, latest, results) if latest else {"headline": lib.HEADLINE_UNTESTED, "signature": ""}
        scheme = str(info.get("signature") or "").strip()
        if info["headline"] == lib.HEADLINE_READY_DEFAULT:
            return f"{name} signs test messages with a post-quantum signature scheme ({scheme or 'PQ signature'}) in the tested versions (tested {tested})."
        if info["headline"] == lib.HEADLINE_NOT_READY:
            return f"{name} signs test messages with {scheme or 'classical signatures'}; not PQ ready (tested {tested})."
        return f"{name} has not been measured yet."
    first_default, first_any = lib.first_ready_versions(product, results)
    tested_dates = [
        lib.parse_datetime(r.get("tested_at"))
        for r in results.values()
        if r.get("id") == product["id"] and lib.parse_datetime(r.get("tested_at"))
    ]
    tested = fmt_date(max(tested_dates)) if tested_dates else None
    if first_default:
        return f"{name} is post-quantum ready by default from version {first_default} (tested {tested})."
    if first_any:
        return f"{name} is not post-quantum ready by default, but is ready after configuration from version {first_any} (tested {tested})."
    if tested_dates:
        return f"{name} is not post-quantum ready in the tested versions (tested {tested})."
    return f"{name} has not been tested yet."


def make_product_page(
    product: dict[str, Any],
    results: dict[str, dict[str, Any]],
    changelog: list[dict[str, Any]],
    config: dict[str, Any],
    now: datetime,
) -> str:
    name = product["name"]
    stale_days = int(config.get("stale_days", 30))
    sentence = one_sentence(product, results, now)
    first_default, first_any = lib.first_ready_versions(product, results)
    lines: list[str] = []
    lines.append("---")
    lines.append(yaml.safe_dump({"description": sentence}, allow_unicode=True, sort_keys=False).strip())
    lines.append("---")
    lines.append("")
    lines.append(f"# Is {name} post-quantum ready?")
    lines.append("")
    lines.append(sentence)
    lines.append("")
    signing_product = lib.measurement_kind(product) == "transaction-signatures"
    known_results = [r for r in results.values() if r.get("id") == product["id"] and r.get("verdict") not in ("unknown", None)]
    not_ready_text = "Not PQ ready in tested images" if known_results else "Untested"
    if signing_product:
        latest = lib.latest_version(product)
        latest_info = lib.headline_for_version(product, latest, results) if latest else {"headline": lib.HEADLINE_UNTESTED, "signature": ""}
        protocol = product.get("protocol") or {}
        lines.append(f"**Scheme:** {escape_code_inline(str(protocol.get('scheme') or latest_info.get('signature') or 'n/a'))}  ")
        for proposal in protocol.get("proposals") or []:
            title = str(proposal.get("title") or "n/a")
            source = str(proposal.get("source") or "")
            status = str(proposal.get("status") or "status n/a")
            lines.append(
                f"**Proposal:** [{title}]({source}) ({status}, checked {proposal.get('checked') or 'n/a'})  "
                if source
                else f"**Proposal:** {title} ({status}, checked {proposal.get('checked') or 'n/a'})  "
            )
            if source:
                lines.append(f"**Source:** {source}  ")
    else:
        lines.append(f"**First ready by default:** {first_default or not_ready_text}  ")
        lines.append(f"**First ready after configuration:** {first_any or not_ready_text}  ")
    product_versions_measured: list[str] = []
    for result in results.values():
        if result.get("id") == product["id"]:
            ver = str(result.get("pq_doctor_version") or "").strip()
            if ver and ver not in product_versions_measured:
                product_versions_measured.append(ver)
    checked_version = " / ".join(product_versions_measured) or str(config.get("pq_doctor_version", ""))
    lines.append(f"**Checked with pq-doctor {escape_code_inline(checked_version)}**  ")
    lines.append("[← Post-Quantum Index](index.md)")
    lines.append("")

    if product.get("summary"):
        lines.append(str(product["summary"]))
        lines.append("")
    if product.get("upstream"):
        for item in product["upstream"]:
            label = str(item.get("label") or "Upstream")
            url = str(item.get("url") or "")
            note = str(item.get("note") or "")
            link = f"[{label}]({url})" if url else label
            lines.append(f"**Upstream:** {link}" + (f": {note}" if note else "") + "  ")
        lines.append("")

    # Version table, grouped by version and role.
    lines.append("## Tested versions")
    lines.append("")
    lines.append(
        "| Version | Role | Default verdict | Verdict after configuration | "
        + ("Signature scheme" if signing_product else "Key exchange seen")
        + " | Signature seen | Last tested |"
    )
    lines.append("|---|---|---|---|---|---|---|")
    any_rows = False
    for version in lib.product_versions(product):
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
            named_results = [
                (c, results.get(lib.case_key(product, c))) for c in named_cases
            ]
            if not default_result and not any(r for _, r in named_results):
                continue
            any_rows = True
            versions_exact = {
                r.get("version_exact")
                for r in ([default_result] if default_result else [])
                + [r for _, r in named_results if r]
                if r and r.get("version_exact")
            }
            version_cell = str(version)
            if lib.is_lts(product, version):
                version_cell += " **LTS**"
            if versions_exact:
                version_cell += " (tested as " + ", ".join(sorted(versions_exact)) + ")"
            if lib.default_variants_disagree(product, str(version), results):
                default_cell = lib.version_rollup_headline(product, str(version), results)
            else:
                default_cell = verdict_label(default_result.get("verdict")) if default_result else "Untested"
            config_parts: list[str] = []
            for c, r in named_results:
                label = c.get("config_label") or c.get("config")
                config_parts.append(
                    f"{lib.markdown_cell(label)}: {verdict_label(r.get('verdict') if r else None)}"
                )
            config_cell = "<br>".join(config_parts) if config_parts else "n/a"
            seen = default_result or next((r for _, r in named_results if r), None)
            signature = seen.get("signature", "") if seen else ""
            key_exchange = (signature if signing_product else (seen.get("key_exchange", "") if seen else ""))
            dates = []
            for r in ([default_result] if default_result else []) + [r for _, r in named_results if r]:
                tested = lib.parse_datetime(r.get("tested_at")) if r else None
                if tested:
                    dates.append(tested)
            if dates:
                newest = max(dates)
                marker = newest.strftime("%Y-%m-%d")
                if any(
                    lib.is_stale(r, stale_days, now)
                    for r in ([default_result] if default_result else []) + [r for _, r in named_results if r]
                    if r
                ):
                    marker = f'<span class="pq-stale">last tested {marker}</span>'
            else:
                marker = "Untested"
            lines.append(
                "| "
                + " | ".join(
                    [
                        lib.markdown_cell(version_cell),
                        lib.markdown_cell(role),
                        lib.markdown_cell(default_cell),
                        config_cell,
                        lib.markdown_cell(key_exchange or "n/a"),
                        lib.markdown_cell(signature or "n/a"),
                        marker,
                    ]
                )
                + " |"
            )
    if not any_rows:
        lines.append("| Untested | n/a | Untested | n/a | n/a | n/a | Untested |")
    lines.append("")

    # Make it ready
    lines.append("## Make it ready")
    lines.append("")
    named_cases = [
        c for c in product.get("cases") or [] if c.get("config") != "default"
    ]
    ready_named = [
        c
        for c in named_cases
        if (results.get(lib.case_key(product, c)) or {}).get("verdict") == "ready"
    ]
    if not named_cases:
        default_ready = any(
            (results.get(lib.case_key(product, c)) or {}).get("verdict") == "ready"
            for c in product.get("cases") or []
            if c.get("config") == "default"
        )
        if signing_product:
            lines.append("This test measures the signature scheme produced by the product itself. A different signature scheme requires protocol or implementation support in the product.")
        elif default_ready:
            lines.append("PQ ready by default. No configuration change is needed.")
        else:
            lines.append("No tested configuration makes this product ready yet.")
        lines.append("")
    else:
        shown = ready_named or named_cases
        for case in shown:
            label = case.get("config_label") or case.get("config")
            lines.append(f"**{label}**")
            lines.append("")
            try:
                cfg_path = lib.find_config_file(str(case.get("config_file", "")))
                lines.append(escape_code(cfg_path.read_text(encoding="utf-8")))
                lines.append("")
            except FileNotFoundError:
                lines.append(f"Configuration file `{case.get('config_file', 'missing')}` is not in the repository yet.")
                lines.append("")
            if case.get("config_doc"):
                lines.append(f"[Upstream documentation]({case['config_doc']})")
                lines.append("")
        if not ready_named:
            lines.append("The named configuration is recorded, but no tested configuration was ready yet.")
            lines.append("")

    asserted = product.get("asserted") or []
    if asserted:
        lines.append("### Asserted, untested")
        lines.append("")
        lines.append("These claims come from upstream documentation only and are not measured verdicts.")
        lines.append("")
        for item in asserted:
            lines.append(f"- {item.get('claim')}: [source]({item.get('source')}) (untested)")
        lines.append("")

    # Check your own
    lines.append("## Check your own")
    lines.append("")
    check_command = product.get("check_command")
    if not check_command:
        default_case = next(
            (c for c in product.get("cases") or [] if c.get("config") == "default"),
            (product.get("cases") or [{}])[0],
        )
        check_command = (
            f"pq-doctor probe {default_case['target']}"
            if default_case.get("target")
            else "pq-doctor scan"
        )
    lines.append(escape_code(str(check_command)))
    lines.append("")

    # Evidence
    lines.append("## Evidence")
    lines.append("")
    lines.append("| Case | Platform | Run | Raw report |")
    lines.append("|---|---|---|---|")
    for case in product.get("cases") or []:
        key = lib.case_key(product, case)
        result = results.get(key)
        platform = str(case.get("platform", ""))
        if result and result.get("platform_digest"):
            digest = str(result["platform_digest"])
            short = digest[:19] + "…" if len(digest) > 20 else digest
            base_digest = str(result.get("base_image_digest") or "")
            base_short = base_digest[:19] + "…" if len(base_digest) > 20 else base_digest
            platform = (
                f"{platform}<br>Upstream image `{base_short}`<br>Tested fixture `{short}`"
                if base_digest
                else f"{platform}<br>Tested fixture `{short}`"
            )
        run_cell = "n/a"
        if result:
            if result.get("run_url"):
                run_cell = f"[run]({result['run_url']})"
            raw_url = product_evidence_url(result.get("raw_report"))
            if raw_url:
                run_cell += f" · [raw]({raw_url})" if run_cell != "n/a" else f"[raw]({raw_url})"
            if result.get("verdict") == "unknown" and result.get("detail"):
                run_cell += f"<br>{lib.markdown_cell(result['detail'][:200])}"
        lines.append(
            f"| `{key}` | {platform} | {run_cell} | "
            + (
                f"[raw report]({product_evidence_url(result.get('raw_report'))})"
                if result and result.get("raw_report")
                else "n/a"
            )
            + " |"
        )
    lines.append("")

    # History
    lines.append("## Verdict changes")
    lines.append("")
    product_changes = [
        e for e in changelog if str(e.get("key", "")).startswith(product["id"] + "/")
    ]
    product_changes.sort(key=lambda e: (str(e.get("date", "")), str(e.get("key", ""))), reverse=True)
    if not product_changes:
        lines.append("No verdict changes since this version was first measured.")
    else:
        lines.append("| Date | Case | From | To | Cause | Note | Run |")
        lines.append("|---|---|---|---|---|---|---|")
        for entry in product_changes:
            run = f"[run]({entry['run_url']})" if entry.get("run_url") else "n/a"
            lines.append(
                "| "
                + " | ".join(
                    [
                        lib.markdown_cell(entry.get("date", "")),
                        f"`{lib.markdown_cell(entry.get('key', ''))}`",
                        lib.markdown_cell(entry.get("from", "")),
                        lib.markdown_cell(entry.get("to", "")),
                        lib.markdown_cell(entry.get("cause") or "pending"),
                        lib.markdown_cell(entry.get("note", "")),
                        run,
                    ]
                )
                + " |"
            )
    lines.append("")

    # Dispute + badge + commercial line
    lines.append("## Dispute this")
    lines.append("")
    lines.append(
        f"[Open an Index dispute](https://github.com/fakiolinho/pq-doctor/issues/new?template=6_index_dispute.yml&product={quote(str(product['id']))})"
    )
    lines.append("")
    latest = lib.latest_version(product)
    if latest:
        badge_url = f"{site_url(config)}badges/{product['id']}-{latest}.json"
        lines.append("### Badge")
        lines.append("")
        lines.append("```markdown")
        lines.append(
            f"![post-quantum: {lib.version_rollup_headline(product, latest, results)}](https://img.shields.io/endpoint?url={badge_url})"
        )
        lines.append("```")
        lines.append("")
    lines.append("Sponsored by [Hammer Control](https://hammercontrol.com/?utm_source=pq-index&utm_medium=product).")
    lines.append("")
    return "\n".join(lines)


def escape_code_inline(text: str) -> str:
    return f"`{text}`"


def make_overview_page(
    products: list[dict[str, Any]],
    results: dict[str, dict[str, Any]],
    latest_data: dict[str, Any],
    config: dict[str, Any],
    now: datetime,
) -> str:
    generated = lib.parse_datetime(latest_data.get("generated_at"))
    if not generated:
        tested_dates = [
            lib.parse_datetime(r.get("tested_at"))
            for r in results.values()
            if lib.parse_datetime(r.get("tested_at"))
        ]
        generated = max(tested_dates) if tested_dates else None
    pq_version = latest_data.get("pq_doctor_version") or config.get("pq_doctor_version") or "unknown"
    lines = [
        "# Post-Quantum Index",
        "",
        f"**Newest complete run:** {fmt_date(generated) if generated else 'No complete run yet'} · "
        f"**pq-doctor version:** {pq_version}",
        "",
        "Measured post-quantum key-exchange readiness out of the box, and what changes it. "
        "Every verdict links to the run and raw report behind it.",
        "",
        "[Summary for decision makers](summary.md) · [Changelog](changelog.md) · "
        "[Methodology](methodology.md) · [Data](data.md)",
        "",
        '<div class="pq-index-search">',
        '<label for="pq-index-filter">Filter products</label>',
        '<input id="pq-index-filter" type="search" placeholder="Filter by product, category or verdict" autocomplete="off">',
        "</div>",
        "",
    ]
    categories: dict[str, list[dict[str, Any]]] = {}
    for product in sorted(products, key=lib.category_sort_key):
        categories.setdefault(product["category"], []).append(product)
    for category in sorted(
        categories,
        key=lambda c: lib.CATEGORY_ORDER.index(c) if c in lib.CATEGORY_ORDER else len(lib.CATEGORY_ORDER),
    ):
        lines.append(f"## {lib.category_label(category)}")
        lines.append("")
        lines.append("| Product | Latest version | Headline | First ready by default | First ready with configuration | Last tested |")
        lines.append("|---|---|---|---|---|---|")
        for product in categories[category]:
            latest = lib.latest_version(product)
            info = (
                lib.headline_for_version(product, latest, results)
                if latest
                else {"headline": lib.HEADLINE_UNTESTED, "last_tested": None}
            )
            first_default, first_any = lib.first_ready_versions(product, results)
            last_tested = info.get("last_tested")
            if last_tested:
                stale = any(
                    r.get("id") == product["id"] and lib.is_stale(r, int(config.get("stale_days", 30)), now)
                    for r in results.values()
                )
                marker = (
                    f'<span class="pq-stale">last tested {last_tested.strftime("%Y-%m-%d")}</span>'
                    if stale
                    else last_tested.strftime("%Y-%m-%d")
                )
            else:
                marker = "Untested"
            lines.append(
                "| "
                + " | ".join(
                    [
                        f"[{lib.markdown_cell(product['name'])}]({product['id']}.md)",
                        lib.markdown_cell(latest or "n/a"),
                        lib.markdown_cell(lib.version_rollup_headline(product, latest, results) if latest else info["headline"]),
                        lib.markdown_cell(first_default or "n/a"),
                        lib.markdown_cell(first_any or "n/a"),
                        marker,
                    ]
                )
                + " |"
            )
        lines.append("")
        roadmap = lib.load_roadmap()
        pending = roadmap.get(category) or []
        if pending:
            lines.append("### Roadmap")
            lines.append("")
            for entry in pending:
                if not isinstance(entry, dict):
                    continue
                name = str(entry.get("name") or "").strip()
                note = str(entry.get("note") or "").strip()
                status = str(entry.get("status") or "pending").replace("-", " ")
                lines.append(f"- **{name}** ({status})" + (f": {note}" if note else ""))
            lines.append("")
    lines.extend(
        [
            "<script>",
            '(function () {',
            '  function filterRows() {',
            "    var input = document.getElementById('pq-index-filter');",
            "    if (!input) return;",
            "    var q = input.value.toLowerCase();",
            "    document.querySelectorAll('table tbody tr').forEach(function (row) {",
            "      if (!row.closest('table')) return;",
            "      var keep = row.closest('table').rows.length > 0 &&",
            "        Array.prototype.some.call(row.closest('table').querySelectorAll('thead th'), function (th) { return /product/i.test(th.textContent); });",
            "      row.style.display = keep && row.textContent.toLowerCase().indexOf(q) === -1 ? 'none' : '';",
            "    });",
            "  }",
            "  document.addEventListener('DOMContentLoaded', function () {",
            "    var input = document.getElementById('pq-index-filter');",
            "    if (input) input.addEventListener('input', filterRows);",
            "  });",
            "})();",
            "</script>",
            "",
        ]
    )
    return "\n".join(lines)


def make_summary_page(
    products: list[dict[str, Any]],
    results: dict[str, dict[str, Any]],
    config: dict[str, Any],
) -> str:
    all_standard_products = [
        p for p in products if lib.measurement_kind(p) != "transaction-signatures"
    ]
    mobile_products = [p for p in all_standard_products if lib.is_mobile_product(p)]
    standard_products = [p for p in all_standard_products if not lib.is_mobile_product(p)]
    rows: dict[str, dict[str, int]] = {}
    for product in standard_products:
        category = product["category"]
        rows.setdefault(
            category,
            {"ready_default": 0, "ready_config": 0, "not_ready": 0, "untested": 0},
        )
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

    lines = [
        "---",
        "description: Counts of ready, partly ready and not ready products by category, plus five questions to ask a vendor.",
        "---",
        "",
        '<div class="pq-summary">',
        "",
        "# Post-Quantum Index: summary for decision makers",
        "",
        "This page counts the measured headlines on the index. It does not score or rank vendors.",
        "",
        "## Readiness by category",
        "",
        "| Category | PQ ready by default | PQ ready after configuration | Not PQ ready | Untested |",
        "|---|---:|---:|---:|---:|",
    ]
    sig_latest = lib.latest_signature_counts(standard_products, results)
    mobile_ids = {p["id"] for p in mobile_products}
    sig_cases = {"ready": 0, "partial": 0, "not_ready": 0, "interop_gap": 0, "unknown": 0, "not_measured": 0}
    for row in results.values():
        if str(row.get("id") or "") in mobile_ids:
            continue
        state = str(row.get("signature_verdict") or "not_measured")
        sig_cases[state] = sig_cases.get(state, 0) + 1
    totals = {"ready_default": 0, "ready_config": 0, "not_ready": 0, "untested": 0}
    for category in sorted(
        rows,
        key=lambda c: lib.CATEGORY_ORDER.index(c) if c in lib.CATEGORY_ORDER else len(lib.CATEGORY_ORDER),
    ):
        vals = rows[category]
        for k in totals:
            totals[k] += vals[k]
        lines.append(
            f"| {lib.category_label(category)} | {vals['ready_default']} | {vals['ready_config']} | {vals['not_ready']} | {vals['untested']} |"
        )
    lines.append(
        f"| **Total** | **{totals['ready_default']}** | **{totals['ready_config']}** | **{totals['not_ready']}** | **{totals['untested']}** |"
    )
    lines.extend([
        "",
        "### Signature verdicts",
        "",
        f"Latest version: {sig_latest.get('ready', 0)} PQ ready, {sig_latest.get('partial', 0)} partly PQ ready, "
        f"{sig_latest.get('not_ready', 0)} not PQ ready, {sig_latest.get('interop_gap', 0)} fails with some servers (interop_gap), "
        f"{sig_latest.get('unknown', 0)} could not test, {sig_latest.get('not_measured', 0)} not measured.",
        "",
        f"All measured cases: {sig_cases['ready']} ready, {sig_cases['partial']} partly ready, "
        f"{sig_cases['not_ready']} not ready, {sig_cases['interop_gap']} interop_gap, "
        f"{sig_cases['unknown']} unknown, {sig_cases['not_measured']} not measured.",
    ])
    if mobile_products:
        lines.extend([
            "",
            "## Mobile platforms and clients (counted separately)",
            "",
            "Separate from the transport totals above so existing totals do not move without explanation. "
            "Emulator and simulator results are not device results and are not published until the physical-device check for the major version is complete.",
            "",
            "| Product | Headline | Evidence |",
            "|---|---|---|",
        ])
        for product in mobile_products:
            info = lib.product_status_summary(product, results)
            lines.append(
                f"| [{lib.markdown_cell(product['name'])}]({product['id']}.md) | {lib.markdown_cell(info.get('headline') or lib.HEADLINE_UNTESTED)} | not measured |"
            )
    roadmap = lib.load_roadmap()
    pending_all = [
        (category, entry)
        for category, entries in roadmap.items()
        for entry in (entries or [])
        if isinstance(entry, dict)
    ]
    if pending_all:
        lines.extend(["", "### Roadmap", ""])
        for category, entry in pending_all:
            name = str(entry.get("name") or "").strip()
            note = str(entry.get("note") or "").strip()
            lines.append(
                f"- **{name}** ({lib.category_label(category)}): {note}"
                if note
                else f"- **{name}** ({lib.category_label(category)})"
            )
    blockchain_products = [
        product for product in products if lib.measurement_kind(product) == "transaction-signatures"
    ]
    if blockchain_products:
        lines.extend([
            "",
            "## Blockchain transaction signatures",
            "",
            "Separate from the key-exchange counts above: each row is a local signing probe in which the product signs a fixed test message with a throwaway key. These rows use evidence level `protocol-defined` and are excluded from the transport summary cards and totals.",
            "",
            "| Product | Version | Signature scheme | Signature verdict |",
            "|---|---|---|---|",
        ])
        for product in sorted(blockchain_products, key=lambda item: str(item.get("name") or item["id"]).lower()):
            for case in product.get("cases") or []:
                result = results.get(lib.case_key(product, case))
                if not result:
                    continue
                lines.append(
                    f"| [{lib.markdown_cell(product['name'])}]({product['id']}.md) | {lib.markdown_cell(case.get('version', ''))} | {lib.markdown_cell(result.get('signature') or 'n/a')} | {lib.markdown_cell(lib.VERDICT_LABELS.get(str(result.get('signature_verdict') or 'not_measured'), 'Not measured'))} |"
                )
        transport_rows = []
        for product in sorted(blockchain_products, key=lambda item: str(item.get("name") or item["id"]).lower()):
            for row in product.get("node_transport") or []:
                transport_rows.append(
                    f"| [{lib.markdown_cell(product['name'])}]({product['id']}.md) | {lib.markdown_cell(row.get('transport', ''))} | {lib.markdown_cell(row.get('scheme', ''))} | {lib.markdown_cell(row.get('proposal', ''))} | {lib.markdown_cell(row.get('proposal_status', ''))} | {lib.markdown_cell(row.get('checked', ''))} | {lib.markdown_cell(row.get('source', ''))} |"
                )
        if transport_rows:
            lines.extend([
                "",
                "### Node transports (protocol-defined)",
                "",
                "Protocol-defined rows from linked specifications, checked on the shown date. They are not handshake measurements and are excluded from the transport totals.",
                "",
                "| Product | Transport | Scheme | Proposal | Proposal status | Checked | Source |",
                "|---|---|---|---|---|---|---|",
                *transport_rows,
            ])
    not_ready = []
    for product in standard_products:
        info = lib.product_status_summary(product, results)
        headline = info.get("headline", lib.HEADLINE_UNTESTED)
        if headline in (lib.HEADLINE_NOT_READY, lib.HEADLINE_READY_CONFIG):
            not_ready.append((product.get("usage_rank", 10**9), product, info))
    not_ready.sort(key=lambda item: (item[0], item[1]["name"].lower()))
    shown_count = len(not_ready[:10])
    lines.extend([
        "",
        f"## {shown_count} most used product{'s' if shown_count != 1 else ''} not ready by default",
        "",
    ])
    if not_ready:
        lines.append("| Product | Latest version | Headline | Usage rank |")
        lines.append("|---|---|---|---|")
        for rank, product, info in not_ready[:10]:
            shown_rank = str(rank) if rank < 10**9 else "n/a"
            lines.append(
                f"| [{lib.markdown_cell(product['name'])}]({product['id']}.md) | {lib.markdown_cell(info.get('latest_version') or 'n/a')} | {lib.markdown_cell(info.get('headline'))} | {shown_rank} |"
            )
    else:
        lines.append("No ranked non-ready products yet. Add `usage_rank` to product definitions as products are measured.")
    lines.extend(
        [
            "",
            '<div class="pq-summary-break"></div>',
            "",
            "## Five questions to ask a vendor",
            "",
            "1. Which TLS key-exchange groups does the product negotiate by default, and does it prefer X25519MLKEM768 in TLS 1.3?",
            "2. Which TLS library and version does it link, including in container images and bundled runtimes?",
            "3. Which option enables hybrid ML-KEM when the default is classical, and does that option affect outbound as well as inbound connections?",
            "4. How do you verify the negotiated group on a running deployment, and which version changed the default?",
            "5. What is your policy for SSH key exchange, certificates and signatures, and when will you move them to post-quantum algorithms?",
            "",
            "Sponsored by [Hammer Control](https://hammercontrol.com/?utm_source=pq-index&utm_medium=summary).",
            "",
            "</div>",
            "",
        ]
    )
    return "\n".join(lines)


def make_changelog_page(
    entries: list[dict[str, Any]],
    site_url: str,
    now: datetime,
) -> tuple[str, str]:
    sorted_entries = sorted(
        entries,
        key=lambda e: (str(e.get("date", "")), str(e.get("key", ""))),
        reverse=True,
    )
    lines = [
        "---",
        "description: Every verdict change in the Post-Quantum Index, with its cause and run link.",
        "---",
        "",
        "# Post-Quantum Index changelog",
        "",
        "Every change to a published verdict is recorded here with its cause. [RSS feed](changelog.xml)",
        "",
        "**Why case dates differ on 2026-12-30:** 170 server cases kept their 2026-12-29 results because server images and configuration did not change; 126 client cases were rerun on 2026-12-30 to add the ML-DSA chain controls and certificate-extension capture. The two dates are intentional.",
        "",
    ]
    if not sorted_entries:
        lines.append("No verdict changes recorded yet.")
    else:
        lines.append("| Date | Product | Case | From | To | Cause | Note | Run |")
        lines.append("|---|---|---|---|---|---|---|---|")
        for entry in sorted_entries:
            key = str(entry.get("key", ""))
            product_id = key.split("/", 1)[0]
            run = f"[run]({entry['run_url']})" if entry.get("run_url") else "n/a"
            lines.append(
                "| "
                + " | ".join(
                    [
                        lib.markdown_cell(entry.get("date", "")),
                        f"[{lib.markdown_cell(product_id)}]({product_id}.md)" if product_id else "n/a",
                        f"`{lib.markdown_cell(key)}`",
                        lib.markdown_cell(entry.get("from", "")),
                        lib.markdown_cell(entry.get("to", "")),
                        lib.markdown_cell(entry.get("cause") or "pending"),
                        lib.markdown_cell(entry.get("note", "")),
                        run,
                    ]
                )
                + " |"
            )
    lines.extend(["", "Sponsored by [Hammer Control](https://hammercontrol.com/?utm_source=pq-index&utm_medium=changelog).", ""])

    items = []
    for entry in sorted_entries:
        key = str(entry.get("key", ""))
        date = str(entry.get("date", ""))
        try:
            dt = lib.parse_datetime(date + "T00:00:00Z" if len(date) == 10 else date) or now
        except ValueError:
            dt = now
        title = f"{key}: {entry.get('from', '')} → {entry.get('to', '')}"
        desc_parts = [
            f"Cause: {entry.get('cause') or 'pending'}.",
            str(entry.get("note") or ""),
            str(entry.get("run_url") or ""),
        ]
        desc = " ".join(p for p in desc_parts if p)
        items.append(
            "    <item>\n"
            f"      <title>{html.escape(title)}</title>\n"
            f"      <link>{html.escape(str(entry.get('run_url') or site_url + 'changelog/'))}</link>\n"
            f"      <guid isPermaLink=\"false\">{html.escape(key + ':' + date)}</guid>\n"
            f"      <pubDate>{format_datetime(dt)}</pubDate>\n"
            f"      <description>{html.escape(desc)}</description>\n"
            "    </item>"
        )
    rss = (
        '<?xml version="1.0" encoding="UTF-8"?>\n'
        '<rss version="2.0">\n'
        "  <channel>\n"
        "    <title>Post-Quantum Index changelog</title>\n"
        f"    <link>{html.escape(site_url + 'changelog/')}</link>\n"
        "    <description>Verdict changes in the Post-Quantum Index</description>\n"
        "    <lastBuildDate>"
        + format_datetime(now)
        + "</lastBuildDate>\n"
        + ("\n".join(items) + "\n" if items else "")
        + "  </channel>\n"
        "</rss>\n"
    )
    return "\n".join(lines), rss


def make_data_page(
    products: list[dict[str, Any]],
    latest_data: dict[str, Any],
    config: dict[str, Any],
    now: datetime,
) -> str:
    attribution = config.get("attribution", "Post-Quantum Index, pq-doctor and HelloWorld PC")
    lines = [
        "---",
        "description: Download the Post-Quantum Index data, schemas and citation.",
        "---",
        "",
        "# Post-Quantum Index data",
        "",
        f"The data is published under **{config.get('data_license', 'CC BY 4.0')}** with the attribution line:",
        "",
        f"> {attribution}",
        "",
        "The code that builds the index stays MIT. The results are measurements of third-party software, not endorsements.",
        "",
        "## Download",
        "",
        "- [latest.json](data/latest.json): every test case's newest result",
        "- [Product schema](data/schema/product.schema.json) and [result schema](data/schema/result.schema.json)",
        "- Histories:",
    ]
    history_dir = lib.RESULTS_DIR / "history"
    histories = sorted(history_dir.glob("*.json")) if history_dir.exists() else []
    if histories:
        for path in histories:
            lines.append(f"  - [{path.name}](data/history/{path.name})")
    else:
        lines.append("  - No history files yet.")
    lines.extend(
        [
            "",
            "## Files and fields",
            "",
            "`latest.json` has `schema_version`, `generated_at`, `pq_doctor_version`, `run_url` and `results[]`. "
            "Each result records the case key, product id, version line and exact tested version, platform and digest, "
            "role, configuration, verdict (`ready`, `partial`, `not_ready`, `unknown`), evidence level, key exchange, "
            "signature verdict (`ready`, `partial`, `not_ready`, `unknown`, `interop_gap`, `not_measured`), signature detail, "
            "signature_mldsa_chain and signature_mixed_chain results, ClientHello `signature_algorithms` and "
            "`signature_algorithms_cert` (null when absent), finding id, pq-doctor version, tested timestamp, run URL and raw report path.",
            "",
            "## Cite",
            "",
            f"> {attribution}. {config.get('data_license', 'CC BY 4.0')}. "
            f"{site_url(config)}data/",
            "",
        ]
    )
    dataset_doi = str(config.get("dataset_doi") or "").strip()
    dataset_version_doi = str(config.get("dataset_version_doi") or "").strip()
    dataset_version = str(config.get("dataset_version") or "").strip()
    if dataset_doi:
        lines.extend([f"Dataset concept DOI (all versions): https://doi.org/{dataset_doi}", ""])
    if dataset_version_doi:
        label = f" ({dataset_version})" if dataset_version else ""
        lines.extend([f"Dataset version DOI{label}: https://doi.org/{dataset_version_doi}", ""])
    software_doi = str(config.get("software_doi") or "").strip()
    if software_doi:
        lines.extend([f"Measured with pq-doctor: https://doi.org/{software_doi}", ""])
    lines.extend(
        [
            "Raw pq-doctor reports are stored beside the result data in the repository under `index/results/raw/` "
            "and linked from each product page.",
            "",
            "Sponsored by [Hammer Control](https://hammercontrol.com/?utm_source=pq-index&utm_medium=data).",
            "",
        ]
    )
    return "\n".join(lines)


def write_badges(
    out_dir: Path,
    products: list[dict[str, Any]],
    results: dict[str, dict[str, Any]],
) -> None:
    badge_dir = out_dir / "badges"
    badge_dir.mkdir(parents=True, exist_ok=True)
    colors = {
        lib.HEADLINE_DEPENDS_ON_BASE_IMAGE: "lightgrey",
        lib.HEADLINE_DIFFERS_BETWEEN_IMAGES: "lightgrey",
        lib.HEADLINE_READY_DEFAULT: "brightgreen",
        lib.HEADLINE_READY_CONFIG: "yellow",
        lib.HEADLINE_NOT_READY: "red",
        lib.HEADLINE_UNTESTED: "lightgrey",
    }
    for product in products:
        for version in lib.product_versions(product):
            headline = lib.version_rollup_headline(product, version, results)
            payload = {
                "schemaVersion": 1,
                "label": "post-quantum",
                "message": headline,
                "color": colors.get(headline, "lightgrey"),
            }
            (badge_dir / f"{product['id']}-{version}.json").write_text(
                json.dumps(payload, separators=(",", ":")) + "\n",
                encoding="utf-8",
            )


def copy_data(out_dir: Path, latest_data: dict[str, Any]) -> None:
    data_dir = out_dir / "data"
    data_dir.mkdir(parents=True, exist_ok=True)
    (data_dir / "latest.json").write_text(
        json.dumps(latest_data, indent=2, sort_keys=False) + "\n",
        encoding="utf-8",
    )
    history_out = data_dir / "history"
    if history_out.exists():
        shutil.rmtree(history_out)
    history_var = lib.RESULTS_DIR / "history"
    if history_var.exists():
        history_out.mkdir(parents=True, exist_ok=True)
        for path in sorted(history_var.glob("*.json")):
            shutil.copy2(path, history_out / path.name)
    schema_out = data_dir / "schema"
    schema_out.mkdir(parents=True, exist_ok=True)
    if lib.INDEX_DIR.joinpath("schema").exists():
        for path in sorted(lib.INDEX_DIR.joinpath("schema").glob("*.json")):
            shutil.copy2(path, schema_out / path.name)


def clean_generated(out_dir: Path) -> None:
    out_dir.mkdir(parents=True, exist_ok=True)
    for child in out_dir.iterdir():
        if child.name == "methodology.md":
            continue
        if child.is_dir():
            shutil.rmtree(child)
        else:
            child.unlink()


def generate(
    *,
    out_dir: Path = lib.DOCS_INDEX_DIR,
    products_dir: Path = lib.PRODUCTS_DIR,
    results_path: Path = lib.LATEST_PATH,
    changelog_path: Path = lib.CHANGELOG_PATH,
    config_path: Path = lib.CONFIG_PATH,
    now: datetime | None = None,
) -> dict[str, Any]:
    now = now or datetime.now(timezone.utc)
    config = lib.load_config(config_path)
    all_products = lib.load_products(products_dir)
    lib.all_case_keys(all_products)
    products = [p for p in all_products if p.get("published", True) is not False]
    latest = lib.load_results(results_path)
    results = lib.result_map(latest.get("results", []))
    entries = lib.load_changelog(changelog_path)

    clean_generated(out_dir)

    base_url = site_url(config)
    overview = make_overview_page(products, results, latest, config, now)
    (out_dir / "index.md").write_text(overview, encoding="utf-8")
    (out_dir / "summary.md").write_text(make_summary_page(products, results, config), encoding="utf-8")
    changelog_md, changelog_rss = make_changelog_page(entries, base_url, now)
    (out_dir / "changelog.md").write_text(changelog_md, encoding="utf-8")
    (out_dir / "changelog.xml").write_text(changelog_rss, encoding="utf-8")
    (out_dir / "data.md").write_text(make_data_page(products, latest, config, now), encoding="utf-8")
    for product in products:
        page = make_product_page(product, results, entries, config, now)
        (out_dir / f"{product['id']}.md").write_text(page, encoding="utf-8")
    write_badges(out_dir, products, results)
    copy_data(out_dir, latest)
    return {
        "products": len(products),
        "results": len(results),
        "out_dir": str(out_dir),
    }


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--out-dir", type=Path, default=lib.DOCS_INDEX_DIR)
    parser.add_argument("--now", help="Override current time (ISO 8601, for tests)")
    args = parser.parse_args()
    now = lib.parse_datetime(args.now) if args.now else None
    info = generate(out_dir=args.out_dir, now=now)
    print(f"built index: {info['products']} products, {info['results']} results -> {info['out_dir']}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
