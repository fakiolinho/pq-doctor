#!/usr/bin/env python3
"""Capture public usage rankings used to prioritize the product backlog.

Sources:
- DB-Engines Ranking (database management systems, updated monthly)
- W3Techs technology usage statistics (share of websites, updated daily)

The snapshot records third-party usage signals only. It is not a verdict or a
security score, and it is not used to change any readiness result.
"""

from __future__ import annotations

import argparse
import json
import re
import urllib.request
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parents[1]
DEFAULT_OUT = ROOT / "index" / "popularity.json"
DB_ENGINES_URL = "https://db-engines.com/en/ranking"
W3TECHS_URL = "https://w3techs.com/technologies"
W3TECHS_CATEGORIES = [
    ("web_server", "Web servers", "web_server"),
    ("proxy", "Reverse proxies/CDNs", "proxy"),
    ("programming_language", "Server-side languages", "programming_language"),
    ("operating_system", "Operating systems", "operating_system"),
    ("web_hosting", "Web hosting providers", "web_hosting"),
    ("data_center", "Data centers", "data_center"),
    ("dns_server", "DNS servers", "dns_server"),
    ("email_server", "Email servers", "email_server"),
    ("ssl_certificate", "SSL certificate authorities", "ssl_certificate"),
    ("content_delivery", "Content delivery", "content_delivery"),
]
USER_AGENT = "Post-Quantum-Index-backlog/1.0 (+https://postquantumindex.org/)"


def fetch(url: str) -> str:
    request = urllib.request.Request(url, headers={"User-Agent": USER_AGENT})
    with urllib.request.urlopen(request, timeout=30) as response:
        return response.read().decode("utf-8", "replace")


def parse_db_engines(html: str) -> list[dict[str, Any]]:
    scores: dict[str, str] = {}
    for match in re.finditer(
        r'\{"@type":"ListItem","position":(\d+),"item":\{"@type":"Thing","name":"([^"]+)",'
        r'"url":"[^"]+","description":"[^"]*score ([0-9.]+)"\}\}',
        html,
    ):
        scores[match.group(2)] = match.group(3)
    rows: list[dict[str, Any]] = []
    seen: set[tuple[int, str]] = set()
    pattern = re.compile(
        r'<td>(\d+)\.<.{0,900}?<th class="pad-l"><a href="(https://db-engines\.com/en/system/[^"]+)">([^<]+)</a>',
        re.S,
    )
    for rank_raw, url, name in pattern.findall(html):
        rank = int(rank_raw)
        clean_name = re.sub(r"<[^>]+>", "", name).strip()
        key = (rank, clean_name)
        if key in seen:
            continue
        seen.add(key)
        entry: dict[str, Any] = {
            "rank": rank,
            "name": clean_name,
            "url": url,
        }
        if clean_name in scores:
            entry["score"] = scores[clean_name]
        rows.append(entry)
    rows.sort(key=lambda item: (int(item["rank"]), str(item["name"]).lower()))
    return rows


def parse_w3techs(html: str) -> list[dict[str, Any]]:
    rows: list[dict[str, Any]] = []
    pattern = re.compile(
        r'<tr><th><a href="([^"]+)">([^<]+)</a><td>.*?<td>([0-9.]+%)',
        re.S,
    )
    for position, (url, name, share) in enumerate(pattern.findall(html), start=1):
        rows.append({
            "rank": position,
            "name": re.sub(r"<[^>]+>", "", name).replace("&nbsp;", " ").strip(),
            "share": share,
            "url": url,
        })
    return rows


def build_snapshot() -> dict[str, Any]:
    db_rows = parse_db_engines(fetch(DB_ENGINES_URL))
    w3_sources = []
    for category, label, path in W3TECHS_CATEGORIES:
        url = f"{W3TECHS_URL}/overview/{path}"
        rows = parse_w3techs(fetch(url))
        w3_sources.append({
            "category": category,
            "label": label,
            "url": url,
            "entries": rows,
        })
    captured_at = datetime.now(timezone.utc).strftime("%Y-%m-%d")
    return {
        "format": "postquantumindex-popularity/1",
        "captured_at": captured_at,
        "note": "Third-party usage rankings for backlog prioritization only; not readiness verdicts or security scores.",
        "sources": [
            {
                "id": "db-engines",
                "name": "DB-Engines Ranking",
                "url": DB_ENGINES_URL,
                "description": "Popularity ranking of database management systems, updated monthly.",
                "entry_count": len(db_rows),
                "entries": db_rows,
            },
            {
                "id": "w3techs",
                "name": "W3Techs Technology Usage",
                "url": W3TECHS_URL,
                "description": "Usage share of web-facing technologies and services across the top 10 million websites, updated daily.",
                "entry_count": sum(len(item["entries"]) for item in w3_sources),
                "categories": w3_sources,
            },
        ],
    }


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--out", type=Path, default=DEFAULT_OUT)
    args = parser.parse_args()
    snapshot = build_snapshot()
    args.out.parent.mkdir(parents=True, exist_ok=True)
    args.out.write_text(json.dumps(snapshot, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    for source in snapshot["sources"]:
        print(f"{source['id']}: {source['entry_count']} entries")
    print(f"wrote {args.out.relative_to(ROOT) if args.out.is_absolute() else args.out}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
