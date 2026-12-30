#!/usr/bin/env python3
"""Render the generated parts of the `pq-doctor http` docs from
src/http_messages.json. The same templates are embedded in the binary, so the
reference failure texts, the exit-code tables and the runtime messages cannot
drift apart."""

from __future__ import annotations

import argparse
import json
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
MESSAGES = ROOT / "src" / "http_messages.json"
REFERENCE = ROOT / "docs" / "reference" / "http.md"
GUIDE = ROOT / "docs" / "guides" / "pq-only-requests.md"


def load() -> dict:
    return json.loads(MESSAGES.read_text(encoding="utf-8"))


def exit_table(data: dict) -> str:
    lines = ["| Code | Meaning | Was anything sent |", "|---|---|---|"]
    for e in sorted(data["exit_codes"], key=lambda x: x["code"]):
        lines.append(f"| {e['code']} | {e['meaning']} | {e['sent']} |")
    return "\n".join(lines)


def failure_section(data: dict) -> str:
    blocks = []
    for f in data["failures"]:
        template = f["template"].replace("{mark}", "✗")
        for key, value in f.get("sample", {}).items():
            template = template.replace("{" + key + "}", str(value))
        blocks.append(
            f"### {f['heading']}\n\n"
            f"{f['means']} {f['action']}\n\n"
            f"```text\n{template}\n```"
        )
    return "\n\n".join(blocks)


def replace_between(path: Path, start: str, end: str, content: str) -> None:
    text = path.read_text(encoding="utf-8")
    a = text.index(start) + len(start)
    b = text.index(end, a)
    path.write_text(text[:a] + "\n" + content + "\n" + text[b:], encoding="utf-8")


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--check", action="store_true", help="fail if the docs are out of date instead of writing")
    args = parser.parse_args()
    data = load()
    ref_text = REFERENCE.read_text(encoding="utf-8")
    guide_text = GUIDE.read_text(encoding="utf-8")
    table = exit_table(data)
    failures = failure_section(data)
    if args.check:
        def section(text: str, start: str, end: str) -> str:
            a = text.index(start) + len(start)
            b = text.index(end, a)
            return text[a:b].strip("\n")
        problems = []
        if section(ref_text, "<!-- HTTP-EXIT-CODES:START -->", "<!-- HTTP-EXIT-CODES:END -->") != table:
            problems.append("docs/reference/http.md exit codes")
        if section(ref_text, "<!-- HTTP-FAILURES:START -->", "<!-- HTTP-FAILURES:END -->") != failures:
            problems.append("docs/reference/http.md failure texts")
        if section(guide_text, "<!-- HTTP-EXIT-CODES:START -->", "<!-- HTTP-EXIT-CODES:END -->") != table:
            problems.append("docs/guides/pq-only-requests.md exit codes")
        if data["scope"] not in ref_text:
            problems.append("docs/reference/http.md scope sentence")
        if data["summary"] not in ref_text:
            problems.append("docs/reference/http.md summary line")
        if problems:
            raise SystemExit("http docs out of date: " + ", ".join(problems) + "; run scripts/generate_http_docs.py")
        print("http docs match src/http_messages.json")
        return 0
    replace_between(REFERENCE, "<!-- HTTP-EXIT-CODES:START -->", "<!-- HTTP-EXIT-CODES:END -->", table)
    replace_between(REFERENCE, "<!-- HTTP-FAILURES:START -->", "<!-- HTTP-FAILURES:END -->", failures)
    replace_between(GUIDE, "<!-- HTTP-EXIT-CODES:START -->", "<!-- HTTP-EXIT-CODES:END -->", table)
    print("updated docs/reference/http.md and docs/guides/pq-only-requests.md")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
