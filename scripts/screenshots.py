#!/usr/bin/env python3
"""Regenerate the output screenshots in docs/assets from real runs.

Builds the Ubuntu 24.04 end-to-end image (nginx, PHP, PostgreSQL, Asterisk on
OpenSSL 3.0: a realistic mix of post-quantum and classical layers), runs
pq-doctor in it with colour on, and renders the output as SVG with Rich, so
the README and docs show exactly what the binary prints today.

    python3 scripts/screenshots.py            # needs Docker and `pip install rich`

Run it before a release (RELEASING.md) and commit the changed SVGs.
"""
import re
import subprocess
import sys
from pathlib import Path

from rich.console import Console
from rich.terminal_theme import TerminalTheme
from rich.text import Text

ROOT = Path(__file__).resolve().parent.parent
IMAGE = "pq-doctor-screenshots:ubuntu"
WIDTH = 100

# GitHub-dark-like palette, so the SVG reads well on light and dark pages.
THEME = TerminalTheme(
    (13, 17, 23),
    (230, 237, 243),
    [
        (72, 79, 88), (255, 123, 114), (63, 185, 80), (210, 153, 34),
        (88, 166, 255), (188, 140, 255), (57, 197, 207), (177, 186, 196),
    ],
    [
        (110, 118, 129), (255, 161, 152), (86, 211, 100), (227, 179, 65),
        (121, 192, 255), (210, 168, 255), (86, 212, 221), (240, 246, 252),
    ],
)

ALT = {
    "scan": "pq-doctor scan on Ubuntu 24.04 with nginx, PHP, PostgreSQL and Asterisk: {summary}",
    "heal": "pq-doctor heal on the same server: {summary}",
}
# Files with <!-- screenshot:NAME --> ... <!-- /screenshot:NAME --> blocks, and
# how they reference the images: README (GitHub HTML) or MkDocs Markdown.
TARGETS = [
    ("README.md", "html", "docs/assets/"),
    ("docs/index.md", "mkdocs", "assets/"),
    ("docs/getting-started/quickstart.md", "mkdocs", "../assets/"),
]

SHOTS = [
    # (file, window title, command inside the container, lines to keep)
    ("scan.svg", "pq-doctor scan", "pq-doctor scan", None),
    ("heal.svg", "pq-doctor heal", "pq-doctor heal", 34),
]


def run(cmd: str) -> str:
    out = subprocess.run(
        ["docker", "run", "--rm", "-e", f"COLUMNS={WIDTH}", "-e", "COLORTERM=truecolor", IMAGE,
         # The image stands in for a server: drop Docker's marker so the fix
         # plan gives server advice, not "rebuild the image".
         "sh", "-c", f"rm -f /.dockerenv; start-services >/dev/null 2>&1; {cmd} --color always"],
        check=False, capture_output=True, text=True,
    )
    return out.stdout


def alt(name: str, text: str) -> str:
    """The alt text, with the run's own summary line (counts or "N actions fix M rows")."""
    lines = [l.strip() for l in text.split("\n")]
    summary = next((l for l in lines if " · " in l and ("PQ ready" in l or "partly ready" in l)), None) \
        or next((l.split(".")[0] for l in lines if re.search(r"\d+ actions? fix", l)), "")
    return ALT[name].format(summary=summary.replace(" · ", ", "))


def block(name: str, text: str, style: str, prefix: str) -> str:
    a = alt(name, text)
    if style == "html":
        return (f'<p align="center"><img src="{prefix}{name}.svg" alt="{a}" width="860"></p>\n\n'
                f"<details><summary>Text version</summary>\n\n```\n{text}\n```\n\n</details>")
    indented = "\n".join(("    " + l) if l else "" for l in text.split("\n"))
    return (f"![{a}]({prefix}{name}.svg)\n\n"
            f'??? note "Text version"\n\n    ```\n{indented}\n    ```')


def fill(texts: dict) -> None:
    for rel, style, prefix in TARGETS:
        path = ROOT / rel
        s = path.read_text()
        for name, text in texts.items():
            pat = re.compile(rf"(<!-- screenshot:{name} -->\n).*?(<!-- /screenshot:{name} -->)", re.S)
            s = pat.sub(lambda m: m.group(1) + block(name, text, style, prefix) + "\n" + m.group(2), s)
        path.write_text(s)
        print(f"updated {rel}")


def main() -> int:
    subprocess.run(
        ["docker", "build", "-q", "-f", "e2e/Dockerfile.ubuntu2404", "-t", IMAGE, "."],
        check=True, cwd=ROOT, stdout=subprocess.DEVNULL,
    )
    texts = {}
    for name, title, cmd, keep in SHOTS:
        ansi = run(cmd).rstrip("\n")
        if not ansi:
            print(f"{name}: no output", file=sys.stderr)
            return 1
        lines = ansi.split("\n")
        if keep and len(lines) > keep:
            lines = lines[:keep] + ["", "\x1b[2m  ...\x1b[0m"]
        console = Console(record=True, width=WIDTH, force_terminal=True,
                          color_system="truecolor", file=open("/dev/null", "w"))
        console.print(Text.from_ansi("\n".join(lines)), soft_wrap=True)
        path = ROOT / "docs" / "assets" / name
        console.save_svg(str(path), title=title, theme=THEME, font_aspect_ratio=0.61)
        print(f"wrote {path.relative_to(ROOT)} ({len(lines)} lines)")
        plain = re.sub(r"\x1b\[[0-9;]*m", "", "\n".join(lines))
        texts[name.removesuffix(".svg")] = "\n".join(l.rstrip() for l in plain.split("\n"))
    fill(texts)
    return 0


if __name__ == "__main__":
    sys.exit(main())
