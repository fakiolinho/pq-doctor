#!/usr/bin/env python3
"""Stage the standalone PQ readiness index site for postquantumindex.org.

Builds the generated pages into docs/pq-index, copies only the index pages,
assets and Compass stylesheet into .index-site/docs, and adds a root redirect
to the permanent /pq-index/ address. Run `mkdocs build --strict -f
mkdocs.index.yml` afterwards.
"""

from __future__ import annotations

import shutil
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT / "scripts") not in sys.path:
    sys.path.insert(0, str(ROOT / "scripts"))

import build_index  # noqa: E402

STAGE = ROOT / ".index-site"
DOCS = STAGE / "docs"


def main() -> int:
    build_index.generate()
    if DOCS.exists():
        shutil.rmtree(DOCS)
    (DOCS / "pq-index").mkdir(parents=True, exist_ok=True)
    shutil.copytree(
        ROOT / "docs" / "pq-index",
        DOCS / "pq-index",
        dirs_exist_ok=True,
    )
    shutil.copytree(ROOT / "docs" / "stylesheets", DOCS / "stylesheets")
    shutil.copytree(ROOT / "docs" / "assets", DOCS / "assets")
    (DOCS / "index.md").write_text(
        "---\n"
        "description: PQ readiness index — measured post-quantum key-exchange readiness.\n"
        "hide:\n"
        "  - navigation\n"
        "---\n\n"
        "# PQ readiness index\n\n"
        "Redirecting to the [PQ readiness index](pq-index/index.md)…\n\n"
        '<script>window.location.replace("pq-index/");</script>\n',
        encoding="utf-8",
    )
    (STAGE / "wrangler.toml").write_text(
        'name = "postquantumindex"\n'
        'main = "../scripts/index_worker.js"\n'
        'compatibility_date = "2026-12-25"\n'
        "\n"
        "[assets]\n"
        'directory = "./site"\n'
        'binding = "ASSETS"\n',
        encoding="utf-8",
    )
    print(f"staged index site in {STAGE}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
