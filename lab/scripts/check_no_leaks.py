#!/usr/bin/env python3
"""Fail if public examples or generated OpenAPI/Postman leak developer paths,
macOS/Homebrew environment details or server filesystem paths."""
from __future__ import annotations

import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
TARGETS = [
    ROOT / "lab" / "openapi.json",
    ROOT / "lab" / "postman.json",
]
for sub in ("handshake", "responses"):
    TARGETS.extend(sorted((ROOT / "lab" / "examples" / sub).glob("*")))
FORBIDDEN = [
    "/Users/",
    "/home/",
    "/opt/homebrew",
    "homebrew",
    "macos",
    "/var/lib/",
    "/etc/pq-lab",
]

def main() -> int:
    bad = []
    for path in TARGETS:
        if not path.is_file():
            bad.append(f"missing {path}")
            continue
        text = path.read_text(encoding="utf-8", errors="replace")
        low = text.lower()
        for needle in FORBIDDEN:
            if needle.lower() in low:
                # Locate a short context without dumping huge files.
                idx = low.find(needle.lower())
                ctx = text[max(0, idx - 40): idx + len(needle) + 40].replace("\n", " ")
                bad.append(f"{path.relative_to(ROOT)} contains {needle!r}: ...{ctx}...")
    if bad:
        print("no-leak check FAILED:", file=sys.stderr)
        for b in bad:
            print("  - " + b, file=sys.stderr)
        return 1
    print(f"no-leak check passed ({len(TARGETS)} public example/spec files)")
    return 0

if __name__ == "__main__":
    raise SystemExit(main())
