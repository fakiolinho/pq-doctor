#!/usr/bin/env python3
"""Re-pin every Dockerfile base image to its current multi-arch digest.

Run from anywhere:

    python3 scripts/pin_docker_images.py

Needs Docker (buildx). The digest is the multi-arch index digest, so the same
pin works on amd64 and arm64. Review the diff and let CI rebuild the images.
"""

from __future__ import annotations

import pathlib
import re
import subprocess

ROOT = pathlib.Path(__file__).resolve().parents[1]
FILES = [
    ROOT / "Dockerfile",
    ROOT / "Dockerfile.release",
    ROOT / "Dockerfile.release-alpine",
    *sorted((ROOT / "e2e").glob("Dockerfile.*")),
]
FROM = re.compile(r"^(FROM\s+)(\S+?)(@)(sha256:[0-9a-f]{64})(\s.*)?$")


def current_digest(image: str) -> str:
    result = subprocess.run(
        ["docker", "buildx", "imagetools", "inspect", image],
        check=True,
        text=True,
        capture_output=True,
    )
    for line in result.stdout.splitlines():
        if line.startswith("Digest:"):
            return line.split(":", 1)[1].strip()
    raise RuntimeError(f"no digest for {image}")


def main() -> int:
    changed = 0
    for path in FILES:
        lines = path.read_text(encoding="utf-8").splitlines(keepends=True)
        out = []
        for line in lines:
            match = FROM.match(line.rstrip("\n"))
            if not match:
                out.append(line)
                continue
            prefix, image, _, old, suffix = match.groups()
            new = current_digest(image)
            if new == old:
                out.append(line)
                continue
            ending = "\n" if line.endswith("\n") else ""
            out.append(f"{prefix}{image}@{new}{suffix or ''}{ending}")
            print(f"{path.relative_to(ROOT)}: {image} {old} -> {new}")
            changed += 1
        path.write_text("".join(out), encoding="utf-8")
    print(f"{changed} image pin(s) updated.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
