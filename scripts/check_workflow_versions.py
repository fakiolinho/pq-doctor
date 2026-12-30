#!/usr/bin/env python3
"""Fail when any .github/workflows file names a pq-doctor version without a matching tag."""
import re, subprocess, sys
from pathlib import Path
ROOT = Path(__file__).resolve().parent.parent
PATTERNS = [
    re.compile(r"PQ_DOCTOR_VERSION\s*[:=]\s*[\"']?v?(\d+\.\d+\.\d+)"),
    re.compile(r"--pq-doctor-version\s+v?(\d+\.\d+\.\d+)"),
    re.compile(r"pq-doctor(?:/[^@\s]+)?@v(\d+\.\d+\.\d+)"),
    re.compile(r"/releases/(?:download|tags)/v(\d+\.\d+\.\d+)"),
    re.compile(r"^\s*version:\s*[\"']?(\d+\.\d+\.\d+)"),
    re.compile(r"^\s*default:\s*[\"']?(\d+\.\d+\.\d+)"),
    re.compile(r"Release / chart version \(for example (\d+\.\d+\.\d+)"),
]

def workflow_versions():
    out = {}
    for path in sorted((ROOT / ".github/workflows").glob("*.yml")):
        for no, line in enumerate(path.read_text().splitlines(), 1):
            code = line.split("#", 1)[0]
            for i, pat in enumerate(PATTERNS):
                if i >= 4 and path.name not in {"post-quantum.yml", "pq-badge.yml", "publish-chart.yml"}:
                    continue
                for m in pat.finditer(code):
                    out.setdefault(m.group(1), []).append(f"{path.name}:{no}")
    return out

def main():
    tags = set(subprocess.check_output(["git", "tag", "--list", "v*"], cwd=ROOT, text=True).split())
    missing = []
    for version, places in workflow_versions().items():
        if f"v{version}" not in tags:
            missing.append((version, places))
    if missing:
        for version, places in missing:
            print(f"release v{version} not found (workflows: {', '.join(places)})", file=sys.stderr)
        return 1
    print(f"workflow versions match tags: {', '.join(sorted(workflow_versions()))}")
    return 0

if __name__ == "__main__":
    raise SystemExit(main())
