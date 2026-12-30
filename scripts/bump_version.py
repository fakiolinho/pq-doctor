#!/usr/bin/env python3
"""Set the release version in Cargo, workflows (including index-mobile.yml), docs and packaging."""
import re, sys
from pathlib import Path
ROOT = Path(__file__).resolve().parent.parent
if len(sys.argv) != 3:
    raise SystemExit("usage: bump_version.py OLD NEW")
old, new = sys.argv[1], sys.argv[2]
files = [ROOT / "Cargo.toml", ROOT / "action.yml", ROOT / "README.md"]
files += list((ROOT / ".github/workflows").glob("*.yml"))
for sub in ["docs", "deploy", "examples", "pq-bot"]:
    files += [p for p in (ROOT / sub).rglob("*") if p.is_file() and p.suffix in {".md", ".yml", ".yaml", ".sh", ".json"}]
files += [ROOT / "charts/pq-doctor/Chart.yaml", ROOT / "charts/pq-doctor/README.md", ROOT / "packaging/fedora/pq-doctor.spec", ROOT / "scripts/krew_manifest.py", ROOT / "scripts/test_index.py"]
pat = re.compile(rf"(?<![\w.-]){re.escape(old)}(?![\w.-])")
changed = 0
for p in files:
    if not p.exists() or p.name in {"CHANGELOG.md"}:
        continue
    t = p.read_text()
    n = pat.sub(new, t)
    if n != t:
        p.write_text(n); changed += 1
print(f"bumped {old} -> {new} in {changed} files (including .github/workflows/index-mobile.yml)")
