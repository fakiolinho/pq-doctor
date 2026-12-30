#!/usr/bin/env python3
"""Set the release version in Cargo, workflows (including index-mobile.yml), docs, packaging and CITATION.cff."""
import re, sys
from datetime import date
from pathlib import Path
ROOT = Path(__file__).resolve().parent.parent
if len(sys.argv) != 3:
    raise SystemExit("usage: bump_version.py OLD NEW")
old, new = sys.argv[1], sys.argv[2]
files = [ROOT / "Cargo.toml", ROOT / "action.yml", ROOT / "README.md", ROOT / "CITATION.cff"]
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
cff = ROOT / "CITATION.cff"
if cff.exists():
    cff_text = cff.read_text()
    updated = re.sub(
        r'^date-released:.*$',
        f'date-released: "{date.today().isoformat()}"',
        cff_text,
        flags=re.M,
    )
    if updated != cff_text:
        cff.write_text(updated)
        if old not in cff_text:
            changed += 1
print(f"bumped {old} -> {new} in {changed} files (including .github/workflows/index-mobile.yml and CITATION.cff date-released)")
