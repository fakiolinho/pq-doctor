#!/usr/bin/env python3
"""Backfill evidence_commit metadata on already-retained gated evidence.

This only reads the git history for evidence files that were created or
rewritten by a rerun commit after the corrected harness commit. It never
backfills old A6 evidence or old A3 evidence; those must be remeasured.
"""

from __future__ import annotations

import json
import subprocess
import sys
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT / "scripts") not in sys.path:
    sys.path.insert(0, str(ROOT / "scripts"))

import profile_1_1_overlay as overlay  # noqa: E402


def latest_commit(path: Path) -> str:
    try:
        proc = subprocess.run(
            ["git", "log", "-1", "--format=%h", "--", str(path.relative_to(ROOT))],
            cwd=str(ROOT), text=True, capture_output=True, timeout=30,
        )
        return proc.stdout.strip()
    except Exception:  # noqa: BLE001
        return ""


def main() -> int:
    changed_files = 0
    for d in sorted(overlay.STAGED_V2_DIR.glob("*")):
        path = d / "profile-checks.json"
        if not path.is_file():
            continue
        try:
            data = json.loads(path.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError):
            continue
        commit = latest_commit(path)
        if not overlay.evidence_commit_is_current(commit):
            continue
        changed = False
        for field in ("pq_only_handshake", "retry_handshake", "mtls_handshake"):
            payload = data.get(field)
            if isinstance(payload, dict) and not payload.get("evidence_commit"):
                payload["evidence_commit"] = commit
                changed = True
        if changed:
            path.write_text(json.dumps(data, indent=2, sort_keys=False) + "\n", encoding="utf-8")
            changed_files += 1
    for d in sorted(overlay.STAGED_11_DIR.glob("*")):
        path = d / "measurements.json"
        if not path.is_file():
            continue
        try:
            data = json.loads(path.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError):
            continue
        changed = False
        for field, subdir in (
            ("c4_classical_fallback", "c4"),
            ("c6_interim_path", "c6"),
            ("a3_p384_chain", "a3"),
        ):
            payload = data.get(field)
            if not isinstance(payload, dict) or payload.get("evidence_commit"):
                continue
            evidence_dir = d / subdir
            if not evidence_dir.exists():
                continue
            # Only use raw run evidence, never controls.json or a directory-wide
            # commit: failed reruns touch controls without producing new data.
            raw_files = sorted(
                p for p in evidence_dir.rglob("*")
                if p.is_file()
                and p.name != "controls.json"
                and "controls" not in p.relative_to(evidence_dir).parts
            )
            if not raw_files:
                continue
            commits = [latest_commit(p) for p in raw_files]
            commits = [c for c in commits if c]
            if not commits or not overlay.evidence_commit_is_current(commits[0]):
                continue
            # All raw evidence files for the check should come from the same
            # rerun; if any predates the corrected harness, leave it for rerun.
            if not all(overlay.evidence_commit_is_current(c) for c in commits):
                continue
            payload["evidence_commit"] = commits[0]
            changed = True
        if changed:
            path.write_text(json.dumps(data, indent=2, sort_keys=False) + "\n", encoding="utf-8")
            changed_files += 1
    print(f"postfilled evidence_commit in {changed_files} files")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
