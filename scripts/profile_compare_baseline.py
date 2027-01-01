#!/usr/bin/env python3
"""Step 8 old-vs-new comparison for the 15-row sample baseline."""
from __future__ import annotations

import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT / "scripts") not in sys.path:
    sys.path.insert(0, str(ROOT / "scripts"))

import profile_1_1_overlay as overlay  # noqa: E402

BASE = ROOT / "index/results/overlays/profile-1.1/step0-baseline/cells"
ROWS = [
    "node/22/client/default/alpine",
    "bun/1.4/client/default/debian",
    "java/25/client/default/temurin-jdk",
    "go/1.27/client/default/alpine",
    "go/1.23/client/default/alpine",
    "dotnet/10/client/default/ubuntu2604",
    "dart/3.12/client/default/debian",
    "openssl/3.5/client/default/alpine",
    "rust/0.23/client/default/rustls-test",
    "python/3.12/client/default/alpine",
    "php/8.4/client/default/alpine",
    "ruby/3.4/client/default/alpine",
    "perl/5.42/client/default/debian-trixie",
    "libressl/4.4/client/default/alpine",
    "wolfssl/5.9/client/default/alpine",
]
CHECKS = ("K2", "K3", "A5", "A6", "A3", "C4", "C6")


def read(path: Path):
    return json.loads(path.read_text(encoding="utf-8"))


def a6_aggregate(v2: dict) -> tuple[str, str]:
    cases = v2.get("signature_cases") if isinstance(v2.get("signature_cases"), dict) else {}
    entries = [cases.get(name) for name in ("all_mldsa_44", "all_mldsa_65", "all_mldsa_87")]
    present = [entry for entry in entries if isinstance(entry, dict)]
    if len(present) != 3:
        result = "could_not_test"
    else:
        statuses = [str(entry.get("result") or "") for entry in present]
        if "unstable" in statuses:
            result = "could_not_test"
        elif any(status == "fail" for status in statuses):
            result = "fail"
        elif all(status == "pass" for status in statuses):
            result = "pass"
        else:
            result = "could_not_test"
    reason = ""
    if result == "could_not_test":
        reasons = [str((cases.get(name) or {}).get("reason") or "") for name in ("all_mldsa_44", "all_mldsa_65", "all_mldsa_87")]
        reason = next((r for r in reasons if r), "")
    return result, reason


def cells(v2: dict, p11: dict) -> dict[str, tuple[str, str]]:
    out: dict[str, tuple[str, str]] = {}
    for cid, field in (("K2", "pq_only_handshake"), ("K3", "retry_handshake"), ("A5", "mtls_handshake")):
        payload = v2.get(field) or {}
        out[cid] = (str(payload.get("result") or ""), str(payload.get("reason") or ""))
    out["A6"] = a6_aggregate(v2)
    for cid, field in (("A3", "a3_p384_chain"), ("C4", "c4_classical_fallback"), ("C6", "c6_interim_path")):
        payload = p11.get(field) or {}
        out[cid] = (str(payload.get("result") or ""), str(payload.get("reason") or ""))
    return out


def main() -> int:
    report = {"rows": {}, "unchanged": [], "corrected": [], "blocked": []}
    for key in ROWS:
        slug = key.replace("/", "-")
        old_v2 = read(BASE / slug / "profile-checks.json")
        old_p11 = read(BASE / slug / "measurements.json")
        merged = overlay.load_measurements().get(key, {})
        new_v2 = merged
        new_p11 = merged
        old = cells(old_v2, old_p11)
        new = cells(new_v2, new_p11)
        diffs = []
        for cid in CHECKS:
            if old[cid] == new[cid]:
                report["unchanged"].append({"row": key, "check": cid, "value": old[cid]})
            else:
                item = {"row": key, "check": cid, "old": old[cid], "new": new[cid]}
                diffs.append(item)
                report["corrected"].append(item)
        report["rows"][key] = {"diffs": diffs}
    print(json.dumps(report, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
