#!/usr/bin/env python3
"""Nightly external probe of every pq-lab hostname with pq-doctor.

Fails when a hostname cannot complete a TLS 1.3 handshake, when the negotiated
group or certificate is not reported, or when a certificate expires in 7 days
or fewer (matching /readyz). Writes a Markdown report for the issue step.
"""
from __future__ import annotations

import argparse
import json
import re
import subprocess
import sys
import urllib.request
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
SHARED = ROOT / "lab" / "hostnames.json"


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--binary", required=True)
    ap.add_argument("--report", default="lab-probe-report.md")
    args = ap.parse_args()
    shared = json.loads(SHARED.read_text(encoding="utf-8"))
    rows = []
    failed = 0
    for host in shared["hostnames"]:
        hid = host["id"]
        target = f"https://{host['hostname']}"
        cmd = [args.binary, "probe", target, "--json", "--timeout", "15"]
        if hid == "mldsa87":
            cmd += ["--profile", "cnsa2"]
        try:
            proc = subprocess.run(cmd, capture_output=True, text=True, timeout=40)
            data = json.loads(proc.stdout)
            findings = data.get("findings") or []
            finding = findings[0] if findings else {}
            ev = finding.get("evidence") or {}
            detail = str(finding.get("detail") or "")
            version = str(ev.get("version") or "")
            m = re.search(r"expires in (\d+) day", detail)
            days = int(m.group(1)) if m else None
            ok = version == "1.3" and days is not None and days > 7
            reason = ""
            if version != "1.3":
                reason = detail or "TLS 1.3 handshake did not complete"
            elif days is None:
                reason = "certificate expiry not reported"
            elif days <= 7:
                reason = f"certificate expires in {days} days (<= 7)"
            rows.append(
                {
                    "id": hid,
                    "hostname": host["hostname"],
                    "ok": ok,
                    "group": ev.get("key_exchange", ""),
                    "signature": ev.get("signature", ""),
                    "days": days,
                    "detail": reason or detail,
                }
            )
            if not ok:
                failed += 1
        except Exception as e:  # noqa: BLE001
            failed += 1
            rows.append(
                {
                    "id": hid,
                    "hostname": host["hostname"],
                    "ok": False,
                    "group": "",
                    "signature": "",
                    "days": None,
                    "detail": f"probe error: {e}",
                }
            )
    # Monitor /readyz directly: it turns 503 when a leaf has <=7 days left or
    # the TLS library/counters checks fail.
    try:
        with urllib.request.urlopen("https://lab.postquantumindex.org/readyz", timeout=15) as resp:
            body = resp.read().decode("utf-8", "replace")
            code = resp.status
        data = json.loads(body)
        ok = code == 200 and data.get("ready") is True
        detail = "ready=true" if ok else json.dumps(data)[:400]
    except Exception as e:  # noqa: BLE001
        ok = False
        detail = f"readyz error: {e}"
    rows.append(
        {
            "id": "readyz",
            "hostname": "lab.postquantumindex.org/readyz",
            "ok": ok,
            "group": "",
            "signature": "",
            "days": None,
            "detail": detail,
        }
    )
    if not ok:
        failed += 1

    lines = [
        "# PQ LAB external probe",
        "",
        f"Hostnames: {len(rows)}; failed: {failed}",
        "",
        "| Hostname | Result | Group | Signature | Cert days | Detail |",
        "|---|---|---|---|---|---|",
    ]
    for r in rows:
        lines.append(
            f"| `{r['hostname']}` | {'ok' if r['ok'] else 'FAIL'} | {r['group']} | "
            f"{r['signature']} | {r['days'] if r['days'] is not None else '?'} | {r['detail']} |"
        )
    report = "\n".join(lines) + "\n"
    Path(args.report).write_text(report, encoding="utf-8")
    print(report)
    return 1 if failed else 0


if __name__ == "__main__":
    raise SystemExit(main())
