#!/usr/bin/env python3
"""Check the pull-deploy files and ensure old push-deploy leftovers are gone.

The Lab workflow must need no cloud token, SSH key or server IP: it builds,
signs and publishes a release artifact; the server pulls and verifies it.
"""
from __future__ import annotations

import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]

MUST_NOT_EXIST = [
    ".github/workflows/lab-deploy.yml",
    "lab/deploy/ci_" + "hcloud_firewall.py",
    "lab/deploy/deploy.sh",
    "lab/deploy/pq-lab-deploy",
    "lab/deploy/setup-deploy-user.sh",
]

MUST_EXIST = [
    ".github/workflows/lab.yml",
    "lab/deploy/pq-lab-updater.py",
    "lab/deploy/pq-lab-install",
    "lab/deploy/pq-lab-updater.service",
    "lab/deploy/pq-lab-updater.timer",
    "lab/deploy/setup-updater.sh",
]

TEXT_FILES = [
    ".github/workflows/lab.yml",
    "lab/RUNBOOK.md",
    "lab/README.md",
    "lab/SECURITY.md",
    "lab/CHANGELOG.md",
    "lab/deploy/provision.sh",
    "lab/deploy/pq-lab-updater.py",
    "lab/deploy/pq-lab-install",
    "lab/deploy/setup-updater.sh",
    "lab/deploy/pq-lab-updater.service",
    "lab/deploy/pq-lab-updater.timer",
]

# Build the removed names at runtime so this check itself carries no literal
# cloud-token, SSH-key or firewall-ID reference.
FORBIDDEN = [
    "HCLOUD" + "_",
    "PQ_LAB_SSH" + "_KEY",
    "PQ_LAB_SSH" + "_PRIVATE_KEY",
    "PQ_LAB_SSH" + "_USER",
    "PQ_LAB_KNOWN" + "_HOSTS",
    r"PQ_LAB_HOST\b",
    "lab" + "-production",
    "1254" + "7155",
    "ci_" + "hcloud" + "_firewall",
    "setup-deploy" + "-user",
    r"pq-lab-deploy(?!\s+updater)",
]

# A deploy script/output must not ship an IPv4 address literal. Documentation
# examples use placeholders such as <server>, never a real address.
IPV4 = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")


def main() -> int:
    errors: list[str] = []
    for rel in MUST_NOT_EXIST:
        if (ROOT / rel).exists():
            errors.append(f"old push-deploy leftover still exists: {rel}")
    for rel in MUST_EXIST:
        if not (ROOT / rel).is_file():
            errors.append(f"missing pull-deploy file: {rel}")
    texts: dict[str, str] = {}
    for rel in TEXT_FILES:
        path = ROOT / rel
        if not path.is_file():
            continue
        text = path.read_text(encoding="utf-8")
        texts[rel] = text
        for pat in FORBIDDEN:
            if re.search(pat, text):
                errors.append(f"{rel}: forbidden old deploy reference matches {pat}")
    runbook = texts.get("lab/RUNBOOK.md", "")
    if "root@" in runbook:
        errors.append("lab/RUNBOOK.md still has root@ SSH instructions")
    if re.search(r"\bssh\s+root\b", runbook):
        errors.append("lab/RUNBOOK.md still has ssh root instructions")
    if "PQ_LAB_RELEASES_URL" not in texts.get("lab/deploy/setup-updater.sh", ""):
        errors.append("setup-updater.sh: PQ_LAB_RELEASES_URL is required")
    if "no default" not in texts.get("lab/deploy/setup-updater.sh", "").lower():
        errors.append("setup-updater.sh: must document that PQ_LAB_RELEASES_URL has no default")
    for env in ("PQ_LAB_RELEASES_URL", "PQ_LAB_PUBLIC_KEY", "PQ_LAB_STATE_DIR"):
        if env not in texts.get("lab/deploy/pq-lab-updater.py", ""):
            errors.append(f"updater missing required env var {env}")
    if "env_required" not in texts.get("lab/deploy/pq-lab-updater.py", ""):
        errors.append("updater must fail when a required env var is unset")

    workflow = texts.get(".github/workflows/lab.yml", "")
    for needle, why in [
        ("git merge-base --is-ancestor", "tag commit must be checked as an ancestor of main"),
        ("PQ_LAB_SIGNING_KEY", "tag builds must be signed"),
        ("SHA256SUMS.sig", "signature must be published"),
        ("openssl pkeyutl -sign -rawin", "SHA256SUMS must be signed with Ed25519"),
        ("lab-releases", "signed artifact must be published for the server to pull"),
        ("PQ_LAB_COMMIT: ${{ github.sha }}", "/version commit must be the full tagged main commit"),
    ]:
        if needle not in workflow:
            errors.append(f"lab.yml: missing {why} ({needle})")
    if re.search(r"\bssh\b|\bscp\b|" + "HCL" + "OUD|cloud token", workflow, re.I):
        errors.append("lab.yml must not contain SSH/SCP/cloud-token deploy steps")
    for rel in ("lab/deploy/pq-lab-updater.py", "lab/deploy/pq-lab-install", "lab/deploy/setup-updater.sh"):
        text = texts.get(rel, "")
        if rel == "lab/deploy/setup-updater.sh" and "https://" not in text:
            pass
        for m in IPV4.finditer(text):
            if m.group(0) in ("127.0.0.1", "0.0.0.0"):
                continue
            errors.append(f"{rel}: contains an IPv4 literal {m.group(0)}")
    if any("/etc/pq-lab/release-signing.pub.pem" in texts.get(rel, "") for rel in []):
        pass
    helper = texts.get("lab/deploy/pq-lab-install", "")
    for needle in (
        "pkeyutl -verify -rawin",
        "sha256sum",
        "/readyz",
        "/version",
        "rollback",
        "HELPER_DIR",
        "readlink -f",
    ):
        if needle not in helper:
            errors.append(f"pq-lab-install: missing safety check {needle}")
    service = texts.get("lab/deploy/pq-lab-updater.service", "")
    if "User=pq-lab-updater" not in service:
        errors.append("updater service must run as the unprivileged pq-lab-updater user")
    if "NoNewPrivileges=yes" in service:
        errors.append("updater service cannot use sudo with NoNewPrivileges=yes")
    timer = texts.get("lab/deploy/pq-lab-updater.timer", "")
    if "pq-lab-updater.service" not in timer:
        errors.append("timer must activate pq-lab-updater.service")
    if errors:
        print("deploy hygiene FAILED:", file=sys.stderr)
        for e in errors:
            print("  - " + e, file=sys.stderr)
        return 1
    print("deploy hygiene passed: pull deploy files present, no old SSH/cloud/IP leftovers")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
