#!/usr/bin/env python3
"""Check the lab push-to-main deploy workflow and its safety properties.

Every push to main that touches lab/ runs the Lab workflow: tests, release
build, then deploy to the live host over SSH through the lab-production
environment. The deploy job temporarily opens the Hetzner SSH firewall for
the runner, reissues the public certificate on P-384 when needed, installs
the bundle with provision.sh, verifies /readyz and /version, and restores
the firewall even on failure. Rollback restores the previous binary,
hostnames and roots if provisioning or verification fails.
"""
from __future__ import annotations

import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]

MUST_NOT_EXIST = [
    ".github/workflows/lab-inspect.yml",
    "lab/deploy/deploy.sh",
    "lab/deploy/pq-lab-deploy",
    "lab/deploy/setup-deploy-user.sh",
]

MUST_EXIST = [
    ".github/workflows/lab.yml",
    ".github/PULL_REQUEST_TEMPLATE/lab.md",
    "lab/deploy/ci_hcloud_firewall.py",
    "lab/deploy/issue-public-cert.sh",
    "lab/deploy/provision.sh",
    "lab/deploy/pq-lab-updater.py",
    "lab/deploy/pq-lab-install",
    "lab/deploy/pq-lab-updater.service",
    "lab/deploy/pq-lab-updater.timer",
    "lab/deploy/setup-updater.sh",
    "lab/scripts/check_lab_pr_gate.py",
    "lab/scripts/test_check_lab_pr_gate.py",
    "lab/scripts/review_diff.sh",
    "lab/scripts/review_diff_table.py",
    "lab/scripts/deploy_bundle.sh",
    "lab/scripts/deploy_remote.sh",
]


def main() -> int:
    errors: list[str] = []
    for rel in MUST_NOT_EXIST:
        if (ROOT / rel).exists():
            errors.append(f"removed deploy leftover still exists: {rel}")
    for rel in MUST_EXIST:
        if not (ROOT / rel).is_file():
            errors.append(f"missing deploy file: {rel}")

    workflow = (ROOT / ".github/workflows/lab.yml").read_text(encoding="utf-8")
    deploy_bundle = (ROOT / "lab/scripts/deploy_bundle.sh").read_text(encoding="utf-8")
    deploy_remote = (ROOT / "lab/scripts/deploy_remote.sh").read_text(encoding="utf-8")
    deploy_text = workflow + "\n" + deploy_bundle + "\n" + deploy_remote
    for needle, why in [
        ("branches: [main]", "Lab workflow must run on pushes to main"),
        ("deploy:", "Lab workflow must have a deploy job"),
        ("needs: [release, pr-only-gate]", "deploy must wait for the release build and PR-only gate"),
        ("pr-only-gate:", "Lab workflow must have a PR-only gate on main"),
        ("check_lab_pr_gate.py", "main pushes touching lab/ must use the PR-only gate"),
        ("review_diff.sh", "pull requests must run the behaviour diff"),
        ("lab-review-diff", "behaviour diff table must be uploaded as a CI artifact"),
        ("Verify live hosts against reviewed behaviour diff", "deploy must verify live hosts against the reviewed diff"),
        ("review_diff.sh --live", "deploy must run the reviewed client set against live hosts"),
        ("check_no_leaks.py", "tests must run check_no_leaks.py"),
        ("check_tag_guards.py", "tests must run check_tag_guards.py"),
        ("nameconstraints_test.sh", "tests must run nameconstraints_test.sh"),
        ("contract_test.py", "tests must run contract_test.py"),
        ("hygiene_test.py", "tests must run hygiene_test.py"),
        ("check_generated.sh", "tests must run check_generated.sh"),
        ("github.event_name == 'push' && github.ref == 'refs/heads/main'", "deploy must run on main pushes only"),
        ("PQ_LAB_SSH_KEY", "deploy SSH key secret is required"),
        ("PQ_LAB_KNOWN_HOSTS", "deploy known-hosts secret is required"),
        ("HCLOUD_TOKEN", "firewall helper token secret is required"),
        ("ci_hcloud_firewall.py open", "deploy must open the runner SSH firewall"),
        ("ci_hcloud_firewall.py restore", "deploy must restore the firewall"),
        ("issue-public-cert.sh", "deploy must reissue the public certificate on P-384 when needed"),
        ("provision.sh", "deploy must install the staged bundle"),
        ("/readyz", "deploy must verify readiness"),
        ("/version", "deploy must verify the deployed commit"),
        ("rollback", "deploy must roll back on failure"),
        ("actions/download-artifact@", "deploy must use the release artifact"),
        ("test_check_lab_pr_gate.py", "tests must run the PR-only gate unit tests"),
        ("persist-credentials: false", "checkouts must not persist credentials"),
        ("lookup-only: true", "rust-cache must not restore caches in the release workflow"),
        ("safe.directory", "cargo jobs must trust the workspace for gitoxide"),
        ("deploy-backup exists: a previous deploy was never verified", "deploy must stop on a leftover backup"),
        ("pq-doctor must not be in the deploy bundle", "deploy must keep pq-doctor out of the server bundle"),
        ("pq-doctor-linux-x86_64", "deploy verification must use the release pq-doctor binary"),
    ]:
        if needle not in deploy_text:
            errors.append(f"lab deploy files: missing {why} ({needle})")
    if "if: always()" not in workflow:
        errors.append("lab.yml: firewall restore must run even on failure")
    if "chmod +x dist/pq-doctor-linux-x86_64 dist/pq-lab-linux-x86_64" not in workflow:
        errors.append("lab.yml: deploy job must restore executable bits on downloaded release artifacts")
    if 'awk \'$2=="pq-lab-linux-x86_64"{print $1}\'' not in deploy_bundle:
        errors.append("deploy_bundle.sh must select only the pq-lab-linux-x86_64 hash")
    if "expected exactly one 64-character" not in deploy_bundle:
        errors.append("deploy_bundle.sh must fail when the selected hash is not exactly one 64-character hash")
    if deploy_remote.index("deploy_bundle.sh") > deploy_remote.index("mkdir -p \"$BACKUP\""):
        errors.append("deploy_remote.sh must verify the bundle before creating the backup folder")
    if "DEPLOY_SCRIPT_DIR must match /tmp/pq-lab-deploy.*" not in deploy_remote:
        errors.append("deploy_remote.sh must refuse DEPLOY_SCRIPT_DIR outside /tmp/pq-lab-deploy.*")
    runbook = (ROOT / "lab/RUNBOOK.md").read_text(encoding="utf-8")
    for needle, why in [
        ("lab/<topic>", "document the lab/<topic> branch pattern"),
        ("previous deploy was never verified", "document manual recovery from a leftover deploy backup"),
        ("required reviewer", "recommend a required reviewer on the lab-production environment"),
        ("does not restore", "state exactly what rollback does not restore"),
        ("Empty backup folder after a failed bundle verification", "document recovery from an empty backup folder after failed verification"),
    ]:
        if needle not in runbook:
            errors.append(f"lab/RUNBOOK.md must {why} ({needle})")
    if "disallow direct pushes" in runbook.lower() or "do not allow direct pushes" in runbook.lower():
        errors.append("lab/RUNBOOK.md must not suggest disallowing direct pushes to main (measurement runs push data)")

    provision = (ROOT / "lab/deploy/provision.sh").read_text(encoding="utf-8")
    if "pq-doctor" in provision:
        errors.append("provision.sh must not install pq-doctor on the server")

    gate_script = (ROOT / "lab/scripts/check_lab_pr_gate.py").read_text(encoding="utf-8")
    if "Merge pull request" in gate_script:
        errors.append("check_lab_pr_gate.py must not trust the merge commit subject")

    cert = (ROOT / "lab/deploy/issue-public-cert.sh").read_text(encoding="utf-8")
    if "--key-type ecdsa" not in cert or "--elliptic-curve secp384r1" not in cert:
        errors.append("issue-public-cert.sh must request ECDSA secp384r1 (P-384)")
    firewall = (ROOT / "lab/deploy/ci_hcloud_firewall.py").read_text(encoding="utf-8")
    for needle in ("def cmd_open", "def cmd_restore", "assert_production_invariants"):
        if needle not in firewall:
            errors.append(f"ci_hcloud_firewall.py missing {needle}")

    # Keep the pull-deploy updater safe if it is still present.
    helper = (ROOT / "lab/deploy/pq-lab-install").read_text(encoding="utf-8")
    for needle in ("pkeyutl -verify -rawin", "sha256sum", "/readyz", "/version", "rollback"):
        if needle not in helper:
            errors.append(f"pq-lab-install: missing safety check {needle}")
    service = (ROOT / "lab/deploy/pq-lab-updater.service").read_text(encoding="utf-8")
    if "User=pq-lab-updater" not in service:
        errors.append("updater service must run as the unprivileged pq-lab-updater user")
    if "NoNewPrivileges=yes" in service:
        errors.append("updater service cannot use sudo with NoNewPrivileges=yes")

    # No private key material in deploy files.
    for path in list((ROOT / "lab/deploy").glob("*")) + [ROOT / ".github/workflows/lab.yml"]:
        if not path.is_file():
            continue
        text = path.read_text(encoding="utf-8", errors="ignore")
        if "BEGIN PRIVATE KEY" in text or "BEGIN OPENSSH PRIVATE KEY" in text:
            errors.append(f"{path.relative_to(ROOT)}: contains private key material")

    if errors:
        print("deploy hygiene FAILED:", file=sys.stderr)
        for e in errors:
            print("  - " + e, file=sys.stderr)
        return 1
    print("deploy hygiene passed: push-to-main deploy workflow, firewall restore, P-384 reissue and rollback present")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
