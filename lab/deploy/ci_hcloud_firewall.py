#!/usr/bin/env python3
"""Temporarily allow one GitHub Actions runner IPv4 on the pq-lab SSH firewall.

The production Hetzner firewall keeps 22/tcp limited to a small owner
allowlist. This helper snapshots the current rules, adds the runner as an
extra /32 on the existing SSH rule, and later restores the snapshot. It
never replaces the allowlist with GitHub's published ranges.
"""

from __future__ import annotations

import argparse
import ipaddress
import json
import os
import sys
import time
import urllib.error
import urllib.request
from pathlib import Path
from typing import Any

API = "https://api.hetzner.cloud/v1"
OWNER_SSH_CIDRS = [f"69.195.178.{i}/32" for i in range(190, 204)]
RULE_FIELDS = (
    "description",
    "direction",
    "protocol",
    "port",
    "source_ips",
    "destination_ips",
)


class FirewallError(RuntimeError):
    pass


def env(name: str) -> str:
    value = os.environ.get(name, "").strip()
    if not value:
        raise FirewallError(f"missing environment variable {name}")
    return value


def api_request(
    method: str, path: str, body: dict[str, Any] | None = None
) -> dict[str, Any]:
    token = env("HCLOUD_TOKEN")
    data = None if body is None else json.dumps(body).encode("utf-8")
    req = urllib.request.Request(
        f"{API}{path}",
        data=data,
        method=method,
        headers={
            "Authorization": f"Bearer {token}",
            "Content-Type": "application/json",
        },
    )
    last_error: Exception | None = None
    for attempt in range(6):
        try:
            with urllib.request.urlopen(req, timeout=30) as resp:
                raw = resp.read().decode("utf-8")
                return json.loads(raw) if raw else {}
        except urllib.error.HTTPError as exc:
            detail = exc.read().decode("utf-8", errors="replace")
            if exc.code in {429, 500, 502, 503, 504} and attempt < 5:
                time.sleep(2**attempt)
                last_error = FirewallError(
                    f"Hetzner API {method} {path} HTTP {exc.code}"
                )
                continue
            raise FirewallError(
                f"Hetzner API {method} {path} failed: HTTP {exc.code}: {detail}"
            ) from exc
        except urllib.error.URLError as exc:
            if attempt < 5:
                time.sleep(2**attempt)
                last_error = exc
                continue
            raise FirewallError(f"Hetzner API {method} {path} failed: {exc}") from exc
    raise FirewallError(f"Hetzner API {method} {path} failed: {last_error}")


def wait_for_actions(actions: list[dict[str, Any]]) -> None:
    if not actions:
        raise FirewallError("set_rules returned no actions")
    pending = {int(action["id"]) for action in actions}
    deadline = time.time() + 120
    while pending and time.time() < deadline:
        done: set[int] = set()
        for action_id in pending:
            payload = api_request("GET", f"/actions/{action_id}")
            action = payload.get("action") or {}
            status = action.get("status")
            if status == "success":
                done.add(action_id)
            elif status == "error":
                error = action.get("error") or {}
                raise FirewallError(
                    f"firewall action {action_id} failed: {error.get('code')} {error.get('message')}"
                )
            elif status != "running":
                raise FirewallError(
                    f"firewall action {action_id} unexpected status {status!r}"
                )
        pending -= done
        if pending:
            time.sleep(2)
    if pending:
        raise FirewallError(
            f"timed out waiting for firewall actions: {sorted(pending)}"
        )


def normalize_rules(rules: list[dict[str, Any]]) -> list[dict[str, Any]]:
    normalized = []
    for rule in rules:
        item = {field: rule.get(field) for field in RULE_FIELDS}
        if item["source_ips"] is None:
            item["source_ips"] = []
        if item["destination_ips"] is None:
            item["destination_ips"] = []
        normalized.append(item)
    return normalized


def find_rule(rules: list[dict[str, Any]], port: str) -> dict[str, Any]:
    matches = [
        rule
        for rule in rules
        if rule.get("direction") == "in"
        and rule.get("protocol") == "tcp"
        and str(rule.get("port")) == port
    ]
    if len(matches) != 1:
        raise FirewallError(
            f"expected exactly one inbound tcp/{port} rule, found {len(matches)}"
        )
    return matches[0]


def assert_production_invariants(rules: list[dict[str, Any]]) -> None:
    ssh = find_rule(rules, "22")
    https = find_rule(rules, "443")
    ssh_sources = set(ssh.get("source_ips") or [])
    missing = [cidr for cidr in OWNER_SSH_CIDRS if cidr not in ssh_sources]
    if missing:
        raise FirewallError(
            "SSH allowlist is missing required owner CIDRs: " + ", ".join(missing)
        )
    https_sources = set(https.get("source_ips") or [])
    if "0.0.0.0/0" not in https_sources:
        raise FirewallError("HTTPS rule is missing 0.0.0.0/0")


def add_runner_ip(
    rules: list[dict[str, Any]], runner_ipv4: str
) -> list[dict[str, Any]]:
    addr = ipaddress.IPv4Address(runner_ipv4)
    cidr = f"{addr}/32"
    updated = normalize_rules(rules)
    ssh = find_rule(updated, "22")
    sources = list(ssh.get("source_ips") or [])
    if cidr not in sources:
        if len(sources) >= 100:
            raise FirewallError(
                "SSH rule already has 100 source CIDRs; cannot add runner IP"
            )
        sources.append(cidr)
        ssh["source_ips"] = sources
    assert_production_invariants(updated)
    if cidr not in (find_rule(updated, "22").get("source_ips") or []):
        raise FirewallError("failed to add runner IPv4 to the SSH rule")
    return updated


def public_ipv4() -> str:
    endpoints = (
        "https://api.ipify.org",
        "https://ipv4.icanhazip.com",
        "https://ifconfig.me/ip",
    )
    errors = []
    for url in endpoints:
        try:
            req = urllib.request.Request(url, headers={"User-Agent": "pq-lab-deploy"})
            with urllib.request.urlopen(req, timeout=15) as resp:
                value = resp.read().decode("utf-8").strip()
            return str(ipaddress.IPv4Address(value))
        except Exception as exc:  # noqa: BLE001 - try the next public IP service
            errors.append(f"{url}: {exc}")
    raise FirewallError("could not determine runner public IPv4: " + "; ".join(errors))


def get_firewall(firewall_id: str) -> dict[str, Any]:
    payload = api_request("GET", f"/firewalls/{firewall_id}")
    firewall = payload.get("firewall")
    if not isinstance(firewall, dict):
        raise FirewallError("Hetzner API returned no firewall object")
    return firewall


def set_rules(firewall_id: str, rules: list[dict[str, Any]]) -> None:
    payload = api_request(
        "POST",
        f"/firewalls/{firewall_id}/actions/set_rules",
        {"rules": normalize_rules(rules)},
    )
    wait_for_actions(payload.get("actions") or [])


def cmd_open(state_file: Path) -> None:
    firewall_id = env("HCLOUD_FIREWALL_ID")
    runner_ip = os.environ.get("RUNNER_IPV4", "").strip() or public_ipv4()
    runner_ip = str(ipaddress.IPv4Address(runner_ip))
    firewall = get_firewall(firewall_id)
    original = normalize_rules(firewall.get("rules") or [])
    assert_production_invariants(original)
    state_file.write_text(
        json.dumps(
            {
                "firewall_id": firewall_id,
                "runner_ipv4": runner_ip,
                "rules": original,
            },
            indent=2,
        )
        + "\n",
        encoding="utf-8",
    )
    updated = add_runner_ip(original, runner_ip)
    print(f"allowing SSH from runner {runner_ip}/32 on firewall {firewall_id}")
    set_rules(firewall_id, updated)
    current = normalize_rules(get_firewall(firewall_id).get("rules") or [])
    assert_production_invariants(current)
    ssh_sources = set(find_rule(current, "22").get("source_ips") or [])
    if f"{runner_ip}/32" not in ssh_sources:
        raise FirewallError(
            "runner IPv4 is not present on the SSH rule after set_rules"
        )
    print("firewall update applied")


def cmd_restore(state_file: Path) -> None:
    if not state_file.is_file():
        print(f"no firewall snapshot at {state_file}; nothing to restore")
        return
    state = json.loads(state_file.read_text(encoding="utf-8"))
    firewall_id = str(state["firewall_id"])
    original = normalize_rules(state["rules"])
    assert_production_invariants(original)
    print(f"restoring original rules on firewall {firewall_id}")
    set_rules(firewall_id, original)
    current = normalize_rules(get_firewall(firewall_id).get("rules") or [])
    assert_production_invariants(current)
    runner_ip = state.get("runner_ipv4")
    if runner_ip:
        cidr = f"{runner_ip}/32"
        original_ssh = set(find_rule(original, "22").get("source_ips") or [])
        current_ssh = set(find_rule(current, "22").get("source_ips") or [])
        if cidr not in original_ssh and cidr in current_ssh:
            raise FirewallError(f"runner CIDR {cidr} is still present after restore")
    print("firewall restored")


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("command", choices=("open", "restore", "public-ip"))
    parser.add_argument(
        "--state-file",
        default=os.environ.get(
            "HCLOUD_FIREWALL_STATE", "/tmp/pq-lab-firewall-original.json"
        ),
    )
    args = parser.parse_args()
    try:
        if args.command == "public-ip":
            print(public_ipv4())
        elif args.command == "open":
            cmd_open(Path(args.state_file))
        else:
            cmd_restore(Path(args.state_file))
    except (FirewallError, ValueError, KeyError, json.JSONDecodeError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
