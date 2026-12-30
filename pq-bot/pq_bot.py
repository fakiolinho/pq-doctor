#!/usr/bin/env python3
"""pq-doctor bot: comment on PRs and propose measured PQ upgrades.

Comment mode reads changed Dockerfiles, Compose files, manifests and lockfiles,
matches them against the public Post-Quantum Index, and posts one sticky PR
comment with verdicts and evidence. Upgrade mode proposes Dockerfile/Compose
tag bumps only when the current line is measured Not PQ ready and a newer line
is measured PQ ready by default.

Standard library only. The caller supplies a GitHub token through the
environment; dry-run mode makes no GitHub writes and needs no token.
"""

from __future__ import annotations

import argparse
import base64
import dataclasses
import datetime
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path
from typing import Any, Iterable, Optional

DEFAULT_INDEX_URL = "https://postquantumindex.org/data/v1/index.json"
COMMENT_MARKER = "<!-- pq-doctor-bot -->"
API_ROOT = "https://api.github.com"

STATE_LABELS = {
    "ready": "PQ ready by default",
    "after_config": "PQ ready after configuration",
    "not_ready": "Not PQ ready",
    "unknown": "Untested / unknown",
    "missing": "Not in index",
}
STATE_RANK = {"ready": 0, "after_config": 1, "not_ready": 2, "unknown": 3, "missing": 4}
DATABASE_OR_BROKER_IDS = {
    "mysql", "mariadb", "postgresql", "mongodb", "redis", "valkey",
    "cassandra", "clickhouse", "kafka", "rabbitmq", "etcd", "consul", "vault",
    "elasticsearch", "sqlserver",
}
VARIANT_ALIASES = {"slim": "debian-slim", "jdk": "temurin-jdk", "cli": "debian-cli", "cli-alpine": "alpine"}

IMAGE_ALIASES = {
    "nginx": "nginx",
    "httpd": "apache-httpd",
    "apache": "apache-httpd",
    "python": "python",
    "python3": "python",
    "node": "node",
    "nodejs": "node",
    "php": "php",
    "ruby": "ruby",
    "golang": "go",
    "go": "go",
    "openjdk": "java",
    "eclipse-temurin": "java",
    "temurin": "java",
    "rust": "rust",
    "rustls": "rust",
    "erlang": "erlang",
    "elixir": "elixir",
    "dart": "dart",
    "deno": "deno",
    "bun": "bun",
    "perl": "perl",
    "curl": "curl",
    "postgres": "postgresql",
    "postgresql": "postgresql",
    "mysql": "mysql",
    "mariadb": "mariadb",
    "mongo": "mongodb",
    "mongodb": "mongodb",
    "redis": "redis",
    "valkey": "valkey",
    "nats": "nats",
    "kafka": "kafka",
    "rabbitmq": "rabbitmq",
    "caddy": "caddy",
    "haproxy": "haproxy",
    "traefik": "traefik",
    "envoy": "envoy",
    "openssl": "openssl",
    "alpine": "alpine",
    "ubuntu": "ubuntu",
    "debian": "debian",
    "fedora": "fedora",
    "rockylinux": "rocky-linux",
    "rocky-linux": "rocky-linux",
    "rocky": "rocky-linux",
    "centos": "centos-stream",
    "centos-stream": "centos-stream",
    "amazonlinux": "amazon-linux",
    "amazon-linux": "amazon-linux",
    "opensuse/leap": "opensuse-leap",
    "leap": "opensuse-leap",
    "opensuse": "opensuse-leap",
    "archlinux": "arch-linux",
    "arch-linux": "arch-linux",
    "wolfi-base": "wolfi",
    "chainguard/wolfi-base": "wolfi",
    "wolfi": "wolfi",
    "dotnet": "dotnet",
    "sdk": "dotnet",
    "gnutls": "gnutls",
    "openssh": "openssh",
    "cassandra": "cassandra",
    "clickhouse-server": "clickhouse",
    "consul": "consul",
    "vault": "vault",
    "etcd": "etcd",
}

EXACT_REPOS = {
    "hashicorp/consul": "consul",
    "hashicorp/vault": "vault",
    "apache/kafka": "kafka",
    "clickhouse/clickhouse-server": "clickhouse",
    "envoyproxy/envoy": "envoy",
    "curlimages/curl": "curl",
    "denoland/deno": "deno",
    "valkey/valkey": "valkey",
    "rockylinux/rockylinux": "rocky-linux",
    "opensuse/leap": "opensuse-leap",
    "gcr.io/etcd-development/etcd": "etcd",
    "registry.k8s.io/etcd": "etcd",
    "quay.io/coreos/etcd": "etcd",
    "mcr.microsoft.com/dotnet/aspnet": "dotnet",
    "mcr.microsoft.com/dotnet/runtime": "dotnet",
    "mcr.microsoft.com/dotnet/sdk": "dotnet",
}


@dataclasses.dataclass
class IndexVersion:
    version: str
    state: str
    headline: str
    key_exchange: str
    url: str
    variants: list[dict[str, Any]]
    lts: bool = False


@dataclasses.dataclass
class IndexProduct:
    id: str
    name: str
    category: str
    deciding_component: str
    versions: list[IndexVersion]
    cases: list[dict[str, Any]]
    line_depth: int = 1

    def version(self, line: str) -> Optional[IndexVersion]:
        return next((v for v in self.versions if v.version == line), None)


@dataclasses.dataclass
class Index:
    generated_at: str
    products: dict[str, IndexProduct]
    aliases: dict[str, str]

    def product_for_image(self, repo: str) -> Optional[str]:
        lowered = repo.strip().lower()
        lowered = lowered.removeprefix("docker.io/").removeprefix("index.docker.io/")
        lowered = lowered.removeprefix("mirror.gcr.io/")
        if lowered in EXACT_REPOS:
            return EXACT_REPOS[lowered]
        lowered = lowered.removeprefix("library/")
        if "/" in lowered:
            return None
        if lowered in IMAGE_ALIASES:
            return IMAGE_ALIASES[lowered]
        return self.products[lowered].id if lowered in self.products else None

    def product_for_name(self, name: str) -> Optional[str]:
        lowered = name.strip().lower()
        if lowered in self.aliases:
            return self.aliases[lowered]
        if lowered in self.products:
            return lowered
        return None


@dataclasses.dataclass
class Artifact:
    file: str
    line_no: int
    line: str
    kind: str
    ref: str
    repo: str
    tag: str
    product_id: Optional[str]
    version: Optional[str]
    match: Optional[IndexVersion]
    product: Optional[IndexProduct]
    ref_start: int = -1
    ref_end: int = -1
    digest: bool = False
    note: str = ""

    @property
    def state(self) -> str:
        return self.match.state if self.match else "missing"

    @property
    def key(self) -> tuple[str, int, str]:
        return (self.file, self.line_no, self.ref)


@dataclasses.dataclass
class UpgradeProposal:
    product_id: str
    product_name: str
    old_version: str
    new_version: str
    old_tag: str
    new_tag: str
    match: IndexVersion
    target: IndexVersion
    files: list[Artifact]
    deciding_component: str = ""
    line_depth: int = 1


@dataclasses.dataclass
class UpgradeIssue:
    product_id: str
    product_name: str
    current_version: str
    major: int
    target_version: str
    match: IndexVersion
    target: IndexVersion
    files: list[Artifact]
    deciding_component: str = ""
    line: str = ""
    line_depth: int = 1


@dataclasses.dataclass
class UpgradePlan:
    proposals: list[UpgradeProposal]
    issues: list[UpgradeIssue]


def parse_simple_yaml(text: str) -> Any:
    """Parse the small YAML subset used by .github/pq.yml (stdlib only)."""
    raw_lines = text.splitlines()
    tokens: list[tuple[int, str]] = []
    for raw in raw_lines:
        if not raw.strip() or raw.lstrip().startswith("#"):
            continue
        line = raw
        in_quote: Optional[str] = None
        cleaned = []
        for i, ch in enumerate(line):
            if in_quote:
                cleaned.append(ch)
                if ch == in_quote:
                    in_quote = None
            elif ch in ("'", '"'):
                in_quote = ch
                cleaned.append(ch)
            elif ch == "#":
                break
            else:
                cleaned.append(ch)
        content = "".join(cleaned).rstrip()
        if not content.strip():
            continue
        indent = len(content) - len(content.lstrip(" "))
        tokens.append((indent, content.strip()))

    def scalar(value: str) -> Any:
        value = value.strip()
        if value.startswith("[") and value.endswith("]"):
            inner = value[1:-1].strip()
            if not inner:
                return []
            return [scalar(part) for part in inner.split(",")]
        if (value.startswith('"') and value.endswith('"')) or (
            value.startswith("'") and value.endswith("'")
        ):
            return value[1:-1]
        low = value.lower()
        if low == "true":
            return True
        if low == "false":
            return False
        if low in ("null", "~", ""):
            return None
        if re.fullmatch(r"-?\d+", value):
            return int(value)
        return value

    def parse_block(idx: int, indent: int) -> tuple[Any, int]:
        if idx >= len(tokens):
            return None, idx
        is_list = tokens[idx][0] == indent and tokens[idx][1].startswith("- ")
        result: Any = [] if is_list else {}
        while idx < len(tokens):
            cur_indent, content = tokens[idx]
            if cur_indent < indent:
                break
            if cur_indent > indent:
                raise ValueError(f"invalid YAML indentation near: {content}")
            if is_list:
                if not content.startswith("- "):
                    break
                item = content[2:].strip()
                idx += 1
                if item:
                    result.append(scalar(item))
                elif idx < len(tokens) and tokens[idx][0] > indent:
                    child, idx = parse_block(idx, tokens[idx][0])
                    result.append(child)
                else:
                    result.append(None)
            else:
                if content.startswith("- "):
                    break
                if ":" not in content:
                    raise ValueError(f"invalid YAML line: {content}")
                key, rest = content.split(":", 1)
                key = key.strip()
                rest = rest.strip()
                idx += 1
                if rest:
                    result[key] = scalar(rest)
                elif idx < len(tokens) and tokens[idx][0] > indent:
                    child, idx = parse_block(idx, tokens[idx][0])
                    result[key] = child
                else:
                    result[key] = None
        return result, idx

    if not tokens:
        return {}
    value, _ = parse_block(0, tokens[0][0])
    return value


def load_config(path: Path) -> dict[str, Any]:
    defaults: dict[str, Any] = {
        "version": 1,
        "comment": {
            "enabled": True,
            "fail-on": "never",
            "update-sticky": True,
        },
        "upgrade": {
            "enabled": False,
            "labels": ["pq-upgrade"],
            "one-pr-per": "product",
            "ignore": [],
            "paths": [],
            "max-prs": 3,
        },
    }
    if not path.exists():
        return defaults
    text = path.read_text(encoding="utf-8")
    if text.lstrip().startswith("{"):
        loaded = json.loads(text)
    else:
        loaded = parse_simple_yaml(text)
    if not isinstance(loaded, dict):
        raise ValueError(f"{path}: config must be a mapping")
    for section in ("comment", "upgrade"):
        if isinstance(loaded.get(section), dict):
            merged = dict(defaults[section])
            merged.update(loaded[section])
            defaults[section] = merged
    for key in ("version",):
        if key in loaded:
            defaults[key] = loaded[key]
    return defaults


def fetch_text(source: str) -> str:
    if source.startswith(("http://", "https://")):
        request = urllib.request.Request(
            source,
            headers={
                "User-Agent": "pq-doctor-bot/1.0",
                "Accept": "application/json",
                "Cache-Control": "no-cache",
            },
        )
        with urllib.request.urlopen(request, timeout=30) as response:
            return response.read().decode("utf-8")
    return Path(source).read_text(encoding="utf-8")


def load_index(source: str) -> Index:
    data = json.loads(fetch_text(source))
    products: dict[str, IndexProduct] = {}
    aliases: dict[str, str] = dict(IMAGE_ALIASES)
    for raw in data.get("products") or []:
        if not isinstance(raw, dict) or not raw.get("id"):
            continue
        versions = []
        for item in raw.get("versions") or []:
            if not isinstance(item, dict) or not item.get("version"):
                continue
            versions.append(
                IndexVersion(
                    version=str(item["version"]),
                    state=str(item.get("state") or "unknown"),
                    headline=str(item.get("headline") or STATE_LABELS.get(str(item.get("state")), "Unknown")),
                    key_exchange=str(item.get("key_exchange") or ""),
                    url=str(item.get("url") or ""),
                    variants=[v for v in (item.get("variants") or []) if isinstance(v, dict)],
                    lts=bool(item.get("lts")),
                )
            )
        try:
            line_depth = int(raw.get("line_depth") or 1)
        except (TypeError, ValueError):
            line_depth = 1
        if line_depth not in (1, 2):
            line_depth = 1
        product = IndexProduct(
            id=str(raw["id"]),
            name=str(raw.get("name") or raw["id"]),
            category=str(raw.get("category") or ""),
            deciding_component=str(raw.get("deciding_component") or ""),
            versions=versions,
            cases=[c for c in (raw.get("cases") or []) if isinstance(c, dict)],
            line_depth=line_depth,
        )
        products[product.id] = product
        aliases[product.id] = product.id
        aliases[product.name.lower()] = product.id
        base_name = product.name.split(" (")[0].strip().lower()
        if base_name:
            aliases[base_name] = product.id
    return Index(
        generated_at=str(data.get("generated_at") or ""),
        products=products,
        aliases=aliases,
    )


def load_eol(source: str) -> dict[str, Any]:
    if not source:
        return {"products": {}}
    try:
        data = json.loads(fetch_text(source))
    except Exception as exc:
        raise RuntimeError(f"could not load EOL data from {source}: {exc}") from exc
    return data if isinstance(data, dict) else {"products": {}}


def is_eol(eol_data: dict[str, Any], product_id: str, version: str) -> bool:
    cycles = (
        ((eol_data.get("products") or {}).get(product_id) or {}).get("cycles") or {}
    )
    cycle = cycles.get(version)
    if not isinstance(cycle, dict):
        return False
    eol = cycle.get("eol")
    if eol is True:
        return True
    if isinstance(eol, str) and eol:
        return eol <= datetime.date.today().isoformat()
    return False


def default_eol_source(index_source: str) -> str:
    if index_source == DEFAULT_INDEX_URL:
        return "https://postquantumindex.org/data/eol.json"
    path = Path(index_source)
    candidate = path.with_name("eol.json")
    return str(candidate) if candidate.exists() else ""


def verify_default_index(index_source: str) -> None:
    if index_source != DEFAULT_INDEX_URL:
        return
    script = Path(__file__).resolve().parent.parent / "scripts" / "verify_index_snapshot.py"
    if not script.is_file():
        raise RuntimeError("signed-snapshot verifier script is missing")
    openssl = os.environ.get("PQ_BOT_OPENSSL") or shutil.which("openssl")
    if not openssl:
        raise RuntimeError("openssl is required to verify the signed index snapshot")
    proc = subprocess.run(
        [
            sys.executable,
            str(script),
            "--url",
            "https://postquantumindex.org/data/",
            "--openssl",
            openssl,
        ],
        capture_output=True,
        text=True,
        check=False,
    )
    if proc.returncode != 0:
        detail = (proc.stderr or proc.stdout).strip()
        raise RuntimeError(f"signed index snapshot verification failed: {detail}")


def version_key(value: str) -> tuple[int, ...]:
    parts = []
    for part in re.findall(r"\d+", value):
        parts.append(int(part))
    return tuple(parts) if parts else (0,)


def version_matches_tag(tag: str, version: str) -> bool:
    tag = tag.lower().lstrip("v")
    version = version.lower().lstrip("v")
    if tag == version:
        return True
    if tag.startswith(version) and len(tag) > len(version) and tag[len(version)] in ".-_":
        return True
    return False


def find_version(product: IndexProduct, tag: str) -> Optional[IndexVersion]:
    candidates = [v for v in product.versions if version_matches_tag(tag, v.version)]
    if not candidates:
        return None
    return max(candidates, key=lambda v: len(v.version))


def split_ref(ref: str) -> tuple[str, str, bool]:
    digest = "@" in ref
    no_digest = ref.split("@", 1)[0]
    last_colon = no_digest.rfind(":")
    if last_colon > no_digest.rfind("/"):
        return no_digest[:last_colon].lower(), no_digest[last_colon + 1 :], digest
    return no_digest.lower(), "latest", digest


def artifact_for_ref(
    index: Index,
    file: str,
    line_no: int,
    line: str,
    kind: str,
    ref: str,
    ref_start: int = -1,
    ref_end: int = -1,
) -> Optional[Artifact]:
    repo, tag, digest = split_ref(ref)
    product_id = index.product_for_image(repo)
    product = index.products.get(product_id or "")
    match = find_version(product, tag) if product else None
    if product is None:
        return None
    return Artifact(
        file=file,
        line_no=line_no,
        line=line,
        kind=kind,
        ref=ref,
        repo=repo,
        tag=tag,
        product_id=product.id,
        version=match.version if match else None,
        match=match,
        product=product,
        ref_start=ref_start,
        ref_end=ref_end,
        digest=digest,
    )


def first_version_token(value: str) -> Optional[str]:
    match = re.search(r"v?(\d+(?:\.\d+){0,4})", str(value))
    return match.group(1) if match else None


def artifact_for_manifest(
    index: Index,
    file: str,
    line_no: int,
    line: str,
    kind: str,
    product_id: str,
    version: Optional[str],
    ref: str,
) -> Optional[Artifact]:
    product = index.products.get(product_id)
    if not product or not version:
        return None
    match = find_version(product, version)
    return Artifact(
        file=file,
        line_no=line_no,
        line=line,
        kind=kind,
        ref=ref,
        repo=product_id,
        tag=version,
        product_id=product_id,
        version=match.version if match else None,
        match=match,
        product=product,
    )


def parse_dockerfile(index: Index, file: str, text: str) -> list[Artifact]:
    out = []
    for number, line in enumerate(text.splitlines(), 1):
        match = re.match(
            r"^\s*FROM\s+(?:--platform=\S+\s+)?([^\s#]+)(?:\s+AS\s+\S+)?",
            line,
            re.IGNORECASE,
        )
        if not match:
            continue
        ref = match.group(1)
        if ref.lower() == "scratch" or "$" in ref:
            continue
        artifact = artifact_for_ref(
            index, file, number, line, "dockerfile", ref, match.start(1), match.end(1)
        )
        if artifact:
            out.append(artifact)
    return out


def parse_compose(index: Index, file: str, text: str) -> list[Artifact]:
    out = []
    for number, line in enumerate(text.splitlines(), 1):
        match = re.match(
            r"^\s*(?:-\s*)?image\s*:\s*[\"']?([^\s\"'#]+)[\"']?",
            line,
        )
        if not match:
            continue
        ref = match.group(1)
        if "$" in ref:
            continue
        artifact = artifact_for_ref(
            index, file, number, line, "compose", ref, match.start(1), match.end(1)
        )
        if artifact:
            out.append(artifact)
    return out


def parse_image_list(index: Index, file: str, text: str) -> list[Artifact]:
    out = []
    for number, line in enumerate(text.splitlines(), 1):
        stripped = line.strip()
        if not stripped or stripped.startswith("#") or "$" in stripped:
            continue
        if not re.fullmatch(r"[a-z0-9][a-z0-9._/-]*(?::[A-Za-z0-9][A-Za-z0-9._-]*)?(?:@sha256:[0-9a-f]+)?", stripped, re.I):
            continue
        artifact = artifact_for_ref(index, file, number, line, "image-list", stripped, 0, len(line))
        if artifact:
            out.append(artifact)
    return out


def line_of(text: str, needle: str) -> int:
    for number, line in enumerate(text.splitlines(), 1):
        if needle in line:
            return number
    return 1


def line_at(text: str, number: int) -> str:
    lines = text.splitlines()
    if 1 <= number <= len(lines):
        return lines[number - 1]
    return ""


def parse_package_json(index: Index, file: str, text: str) -> list[Artifact]:
    out = []
    try:
        data = json.loads(text)
    except json.JSONDecodeError:
        return out
    if not isinstance(data, dict):
        return out
    engines = data.get("engines")
    if isinstance(engines, dict) and engines.get("node"):
        version = first_version_token(str(engines["node"]))
        number = line_of(text, '"node"')
        artifact = artifact_for_manifest(
            index,
            file,
            number,
            line_at(text, number),
            "package.json",
            "node",
            version,
            f"node {version}",
        )
        if artifact:
            out.append(artifact)
    return out


def parse_package_lock(index: Index, file: str, text: str) -> list[Artifact]:
    out = []
    try:
        data = json.loads(text)
    except json.JSONDecodeError:
        return out
    if not isinstance(data, dict):
        return out
    packages = data.get("packages")
    root = packages.get("") if isinstance(packages, dict) else None
    engines = root.get("engines") if isinstance(root, dict) else None
    if isinstance(engines, dict) and engines.get("node"):
        version = first_version_token(str(engines["node"]))
        number = line_of(text, '"node"')
        artifact = artifact_for_manifest(
            index,
            file,
            number,
            line_at(text, number),
            "package-lock.json",
            "node",
            version,
            f"node {version}",
        )
        if artifact:
            out.append(artifact)
    return out


def parse_requirements(index: Index, file: str, text: str) -> list[Artifact]:
    out = []
    for number, line in enumerate(text.splitlines(), 1):
        stripped = line.strip()
        if not stripped or stripped.startswith("#"):
            continue
        match = re.match(
            r"^([A-Za-z0-9_.-]+)(?:\[[^\]]+\])?\s*(?:===|==|~=|>=)\s*([^\s;#]+)",
            stripped,
        )
        if not match:
            continue
        product_id = index.product_for_name(match.group(1))
        if not product_id:
            continue
        version = first_version_token(match.group(2))
        artifact = artifact_for_manifest(
            index,
            file,
            number,
            line,
            "requirements.txt",
            product_id,
            version,
            stripped,
        )
        if artifact:
            out.append(artifact)
    return out


def parse_pyproject(index: Index, file: str, text: str) -> list[Artifact]:
    match = re.search(r"requires-python\s*=\s*[\"']([^\"']+)[\"']", text)
    if not match:
        return []
    version = first_version_token(match.group(1))
    number = line_of(text, "requires-python")
    artifact = artifact_for_manifest(
        index,
        file,
        number,
        line_at(text, number),
        "pyproject.toml",
        "python",
        version,
        f"python {version}",
    )
    return [artifact] if artifact else []


def parse_go_mod(index: Index, file: str, text: str) -> list[Artifact]:
    out = []
    for number, line in enumerate(text.splitlines(), 1):
        match = re.match(r"^\s*(?:go|toolchain\s+go)\s+(\d+(?:\.\d+){1,3})\b", line)
        if not match:
            continue
        artifact = artifact_for_manifest(
            index,
            file,
            number,
            line,
            "go.mod",
            "go",
            match.group(1),
            f"go {match.group(1)}",
        )
        if artifact:
            out.append(artifact)
    return out


def parse_cargo_lock(index: Index, file: str, text: str) -> list[Artifact]:
    out = []
    name = ""
    for number, line in enumerate(text.splitlines(), 1):
        name_match = re.match(r'^\s*name\s*=\s*"([^"]+)"', line)
        if name_match:
            name = name_match.group(1)
            continue
        version_match = re.match(r'^\s*version\s*=\s*"([^"]+)"', line)
        if version_match and name:
            if name.lower() == "rustls":
                artifact = artifact_for_manifest(
                    index,
                    file,
                    number,
                    line,
                    "Cargo.lock",
                    "rust",
                    version_match.group(1),
                    f"rustls {version_match.group(1)}",
                )
                if artifact:
                    out.append(artifact)
            name = ""
    return out


def parse_composer_json(index: Index, file: str, text: str) -> list[Artifact]:
    try:
        data = json.loads(text)
    except json.JSONDecodeError:
        return []
    if not isinstance(data, dict):
        return []
    require = data.get("require")
    if not isinstance(require, dict) or not require.get("php"):
        return []
    version = first_version_token(str(require["php"]))
    number = line_of(text, '"php"')
    artifact = artifact_for_manifest(
        index,
        file,
        number,
        line_at(text, number),
        "composer.json",
        "php",
        version,
        f"php {version}",
    )
    return [artifact] if artifact else []


def parse_composer_lock(index: Index, file: str, text: str) -> list[Artifact]:
    try:
        data = json.loads(text)
    except json.JSONDecodeError:
        return []
    if not isinstance(data, dict):
        return []
    platform = data.get("platform")
    if not isinstance(platform, dict) or not platform.get("php"):
        return []
    version = first_version_token(str(platform["php"]))
    number = line_of(text, '"php"')
    artifact = artifact_for_manifest(
        index,
        file,
        number,
        line_at(text, number),
        "composer.lock",
        "php",
        version,
        f"php {version}",
    )
    return [artifact] if artifact else []


def parse_gemfile(index: Index, file: str, text: str) -> list[Artifact]:
    out = []
    for number, line in enumerate(text.splitlines(), 1):
        match = re.match(r"^\s*ruby\s+[\"']([^\"']+)[\"']", line)
        if not match:
            continue
        version = first_version_token(match.group(1))
        artifact = artifact_for_manifest(
            index,
            file,
            number,
            line,
            "Gemfile",
            "ruby",
            version,
            f"ruby {version}",
        )
        if artifact:
            out.append(artifact)
    return out


def supported_kind(path: str) -> Optional[str]:
    name = Path(path).name
    lower = name.lower()
    if lower.startswith("dockerfile") or lower.endswith(".dockerfile"):
        return "dockerfile"
    if lower in ("docker-compose.yml", "docker-compose.yaml", "compose.yml", "compose.yaml"):
        return "compose"
    if lower == "package.json":
        return "package.json"
    if lower == "package-lock.json":
        return "package-lock.json"
    if lower.startswith("requirements") and lower.endswith(".txt"):
        return "requirements.txt"
    if lower == "pyproject.toml":
        return "pyproject.toml"
    if lower == "go.mod":
        return "go.mod"
    if lower == "cargo.lock":
        return "Cargo.lock"
    if lower == "composer.json":
        return "composer.json"
    if lower == "composer.lock":
        return "composer.lock"
    if lower == "gemfile":
        return "Gemfile"
    if lower.endswith(".txt") and "image" in lower:
        return "image-list"
    return None


def parse_file(index: Index, path: str, text: str) -> list[Artifact]:
    kind = supported_kind(path)
    if not kind:
        return []
    if kind == "dockerfile":
        return parse_dockerfile(index, path, text)
    if kind == "compose":
        return parse_compose(index, path, text)
    if kind == "package.json":
        return parse_package_json(index, path, text)
    if kind == "package-lock.json":
        return parse_package_lock(index, path, text)
    if kind == "requirements.txt":
        return parse_requirements(index, path, text)
    if kind == "pyproject.toml":
        return parse_pyproject(index, path, text)
    if kind == "go.mod":
        return parse_go_mod(index, path, text)
    if kind == "Cargo.lock":
        return parse_cargo_lock(index, path, text)
    if kind == "composer.json":
        return parse_composer_json(index, path, text)
    if kind == "composer.lock":
        return parse_composer_lock(index, path, text)
    if kind == "Gemfile":
        return parse_gemfile(index, path, text)
    if kind == "image-list":
        return parse_image_list(index, path, text)
    return []


def git(repo_dir: Path, *args: str) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        ["git", "-C", str(repo_dir), *args],
        capture_output=True,
        text=True,
        check=False,
    )


def git_show(repo_dir: Path, ref: str, path: str) -> Optional[str]:
    proc = git(repo_dir, "show", f"{ref}:{path}")
    return proc.stdout if proc.returncode == 0 else None


def changed_files(repo_dir: Path, base: str, head: str) -> list[str]:
    proc = git(repo_dir, "diff", "--name-only", "--diff-filter=ACMR", f"{base}...{head}")
    if proc.returncode != 0:
        proc = git(repo_dir, "diff", "--name-only", "--diff-filter=ACMR", base, head)
    if proc.returncode != 0:
        return []
    return [line.strip() for line in proc.stdout.splitlines() if line.strip()]


def evidence_for(index: Index, artifact: Artifact) -> tuple[str, str]:
    if not artifact.product or not artifact.match:
        return "", ""
    version = artifact.match
    evidence_url = version.url
    receipt_url = ""
    chosen = selected_variant(version, artifact)
    if chosen is None and version.variants:
        ready = [v for v in version.variants if v.get("state") == "ready"]
        chosen = ready[0] if ready else version.variants[0]
    if chosen:
        evidence_url = str(chosen.get("evidence_url") or evidence_url)
        case_key = str(chosen.get("case_key") or "")
        if case_key:
            for case in artifact.product.cases:
                if case.get("key") == case_key and case.get("receipt_url"):
                    receipt_url = str(case["receipt_url"])
                    break
    return evidence_url, receipt_url


def suggested_upgrade(index: Index, artifact: Artifact) -> str:
    """Nearest measured PQ-ready version above a not-ready artifact, if any."""
    if not artifact.product or not artifact.match or artifact.state == "ready":
        return ""
    found = find_upgrade(index, artifact)
    if found:
        return found[1].version
    major = find_major_target(index, artifact)
    if major:
        return major[1].version
    return ""


def render_comment(index: Index, rows: list[dict[str, Any]], gate_failed: bool, fail_on: str) -> str:
    if not rows:
        return ""
    improved = sum(1 for row in rows if row["change"] == "improved")
    regressed = sum(1 for row in rows if row["change"] == "regressed")
    not_ready = sum(1 for row in rows if row["after_state"] == "not_ready")
    unmeasured = sum(1 for row in rows if row["after_state"] == "missing")
    lines = [
        COMMENT_MARKER,
        "## PQ Doctor Bot",
        "",
        f"**{len(rows)} artifact(s) checked** · {improved} improved · {regressed} regressed · "
        f"{not_ready} not ready · {unmeasured} not in index",
        "",
        "| File | Artifact | Before | After | Upgrade | Key exchange | Evidence |",
        "|---|---|---|---|---|---|---|",
    ]
    for row in rows:
        before = STATE_LABELS.get(row["before_state"], row["before_state"])
        after = STATE_LABELS.get(row["after_state"], row["after_state"])
        if row["change"] == "improved":
            after = f"**{after}** (improved)"
        elif row["change"] == "regressed":
            after = f"**{after}** (regressed)"
        if row["after_state"] == "ready":
            upgrade = "none needed"
        elif row.get("upgrade"):
            upgrade = f"`{row['upgrade']}`"
        elif row["after_state"] == "not_ready":
            upgrade = "no measured ready target"
        else:
            upgrade = "n/a"
        kex = f"`{row['key_exchange']}`" if row["key_exchange"] else "n/a"
        links = []
        if row["evidence_url"]:
            links.append(f"[Index]({row['evidence_url']})")
        if row["receipt_url"]:
            links.append(f"[Receipt]({row['receipt_url']})")
        evidence = " · ".join(links) if links else "not in index"
        lines.append(
            f"| `{row['file']}:{row['line']}` | `{row['artifact']}` | {before} | {after} | "
            f"{upgrade} | {kex} | {evidence} |"
        )
    lines.extend(
        [
            "",
            f"Evidence from the Post-Quantum Index generated at `{index.generated_at or 'unknown'}`. "
            "The bot never edits files or merges in comment mode.",
        ]
    )
    if gate_failed:
        lines.append("")
        lines.append(f"**Gate failed:** `fail-on: {fail_on}`.")
    return "\n".join(lines)


def build_comment_rows(
    index: Index, repo_dir: Path, base: str, head: str, files: list[str]
) -> list[dict[str, Any]]:
    rows: list[dict[str, Any]] = []
    for path in files:
        if not supported_kind(path):
            continue
        base_text = git_show(repo_dir, base, path)
        head_text = git_show(repo_dir, head, path)
        if head_text is None:
            continue
        base_artifacts = parse_file(index, path, base_text) if base_text is not None else []
        head_artifacts = parse_file(index, path, head_text)
        base_by_key = {a.key: a for a in base_artifacts}
        base_by_product: dict[str, list[Artifact]] = {}
        for artifact in base_artifacts:
            base_by_product.setdefault(artifact.product_id or "", []).append(artifact)
        used_base: set[tuple[str, int, str]] = set()
        for artifact in head_artifacts:
            before = base_by_key.get(artifact.key)
            if before is None and artifact.product_id:
                for candidate in base_by_product.get(artifact.product_id, []):
                    if candidate.key not in used_base:
                        before = candidate
                        break
            if before:
                used_base.add(before.key)
            before_state = before.state if before else "missing"
            after_state = artifact.state
            if before_state == "missing":
                change = "new"
            elif STATE_RANK.get(after_state, 4) < STATE_RANK.get(before_state, 4):
                change = "improved"
            elif STATE_RANK.get(after_state, 4) > STATE_RANK.get(before_state, 4):
                change = "regressed"
            else:
                change = "same"
            evidence_url, receipt_url = evidence_for(index, artifact)
            rows.append(
                {
                    "file": path,
                    "line": artifact.line_no,
                    "artifact": artifact.ref,
                    "before_state": before_state,
                    "after_state": after_state,
                    "change": change,
                    "upgrade": suggested_upgrade(index, artifact),
                    "key_exchange": artifact.match.key_exchange if artifact.match else "",
                    "evidence_url": evidence_url,
                    "receipt_url": receipt_url,
                }
            )
    return rows


class GitHubAPI:
    def __init__(self, token: str, api_root: str = API_ROOT):
        self.token = token
        self.api_root = api_root.rstrip("/")

    def request(self, method: str, path: str, data: Optional[dict[str, Any]] = None) -> Any:
        url = f"{self.api_root}{path}"
        body = None if data is None else json.dumps(data).encode("utf-8")
        headers = {
            "Accept": "application/vnd.github+json",
            "Authorization": f"Bearer {self.token}",
            "X-GitHub-Api-Version": "2022-11-28",
            "User-Agent": "pq-doctor-bot/1.0",
        }
        if body is not None:
            headers["Content-Type"] = "application/json"
        request = urllib.request.Request(url, data=body, headers=headers, method=method)
        with urllib.request.urlopen(request, timeout=30) as response:
            raw = response.read().decode("utf-8")
            return json.loads(raw) if raw else None

    def upsert_comment(self, repo: str, pr: int, body: str) -> str:
        page = 1
        existing_id = None
        while True:
            comments = self.request(
                "GET", f"/repos/{repo}/issues/{pr}/comments?per_page=100&page={page}"
            )
            if not isinstance(comments, list):
                break
            for comment in comments:
                if isinstance(comment, dict) and COMMENT_MARKER in str(comment.get("body") or ""):
                    existing_id = comment.get("id")
                    break
            if existing_id or len(comments) < 100:
                break
            page += 1
        if existing_id:
            self.request(
                "PATCH",
                f"/repos/{repo}/issues/comments/{existing_id}",
                {"body": body},
            )
            return "updated"
        self.request(
            "POST",
            f"/repos/{repo}/issues/{pr}/comments",
            {"body": body},
        )
        return "created"

    def upsert_issue(self, repo: str, title: str, body: str, marker: str = "") -> str:
        page = 1
        existing_number = None
        while True:
            issues = self.request(
                "GET", f"/repos/{repo}/issues?state=open&per_page=100&page={page}"
            )
            if not isinstance(issues, list):
                break
            for issue in issues:
                if (
                    isinstance(issue, dict)
                    and not issue.get("pull_request")
                    and str(issue.get("title") or "") == title
                    and (not marker or marker in str(issue.get("body") or ""))
                ):
                    existing_number = issue.get("number")
                    break
            if existing_number or len(issues) < 100:
                break
            page += 1
        if existing_number:
            self.request(
                "PATCH",
                f"/repos/{repo}/issues/{existing_number}",
                {"body": body},
            )
            return "updated"
        self.request(
            "POST",
            f"/repos/{repo}/issues",
            {"title": title, "body": body},
        )
        return "created"


class GitLabAPI:
    def __init__(self, api_url: str, project: str, token: str):
        self.api_url = api_url.rstrip("/") or "https://gitlab.com/api/v4"
        self.project = urllib.parse.quote(str(project), safe="")
        self.token = token

    def request(self, method: str, path: str, data: Optional[dict[str, Any]] = None) -> Any:
        url = path if path.startswith("http") else f"{self.api_url}{path}"
        body = None if data is None else json.dumps(data).encode("utf-8")
        headers = {
            "Accept": "application/json",
            "PRIVATE-TOKEN": self.token,
            "User-Agent": "pq-doctor-bot/1.0",
        }
        if body is not None:
            headers["Content-Type"] = "application/json"
        request = urllib.request.Request(url, data=body, headers=headers, method=method)
        with urllib.request.urlopen(request, timeout=30) as response:
            raw = response.read().decode("utf-8")
            return json.loads(raw) if raw else None

    def upsert_comment(self, mr_iid: int, body: str) -> str:
        page = 1
        existing_id = None
        while True:
            notes = self.request(
                "GET",
                f"/projects/{self.project}/merge_requests/{mr_iid}/notes?per_page=100&page={page}",
            )
            if not isinstance(notes, list):
                break
            for note in notes:
                if isinstance(note, dict) and COMMENT_MARKER in str(note.get("body") or ""):
                    existing_id = note.get("id")
                    break
            if existing_id or len(notes) < 100:
                break
            page += 1
        if existing_id:
            self.request(
                "PUT",
                f"/projects/{self.project}/merge_requests/{mr_iid}/notes/{existing_id}",
                {"body": body},
            )
            return "updated"
        self.request(
            "POST",
            f"/projects/{self.project}/merge_requests/{mr_iid}/notes",
            {"body": body},
        )
        return "created"

    def upsert_issue(self, title: str, body: str, marker: str = "") -> str:
        page = 1
        existing_iid = None
        while True:
            issues = self.request(
                "GET",
                f"/projects/{self.project}/issues?state=opened&per_page=100&page={page}",
            )
            if not isinstance(issues, list):
                break
            for issue in issues:
                if (
                    isinstance(issue, dict)
                    and str(issue.get("title") or "") == title
                    and (not marker or marker in str(issue.get("description") or ""))
                ):
                    existing_iid = issue.get("iid")
                    break
            if existing_iid or len(issues) < 100:
                break
            page += 1
        if existing_iid:
            self.request(
                "PUT",
                f"/projects/{self.project}/issues/{existing_iid}",
                {"description": body},
            )
            return "updated"
        self.request(
            "POST",
            f"/projects/{self.project}/issues",
            {"title": title, "description": body},
        )
        return "created"

    def upsert_pull_request(
        self,
        source_branch: str,
        target_branch: str,
        title: str,
        body: str,
        labels: Optional[list[str]] = None,
    ) -> str:
        query = urllib.parse.quote(source_branch, safe="")
        existing_iid = None
        mrs = self.request(
            "GET",
            f"/projects/{self.project}/merge_requests?state=opened&source_branch={query}&per_page=100",
        )
        if isinstance(mrs, list):
            for mr in mrs:
                if isinstance(mr, dict) and str(mr.get("source_branch") or "") == source_branch:
                    existing_iid = mr.get("iid")
                    break
        if existing_iid:
            self.request(
                "PUT",
                f"/projects/{self.project}/merge_requests/{existing_iid}",
                {"title": title, "description": body},
            )
            return "updated"
        payload: dict[str, Any] = {
            "source_branch": source_branch,
            "target_branch": target_branch,
            "title": title,
            "description": body,
        }
        if labels:
            payload["labels"] = ",".join(labels)
        self.request("POST", f"/projects/{self.project}/merge_requests", payload)
        return "created"


class BitbucketAPI:
    def __init__(
        self,
        repo: str,
        token: str = "",
        username: str = "",
        password: str = "",
    ):
        self.repo = repo
        self.token = token
        self.username = username
        self.password = password

    def request(self, method: str, path: str, data: Optional[dict[str, Any]] = None) -> Any:
        url = path if path.startswith("http") else f"https://api.bitbucket.org/2.0{path}"
        body = None if data is None else json.dumps(data).encode("utf-8")
        headers = {"Accept": "application/json", "User-Agent": "pq-doctor-bot/1.0"}
        if self.token:
            headers["Authorization"] = f"Bearer {self.token}"
        elif self.username and self.password:
            raw = base64.b64encode(f"{self.username}:{self.password}".encode()).decode()
            headers["Authorization"] = f"Basic {raw}"
        if body is not None:
            headers["Content-Type"] = "application/json"
        request = urllib.request.Request(url, data=body, headers=headers, method=method)
        with urllib.request.urlopen(request, timeout=30) as response:
            raw = response.read().decode("utf-8")
            return json.loads(raw) if raw else None

    def _paged(self, path: str) -> list[dict[str, Any]]:
        out: list[dict[str, Any]] = []
        url = path
        while url:
            page = self.request("GET", url)
            if not isinstance(page, dict):
                break
            out.extend(item for item in (page.get("values") or []) if isinstance(item, dict))
            url = str(page.get("next") or "")
        return out

    def upsert_comment(self, pr_id: int, body: str) -> str:
        existing_id = None
        comments = self._paged(
            f"/repositories/{self.repo}/pullrequests/{pr_id}/comments?pagelen=100"
        )
        for comment in comments:
            content = comment.get("content") if isinstance(comment.get("content"), dict) else {}
            if COMMENT_MARKER in str((content or {}).get("raw") or ""):
                existing_id = comment.get("id")
                break
        if existing_id:
            self.request(
                "PUT",
                f"/repositories/{self.repo}/pullrequests/{pr_id}/comments/{existing_id}",
                {"content": {"raw": body}},
            )
            return "updated"
        self.request(
            "POST",
            f"/repositories/{self.repo}/pullrequests/{pr_id}/comments",
            {"content": {"raw": body}},
        )
        return "created"

    def upsert_issue(self, title: str, body: str, marker: str = "") -> str:
        existing_id = None
        issues = self._paged(f"/repositories/{self.repo}/issues?state=new&pagelen=100")
        for issue in issues:
            content = issue.get("content") if isinstance(issue.get("content"), dict) else {}
            if (
                str(issue.get("title") or "") == title
                and (not marker or marker in str((content or {}).get("raw") or ""))
            ):
                existing_id = issue.get("id")
                break
        if existing_id:
            self.request(
                "PUT",
                f"/repositories/{self.repo}/issues/{existing_id}",
                {"title": title, "content": {"raw": body}},
            )
            return "updated"
        self.request(
            "POST",
            f"/repositories/{self.repo}/issues",
            {"title": title, "content": {"raw": body}, "kind": "task"},
        )
        return "created"

    def upsert_pull_request(
        self,
        source_branch: str,
        target_branch: str,
        title: str,
        body: str,
    ) -> str:
        existing_id = None
        prs = self._paged(
            f"/repositories/{self.repo}/pullrequests?state=OPEN&pagelen=50"
        )
        for pr in prs:
            source = (pr.get("source") or {}).get("branch") if isinstance(pr.get("source"), dict) else {}
            if str((source or {}).get("name") or "") == source_branch:
                existing_id = pr.get("id")
                break
        if existing_id:
            self.request(
                "PUT",
                f"/repositories/{self.repo}/pullrequests/{existing_id}",
                {"title": title, "description": body},
            )
            return "updated"
        self.request(
            "POST",
            f"/repositories/{self.repo}/pullrequests",
            {
                "title": title,
                "description": body,
                "source": {"branch": {"name": source_branch}},
                "destination": {"branch": {"name": target_branch}},
            },
        )
        return "created"


def gitlab_context(repo_dir: Path) -> dict[str, Any]:
    project = os.environ.get("CI_PROJECT_ID") or os.environ.get("CI_PROJECT_PATH") or ""
    default_branch = os.environ.get("CI_DEFAULT_BRANCH") or os.environ.get(
        "CI_MERGE_REQUEST_TARGET_BRANCH_NAME", ""
    )
    if not default_branch:
        proc = git(repo_dir, "symbolic-ref", "--short", "refs/remotes/origin/HEAD")
        default_branch = proc.stdout.strip().split("/")[-1] if proc.returncode == 0 else "main"
    return {
        "provider": "gitlab",
        "repo": os.environ.get("CI_PROJECT_PATH") or project,
        "project_id": project,
        "api_url": os.environ.get("CI_API_V4_URL") or "https://gitlab.com/api/v4",
        "pr_number": os.environ.get("CI_MERGE_REQUEST_IID") or None,
        "base_sha": os.environ.get("CI_MERGE_REQUEST_DIFF_BASE_SHA") or "",
        "head_sha": os.environ.get("CI_COMMIT_SHA") or "HEAD",
        "default_branch": default_branch,
        "source_branch": os.environ.get("CI_MERGE_REQUEST_SOURCE_BRANCH_NAME") or "",
        "target_branch": os.environ.get("CI_MERGE_REQUEST_TARGET_BRANCH_NAME") or default_branch,
    }


def bitbucket_context(repo_dir: Path) -> dict[str, Any]:
    repo = os.environ.get("BITBUCKET_REPO_FULL_NAME") or ""
    default_branch = os.environ.get("BITBUCKET_PR_DESTINATION_BRANCH") or ""
    if not default_branch:
        proc = git(repo_dir, "symbolic-ref", "--short", "refs/remotes/origin/HEAD")
        default_branch = proc.stdout.strip().split("/")[-1] if proc.returncode == 0 else "main"
    base_sha = os.environ.get("BITBUCKET_PR_DESTINATION_COMMIT") or ""
    if not base_sha and os.environ.get("BITBUCKET_PR_ID"):
        fetch = git(repo_dir, "fetch", "origin", default_branch)
        if fetch.returncode == 0:
            base_sha = f"origin/{default_branch}"
    return {
        "provider": "bitbucket",
        "repo": repo,
        "pr_number": os.environ.get("BITBUCKET_PR_ID") or None,
        "base_sha": base_sha,
        "head_sha": os.environ.get("BITBUCKET_COMMIT") or "HEAD",
        "default_branch": default_branch,
        "source_branch": os.environ.get("BITBUCKET_BRANCH") or "",
        "target_branch": os.environ.get("BITBUCKET_PR_DESTINATION_BRANCH") or default_branch,
    }


def provider_credentials(provider: str) -> tuple[str, dict[str, Any]]:
    if provider == "gitlab":
        token = os.environ.get("GITLAB_TOKEN") or os.environ.get("GL_TOKEN") or ""
        return token, {"token": token}
    if provider == "bitbucket":
        token = os.environ.get("BITBUCKET_TOKEN") or os.environ.get("BITBUCKET_ACCESS_TOKEN") or ""
        username = os.environ.get("BITBUCKET_USERNAME") or ""
        password = os.environ.get("BITBUCKET_APP_PASSWORD") or ""
        return token or (f"{username}:{password}" if username and password else ""), {
            "token": token,
            "username": username,
            "password": password,
        }
    token = os.environ.get("GH_TOKEN") or os.environ.get("GITHUB_TOKEN") or ""
    return token, {"token": token}


def provider_api(provider: str, ctx: dict[str, Any]) -> Any:
    _, creds = provider_credentials(provider)
    if provider == "gitlab":
        return GitLabAPI(
            str(ctx.get("api_url") or "https://gitlab.com/api/v4"),
            str(ctx.get("project_id") or ctx.get("repo") or ""),
            str(creds.get("token") or ""),
        )
    if provider == "bitbucket":
        return BitbucketAPI(
            str(ctx.get("repo") or ""),
            token=str(creds.get("token") or ""),
            username=str(creds.get("username") or ""),
            password=str(creds.get("password") or ""),
        )
    return GitHubAPI(str(creds.get("token") or ""))


def github_context(event_path: Optional[str], repo_dir: Path) -> dict[str, Any]:
    event: dict[str, Any] = {}
    if event_path and Path(event_path).exists():
        event = json.loads(Path(event_path).read_text(encoding="utf-8"))
    pr = event.get("pull_request") if isinstance(event, dict) else None
    repository = event.get("repository") if isinstance(event, dict) else None
    repo = os.environ.get("GITHUB_REPOSITORY", "")
    if not repo and isinstance(repository, dict):
        repo = str(repository.get("full_name") or "")
    if not repo:
        proc = git(repo_dir, "remote", "get-url", "origin")
        if proc.returncode == 0:
            url = proc.stdout.strip()
            url = re.sub(r"^git@github\.com:", "", url)
            url = re.sub(r"^https://github\.com/", "", url)
            repo = url.removesuffix(".git")
    base_sha = ""
    head_sha = ""
    pr_number = None
    default_branch = os.environ.get("GITHUB_BASE_REF", "")
    if isinstance(pr, dict):
        pr_number = pr.get("number")
        base_sha = str((pr.get("base") or {}).get("sha") or "")
        head_sha = str((pr.get("head") or {}).get("sha") or "")
        default_branch = default_branch or str((pr.get("base") or {}).get("ref") or "")
    if isinstance(repository, dict):
        default_branch = str(repository.get("default_branch") or default_branch)
    if not default_branch:
        proc = git(repo_dir, "symbolic-ref", "--short", "refs/remotes/origin/HEAD")
        default_branch = proc.stdout.strip().split("/")[-1] if proc.returncode == 0 else "main"
    return {
        "repo": repo,
        "pr_number": pr_number,
        "base_sha": base_sha,
        "head_sha": head_sha,
        "default_branch": default_branch,
        "head_repo": str(((pr or {}).get("head") or {}).get("repo", {}).get("full_name") or repo)
        if isinstance(pr, dict)
        else repo,
    }


def gate_failed(rows: list[dict[str, Any]], fail_on: str) -> bool:
    mode = (fail_on or "never").strip().lower()
    if mode == "never":
        return False
    if mode == "not-ready":
        return any(row["after_state"] == "not_ready" for row in rows)
    if mode == "regression":
        return any(row["change"] == "regressed" for row in rows)
    raise ValueError(f"unknown comment.fail-on: {fail_on}")


def line_key(version: str, line_depth: int = 1) -> tuple[int, ...]:
    key = version_key(version)
    if not key or key == (0,):
        return ()
    depth = 2 if line_depth == 2 else 1
    return key[:depth] if len(key) >= depth else key


def line_label(version: str, line_depth: int = 1) -> str:
    key = line_key(version, line_depth)
    if not key:
        return "unknown.x"
    return ".".join(str(part) for part in key) + ".x"


def change_kind(old_version: str, new_version: str, line_depth: int = 1) -> str:
    old_line = line_key(old_version, line_depth)
    new_line = line_key(new_version, line_depth)
    if old_line != new_line:
        return "major"
    depth = 2 if line_depth == 2 else 1
    old = version_key(old_version)
    new = version_key(new_version)
    old_rest = list(old[depth:]) + [0, 0]
    new_rest = list(new[depth:]) + [0, 0]
    if old_rest[0] != new_rest[0]:
        return "minor" if depth == 1 else "patch"
    if old_rest[1] != new_rest[1]:
        return "patch"
    return "same"


def major_of(version: str) -> int:
    key = version_key(version)
    return key[0] if key else 0


def tag_variant(artifact: Artifact) -> str:
    tag = artifact.tag.lower()
    match = re.match(r"v?\d+(?:\.\d+)*", tag)
    if not match:
        return ""
    return tag[match.end() :].lstrip("-._")


def selected_variant(version: IndexVersion, artifact: Artifact) -> Optional[dict[str, Any]]:
    variant = tag_variant(artifact)
    names = [str(v.get("variant") or "").lower() for v in version.variants]
    if variant:
        normalized = VARIANT_ALIASES.get(variant, variant)
        if normalized not in names:
            return None
        return next(
            v
            for v in version.variants
            if str(v.get("variant") or "").lower() == normalized
        )
    if not version.variants:
        return {"variant": "", "state": version.state}
    # An untagged image such as nginx:1.30 is the default variant. Match a
    # variant explicitly named debian/default; otherwise accept only a single
    # measured variant, and skip when the tag is ambiguous.
    for preferred in ("debian", "default"):
        if preferred in names:
            return next(
                v
                for v in version.variants
                if str(v.get("variant") or "").lower() == preferred
            )
    if len(version.variants) == 1:
        return version.variants[0]
    return None


def variant_matches(version: IndexVersion, artifact: Artifact) -> bool:
    matched = selected_variant(version, artifact)
    if matched is None:
        return False
    return matched.get("state") == "ready"


def supported_targets(
    index: Index, artifact: Artifact, eol_data: dict[str, Any]
) -> list[IndexVersion]:
    if not artifact.product or not artifact.match or artifact.state != "not_ready":
        return []
    current = artifact.match
    current_key = version_key(current.version)
    if not current_key or current_key == (0,):
        return []
    candidates = []
    for version in artifact.product.versions:
        if version.state != "ready":
            continue
        key = version_key(version.version)
        if not key or key == (0,) or key <= current_key:
            continue
        if is_eol(eol_data, artifact.product.id, version.version):
            continue
        if artifact.kind in IMAGE_KINDS and not variant_matches(version, artifact):
            continue
        candidates.append(version)
    candidates.sort(key=lambda v: version_key(v.version))
    return candidates


def find_upgrade(
    index: Index, artifact: Artifact, eol_data: Optional[dict[str, Any]] = None
) -> Optional[tuple[IndexVersion, IndexVersion]]:
    if not artifact.product or not artifact.match:
        return None
    current = artifact.match
    depth = artifact.product.line_depth if artifact.product else 1
    candidates = supported_targets(index, artifact, eol_data or {"products": {}})
    same_line = [
        v for v in candidates
        if line_key(v.version, depth) == line_key(current.version, depth)
    ]
    if not same_line:
        return None
    return current, same_line[0]


def find_major_target(
    index: Index, artifact: Artifact, eol_data: Optional[dict[str, Any]] = None
) -> Optional[tuple[IndexVersion, IndexVersion]]:
    if not artifact.product or not artifact.match:
        return None
    current = artifact.match
    depth = artifact.product.line_depth if artifact.product else 1
    candidates = supported_targets(index, artifact, eol_data or {"products": {}})
    higher = [
        v for v in candidates
        if line_key(v.version, depth) != line_key(current.version, depth)
    ]
    if not higher:
        return None
    return current, higher[0]


def deciding_component(product: IndexProduct) -> str:
    return product.deciding_component or f"{product.name} TLS stack decides"


def plan_upgrades(
    index: Index,
    repo_dir: Path,
    config: dict[str, Any],
    eol_data: Optional[dict[str, Any]] = None,
) -> UpgradePlan:
    eol_data = eol_data or {"products": {}}
    upgrade_cfg = config.get("upgrade") or {}
    ignore = {str(x) for x in (upgrade_cfg.get("ignore") or [])}
    paths = [str(x) for x in (upgrade_cfg.get("paths") or [])]
    if paths:
        candidate_paths = [p for p in paths if (repo_dir / p).is_file()]
    else:
        proc = git(repo_dir, "ls-files")
        if proc.returncode == 0 and proc.stdout.strip():
            all_paths = [line.strip() for line in proc.stdout.splitlines() if line.strip()]
        else:
            all_paths = []
            for path in repo_dir.rglob("*"):
                if path.is_file() and not any(
                    part in {".git", "node_modules", "target", "vendor", "dist"}
                    for part in path.parts
                ):
                    all_paths.append(path.relative_to(repo_dir).as_posix())
        candidate_paths = [p for p in all_paths if supported_kind(p)]
    proposals: dict[str, UpgradeProposal] = {}
    issues: dict[str, UpgradeIssue] = {}
    for rel in candidate_paths:
        if supported_kind(rel) not in (IMAGE_KINDS | MANIFEST_KINDS):
            continue
        full = repo_dir / rel
        if not full.is_file():
            continue
        text = full.read_text(encoding="utf-8")
        for artifact in parse_file(index, rel, text):
            if not artifact.product or artifact.product_id in ignore:
                continue
            if artifact.digest or "@" in artifact.ref:
                continue
            found = find_upgrade(index, artifact, eol_data)
            if found:
                current, target = found
                if artifact.kind in MANIFEST_KINDS and not can_upgrade_manifest(
                    artifact, target.version
                ):
                    continue
                new_tag = new_tag_for(artifact, target.version)
                if new_tag == artifact.tag:
                    continue
                proposal = proposals.get(artifact.product_id)
                if proposal is None:
                    proposal = UpgradeProposal(
                        product_id=artifact.product_id,
                        product_name=artifact.product.name,
                        old_version=current.version,
                        new_version=target.version,
                        old_tag=artifact.tag,
                        new_tag=new_tag,
                        match=current,
                        target=target,
                        files=[],
                        deciding_component=deciding_component(artifact.product),
                        line_depth=artifact.product.line_depth,
                    )
                    proposals[artifact.product_id] = proposal
                proposal.files.append(artifact)
                continue
            major_found = find_major_target(index, artifact, eol_data)
            if not major_found:
                continue
            current, target = major_found
            depth = artifact.product.line_depth
            kind = change_kind(current.version, target.version, depth)
            if kind != "major":
                continue
            issue = issues.get(artifact.product_id)
            if issue is None:
                issue = UpgradeIssue(
                    product_id=artifact.product_id,
                    product_name=artifact.product.name,
                    current_version=current.version,
                    major=major_of(current.version),
                    target_version=target.version,
                    match=current,
                    target=target,
                    files=[],
                    deciding_component=deciding_component(artifact.product),
                    line=line_label(current.version, depth),
                    line_depth=depth,
                )
                issues[artifact.product_id] = issue
            issue.files.append(artifact)
    max_prs = int(upgrade_cfg.get("max-prs") or 3)
    return UpgradePlan(
        proposals=sorted(proposals.values(), key=lambda p: p.product_id)[:max_prs],
        issues=sorted(issues.values(), key=lambda i: i.product_id),
    )


IMAGE_KINDS = {"dockerfile", "compose", "image-list"}
MANIFEST_KINDS = {
    "package.json",
    "package-lock.json",
    "requirements.txt",
    "pyproject.toml",
    "go.mod",
    "Cargo.lock",
    "composer.json",
    "composer.lock",
    "Gemfile",
}


def replace_version_token(line: str, old_version: str, new_version: str) -> str:
    pattern = re.compile(
        r"(?<![\d.])" + re.escape(old_version) + r"(?:\.\d+)*(?![\d.])"
    )
    return pattern.sub(new_version, line, count=1)


def new_tag_for(artifact: Artifact, new_version: str) -> str:
    if artifact.kind in IMAGE_KINDS:
        old = artifact.match.version if artifact.match else ""
        suffix = artifact.tag[len(old) :] if old and artifact.tag.startswith(old) else ""
        return new_version + suffix
    return new_version


def proposed_ref(artifact: Artifact, proposal: UpgradeProposal) -> str:
    if artifact.kind in IMAGE_KINDS:
        new_ref = artifact.ref.split("@", 1)[0]
        new_tag = new_tag_for(artifact, proposal.new_version)
        if ":" in new_ref:
            repo_part = new_ref.rsplit(":", 1)[0]
            return f"{repo_part}:{new_tag}"
        return f"{new_ref}:{new_tag}"
    old = artifact.match.version if artifact.match else ""
    if old:
        new_line = replace_version_token(artifact.line, old, proposal.new_version)
        if new_line != artifact.line:
            return new_line.strip() or f"{artifact.repo} {proposal.new_version}"
    return f"{artifact.repo} {proposal.new_version}"


def can_upgrade_manifest(artifact: Artifact, target_version: str) -> bool:
    if artifact.kind not in ("Cargo.lock", "Gemfile"):
        return True
    if not artifact.match:
        return False
    match = re.search(
        r"(?<![\d.])" + re.escape(artifact.match.version) + r"(?:\.\d+)*",
        artifact.line,
    )
    if not match:
        return False
    old_parts = len(match.group(0).split("."))
    new_parts = len(target_version.split("."))
    return old_parts <= new_parts


def render_pr_body(proposal: UpgradeProposal, index: Index) -> str:
    kind = change_kind(proposal.old_version, proposal.new_version, proposal.line_depth)
    lines = [
        COMMENT_MARKER,
        f"## PQ Doctor Bot: upgrade {proposal.product_name} {proposal.old_version} to {proposal.new_version}",
        "",
        f"The Post-Quantum Index measures `{proposal.product_name}` {proposal.old_version} as **Not PQ ready** "
        f"and {proposal.new_version} as **PQ ready by default**.",
        "",
        f"- Change type: **{kind}** ({proposal.old_version} to {proposal.new_version}).",
        f"- Deciding component: **{proposal.deciding_component or proposal.product_name + ' TLS stack decides'}**.",
        "",
        "Read the upstream release notes before merging. The index measures key exchange only and has not tested your application against this version.",
        "",
        "| File | Current | Proposed | Before | After | Key exchange | Evidence |",
        "|---|---|---|---|---|---|---|",
    ]
    for artifact in proposal.files:
        evidence_url, receipt_url = evidence_for(index, artifact)
        links = []
        if evidence_url:
            links.append(f"[Index]({evidence_url})")
        if receipt_url:
            links.append(f"[Receipt]({receipt_url})")
        lines.append(
            f"| `{artifact.file}:{artifact.line_no}` | `{artifact.ref}` | `{proposed_ref(artifact, proposal)}` | "
            f"Not PQ ready | PQ ready by default | `{proposal.target.key_exchange}` | "
            + (" · ".join(links) if links else "n/a")
            + " |"
        )
    lines.extend(
        [
            "",
            "Verify after merging: `pq-doctor probe` against the deployed service, or `pq-doctor image` / `pq-doctor scan` on the built artifact.",
            f"Index data generated at `{index.generated_at or 'unknown'}`.",
        ]
    )
    return "\n".join(lines)


def issue_title(issue: UpgradeIssue) -> str:
    line = issue.line or f"{issue.major}.x"
    return f"No PQ ready release in the {line} line"


def issue_marker(issue: UpgradeIssue) -> str:
    return f"<!-- pq-doctor-bot:issue:{issue.product_id} -->"


def render_issue_body(issue: UpgradeIssue, index: Index) -> str:
    line = issue.line or f"{issue.major}.x"
    lines = [
        COMMENT_MARKER,
        issue_marker(issue),
        f"## No PQ ready release in the {line} line",
        "",
        f"`{issue.product_name}` {issue.current_version} is measured **Not PQ ready** in the Post-Quantum Index. "
        f"No measured **PQ ready by default** release exists in the {line} line.",
        "",
        f"The nearest measured ready release is {issue.target_version}, which is a major bump, so pq-doctor bot did not open an upgrade PR.",
        "",
        *(
            ["Databases and brokers never receive automatic major upgrade PRs; review the upgrade manually.", ""]
            if issue.product_id in DATABASE_OR_BROKER_IDS
            else []
        ),
        f"- Change type: **major** ({issue.current_version} to {issue.target_version}).",
        f"- Deciding component: **{issue.deciding_component or issue.product_name + ' TLS stack decides'}**.",
        "",
        "| File | Artifact | Current verdict | Key exchange | Evidence |",
        "|---|---|---|---|---|",
    ]
    for artifact in issue.files:
        evidence_url, receipt_url = evidence_for(index, artifact)
        links = []
        if evidence_url:
            links.append(f"[Index]({evidence_url})")
        if receipt_url:
            links.append(f"[Receipt]({receipt_url})")
        lines.append(
            f"| `{artifact.file}:{artifact.line_no}` | `{artifact.ref}` | Not PQ ready | "
            f"`{issue.match.key_exchange or 'n/a'}` | "
            + (" · ".join(links) if links else "n/a")
            + " |"
        )
    lines.extend(
        [
            "",
            "Read the upstream release notes before deciding whether a major upgrade is safe for your application.",
            f"Index data generated at `{index.generated_at or 'unknown'}`.",
        ]
    )
    return "\n".join(lines)

def apply_upgrade(repo_dir: Path, proposal: UpgradeProposal) -> bool:
    for artifact in proposal.files:
        if artifact.digest or "@" in artifact.ref:
            return False
        path = repo_dir / artifact.file
        lines = path.read_text(encoding="utf-8").splitlines(keepends=True)
        if artifact.line_no < 1 or artifact.line_no > len(lines):
            return False
        line = lines[artifact.line_no - 1]
        if artifact.kind in IMAGE_KINDS:
            if artifact.ref not in line:
                return False
            new_ref = proposed_ref(artifact, proposal)
            lines[artifact.line_no - 1] = line.replace(artifact.ref, new_ref, 1)
        else:
            old_version = artifact.match.version if artifact.match else ""
            new_line = replace_version_token(line, old_version, proposal.new_version)
            if new_line == line:
                return False
            lines[artifact.line_no - 1] = new_line
        path.write_text("".join(lines), encoding="utf-8")
    return True


def push_upgrade_branch(
    repo_dir: Path,
    proposal: UpgradeProposal,
    default_branch: str,
    branch: str,
) -> bool:
    fetch = git(repo_dir, "fetch", "origin", default_branch)
    base_ref = f"origin/{default_branch}" if fetch.returncode == 0 else default_branch
    checkout = git(repo_dir, "checkout", "-B", branch, base_ref)
    if checkout.returncode != 0:
        print(
            f"pq-bot: could not check out {base_ref}: {checkout.stderr.strip()}",
            file=sys.stderr,
        )
        return False
    if not apply_upgrade(repo_dir, proposal):
        print(f"pq-bot: could not apply {proposal.product_id}; skipping", file=sys.stderr)
        git(repo_dir, "checkout", "--", ".")
        git(repo_dir, "checkout", default_branch)
        return False
    git(repo_dir, "config", "user.name", "pq-doctor bot")
    git(repo_dir, "config", "user.email", "pq-doctor-bot@users.noreply.github.com")
    git(repo_dir, "add", *[a.file for a in proposal.files])
    diff = git(repo_dir, "diff", "--cached", "--quiet")
    if diff.returncode == 0:
        print(f"pq-bot: no diff for {proposal.product_id}; skipping")
        git(repo_dir, "checkout", default_branch)
        return False
    commit = git(
        repo_dir,
        "commit",
        "-m",
        f"pq-bot: upgrade {proposal.product_name} {proposal.old_version} to {proposal.new_version}",
    )
    if commit.returncode != 0:
        print(f"pq-bot: commit failed: {commit.stderr.strip()}", file=sys.stderr)
        git(repo_dir, "checkout", default_branch)
        return False
    push = git(repo_dir, "push", "--force", "origin", f"HEAD:refs/heads/{branch}")
    if push.returncode != 0:
        print(f"pq-bot: push failed: {push.stderr.strip()}", file=sys.stderr)
        git(repo_dir, "checkout", default_branch)
        return False
    git(repo_dir, "checkout", default_branch)
    return True


def run_upgrade_provider(
    index: Index,
    repo_dir: Path,
    config: dict[str, Any],
    ctx: dict[str, Any],
    eol_data: dict[str, Any],
    provider: str,
) -> int:
    token, _ = provider_credentials(provider)
    if not token:
        env_name = "GITLAB_TOKEN" if provider == "gitlab" else "BITBUCKET_TOKEN or BITBUCKET_USERNAME/BITBUCKET_APP_PASSWORD"
        print(f"pq-bot: {env_name} is required for upgrade mode on {provider}", file=sys.stderr)
        return 1
    api = provider_api(provider, ctx)
    plan = plan_upgrades(index, repo_dir, config, eol_data)
    default_branch = ctx.get("default_branch") or "main"
    repo = ctx.get("repo") or ctx.get("project_id") or ""
    labels = [str(x) for x in ((config.get("upgrade") or {}).get("labels") or [])]
    for issue in plan.issues:
        title = issue_title(issue)
        body = render_issue_body(issue, index)
        if not repo:
            print("pq-bot: repository is required to open issues", file=sys.stderr)
            continue
        try:
            action = api.upsert_issue(title, body, issue_marker(issue))
            print(f"pq-bot: issue {action} on {repo}: {title}")
        except urllib.error.HTTPError as exc:
            print(f"pq-bot: issue write failed (HTTP {exc.code}): {exc}", file=sys.stderr)
    for proposal in plan.proposals:
        branch = re.sub(r"[^A-Za-z0-9._/-]+", "-", f"pq-bot/{proposal.product_id}")
        if not push_upgrade_branch(repo_dir, proposal, default_branch, branch):
            continue
        title = f"pq-bot: upgrade {proposal.product_name} {proposal.old_version} to {proposal.new_version}"
        body = render_pr_body(proposal, index)
        try:
            if provider == "gitlab":
                action = api.upsert_pull_request(branch, default_branch, title, body, labels)
                print(f"pq-bot: merge request {action} for {proposal.product_id}")
            else:
                action = api.upsert_pull_request(branch, default_branch, title, body)
                print(f"pq-bot: pull request {action} for {proposal.product_id}")
        except urllib.error.HTTPError as exc:
            print(f"pq-bot: pull request write failed (HTTP {exc.code}): {exc}", file=sys.stderr)
    return 0


def run_upgrade(
    index: Index,
    repo_dir: Path,
    config: dict[str, Any],
    ctx: dict[str, Any],
    dry_run: bool,
    eol_data: Optional[dict[str, Any]] = None,
) -> int:
    upgrade_cfg = config.get("upgrade") or {}
    if not upgrade_cfg.get("enabled", False):
        print("pq-bot: upgrade mode is disabled in config")
        return 0
    plan = plan_upgrades(index, repo_dir, config, eol_data or {"products": {}})
    if not plan.proposals and not plan.issues:
        print("pq-bot: no measured upgrades found")
        return 0
    if dry_run:
        for proposal in plan.proposals:
            print(f"--- PR {proposal.product_id}: {proposal.old_tag} -> {proposal.new_tag}")
            print(render_pr_body(proposal, index))
        for issue in plan.issues:
            print(f"--- ISSUE {issue.product_id}: No PQ ready release in the {issue.major}.x line")
            print(render_issue_body(issue, index))
        return 0
    provider = ctx.get("provider") or "github"
    if provider != "github":
        return run_upgrade_provider(index, repo_dir, config, ctx, eol_data or {"products": {}}, provider)
    token = os.environ.get("GH_TOKEN") or os.environ.get("GITHUB_TOKEN")
    if not token:
        print("pq-bot: GH_TOKEN or GITHUB_TOKEN is required for upgrade mode", file=sys.stderr)
        return 1
    default_branch = ctx.get("default_branch") or "main"
    repo = ctx.get("repo") or ""
    labels = [str(x) for x in (upgrade_cfg.get("labels") or [])]
    for issue in plan.issues:
        title = issue_title(issue)
        body = render_issue_body(issue, index)
        if not repo:
            print("pq-bot: repository is required to open issues", file=sys.stderr)
            continue
        try:
            action = GitHubAPI(token).upsert_issue(repo, title, body, issue_marker(issue))
            print(f"pq-bot: issue {action} on {repo}: {title}")
        except urllib.error.HTTPError as exc:
            print(f"pq-bot: issue write failed (HTTP {exc.code}): {exc}", file=sys.stderr)
    for proposal in plan.proposals:
        branch = f"pq-bot/{proposal.product_id}"
        branch = re.sub(r"[^A-Za-z0-9._/-]+", "-", branch)
        existing = subprocess.run(
            [
                "gh",
                "pr",
                "list",
                "--head",
                branch,
                "--state",
                "open",
                "--json",
                "number",
                "--jq",
                ".[0].number // empty",
            ],
            capture_output=True,
            text=True,
            check=False,
        )
        existing_pr = existing.stdout.strip() if existing.returncode == 0 else ""
        fetch = git(repo_dir, "fetch", "origin", default_branch)
        base_ref = f"origin/{default_branch}" if fetch.returncode == 0 else default_branch
        checkout = git(repo_dir, "checkout", "-B", branch, base_ref)
        if checkout.returncode != 0:
            print(
                f"pq-bot: could not check out {base_ref}: {checkout.stderr.strip()}",
                file=sys.stderr,
            )
            continue
        if not apply_upgrade(repo_dir, proposal):
            print(f"pq-bot: could not apply {proposal.product_id}; skipping", file=sys.stderr)
            git(repo_dir, "checkout", "--", ".")
            git(repo_dir, "checkout", default_branch)
            continue
        git(repo_dir, "config", "user.name", "pq-doctor bot")
        git(repo_dir, "config", "user.email", "pq-doctor-bot@users.noreply.github.com")
        git(repo_dir, "add", *[a.file for a in proposal.files])
        diff = git(repo_dir, "diff", "--cached", "--quiet")
        if diff.returncode == 0:
            print(f"pq-bot: no diff for {proposal.product_id}; skipping")
            git(repo_dir, "checkout", default_branch)
            continue
        commit = git(
            repo_dir,
            "commit",
            "-m",
            f"pq-bot: upgrade {proposal.product_name} {proposal.old_version} to {proposal.new_version}",
        )
        if commit.returncode != 0:
            print(f"pq-bot: commit failed: {commit.stderr.strip()}", file=sys.stderr)
            git(repo_dir, "checkout", default_branch)
            continue
        push = git(repo_dir, "push", "--force", "origin", f"HEAD:refs/heads/{branch}")
        if push.returncode != 0:
            print(f"pq-bot: push failed: {push.stderr.strip()}", file=sys.stderr)
            git(repo_dir, "checkout", default_branch)
            continue
        body = render_pr_body(proposal, index)
        title = (
            f"pq-bot: upgrade {proposal.product_name} "
            f"{proposal.old_version} to {proposal.new_version}"
        )
        with tempfile.NamedTemporaryFile("w", suffix=".md", delete=False, encoding="utf-8") as fh:
            fh.write(body)
            body_path = fh.name
        try:
            if existing_pr:
                edited = subprocess.run(
                    ["gh", "pr", "edit", existing_pr, "--title", title, "--body-file", body_path],
                    capture_output=True,
                    text=True,
                    check=False,
                )
                if edited.returncode != 0:
                    print(f"pq-bot: PR update failed: {edited.stderr.strip()}", file=sys.stderr)
                else:
                    print(f"pq-bot: updated PR #{existing_pr} for {proposal.product_id}")
            else:
                args = [
                    "gh",
                    "pr",
                    "create",
                    "--base",
                    default_branch,
                    "--head",
                    branch,
                    "--title",
                    title,
                    "--body-file",
                    body_path,
                ]
                if labels:
                    label_ok = (
                        subprocess.run(
                            [
                                "gh",
                                "label",
                                "create",
                                labels[0],
                                "--force",
                                "--color",
                                "9575cd",
                            ],
                            capture_output=True,
                            text=True,
                            check=False,
                        ).returncode
                        == 0
                    )
                    if label_ok:
                        args.extend(["--label", labels[0]])
                created = subprocess.run(args, capture_output=True, text=True, check=False)
                if created.returncode != 0:
                    print(f"pq-bot: PR creation failed: {created.stderr.strip()}", file=sys.stderr)
                else:
                    print(created.stdout.strip())
        finally:
            Path(body_path).unlink(missing_ok=True)
        git(repo_dir, "checkout", default_branch)
    return 0

def run_comment(
    index: Index,
    repo_dir: Path,
    config: dict[str, Any],
    ctx: dict[str, Any],
    dry_run: bool,
    changed_files_override: Optional[list[str]],
    base_override: Optional[str],
    head_override: Optional[str],
) -> int:
    comment_cfg = config.get("comment") or {}
    if not comment_cfg.get("enabled", True):
        print("pq-bot: comment mode is disabled in config")
        return 0
    base = base_override or ctx.get("base_sha") or ""
    head = head_override or ctx.get("head_sha") or "HEAD"
    if not base:
        print("pq-bot: no base commit found (not a pull request?)", file=sys.stderr)
        return 1
    files = changed_files_override if changed_files_override is not None else changed_files(repo_dir, base, head)
    rows = build_comment_rows(index, repo_dir, base, head, files)
    if not rows:
        print("pq-bot: no supported deployment or lockfile changes found")
        return 0
    fail_on = str(comment_cfg.get("fail-on") or "never")
    failed = gate_failed(rows, fail_on)
    body = render_comment(index, rows, failed, fail_on)
    if dry_run:
        print(body)
        return 2 if failed else 0
    provider = ctx.get("provider") or "github"
    token, creds = provider_credentials(provider)
    if not token:
        if provider == "github":
            message = "GH_TOKEN or GITHUB_TOKEN is required for comment mode"
        elif provider == "gitlab":
            message = "GITLAB_TOKEN is required for comment mode"
        else:
            message = "BITBUCKET_TOKEN or BITBUCKET_USERNAME/BITBUCKET_APP_PASSWORD is required for comment mode"
        print(f"pq-bot: {message}", file=sys.stderr)
        return 1
    repo = ctx.get("repo") or ctx.get("project_id") or ""
    pr = ctx.get("pr_number")
    if not repo or not pr:
        print("pq-bot: repository or pull request number missing", file=sys.stderr)
        return 1
    try:
        if provider == "gitlab":
            api = GitLabAPI(
                str(ctx.get("api_url") or "https://gitlab.com/api/v4"),
                str(ctx.get("project_id") or repo),
                token,
            )
        elif provider == "bitbucket":
            api = BitbucketAPI(
                repo,
                token=str(creds.get("token") or ""),
                username=str(creds.get("username") or ""),
                password=str(creds.get("password") or ""),
            )
        else:
            api = GitHubAPI(token)
        if provider == "github":
            action = api.upsert_comment(repo, int(pr), body)
        else:
            action = api.upsert_comment(int(pr), body)
        print(f"pq-bot: comment {action} on {repo}#{pr}")
    except urllib.error.HTTPError as exc:
        if exc.code in (403, 404):
            print(f"pq-bot: could not write PR comment (HTTP {exc.code}); continuing", file=sys.stderr)
        else:
            raise
    return 2 if failed else 0


def main(argv: Optional[list[str]] = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--mode", choices=("comment", "upgrade"), default="comment")
    parser.add_argument("--provider", choices=("github", "gitlab", "bitbucket"), default="")
    parser.add_argument("--config", default=".github/pq.yml")
    parser.add_argument("--index-source", default=DEFAULT_INDEX_URL)
    parser.add_argument("--eol-source", default="")
    parser.add_argument("--repo-dir", default=".")
    parser.add_argument("--event-path", default=os.environ.get("GITHUB_EVENT_PATH", ""))
    parser.add_argument("--dry-run", action="store_true")
    parser.add_argument("--base-ref")
    parser.add_argument("--head-ref")
    parser.add_argument("--changed-files", help="comma-separated file list, for local tests")
    args = parser.parse_args(argv)
    repo_dir = Path(args.repo_dir).resolve()
    config = load_config(repo_dir / args.config)
    try:
        verify_default_index(args.index_source)
    except RuntimeError as exc:
        print(f"pq-bot: {exc}", file=sys.stderr)
        return 1
    index = load_index(args.index_source)
    eol_source = args.eol_source or default_eol_source(args.index_source)
    eol_data = {"products": {}}
    if args.mode == "upgrade":
        try:
            eol_data = load_eol(eol_source)
        except RuntimeError as exc:
            print(f"pq-bot: {exc}", file=sys.stderr)
            return 1
    provider = args.provider or os.environ.get("PQ_BOT_PROVIDER", "")
    if not provider:
        if os.environ.get("GITLAB_CI"):
            provider = "gitlab"
        elif os.environ.get("BITBUCKET_BUILD_NUMBER") or os.environ.get("BITBUCKET_REPO_FULL_NAME"):
            provider = "bitbucket"
        else:
            provider = "github"
    if provider == "gitlab":
        ctx = gitlab_context(repo_dir)
    elif provider == "bitbucket":
        ctx = bitbucket_context(repo_dir)
    else:
        ctx = github_context(args.event_path, repo_dir)
        ctx["provider"] = "github"
    changed = (
        [item.strip() for item in args.changed_files.split(",") if item.strip()]
        if args.changed_files
        else None
    )
    if args.mode == "comment":
        return run_comment(
            index,
            repo_dir,
            config,
            ctx,
            args.dry_run,
            changed,
            args.base_ref,
            args.head_ref,
        )
    return run_upgrade(index, repo_dir, config, ctx, args.dry_run, eol_data)


if __name__ == "__main__":
    raise SystemExit(main())
