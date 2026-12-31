#!/usr/bin/env python3
"""Contract test: call every documented path on a local pq-lab instance and
validate each JSON response against its OpenAPI 3.1 schema.

Usage: python lab/scripts/contract_test.py --binary target/debug/pq-lab \
          --config lab/.dev/config.toml
"""
from __future__ import annotations

import argparse
import json
import os
import re
import socket
import subprocess
import sys
import time
from pathlib import Path
from typing import Any

try:
    import jsonschema
    from jsonschema import Draft202012Validator
    from referencing import Registry, Resource
except ImportError:  # pragma: no cover
    print("error: python package jsonschema is required", file=sys.stderr)
    raise SystemExit(2)

ROOT = Path(__file__).resolve().parents[2]
OPENAPI = ROOT / "lab" / "openapi.json"
SHARED = ROOT / "lab" / "hostnames.json"

COMMON_PATHS = ["/", "/hello.json", "/healthz", "/readyz", "/version"]
BASE_PATHS = [
    "/docs",
    "/openapi.json",
    "/postman.json",
    "/status",
    "/roots/",
    "/llms.txt",
    "/privacy.txt",
    "/changelog",
    "/.well-known/security.txt",
    "/robots.txt",
    "/assets/redoc.standalone.js",
    "/assets/redoc-init.js",
    "/assets/landing.css",
    "/assets/landing.js",
    "/assets/mark.svg",
    "/assets/hammer-control.svg",
]


def parse_port(config: Path) -> int:
    text = config.read_text(encoding="utf-8")
    m = re.search(r'listen\s*=\s*"[^"]*:(\d+)"', text)
    if not m:
        raise SystemExit(f"cannot find listen port in {config}")
    return int(m.group(1))


def find_root_dir(config: Path) -> Path:
    text = config.read_text(encoding="utf-8")
    m = re.search(r'roots_dir\s*=\s*"([^"]+)"', text)
    if not m:
        raise SystemExit(f"cannot find roots_dir in {config}")
    return Path(m.group(1))


def make_ctx(root_pem: Path):  # kept for callers that want Python TLS
    return root_pem


def request(port: int, sni: str, root_pem: Path, method: str, path: str, groups: str | None = None) -> tuple[int, dict[str, str], bytes]:
    openssl = os.environ.get("OPENSSL_BIN", "openssl")
    if groups is None:
        groups = "X25519MLKEM768"
    req = f"{method} {path} HTTP/1.1\r\nHost: {sni}\r\nConnection: close\r\n\r\n".encode()
    cmd = [
        openssl, "s_client", "-connect", f"127.0.0.1:{port}",
        "-servername", sni, "-CAfile", str(root_pem),
        "-groups", groups, "-tls1_3", "-quiet",
    ]
    proc = subprocess.run(cmd, input=req, capture_output=True, timeout=15)
    resp = proc.stdout
    idx = resp.find(b"HTTP/1.1 ")
    if idx < 0:
        err = proc.stderr.decode("latin1", "replace").strip().splitlines()
        tail = " | ".join(err[-3:])
        raise AssertionError(f"handshake/HTTP failed (rc={proc.returncode}): {tail}")
    resp = resp[idx:]
    head, _, body = resp.partition(b"\r\n\r\n")
    lines = head.decode("latin1").split("\r\n")
    m = re.match(r"HTTP/1\.1 (\d+)", lines[0]) if lines else None
    if not m:
        raise AssertionError(f"{sni} {path}: malformed response {lines[:2]!r}")
    status = int(m.group(1))
    headers: dict[str, str] = {}
    for line in lines[1:]:
        if ":" in line:
            k, v = line.split(":", 1)
            headers[k.strip().lower()] = v.strip()
    return status, headers, body


def root_for(roots_dir: Path, host: dict) -> Path:
    cert = host["certificate"]
    name = "classical.pem" if cert == "mixed" else f"{cert}.pem"
    return roots_dir / name


def groups_for(host: dict) -> str:
    if host["id"] == "mldsa87":
        return "SecP384r1MLKEM1024"
    if host["id"] == "classical":
        return "X25519"
    return "X25519MLKEM768"


def schema_validator(openapi: dict, schema: dict) -> Draft202012Validator:
    # Local refs only (#/components/schemas/...); the registry resolves them
    # against the root OpenAPI document.
    registry = Registry().with_resource(
        "urn:pq-lab-openapi",
        Resource.from_contents({**openapi, "$id": "urn:pq-lab-openapi"}),
    )
    root = {**schema, "$id": "urn:pq-lab-openapi#/components/schemas/root"}
    # Resolve $ref manually except the root document; Draft202012Validator
    # with a registry and a schema that includes $defs is simpler.
    schema_copy = dict(schema)
    defs = {}
    for name, subschema in openapi.get("components", {}).get("schemas", {}).items():
        defs[name] = subschema
    schema_copy = {
        "$schema": "https://json-schema.org/draft/2020-12/schema",
        "components": {"schemas": defs},
        **schema_copy,
    }
    # Rewrite local component refs to #/components/schemas path works if the
    # root schema carries components; Draft202012Validator resolves them.
    return Draft202012Validator(schema_copy)


def validate_json(openapi: dict, path: str, method: str, status: int, body: bytes, media: str) -> None:
    op = openapi["paths"][path][method]
    resp = op["responses"].get(str(status))
    if resp is None:
        raise AssertionError(f"{path} {status}: response not documented")
    content = resp.get("content", {})
    if media not in content:
        raise AssertionError(f"{path} {status}: media type {media} not documented ({list(content)})")
    schema = content[media].get("schema")
    if not schema:
        return
    try:
        doc = json.loads(body)
    except json.JSONDecodeError as e:
        raise AssertionError(f"{path} {status}: invalid JSON: {e}") from e
    # Resolve relative $ref against the OpenAPI document itself.
    resolver_doc = dict(openapi)
    schema = json.loads(json.dumps(schema).replace('"#/', '"#/'))
    wrapper = {
        "$schema": "https://json-schema.org/draft/2020-12/schema",
        "components": openapi.get("components", {}),
        "allOf": [schema],
    }
    validator = Draft202012Validator(wrapper)
    errors = sorted(validator.iter_errors(doc), key=lambda e: list(e.path))
    if errors:
        msgs = "; ".join(f"{list(e.path)}: {e.message}" for e in errors[:3])
        raise AssertionError(f"{path} {status}: schema mismatch: {msgs}")


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--binary", default=str(ROOT / "target" / "debug" / "pq-lab"))
    ap.add_argument("--config", default=str(ROOT / "lab" / ".dev" / "config.toml"))
    ap.add_argument("--no-spawn", action="store_true", help="use an already running instance")
    args = ap.parse_args()

    config = Path(args.config)
    port = parse_port(config)
    roots_dir = find_root_dir(config)
    openapi = json.loads(OPENAPI.read_text(encoding="utf-8"))
    shared = json.loads(SHARED.read_text(encoding="utf-8"))
    hostnames = shared["hostnames"]

    proc = None
    if not args.no_spawn:
        log = open(ROOT / "lab" / ".dev" / "contract-test.log", "w")
        proc = subprocess.Popen(
            [args.binary, "--config", str(config)],
            stdout=log,
            stderr=subprocess.STDOUT,
        )
        for _ in range(100):
            try:
                with socket.create_connection(("127.0.0.1", port), timeout=0.2):
                    break
            except OSError:
                time.sleep(0.1)
        else:
            proc.kill()
            raise SystemExit("service did not start")

    failures: list[str] = []
    try:
        checked = 0
        for host in hostnames:
            sni = host["hostname"]
            root = root_for(roots_dir, host)
            groups = groups_for(host)
            paths = COMMON_PATHS + (BASE_PATHS if host["id"] == "base" else [])
            for path in paths:
                try:
                    status, headers, body = request(port, sni, root, "GET", path, groups)
                    if status != 200:
                        raise AssertionError(f"{path}: status {status} body={body[:200]!r}")
                    ctype = headers.get("content-type", "")
                    media = ctype.split(";")[0].strip()
                    if media == "application/json" or media == "application/openapi+json":
                        validate_json(openapi, path, "get", status, body, "application/json")
                    if path in ("/openapi.json", "/postman.json"):
                        json.loads(body)
                    required = ["x-content-type-options", "referrer-policy", "x-request-id"]
                    for h in required:
                        if h not in headers:
                            raise AssertionError(f"{path}: missing header {h}")
                    if media == "application/json":
                        for h in ["cache-control", "access-control-allow-origin", "ratelimit-limit"]:
                            if h not in headers:
                                raise AssertionError(f"{path}: missing JSON header {h}")
                    if headers.get("x-content-type-options") != "nosniff":
                        raise AssertionError(f"{path}: bad nosniff")
                    if headers.get("referrer-policy") != "no-referrer":
                        raise AssertionError(f"{path}: bad referrer-policy")
                    if media == "text/html" and "content-security-policy" not in headers:
                        raise AssertionError(f"{path}: missing CSP")
                    if host["id"] == "base":
                        hsts = headers.get("strict-transport-security", "")
                        if not hsts or "includeSubDomains" in hsts:
                            raise AssertionError(f"{path}: bad HSTS {hsts!r}")
                    elif "strict-transport-security" in headers:
                        raise AssertionError(f"{path}: HSTS on non-base host")
                    checked += 1
                except Exception as e:  # noqa: BLE001
                    failures.append(f"{host['id']} {path}: {e}")

        # Direct root PEM downloads on the base hostname.
        try:
            base_root = root_for(roots_dir, next(h for h in hostnames if h["id"] == "base"))
            for pem in sorted(roots_dir.glob("*.pem")):
                path = f"/roots/{pem.name}"
                status, headers, body = request(port, "lab.postquantumindex.org", base_root, "GET", path)
                if status != 200:
                    raise AssertionError(f"{path}: status {status}")
                if not body.startswith(b"-----BEGIN CERTIFICATE-----"):
                    raise AssertionError(f"{path}: not a PEM certificate")
                if "application/x-pem-file" not in headers.get("content-type", ""):
                    raise AssertionError(f"{path}: content-type {headers.get('content-type')}")
                checked += 1
        except Exception as e:  # noqa: BLE001
            failures.append(f"roots/{'{file}'}: {e}")

        # Base-only paths return a documented 404 on the other eight hosts.
        try:
            for path in BASE_PATHS:
                status, _, body = request(port, "hello.lab.postquantumindex.org", roots_dir / "public.pem", "GET", path)
                if status != 404:
                    raise AssertionError(f"non-base {path}: expected 404 got {status}")
                validate_json(openapi, path, "get", 404, body, "application/json")
                checked += 1
        except Exception as e:  # noqa: BLE001
            failures.append(f"base-only 404: {e}")

        # Method and path errors on a non-base host, JSON schema ErrorJson.
        try:
            status, _, body = request(port, "hello.lab.postquantumindex.org", roots_dir / "public.pem", "POST", "/hello.json")
            if status != 405:
                raise AssertionError(f"POST expected 405 got {status}")
            validate_json(openapi, "/hello.json", "get", 405, body, "application/json")
            status, _, body = request(port, "hello.lab.postquantumindex.org", roots_dir / "public.pem", "GET", "/nope")
            if status != 404:
                raise AssertionError(f"unknown path expected 404 got {status}")
            # 404 isn't documented on /hello.json; validate against ErrorJson directly.
            wrapper = {
                "$schema": "https://json-schema.org/draft/2020-12/schema",
                "components": openapi["components"],
                "$ref": "#/components/schemas/ErrorJson",
            }
            errs = list(Draft202012Validator(wrapper).iter_errors(json.loads(body)))
            if errs:
                raise AssertionError(f"404 ErrorJson schema: {errs[0].message}")
            checked += 2
        except Exception as e:  # noqa: BLE001
            failures.append(f"errors: {e}")

        # HEAD allowed wherever GET is; no body.
        try:
            status, headers, body = request(port, "hello.lab.postquantumindex.org", roots_dir / "public.pem", "HEAD", "/hello.json")
            if status != 200 or body:
                raise AssertionError(f"HEAD expected 200 empty body, got {status} {len(body)}")
            if int(headers.get("content-length", "0")) <= 0:
                raise AssertionError("HEAD missing Content-Length")
            checked += 1
        except Exception as e:  # noqa: BLE001
            failures.append(f"HEAD: {e}")
    finally:
        if proc is not None:
            proc.terminate()
            try:
                proc.wait(timeout=5)
            except subprocess.TimeoutExpired:
                proc.kill()

    if failures:
        print(f"contract test FAILED ({len(failures)} failures, {checked} checked)", file=sys.stderr)
        for f in failures:
            print(f"  - {f}", file=sys.stderr)
        return 1
    print(f"contract test passed: {checked} responses validated against OpenAPI 3.1")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
