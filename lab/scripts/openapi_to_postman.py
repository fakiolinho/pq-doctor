#!/usr/bin/env python3
"""Generate the Postman collection v2.1 from lab/openapi.json.

One request per hostname (from the shared hostnames data), each with the
captured example response carried in the OpenAPI document's
x-hostname-examples map, and a collection variable for the base domain.
"""
from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
SHARED = ROOT / "lab" / "hostnames.json"


def build(openapi: dict, shared: dict) -> dict:
    base_domain = shared["base_domain"]
    hello_op = openapi["paths"]["/hello.json"]["get"]
    examples = hello_op.get("x-hostname-examples", {})
    hostnames = shared["hostnames"]
    items = []
    for host in hostnames:
        hid = host["id"]
        if hid == "base":
            url_host = f"lab.{{{{base_domain}}}}"
        else:
            url_host = f"{host['short']}.lab.{{{{base_domain}}}}"
        url = f"https://{url_host}/hello.json"
        example = examples.get(hid)
        request = {
            "method": "GET",
            "header": [{"key": "Accept", "value": "application/json"}],
            "url": {
                "raw": url,
                "protocol": "https",
                "host": url_host.split("."),
                "path": ["hello.json"],
            },
            "description": (
                f"{host['hostname']}: {host['purpose']} "
                f"Certificate: {host['certificate']}; checks: {', '.join(host['checks'])}. "
                "TLS 1.3 only. The JSON describes the handshake of this request, "
                "so Postman sees its own handshake."
            ),
        }
        responses = []
        if example is not None:
            body = json.dumps(example, indent=2)
            responses.append(
                {
                    "name": f"Captured handshake — {hid}",
                    "originalRequest": request,
                    "status": "OK",
                    "code": 200,
                    "_postman_previewlanguage": "json",
                    "header": [
                        {"key": "Content-Type", "value": "application/json; charset=utf-8"}
                    ],
                    "cookie": [],
                    "body": body,
                }
            )
        items.append(
            {
                "name": f"{hid} — {host['hostname']}",
                "event": [],
                "request": request,
                "response": responses,
            }
        )
    return {
        "info": {
            "name": "PQ LAB v1",
            "description": (
                "Public post-quantum TLS test endpoints. TLS 1.3 only. "
                "A tool such as Postman or a browser sees its own handshake in "
                "the JSON, not your application's. ML-DSA and mixed hostnames use "
                "the test CA roots: add them as CA certificates in Postman to "
                "trust those chains. Source: /openapi.json on the base hostname."
            ),
            "schema": "https://schema.getpostman.com/json/collection/v2.1.0/collection.json",
        },
        "item": items,
        "variable": [
            {"key": "base_domain", "value": base_domain},
        ],
    }


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("openapi", nargs="?", default=str(ROOT / "lab" / "openapi.json"))
    ap.add_argument("--check", action="store_true", help="fail if lab/postman.json differs")
    args = ap.parse_args()
    openapi = json.loads(Path(args.openapi).read_text(encoding="utf-8"))
    shared = json.loads(SHARED.read_text(encoding="utf-8"))
    text = json.dumps(build(openapi, shared), indent=2, sort_keys=True) + "\n"
    target = ROOT / "lab" / "postman.json"
    if args.check:
        current = target.read_text(encoding="utf-8")
        if current != text:
            print("lab/postman.json differs from the generated collection", file=sys.stderr)
            return 1
        print("lab/postman.json matches the generated collection")
        return 0
    sys.stdout.write(text)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
