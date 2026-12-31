#!/usr/bin/env python3
"""Call pq-doctor's single NIST tier implementation from index scripts.

The tier logic lives in Rust (`src/nist.rs`). This module only sends batch
queries to the hidden `pq-doctor __nist_tier` entry point so Python scripts
never maintain a second implementation of the status rules.
"""

from __future__ import annotations

import json
import os
import subprocess
import sys
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parents[1]


def binary_path(explicit: str | Path | None = None) -> Path:
    if explicit is not None:
        path = Path(explicit)
        if not path.is_file():
            raise FileNotFoundError(f"pq-doctor binary not found: {path}")
        return path
    env = os.environ.get("PQ_DOCTOR_BIN")
    candidates = [Path(env)] if env else []
    candidates.extend(
        [
            ROOT / "target" / "debug" / "pq-doctor",
            ROOT / "target" / "release" / "pq-doctor",
        ]
    )
    for path in candidates:
        if path and path.is_file():
            return path
    raise FileNotFoundError(
        "pq-doctor binary not found; build it with `cargo build -p pq-doctor --locked` "
        "or set PQ_DOCTOR_BIN"
    )


def tier_batch(
    queries: list[dict[str, Any]],
    *,
    as_of: str | None = None,
    binary: str | Path | None = None,
) -> list[dict[str, Any]]:
    payload: dict[str, Any] = {"queries": queries}
    if as_of is not None:
        payload["as_of"] = as_of
    proc = subprocess.run(
        [str(binary_path(binary)), "__nist_tier"],
        input=json.dumps(payload),
        text=True,
        capture_output=True,
        check=True,
    )
    response = json.loads(proc.stdout)
    results = list(response.get("results") or [])
    for query, result in zip(queries, results):
        if result.get("status") == "unknown_identifier":
            print(
                "pq-doctor: unknown_identifier "
                f"namespace={query.get('namespace')} identifier={query.get('identifier')}",
                file=sys.stderr,
            )
    return results


def tier(
    namespace: str,
    identifier: str,
    *,
    use: str | None = None,
    as_of: str | None = None,
    parameters: dict[str, Any] | None = None,
    binary: str | Path | None = None,
) -> dict[str, Any]:
    query: dict[str, Any] = {
        "namespace": namespace,
        "identifier": identifier,
    }
    if use is not None:
        query["use"] = use
    if parameters:
        query["parameters"] = parameters
    return tier_batch([query], as_of=as_of, binary=binary)[0]
