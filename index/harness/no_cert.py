#!/usr/bin/env python3
"""Harness entrypoint: run one server product with no certificate supplied.

Starts the product's representative latest default image with its own default
entrypoint and no /harness/tls mount, captures generated certificate files, and
stages provisional C2/C3 evidence under
index/results/evidence/profile-1.1/no-cert/. Implemented in
scripts/measure_no_cert.py; this wrapper is the harness command.
"""

from __future__ import annotations

import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
if str(ROOT / "scripts") not in sys.path:
    sys.path.insert(0, str(ROOT / "scripts"))

from measure_no_cert import main  # noqa: E402

if __name__ == "__main__":
    raise SystemExit(main())
