#!/usr/bin/env bash
set -euo pipefail
exec /usr/bin/python3 /usr/local/sbin/pq-lab-self-probe.py "$@"
