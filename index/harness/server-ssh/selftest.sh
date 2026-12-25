#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/../../.."
exec uvx --with-requirements docs/requirements.txt python index/harness/selftest.py --harness server-ssh "$@"
