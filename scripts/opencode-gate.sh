#!/usr/bin/env bash
# pq-doctor gate. Runs in pre-commit and final mode.
set -euo pipefail

cargo fmt --all -- --check
cargo clippy -p pq-doctor --all-targets --locked -- -D warnings
cargo test -p pq-doctor --locked
uvx --with-requirements docs/requirements.txt python scripts/build_index.py
uvx --with-requirements docs/requirements.txt python scripts/build_index_site.py
uvx --with-requirements docs/requirements.txt python -m unittest scripts/test_index.py
python3 -m unittest scripts/test_pq_bot.py
uvx --with-requirements docs/requirements.txt python scripts/index_ci.py validate
uvx --with-requirements docs/requirements.txt python scripts/index_ci.py check-changelog
uvx --with-requirements docs/requirements.txt python scripts/index_ci.py check-notices
uvx --with-requirements docs/requirements.txt mkdocs build --strict
