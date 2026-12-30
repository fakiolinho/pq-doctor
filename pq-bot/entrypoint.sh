#!/bin/sh
set -eu
if [ "$#" -gt 0 ]; then
  exec python3 /opt/pq-bot/pq_bot.py "$@"
fi
provider="${PQ_BOT_PROVIDER:-${PROVIDER:-}}"
mode="${MODE:-${PQ_BOT_MODE:-comment}}"
config="${CONFIG:-${PQ_BOT_CONFIG:-.github/pq.yml}}"
index_source="${INDEX_SOURCE:-${PQ_BOT_INDEX_SOURCE:-https://postquantumindex.org/data/v1/index.json}}"
eol_source="${EOL_SOURCE:-${PQ_BOT_EOL_SOURCE:-}}"
dry_run="${DRY_RUN:-${PQ_BOT_DRY_RUN:-false}}"
set -- python3 /opt/pq-bot/pq_bot.py --mode "$mode" --config "$config" --index-source "$index_source"
if [ -n "$provider" ]; then set -- "$@" --provider "$provider"; fi
if [ -n "$eol_source" ]; then set -- "$@" --eol-source "$eol_source"; fi
case "$dry_run" in true|TRUE|1|yes) set -- "$@" --dry-run ;; esac
exec "$@"
