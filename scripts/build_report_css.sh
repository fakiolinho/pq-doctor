#!/bin/sh
# Compile the HTML report's stylesheet (assets/report/report.css) with the
# Tailwind CSS v4 CLI. The versions are pinned in assets/report/package.json
# and package-lock.json, so the output is reproducible; CI runs this and fails
# if the committed report.css differs.
#
#   scripts/build_report_css.sh          rebuild report.css
#   scripts/build_report_css.sh --check  fail if report.css is out of date
set -eu
cd "$(dirname "$0")/../assets/report"
npm ci --silent --no-audit --no-fund
if [ "${1:-}" = "--check" ]; then
  out=$(mktemp)
  trap 'rm -f "$out"' EXIT
  npx --no-install tailwindcss -i input.css -o "$out" --minify --silent
  if ! cmp -s "$out" report.css; then
    echo "assets/report/report.css is out of date: run scripts/build_report_css.sh and commit it" >&2
    exit 1
  fi
  echo "report.css is up to date ($(wc -c < report.css | tr -d ' ') bytes)"
else
  npx --no-install tailwindcss -i input.css -o report.css --minify --silent
  echo "wrote assets/report/report.css ($(wc -c < report.css | tr -d ' ') bytes)"
fi
