#!/bin/sh
# One HTTPS GET using headless Firefox/NSS with the harness CA imported.
set -eu
PROFILE=/tmp/firefox-profile
rm -rf "$PROFILE"
mkdir -p "$PROFILE"
certutil -d "sql:$PROFILE" -N --empty-password >/dev/null 2>&1
certutil -d "sql:$PROFILE" -A -n pq-index-ca -t "C,," -i "${PQ_INDEX_CA:-/harness/tls/tls.crt}" >/dev/null 2>&1
rm -f /tmp/firefox-shot.png
timeout 45 env MOZ_HEADLESS=1 firefox --no-remote --profile "$PROFILE" --headless --screenshot /tmp/firefox-shot.png https://subject:8443/cdn-cgi/trace >/tmp/firefox.out 2>/tmp/firefox.err || {
  cat /tmp/firefox.err >&2
  exit 1
}
[ -s /tmp/firefox-shot.png ] || exit 1
