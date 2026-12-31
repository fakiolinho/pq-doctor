#!/bin/sh
# Minimal Keycloak HTTPS listener with cert paths only; no TLS group pins.
set -eu
export KC_BOOTSTRAP_ADMIN_USERNAME=admin
export KC_BOOTSTRAP_ADMIN_PASSWORD=admin
export KC_DB=dev-file
export KC_HTTP_ENABLED=true
export KC_HTTPS_ENABLED=true
export KC_HTTPS_PORT=8443
export KC_HTTPS_CERTIFICATE_FILE=/harness/tls/tls.crt
export KC_HTTPS_CERTIFICATE_KEY_FILE=/harness/tls/tls.key
export KC_HOSTNAME_STRICT=false
export KC_HOSTNAME_STRICT_HTTPS=false
export KC_HTTP_PORT=8080
exec /opt/keycloak/bin/kc.sh start-dev --hostname-strict=false
