#!/bin/sh
# Apply the shipped PQ crypto-policy module before starting services.
if command -v update-crypto-policies >/dev/null 2>&1; then
  update-crypto-policies --set DEFAULT:PQ >/dev/null 2>&1 || true
fi
