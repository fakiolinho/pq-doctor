#!/bin/sh
# Minimal strongSwan IKEv2 responder with the harness test certificate and
# strongSwan's default proposal settings. No ML-KEM proposal or group pin is
# added here; named configurations belong in separate files.
set -eu
mkdir -p /etc/swanctl/conf.d /var/run/charon
cat > /etc/swanctl/swanctl.conf <<'CONF'
connections {
    pq-default {
        local_addrs = 0.0.0.0
        remote_addrs = %any
        local {
            auth = pubkey
            certs = /harness/tls/tls.crt
        }
        remote {
            auth = pubkey
        }
        children {
            child {
                local_ts = 0.0.0.0/0
                remote_ts = 0.0.0.0/0
            }
        }
    }
}
secrets {
    private {
        default {
            file = /harness/tls/tls.key
        }
    }
}
CONF
/usr/lib/strongswan/charon --debug-dmn 1 --debug-ike 1 --debug-cfg 1 &
CHARON_PID=$!
for i in $(seq 1 20); do
  if swanctl --load-all >/tmp/swanctl-load.log 2>&1; then break; fi
  sleep 1
done
swanctl --list-conns 2>&1 || true
wait "$CHARON_PID"
