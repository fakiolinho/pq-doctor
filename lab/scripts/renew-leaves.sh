#!/usr/bin/env bash
# Weekly timer: reissue the 30-day test CA leaves on the server and ask the
# running service to reload certificates without dropping open connections.
set -euo pipefail
PQ_LAB_GROUP=pq-lab /usr/local/lib/pq-lab/issue-leaves.sh /etc/pq-lab/testca /etc/pq-lab/leaves
if systemctl is-active --quiet pq-lab.service; then
  systemctl kill -s HUP pq-lab.service
fi
