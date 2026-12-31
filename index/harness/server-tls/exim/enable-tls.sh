#!/bin/sh
# Minimal Exim SMTP listener with STARTTLS and harness certificate paths.
set -eu
mkdir -p /var/log/exim4 /var/spool/exim4
cat > /etc/exim4/exim4.conf <<'CONF'
exim_path = /usr/sbin/exim4
spool_directory = /var/spool/exim4
log_file_path = /var/log/exim4/%slog
primary_hostname = subject
local_interfaces = 0.0.0.0
daemon_smtp_ports = 25
tls_certificate = /harness/tls/tls.crt
tls_privatekey = /harness/tls/tls.key
tls_advertise_hosts = *
acl_smtp_rcpt = accept
acl_smtp_mail = accept
begin routers
local:
  driver = accept
  transport = local_delivery
begin transports
local_delivery:
  driver = appendfile
  file = /var/mail/${local_part}
begin retry
* * F,5d,1d
begin rewrite
begin authenticators
CONF
exec exim4 -bdf -C /etc/exim4/exim4.conf
