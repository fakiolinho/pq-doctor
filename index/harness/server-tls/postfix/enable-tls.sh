#!/bin/sh
# Minimal Postfix SMTP listener with STARTTLS and harness certificate paths.
set -eu
postconf -e "myhostname = subject"
postconf -e "inet_interfaces = all"
postconf -e "inet_protocols = ipv4"
postconf -e "mydestination = subject, localhost"
postconf -e "smtpd_tls_cert_file = /harness/tls/tls.crt"
postconf -e "smtpd_tls_key_file = /harness/tls/tls.key"
postconf -e "smtpd_tls_security_level = may"
postconf -e "smtpd_use_tls = yes"
postconf -e "smtpd_tls_mandatory_protocols = >=TLSv1.2"
postconf -e "smtpd_tls_protocols = >=TLSv1.2"
exec postfix start-fg
