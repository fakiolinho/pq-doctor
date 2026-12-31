#!/bin/sh
# Minimal OpenLDAP server with LDAPS on 636 using harness certificate paths.
set -eu
mkdir -p /tmp/openldap /tmp/openldap-data
cat > /tmp/slapd.conf <<'CONF'
include /etc/ldap/schema/core.schema
include /etc/ldap/schema/cosine.schema
include /etc/ldap/schema/inetorgperson.schema
pidfile /tmp/openldap/slapd.pid
argsfile /tmp/openldap/slapd.args
modulepath /usr/lib/ldap
moduleload back_mdb
database mdb
maxsize 10485760
suffix "dc=pq-index,dc=test"
rootdn "cn=admin,dc=pq-index,dc=test"
rootpw secret
directory /tmp/openldap-data
TLSCACertificateFile /harness/tls/tls.crt
TLSCertificateFile /harness/tls/tls.crt
TLSCertificateKeyFile /harness/tls/tls.key
CONF
exec slapd -d 0 -f /tmp/slapd.conf -h "ldaps://0.0.0.0:636"
