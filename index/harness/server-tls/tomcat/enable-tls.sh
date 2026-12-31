#!/bin/sh
# Minimal Tomcat HTTPS connector using the bundled JSSE provider; no TLS group pins.
set -eu
cp /harness/product/server.xml /usr/local/tomcat/conf/server.xml
exec /usr/local/tomcat/bin/catalina.sh run
