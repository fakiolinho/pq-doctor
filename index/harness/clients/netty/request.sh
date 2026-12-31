#!/bin/sh
# One HTTPS GET using Netty with netty-tcnative BoringSSL.
set -eu
exec java -cp "/opt/netty:/opt/netty/*" NettyClient "${1:-https://subject:8443/cdn-cgi/trace}"
