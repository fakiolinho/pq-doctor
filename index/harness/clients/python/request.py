#!/usr/bin/env python3
"""One HTTPS GET using Python's standard library and the test CA."""
import os
import ssl
import sys
import urllib.request

url = sys.argv[1] if len(sys.argv) > 1 else "https://subject:8443/cdn-cgi/trace"
ca = os.environ.get("PQ_INDEX_CA", "/harness/tls/tls.crt")
context = ssl.create_default_context(cafile=ca)
client_cert = os.environ.get("PQ_CLIENT_CERT")
client_key = os.environ.get("PQ_CLIENT_KEY")
if client_cert and client_key:
    context.load_cert_chain(certfile=client_cert, keyfile=client_key)
with urllib.request.urlopen(url, context=context, timeout=30) as response:
    body = response.read().decode("utf-8")
if response.status != 200 or not any(line.startswith("kex=") for line in body.splitlines()):
    print(f"unexpected response {response.status}", file=sys.stderr)
    sys.exit(1)
sys.stdout.write(body)
