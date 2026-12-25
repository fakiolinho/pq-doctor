#!/usr/bin/env python3
"""One HTTPS GET using Python's standard library and the test CA."""
import os
import ssl
import sys
import urllib.request

url = sys.argv[1] if len(sys.argv) > 1 else "https://subject:8443/cdn-cgi/trace"
ca = os.environ.get("PQ_INDEX_CA", "/pq-index/tls/tls.crt")
context = ssl.create_default_context(cafile=ca)
with urllib.request.urlopen(url, context=context, timeout=30) as response:
    body = response.read().decode("utf-8")
if response.status != 200 or not any(line.startswith("kex=") for line in body.splitlines()):
    print(f"unexpected response {response.status}", file=sys.stderr)
    sys.exit(1)
sys.stdout.write(body)
