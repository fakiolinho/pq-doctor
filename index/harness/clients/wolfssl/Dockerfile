# client source revision: A5 client certificate wiring + C4/R1 evidence
FROM alpine:3.25@sha256:deacde40308b959536d03736c06b3d40e090189155a25fe244ec5c606cf9dc2e
COPY index/harness/clients/wolfssl/client.c /src/client.c
RUN apk add --no-cache build-base wolfssl-dev \
    && gcc -O2 -o /usr/local/bin/pq-wolfssl-client /src/client.c -lwolfssl
