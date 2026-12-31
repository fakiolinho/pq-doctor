FROM debian:13@sha256:db311a288aef4e4e0a3c2c1de9a948150774c7a16ac449fc117c899faff8902c
RUN apt-get update \
    && apt-get install -y --no-install-recommends libmbedtls-dev gcc libc6-dev ca-certificates \
    && rm -rf /var/lib/apt/lists/*
COPY index/harness/clients/mbedtls/client.c /src/client.c
RUN gcc -O2 -o /usr/local/bin/pq-mbedtls-client /src/client.c -lmbedtls -lmbedx509 -lmbedcrypto
