# client source revision: A5 client certificate wiring + C4/R1 evidence
# Pinned BoringSSL snapshot client fixture.
FROM alpine:3.25@sha256:deacde40308b959536d03736c06b3d40e090189155a25fe244ec5c606cf9dc2e AS build
RUN apk add --no-cache build-base cmake ninja perl go linux-headers git
COPY index/harness/clients/boringssl/client.c /src/client.c
WORKDIR /src
RUN git init -q \
    && git fetch -q --depth 1 https://boringssl.googlesource.com/boringssl f24cd3cd5e22fcfda0080cfe2da127db5b26e8d3 \
    && git checkout -q FETCH_HEAD \
    && cmake -GNinja -B build -DCMAKE_BUILD_TYPE=Release -DBUILD_TESTING=OFF \
    && ninja -C build ssl crypto
RUN gcc -O2 -Iinclude -c /src/client.c -o /src/client.o \
    && g++ -O2 -no-pie -o /src/pq-boringssl-client /src/client.o \
      "$(find build -name libssl.a | head -1)" "$(find build -name libcrypto.a | head -1)" -lstdc++ -lpthread
FROM alpine:3.25@sha256:deacde40308b959536d03736c06b3d40e090189155a25fe244ec5c606cf9dc2e
RUN apk add --no-cache libgcc libstdc++
COPY --from=build /src/pq-boringssl-client /usr/local/bin/pq-boringssl-client
RUN printf '#!/bin/sh\necho "BoringSSL commit f24cd3c"\n' > /usr/local/bin/pq-boringssl-version && chmod +x /usr/local/bin/pq-boringssl-version
