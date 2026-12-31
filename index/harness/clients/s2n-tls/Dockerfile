FROM debian:13@sha256:db311a288aef4e4e0a3c2c1de9a948150774c7a16ac449fc117c899faff8902c AS build
RUN apt-get update \
    && apt-get install -y --no-install-recommends build-essential cmake git ca-certificates libssl-dev pkg-config libzstd-dev zlib1g-dev libbrotli-dev \
    && rm -rf /var/lib/apt/lists/*
WORKDIR /src
RUN git clone -q --depth 1 --branch v1.7.17 https://github.com/aws/s2n-tls.git .
RUN cmake -B build -DCMAKE_BUILD_TYPE=Release -DCMAKE_INSTALL_PREFIX=/usr/local -DCMAKE_C_STANDARD_LIBRARIES="-lzstd -lz -lbrotlidec" \
    && cmake --build build -j"$(nproc)" --target s2nc \
    && cp build/bin/s2nc /usr/local/bin/s2nc
FROM debian:13@sha256:db311a288aef4e4e0a3c2c1de9a948150774c7a16ac449fc117c899faff8902c
RUN apt-get update \
    && apt-get install -y --no-install-recommends ca-certificates libssl3t64 \
    && rm -rf /var/lib/apt/lists/*
COPY --from=build /usr/local/bin/s2nc /usr/local/bin/s2nc
