# client source revision: A5 client certificate wiring + C4/R1 evidence
# PQ index client fixture: rustls with the aws-lc-rs provider (default).
FROM rust:1-trixie@sha256:d8efef4176c256ac3b3a94cb964ce570e37906df5a818b4e8a0993a886b5932f AS build
RUN apt-get update \
    && apt-get install -y --no-install-recommends cmake \
    && rm -rf /var/lib/apt/lists/*
WORKDIR /client
COPY index/harness/clients/rust-0.22/Cargo.toml ./
COPY index/harness/clients/rust-0.22/Cargo.lock ./
COPY index/harness/clients/rust-0.22/main.rs src/main.rs
RUN cargo build --release

FROM debian:trixie-slim@sha256:faa19aad47c2bab02ff384beff2e98af8a452d6a089015a639b502e123d48979
COPY --from=build /client/target/release/pq-rust-client-022 /usr/local/bin/pq-rust-client
