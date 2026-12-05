# pq-doctor as a container image, with a fully static (musl) binary, so it
# also works as a source for other images:
#
#   COPY --from=ghcr.io/fakiolinho/pq-doctor:latest /usr/local/bin/pq-doctor /usr/local/bin/pq-doctor
#
# That works in any base image: Debian, Ubuntu, Alpine, distroless.
FROM rust:1-bookworm AS build
RUN apt-get update && apt-get install -y --no-install-recommends musl-tools && rm -rf /var/lib/apt/lists/*
WORKDIR /src
ENV CARGO_NET_RETRY=10 CARGO_HTTP_TIMEOUT=120
COPY . .
RUN target="$(uname -m)-unknown-linux-musl" \
    && rustup target add "$target" \
    && cargo build --release --locked --target "$target" \
    && cp "target/$target/release/pq-doctor" /pq-doctor \
    && /pq-doctor --version

FROM gcr.io/distroless/static-debian12:nonroot
COPY --from=build /pq-doctor /usr/local/bin/pq-doctor
USER 65532:65532
ENTRYPOINT ["/usr/local/bin/pq-doctor"]
CMD ["k8s"]
