# Probe image for `pq-doctor probe` and `pq-doctor k8s`.
# (The host audit needs the host's own tools; run the binary there instead.)
FROM rust:1-bookworm AS build
WORKDIR /src
COPY . .
RUN cargo build --release --locked

FROM gcr.io/distroless/cc-debian12:nonroot
COPY --from=build /src/target/release/pq-doctor /usr/local/bin/pq-doctor
USER 65532:65532
ENTRYPOINT ["/usr/local/bin/pq-doctor"]
CMD ["k8s"]
