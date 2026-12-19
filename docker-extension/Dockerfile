FROM --platform=$BUILDPLATFORM node:24-alpine AS client-builder
RUN apk add --no-cache --upgrade ca-certificates 'ca-certificates-bundle>=20261020-r0'
ENV NODE_OPTIONS="--use-openssl-ca" SSL_CERT_FILE=/etc/ssl/certs/ca-certificates.crt SSL_CERT_DIR=/etc/ssl/certs
WORKDIR /ui
COPY ui/package.json /ui/package.json
COPY ui/package-lock.json /ui/package-lock.json
RUN --mount=type=cache,target=/usr/src/app/.npm \
    npm set cache /usr/src/app/.npm && \
    npm ci
COPY ui /ui
RUN npm run build

FROM alpine
RUN apk add --no-cache --upgrade ca-certificates 'ca-certificates-bundle>=20261020-r0'
LABEL org.opencontainers.image.title="pq-doctor" \
    org.opencontainers.image.description="Post-quantum readiness scanner for your machine, repositories and endpoints" \
    org.opencontainers.image.vendor="Marios Fakiolas" \
    com.docker.desktop.extension.api.version="0.4.2" \
    com.docker.extension.screenshots='[{"alt":"pq-doctor scan output","url":"https://fakiolinho.github.io/pq-doctor/assets/scan.svg"}]' \
    com.docker.desktop.extension.icon="https://fakiolinho.github.io/pq-doctor/assets/mark.svg" \
    com.docker.extension.detailed-description="pq-doctor checks whether TLS, SSH, databases, runtimes and Kubernetes services negotiate hybrid post-quantum key exchange. Audit this host, a Laravel/PHP repository or a remote endpoint, see what needs fixing and get a prioritized fix plan. Read-only and offline by default." \
    com.docker.extension.publisher-url="https://github.com/fakiolinho/pq-doctor" \
    com.docker.extension.additional-urls='[{"title":"Documentation","url":"https://fakiolinho.github.io/pq-doctor/"},{"title":"GitHub","url":"https://github.com/fakiolinho/pq-doctor"},{"title":"Releases","url":"https://github.com/fakiolinho/pq-doctor/releases"}]' \
    com.docker.extension.categories="security" \
    com.docker.extension.changelog="Initial release: scan this host, audit a Laravel/PHP repository and probe endpoints from Docker Desktop."

COPY metadata.json /
COPY docker.svg /
COPY --from=client-builder /ui/build ui

COPY host/bin/darwin /darwin
COPY host/bin/linux /linux
COPY host/bin/windows /windows
RUN chmod 0755 /darwin/* /linux/* /windows/*
