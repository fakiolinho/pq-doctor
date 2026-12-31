FROM swift:6.4.4-rhel-ubi9@sha256:7622fc8d47fda5c990b39db2f61f6d4bd21a742610d19b4f4e3b2fddac2328ad
COPY index/harness/clients/swift/main.swift /src/main.swift
RUN swiftc -O -o /usr/local/bin/pq-swift-client /src/main.swift
