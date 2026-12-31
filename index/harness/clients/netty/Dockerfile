FROM eclipse-temurin:25-jdk@sha256:a3004be8af9de358fb952d3535a3c3475d16d32430b9dff29f91a6fb8f9c8677
RUN apt-get update \
    && apt-get install -y --no-install-recommends maven ca-certificates \
    && rm -rf /var/lib/apt/lists/*
COPY index/harness/clients/netty/pom.xml /build/pom.xml
RUN mkdir -p /opt/netty \
    && mvn -q -f /build/pom.xml dependency:copy-dependencies -DoutputDirectory=/opt/netty
COPY index/harness/clients/netty/NettyClient.java /src/NettyClient.java
RUN javac -cp "/opt/netty/*" -d /opt/netty /src/NettyClient.java
