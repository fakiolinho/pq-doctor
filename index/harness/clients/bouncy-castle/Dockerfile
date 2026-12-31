FROM eclipse-temurin:25-jdk@sha256:a3004be8af9de358fb952d3535a3c3475d16d32430b9dff29f91a6fb8f9c8677
RUN apt-get update \
    && apt-get install -y --no-install-recommends curl ca-certificates \
    && rm -rf /var/lib/apt/lists/*
RUN mkdir -p /opt/bc \
    && for jar in bcprov-jdk18on bctls-jdk18on bcutil-jdk18on; do \
         curl -fsSL -o "/opt/bc/${jar}-1.87.jar" "https://repo1.maven.org/maven2/org/bouncycastle/${jar}/1.87/${jar}-1.87.jar"; \
       done
COPY index/harness/clients/bouncy-castle/BcClient.java /src/BcClient.java
RUN javac -cp "/opt/bc/*" -d /opt/bc /src/BcClient.java
