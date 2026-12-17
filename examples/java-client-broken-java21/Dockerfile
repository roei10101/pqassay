# Broken: the same Java client on Java 21.0.13 LTS. SunJSSE in Java 21 has
# no post-quantum key exchange (Oracle plans the backport for the first
# half of 2027), so no setting can add it. Fix: Java 25.0.5 or later.
ARG PQASSAY_BASE_REGISTRY=mirror.gcr.io/library
FROM ${PQASSAY_BASE_REGISTRY}/eclipse-temurin:27.0.1.1_4-jdk@sha256:aa7488aba88894cbf34bd8f278353741e7382aaa8e53599a21b74dde45bf5351 AS build
WORKDIR /src
COPY Client.java .
# Java 21 bytecode, so the identical class runs on Java 21, 25 and 27.
RUN javac --release 21 -d /out Client.java

FROM ${PQASSAY_BASE_REGISTRY}/eclipse-temurin:21.0.13.1_2-jre@sha256:29a28010cbba870b62ada5c495c258393aef8476c9ba886059de4901024bbd6b
COPY --from=build /out /app
USER nobody
ENTRYPOINT ["java", "-XX:TieredStopAtLevel=1", "-cp", "/app", "Client"]
