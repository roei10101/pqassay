# Java TLS client (SunJSSE defaults) on Java 25.0.5 LTS.
ARG PQASSAY_BASE_REGISTRY=mirror.gcr.io/library
FROM ${PQASSAY_BASE_REGISTRY}/eclipse-temurin:27.0.1.1_4-jdk@sha256:aa7488aba88894cbf34bd8f278353741e7382aaa8e53599a21b74dde45bf5351 AS build
WORKDIR /src
COPY Client.java .
# Java 21 bytecode, so the identical class runs on Java 21, 25 and 27.
RUN javac --release 21 -d /out Client.java

FROM ${PQASSAY_BASE_REGISTRY}/eclipse-temurin:25.0.5.1_2-jre@sha256:daac5882d913911e9e6a8636545b89fa774963a97a2f18f57825d288246ff15a
COPY --from=build /out /app
USER nobody
ENTRYPOINT ["java", "-XX:TieredStopAtLevel=1", "-cp", "/app", "Client"]
