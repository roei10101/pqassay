# Java SSH client on JSch 2.28.9, run on Java 25.0.5, whose JDK provides
# ML-KEM (Java 24 and later).
ARG PQASSAY_BASE_REGISTRY=mirror.gcr.io/library
FROM ${PQASSAY_BASE_REGISTRY}/eclipse-temurin:27.0.1.1_4-jdk@sha256:aa7488aba88894cbf34bd8f278353741e7382aaa8e53599a21b74dde45bf5351 AS build
ADD --chmod=0644 --checksum=sha256:c474d2eaebc8b7d9ff019d9bec37ede5d8d9a102ceae5fcec39b79cee0402c98 \
    https://repo1.maven.org/maven2/com/github/mwiede/jsch/2.28.9/jsch-2.28.9.jar /lib/jsch.jar
WORKDIR /src
COPY Client.java .
RUN javac --release 21 -cp /lib/jsch.jar -d /out Client.java

FROM ${PQASSAY_BASE_REGISTRY}/eclipse-temurin:25.0.5.1_2-jre@sha256:daac5882d913911e9e6a8636545b89fa774963a97a2f18f57825d288246ff15a
COPY --from=build /lib/jsch.jar /app/lib/jsch.jar
COPY --from=build /out /app/classes
USER nobody
ENTRYPOINT ["java", "-XX:TieredStopAtLevel=1", "-cp", "/app/classes:/app/lib/jsch.jar", "Client"]
