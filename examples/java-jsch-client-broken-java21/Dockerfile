# The same JSch 2.28.9 client run on Java 21, which has no ML-KEM: JSch
# drops mlkem768x25519-sha256 at runtime without an error, so the client
# offers only classical key exchanges. Run on Java 24 or later, or add
# Bouncy Castle (bcprov) to the class path.
ARG PQASSAY_BASE_REGISTRY=mirror.gcr.io/library
FROM ${PQASSAY_BASE_REGISTRY}/eclipse-temurin:27.0.1.1_4-jdk@sha256:aa7488aba88894cbf34bd8f278353741e7382aaa8e53599a21b74dde45bf5351 AS build
ADD --chmod=0644 --checksum=sha256:c474d2eaebc8b7d9ff019d9bec37ede5d8d9a102ceae5fcec39b79cee0402c98 \
    https://repo1.maven.org/maven2/com/github/mwiede/jsch/2.28.9/jsch-2.28.9.jar /lib/jsch.jar
WORKDIR /src
COPY Client.java .
RUN javac --release 21 -cp /lib/jsch.jar -d /out Client.java

FROM ${PQASSAY_BASE_REGISTRY}/eclipse-temurin:21.0.13.1_2-jre@sha256:29a28010cbba870b62ada5c495c258393aef8476c9ba886059de4901024bbd6b
COPY --from=build /lib/jsch.jar /app/lib/jsch.jar
COPY --from=build /out /app/classes
USER nobody
ENTRYPOINT ["java", "-XX:TieredStopAtLevel=1", "-cp", "/app/classes:/app/lib/jsch.jar", "Client"]
