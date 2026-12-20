# The same JSch 2.28.9 client run on Java 21, which has no ML-KEM: JSch
# drops mlkem768x25519-sha256 at runtime without an error, so the client
# offers only classical key exchanges. Run on Java 24 or later, or add
# Bouncy Castle (bcprov) to the class path.
ARG PQASSAY_BASE_REGISTRY=mirror.gcr.io/library
# Maven artifacts to start from: none by default. A build can pass a
# local Maven repository instead (docker build --build-context
# maven-repo=DIR); Maven still fetches whatever it lacks. The self-test
# does this so that every run does not download the jar again.
FROM scratch AS maven-repo

FROM ${PQASSAY_BASE_REGISTRY}/maven:3.10.3-eclipse-temurin-27@sha256:d83a21e811015316979636601b39ad091a98b3dd544268e4ebb3521401daa6b4 AS build
WORKDIR /deps
# Maven Central answers 429 when many builds share an address (CI runners).
# Maven retries 429 and 503 after the delay the server asks for, ten times
# here; -C fails the build when a file does not match its published checksum.
ENV MAVEN_ARGS="-C -Daether.transport.http.retryHandler.count=10"
# The jar must also match the SHA-256 pinned here.
ARG JSCH_SHA256=c474d2eaebc8b7d9ff019d9bec37ede5d8d9a102ceae5fcec39b79cee0402c98
COPY pom.xml ./
RUN --mount=type=bind,from=maven-repo,target=/maven-repo \
    mkdir -p /root/.m2/repository \
 && cp -a /maven-repo/. /root/.m2/repository/ \
 && mvn -q -B dependency:go-offline \
 && mvn -q -B -o dependency:copy-dependencies -DoutputDirectory=/lib -Dmdep.stripVersion=true \
 && echo "${JSCH_SHA256}  /lib/jsch.jar" | sha256sum -c - \
 && chmod 0644 /lib/jsch.jar
WORKDIR /src
COPY Client.java .
RUN javac --release 21 -cp /lib/jsch.jar -d /out Client.java

FROM ${PQASSAY_BASE_REGISTRY}/eclipse-temurin:21.0.13.1_2-jre@sha256:29a28010cbba870b62ada5c495c258393aef8476c9ba886059de4901024bbd6b
COPY --from=build /lib/jsch.jar /app/lib/jsch.jar
COPY --from=build /out /app/classes
USER nobody
ENTRYPOINT ["java", "-XX:TieredStopAtLevel=1", "-cp", "/app/classes:/app/lib/jsch.jar", "Client"]
