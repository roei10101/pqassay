# Broken: the same jar on Java 21.0.13, the previous LTS release. Its
# SunJSSE has no post-quantum key exchange (Oracle plans the backport for
# the first half of 2027), and no JDK, Spring Boot or Tomcat setting can
# add it while TLS runs in SunJSSE. Fix: run on Java 25.0.5 or later.
ARG PQASSAY_BASE_REGISTRY=mirror.gcr.io/library
# Maven artifacts to start from: none by default. A build can pass a
# local Maven repository instead (docker build --build-context
# maven-repo=DIR); Maven still fetches whatever it lacks. The self-test
# does this so that every run does not download the same dependencies.
FROM scratch AS maven-repo

FROM ${PQASSAY_BASE_REGISTRY}/maven:3.10.3-eclipse-temurin-27@sha256:d83a21e811015316979636601b39ad091a98b3dd544268e4ebb3521401daa6b4 AS build
WORKDIR /src
# Maven Central answers 429 when many builds share an address (CI runners).
# Maven retries 429 and 503 after the delay the server asks for; three
# retries (the default) were not enough there, so allow ten.
ENV MAVEN_ARGS="-Daether.transport.http.retryHandler.count=10"
COPY pom.xml ./
RUN --mount=type=bind,from=maven-repo,target=/maven-repo \
    mkdir -p /root/.m2/repository \
 && cp -a /maven-repo/. /root/.m2/repository/ \
 && mvn -q -B dependency:go-offline
COPY src ./src
RUN mvn -q -B -o package -DskipTests \
 && keytool -genkeypair -keystore /src/server.p12 -storetype PKCS12 -storepass changeit \
      -alias server -keyalg EC -groupname secp256r1 -dname CN=kotlin-spring-example \
      -validity 3650 \
 && chmod 0444 /src/server.p12

FROM ${PQASSAY_BASE_REGISTRY}/eclipse-temurin:21.0.13.1_2-jre@sha256:29a28010cbba870b62ada5c495c258393aef8476c9ba886059de4901024bbd6b
WORKDIR /app
COPY --from=build /src/target/service.jar /src/server.p12 /app/
USER nobody
EXPOSE 8443
ENTRYPOINT ["java", "-XX:TieredStopAtLevel=1", "-jar", "/app/service.jar"]
