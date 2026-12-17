# Kotlin 2.5 + Spring Boot 4.2 on Java 25 (LTS), with embedded Tomcat 11
# terminating TLS through OpenSSL instead of SunJSSE. This works on any
# Java from 22, including 25.0.4 and older 25 updates whose SunJSSE has no
# post-quantum groups. The runtime image is the resolute variant (Ubuntu
# 26.04), whose system OpenSSL is 3.5.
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

FROM ${PQASSAY_BASE_REGISTRY}/eclipse-temurin:25-jre-resolute@sha256:1e7c7628a7039379d9c207e91f9532e13cfae43482c2f5c82b6efc901a0d853f
WORKDIR /app
COPY --from=build /src/target/service.jar /src/server.p12 /app/
# Tomcat looks up "libssl.so" and "libcrypto.so" (the names libssl-dev
# would install); the runtime image has only the versioned libraries.
RUN ln -s "$(ls /usr/lib/*-linux-gnu/libssl.so.3)" /usr/lib/libssl.so \
 && ln -s "$(ls /usr/lib/*-linux-gnu/libcrypto.so.3)" /usr/lib/libcrypto.so
USER nobody
EXPOSE 8443
# Tomcat calls libssl through the foreign function API.
ENTRYPOINT ["java", "-XX:TieredStopAtLevel=1", "--enable-native-access=ALL-UNNAMED", "-jar", "/app/service.jar"]
