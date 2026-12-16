# Broken: Java 27 HTTPS service (JDK HttpsServer) started with a pre-PQC
# -Djdk.tls.namedGroups list. Fix: add X25519MLKEM768 first, or drop the
# property to use the defaults.
ARG PQLITMUS_BASE_REGISTRY=mirror.gcr.io/library
FROM ${PQLITMUS_BASE_REGISTRY}/eclipse-temurin:27.0.1.1_4-jdk@sha256:aa7488aba88894cbf34bd8f278353741e7382aaa8e53599a21b74dde45bf5351
WORKDIR /app
COPY Server.java .
RUN javac -d . Server.java \
 && keytool -genkeypair -keystore server.p12 -storetype PKCS12 -storepass changeit \
      -alias server -keyalg EC -groupname secp256r1 -dname CN=java-https-example \
      -validity 3650 \
 && chmod 0444 server.p12
USER nobody
EXPOSE 8443
ENTRYPOINT ["java", "-XX:TieredStopAtLevel=1", "-Djdk.tls.namedGroups=x25519,secp256r1,secp384r1", "-cp", "/app", "Server"]
