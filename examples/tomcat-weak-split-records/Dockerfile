# Weak: Apache Tomcat 10.1.63 on the official image with Temurin JDK 25,
# the verified fix of tomcat-broken-jdk21, so every client with
# X25519MLKEM768 gets it. But Tomcat reads the first TLS record itself, for
# SNI, before JSSE does, and up to 10.1.63 (11.0.30, 9.0.125) it closes the
# connection when the ClientHello continues in a second record:
# server.split-records warns. Tomcat's changelog lists the fix for 10.1.64,
# 11.0.31 and 9.0.126, not released on 2027-01-01.
# Registry that serves the Docker official images. The digest pin below makes
# the result identical whichever mirror is used; pqassay switches mirrors
# when one is rate-limited.
ARG PQASSAY_BASE_REGISTRY=mirror.gcr.io/library
FROM ${PQASSAY_BASE_REGISTRY}/tomcat:10.1-jdk25-temurin-noble@sha256:17b93ea3104b8802ebe8bcc271d6fc8d9b847de374e9062df26954a9fbfbe449
RUN mkdir -p /srv/tls \
 && keytool -genkeypair -alias app -keyalg EC -groupname secp256r1 -storetype PKCS12 \
      -keystore /srv/tls/ks.p12 -storepass changeit -dname CN=tomcat-example -validity 3650 \
 && chmod 0444 /srv/tls/ks.p12
# A single HTTPS connector (NIO, JSSE) and no shutdown port.
COPY server.xml /usr/local/tomcat/conf/server.xml
EXPOSE 8443
