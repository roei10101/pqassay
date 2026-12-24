# Broken: Apache Tomcat 10.1 on the official image with Temurin JDK 21. The
# HTTPS connector uses Java's TLS stack (JSSE), and JDK 21 has no
# post-quantum key exchange, whatever the image's OpenSSL. Fix: the same
# Tomcat image with Temurin 25 (25.0.5 or later), which offers
# X25519MLKEM768 by default.
# Registry that serves the Docker official images. The digest pin below makes
# the result identical whichever mirror is used; pqassay switches mirrors
# when one is rate-limited.
ARG PQASSAY_BASE_REGISTRY=mirror.gcr.io/library
FROM ${PQASSAY_BASE_REGISTRY}/tomcat:10.1-jdk21-temurin-noble@sha256:a8c15b08237e4f9322f71aaa63173a35363214e8b39bd34c51f3e099eee63b3a
RUN mkdir -p /srv/tls \
 && keytool -genkeypair -alias app -keyalg EC -groupname secp256r1 -storetype PKCS12 \
      -keystore /srv/tls/ks.p12 -storepass changeit -dname CN=tomcat-example -validity 3650 \
 && chmod 0444 /srv/tls/ks.p12
# A single HTTPS connector (NIO, JSSE) and no shutdown port.
COPY server.xml /usr/local/tomcat/conf/server.xml
EXPOSE 8443
