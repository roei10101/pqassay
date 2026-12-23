# Broken: a Java HTTPS service (com.sun.net.httpserver, JSSE) on Ubuntu
# 26.04 with the distribution's OpenJDK 21. The image's OpenSSL 3.5 does not
# matter: Java's TLS stack is its own, and JDK 21 has no post-quantum key
# exchange. Fix: the openjdk-25 packages (25.0.5), which offer
# X25519MLKEM768 by default. JAVA_HOME names the JDK 21 directory, as many
# Dockerfiles do, so the fix must change it too (dockerfile-openjdk-25-home).
# Registry that serves the Docker official images. The digest pin below makes
# the result identical whichever mirror is used; pqassay switches mirrors
# when one is rate-limited.
ARG PQASSAY_BASE_REGISTRY=mirror.gcr.io/library
FROM ${PQASSAY_BASE_REGISTRY}/ubuntu:26.04@sha256:a8417def3fc37c2d8cf513fe69ef871d415a45a27847779fae461c5047710edd
ARG TARGETARCH
ENV JAVA_HOME=/usr/lib/jvm/java-21-openjdk-${TARGETARCH}
RUN apt-get -o Acquire::Retries=5 update \
 && DEBIAN_FRONTEND=noninteractive apt-get -o Acquire::Retries=5 install -y --no-install-recommends openjdk-21-jdk-headless openssl \
 && rm -rf /var/lib/apt/lists/* \
 && mkdir -p /srv/tls \
 && openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes \
      -keyout /srv/tls/key.pem -out /srv/tls/cert.pem \
      -subj /CN=java-openjdk-example -days 3650 \
 && openssl pkcs12 -export -in /srv/tls/cert.pem -inkey /srv/tls/key.pem \
      -out /srv/tls/ks.p12 -passout pass:changeit \
 && chmod 0444 /srv/tls/ks.p12
COPY Server.java /app/Server.java
RUN cd /app && javac Server.java
USER nobody
EXPOSE 8443
ENTRYPOINT ["/bin/sh", "-c", "exec \"$JAVA_HOME/bin/java\" -cp /app Server"]
