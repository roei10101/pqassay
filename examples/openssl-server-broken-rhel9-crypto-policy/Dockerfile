# Broken: an OpenSSL 3.5 server on AlmaLinux 9 (a RHEL 9 rebuild) that uses
# OpenSSL's default groups. The library supports X25519MLKEM768, but the
# system-wide crypto policy DEFAULT writes a Groups line without ML-KEM, so
# the server neither offers nor accepts the hybrid group.
# Registry that serves the Docker official images. The digest pin below makes
# the result identical whichever mirror is used; pqassay switches mirrors
# when one is rate-limited.
ARG PQASSAY_BASE_REGISTRY=mirror.gcr.io/library
FROM ${PQASSAY_BASE_REGISTRY}/almalinux:9@sha256:02df05719ef287ebd0df0a1eedb9172a00bd70703aed7b25660e426b8e0d6047
RUN mkdir -p /srv/tls \
 && openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes \
      -keyout /srv/tls/key.pem -out /srv/tls/cert.pem \
      -subj /CN=openssl-example -days 3650 \
 && chmod 0444 /srv/tls/key.pem
USER nobody
EXPOSE 8443
# No -groups: the server uses OpenSSL's default groups, which the system-wide
# crypto policy sets.
ENTRYPOINT ["openssl", "s_server", "-accept", "8443", "-cert", "/srv/tls/cert.pem", "-key", "/srv/tls/key.pem", "-www"]
