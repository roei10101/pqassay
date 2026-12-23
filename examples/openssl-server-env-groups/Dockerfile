# An image configured through environment variables, as many vendor images
# are: OpenSSL 3.5's s_server (AlmaLinux 9) takes its TLS group list from
# $TLS_GROUPS and refuses to start without it. pqassay.yml sets it to a
# hybrid-first list with server: env; pqassay.broken.yml sets a classical
# list, which the checks must fail.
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
COPY start.sh /usr/local/bin/start.sh
USER nobody
EXPOSE 8443
ENTRYPOINT ["/bin/sh", "/usr/local/bin/start.sh"]
