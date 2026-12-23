# An image whose entrypoint is the server program and whose options come
# from the command, as many vendor images work: the pqassay.yml files give
# the options with `command:`, the same way `docker run IMAGE ARGS...` or
# a compose file's `command:` would, without a wrapper Dockerfile per
# configuration. pqassay.yml offers the hybrid group first;
# pqassay.broken.yml only classical groups.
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
ENTRYPOINT ["openssl", "s_server"]
