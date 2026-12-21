# BROKEN (see postgresql.conf): PostgreSQL 18 (Debian trixie, OpenSSL 3.5)
# as the TLS server under test, with ssl_groups left at its default.
# Registry that serves the Docker official images. The digest pin below makes
# the result identical whichever mirror is used; pqassay switches mirrors
# when one is rate-limited.
ARG PQASSAY_BASE_REGISTRY=mirror.gcr.io/library
FROM ${PQASSAY_BASE_REGISTRY}/postgres:18@sha256:768da55bc59463b98ff61568830df30af8bd092a37cd58b96de65ce3ceb8b2a1
RUN mkdir -p /etc/pqassay \
 && openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes \
      -keyout /etc/pqassay/key.pem -out /etc/pqassay/cert.pem \
      -subj /CN=postgres-example -days 3650 \
 && chown postgres /etc/pqassay/key.pem \
 && chmod 0600 /etc/pqassay/key.pem
COPY postgresql.conf start.sh /etc/pqassay/
USER postgres
EXPOSE 5432
ENTRYPOINT ["sh", "/etc/pqassay/start.sh"]
