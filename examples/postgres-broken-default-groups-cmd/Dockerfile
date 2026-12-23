# Broken: the official PostgreSQL 18 image with TLS turned on from the
# command line (CMD), as compose files and Dockerfiles often do. ssl_groups
# is not set, and PostgreSQL 18's default (X25519:prime256v1) replaces
# OpenSSL 3.5's own defaults, so the hybrid group is left out. The fix goes
# on the same command line: -c ssl_groups=...
ARG PQASSAY_BASE_REGISTRY=mirror.gcr.io/library
FROM ${PQASSAY_BASE_REGISTRY}/postgres:18@sha256:768da55bc59463b98ff61568830df30af8bd092a37cd58b96de65ce3ceb8b2a1
RUN mkdir -p /etc/pqassay \
 && openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes \
      -keyout /etc/pqassay/key.pem -out /etc/pqassay/cert.pem \
      -subj /CN=postgres-example -days 3650 \
 && chown postgres /etc/pqassay/key.pem \
 && chmod 0600 /etc/pqassay/key.pem \
 && rm -rf /var/run/postgresql && ln -s /tmp /var/run/postgresql
# The image's entrypoint initialises the database, then runs postgres with
# these options. pqassay's container has a read-only root file system, so
# the data directory and the socket (via the link above) are in /tmp.
ENV PGDATA=/tmp/pgdata POSTGRES_HOST_AUTH_METHOD=trust
USER postgres
EXPOSE 5432
CMD ["-c", "ssl=on", "-c", "ssl_cert_file=/etc/pqassay/cert.pem", "-c", "ssl_key_file=/etc/pqassay/key.pem"]
