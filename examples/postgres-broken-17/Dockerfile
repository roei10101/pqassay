# BROKEN: PostgreSQL 17 (Debian trixie, OpenSSL 3.5) as the TLS server under
# test. Its ssl_ecdh_curve takes a single elliptic curve (default
# prime256v1), so even with OpenSSL 3.5 it cannot offer X25519MLKEM768.
# Registry that serves the Docker official images. The digest pin below makes
# the result identical whichever mirror is used; pqassay switches mirrors
# when one is rate-limited.
ARG PQASSAY_BASE_REGISTRY=mirror.gcr.io/library
FROM ${PQASSAY_BASE_REGISTRY}/postgres:17@sha256:2c8b5bd9fc09bfde001dd6a6f7cd19294a20be098d555b64c945a1de8a233a49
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
