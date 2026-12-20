# MySQL 26.10 (official image, Oracle Linux 9, OpenSSL 3.5) as the TLS server
# under test. MySQL 26.7 and later prefer post-quantum key exchange by default
# when built with OpenSSL 3.5 (server variable tls_kex).
# Registry that serves the Docker official images. The digest pin below makes
# the result identical whichever mirror is used; pqassay switches mirrors
# when one is rate-limited.
ARG PQASSAY_BASE_REGISTRY=mirror.gcr.io/library
FROM ${PQASSAY_BASE_REGISTRY}/mysql:26.10@sha256:b2d806b60b499a55279a781a292f057263190c4a769e81cd18af013b31ebee92
RUN mkdir -p /etc/pqassay \
 && openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes \
      -keyout /etc/pqassay/key.pem -out /etc/pqassay/cert.pem \
      -subj /CN=mysql-example -days 3650 \
 && chown mysql /etc/pqassay/key.pem \
 && chmod 0600 /etc/pqassay/key.pem
COPY my.cnf start.sh /etc/pqassay/
USER mysql
EXPOSE 3306
ENTRYPOINT ["sh", "/etc/pqassay/start.sh"]
