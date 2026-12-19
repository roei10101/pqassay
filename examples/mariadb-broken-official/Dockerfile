# BROKEN: MariaDB 11.8 LTS from the official mariadb image as the TLS server
# under test. The image is built on Ubuntu 24.04, whose OpenSSL 3.0 has no
# post-quantum key exchange, so no MariaDB setting can offer X25519MLKEM768.
# Registry that serves the Docker official images. The digest pin below makes
# the result identical whichever mirror is used; pqassay switches mirrors
# when one is rate-limited.
ARG PQASSAY_BASE_REGISTRY=mirror.gcr.io/library
FROM ${PQASSAY_BASE_REGISTRY}/mariadb:11.8@sha256:2b25eed044d8a905fc485627cd479a424b44561ae5f5a39b63cc3e89edbb20d8
RUN mkdir -p /etc/pqassay \
 && openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes \
      -keyout /etc/pqassay/key.pem -out /etc/pqassay/cert.pem \
      -subj /CN=mariadb-example -days 3650 \
 && chown mysql /etc/pqassay/key.pem \
 && chmod 0600 /etc/pqassay/key.pem
COPY my.cnf start.sh /etc/pqassay/
USER mysql
EXPOSE 3306
ENTRYPOINT ["sh", "/etc/pqassay/start.sh"]
