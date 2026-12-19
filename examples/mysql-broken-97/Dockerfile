# BROKEN: MySQL 9.7 LTS (official image, Oracle Linux 9, OpenSSL 3.5) as the
# TLS server under test. Although its OpenSSL supports X25519MLKEM768, MySQL
# 9.7 accepts only P-256, P-384 and P-521 and has no setting to change that
# (tls_kex is new in MySQL 26.7).
# Registry that serves the Docker official images. The digest pin below makes
# the result identical whichever mirror is used; pqassay switches mirrors
# when one is rate-limited.
ARG PQASSAY_BASE_REGISTRY=mirror.gcr.io/library
FROM ${PQASSAY_BASE_REGISTRY}/mysql:9.7@sha256:2649e23cc0ddb47550b1d4159662390e43a2326a190ae40365479ef94bded9c0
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
