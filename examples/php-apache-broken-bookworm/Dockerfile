# Broken: the same PHP 8.5 service on php:8.5-apache-bookworm. The PHP
# version, the code and the Apache configuration are identical, but bookworm
# (Debian 12) ships OpenSSL 3.0, which has no post-quantum groups, so mod_ssl
# never offers X25519MLKEM768. Fix: use the trixie (or default) tag.
ARG PQASSAY_BASE_REGISTRY=mirror.gcr.io/library
FROM ${PQASSAY_BASE_REGISTRY}/php:8.5-apache-bookworm@sha256:d957bad3ee176f590dd7585c24cbd995e1635d203225d82d0cace11422793e34
RUN mkdir -p /etc/apache2/tls \
 && openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes \
      -keyout /etc/apache2/tls/key.pem -out /etc/apache2/tls/cert.pem \
      -subj /CN=php-apache-example -days 3650 \
 && chmod 0444 /etc/apache2/tls/key.pem
COPY httpd.conf /etc/apache2/pqassay.conf
COPY index.php /var/www/html/index.php
USER www-data
EXPOSE 8443
ENTRYPOINT ["apache2", "-DFOREGROUND", "-f", "/etc/apache2/pqassay.conf"]
