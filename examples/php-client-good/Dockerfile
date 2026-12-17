# PHP 8.5 TLS client (OpenSSL 3.5 from Debian 13: the default php:8.5-cli
# tag is trixie).
ARG PQASSAY_BASE_REGISTRY=mirror.gcr.io/library
FROM ${PQASSAY_BASE_REGISTRY}/php:8.5-cli@sha256:ea8d87b0689797f7ac5ac9e6fe53bcbdf23248a0cbcf4a7d71671a672aee3fed
WORKDIR /app
COPY client.php .
USER nobody
ENTRYPOINT ["php", "/app/client.php"]
