# The same PHP 8.5 client on the -bookworm tag: Debian 12 ships OpenSSL 3.0,
# which has no post-quantum key exchange groups, so the client offers only
# classical groups whatever the code says. Pinning a -bookworm tag (often
# done to keep a base image stable) silently keeps a service off PQC.
ARG PQASSAY_BASE_REGISTRY=mirror.gcr.io/library
FROM ${PQASSAY_BASE_REGISTRY}/php:8.5-cli-bookworm@sha256:4628c0a657a88435942b7bdc416dbffa1eca7f541b6bb8248dafec190ef0963d
WORKDIR /app
COPY client.php .
USER nobody
ENTRYPOINT ["php", "/app/client.php"]
