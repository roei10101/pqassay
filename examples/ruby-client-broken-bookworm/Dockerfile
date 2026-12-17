# The same Ruby 4.0 client on the -bookworm tag: Debian 12 ships OpenSSL 3.0,
# which has no post-quantum key exchange groups, so the client offers only
# classical groups whatever the code says.
ARG PQASSAY_BASE_REGISTRY=mirror.gcr.io/library
FROM ${PQASSAY_BASE_REGISTRY}/ruby:4.0-slim-bookworm@sha256:5ac6b9f959a3356af5fc4f6a80a30106d99fd51785633f8a365be73cbe84e199
WORKDIR /app
COPY client.rb .
USER nobody
ENTRYPOINT ["ruby", "/app/client.rb"]
