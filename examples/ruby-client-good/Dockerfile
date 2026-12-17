# Ruby 4.0 TLS client (OpenSSL 3.5 from Debian 13: the default ruby:4.0-slim
# tag is trixie).
ARG PQASSAY_BASE_REGISTRY=mirror.gcr.io/library
FROM ${PQASSAY_BASE_REGISTRY}/ruby:4.0-slim@sha256:ccc3afdcf3fdf474e7faea6b82ee071e5744c1c045bbf126cc9ecd407f8ce0df
WORKDIR /app
COPY client.rb .
USER nobody
ENTRYPOINT ["ruby", "/app/client.rb"]
