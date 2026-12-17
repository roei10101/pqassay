# Ruby 4.0 Rack app on Puma 8.2 with TLS terminated by Puma itself
# (official ruby:4.0 images, trixie variant: Debian 13, OpenSSL 3.5).
# Puma's TLS layer (MiniSSL) has no setting for key exchange groups: it
# uses the defaults of the OpenSSL it was compiled against and runs with,
# which on OpenSSL 3.5 put X25519MLKEM768 first.
ARG PQASSAY_BASE_REGISTRY=mirror.gcr.io/library
FROM ${PQASSAY_BASE_REGISTRY}/ruby:4.0-trixie@sha256:d5115d88dd8b35eaea515d02f12c29aba5d2c4db287016914201b2f008a76476 AS build
WORKDIR /app
COPY Gemfile Gemfile.lock ./
# Gemfile.lock pins every gem by version and SHA-256 (CHECKSUMS section).
ENV BUNDLE_DEPLOYMENT=true BUNDLE_WITHOUT=development
RUN bundle install --jobs 4 \
 && mkdir tls \
 && openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes \
      -keyout tls/key.pem -out tls/cert.pem -subj /CN=ruby-puma-example -days 3650 \
 && chmod 0444 tls/key.pem
COPY config.ru ./

FROM ${PQASSAY_BASE_REGISTRY}/ruby:4.0-slim-trixie@sha256:ccc3afdcf3fdf474e7faea6b82ee071e5744c1c045bbf126cc9ecd407f8ce0df
WORKDIR /app
COPY --from=build /app /app
ENV BUNDLE_DEPLOYMENT=true BUNDLE_WITHOUT=development HOME=/tmp
USER nobody
EXPOSE 8443
ENTRYPOINT ["bundle", "exec", "puma", "--bind", "ssl://0.0.0.0:8443?key=/app/tls/key.pem&cert=/app/tls/cert.pem", "config.ru"]
