# Broken: the same Puma service on the bookworm images (Debian 12,
# OpenSSL 3.0). Ruby, Puma, the Gemfile and the code are unchanged, but
# OpenSSL 3.0 has no post-quantum groups and Puma has no setting that could
# add them. The default ruby:4.0 and ruby:4.0-slim tags are trixie; bookworm
# tags are still published and common in Dockerfiles written before the
# trixie switch. Fix: use the trixie (or default) tags in both stages.
ARG PQASSAY_BASE_REGISTRY=mirror.gcr.io/library
FROM ${PQASSAY_BASE_REGISTRY}/ruby:4.0-bookworm@sha256:12e5e38907dd5554d915fcb7aae188e622b27214988fe6a7d0046056cc80bfc5 AS build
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

FROM ${PQASSAY_BASE_REGISTRY}/ruby:4.0-slim-bookworm@sha256:5ac6b9f959a3356af5fc4f6a80a30106d99fd51785633f8a365be73cbe84e199
WORKDIR /app
COPY --from=build /app /app
ENV BUNDLE_DEPLOYMENT=true BUNDLE_WITHOUT=development HOME=/tmp
USER nobody
EXPOSE 8443
ENTRYPOINT ["bundle", "exec", "puma", "--bind", "ssl://0.0.0.0:8443?key=/app/tls/key.pem&cert=/app/tls/cert.pem", "config.ru"]
