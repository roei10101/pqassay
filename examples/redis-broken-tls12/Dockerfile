# BROKEN (see redis.conf): Redis 8 (official image, Debian trixie, system OpenSSL 3.5) with TLS as the
# server under test.
# Registry that serves the Docker official images. The digest pin below makes
# the result identical whichever mirror is used; pqassay switches mirrors
# when one is rate-limited.
ARG PQASSAY_BASE_REGISTRY=mirror.gcr.io/library
# The Redis image has no openssl command: the throwaway test certificate is
# made in a separate stage.
FROM ${PQASSAY_BASE_REGISTRY}/ubuntu:26.04@sha256:a8417def3fc37c2d8cf513fe69ef871d415a45a27847779fae461c5047710edd AS cert
RUN apt-get -o Acquire::Retries=5 update \
 && DEBIAN_FRONTEND=noninteractive apt-get -o Acquire::Retries=5 install -y --no-install-recommends openssl \
 && mkdir /out \
 && openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes \
      -keyout /out/key.pem -out /out/cert.pem -subj /CN=redis-example -days 3650 \
 && chmod 0755 /out && chmod 0644 /out/cert.pem && chmod 0600 /out/key.pem

FROM ${PQASSAY_BASE_REGISTRY}/redis:8@sha256:f0f308ce3b9a22a57e11df9e8d7fdfc48daf4351c3ca3d2c017a2fb0e9df071a
COPY --from=cert --chown=redis:redis /out/ /etc/pqassay/
COPY --chmod=0644 redis.conf /etc/pqassay/
USER redis
EXPOSE 6380
ENTRYPOINT ["redis-server", "/etc/pqassay/redis.conf"]
