# BROKEN: Valkey 8 (official image, Debian bookworm variant, system OpenSSL
# 3.0) with TLS as the server under test. OpenSSL 3.0 has no post-quantum
# key exchange. The default valkey:8 tag is trixie (OpenSSL 3.5); the
# bookworm variant is what older deployments pin.
# Registry that serves the Docker official images (the certificate stage);
# pqassay switches mirrors when one is rate-limited.
ARG PQASSAY_BASE_REGISTRY=mirror.gcr.io/library
# The Valkey image has no openssl command: the throwaway test certificate is
# made in a separate stage.
FROM ${PQASSAY_BASE_REGISTRY}/ubuntu:26.04@sha256:a8417def3fc37c2d8cf513fe69ef871d415a45a27847779fae461c5047710edd AS cert
RUN apt-get -o Acquire::Retries=5 update \
 && DEBIAN_FRONTEND=noninteractive apt-get -o Acquire::Retries=5 install -y --no-install-recommends openssl \
 && mkdir /out \
 && openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes \
      -keyout /out/key.pem -out /out/cert.pem -subj /CN=valkey-example -days 3650 \
 && chmod 0755 /out && chmod 0644 /out/cert.pem && chmod 0600 /out/key.pem

FROM mirror.gcr.io/valkey/valkey:8-bookworm@sha256:fea8b3e67b15729d4bb70589eb03367bab9ad1ee89c876f54327fc7c6e618571
COPY --from=cert --chown=valkey:valkey /out/ /etc/pqassay/
COPY --chmod=0644 valkey.conf /etc/pqassay/
USER valkey
EXPOSE 6380
ENTRYPOINT ["valkey-server", "/etc/pqassay/valkey.conf"]
