# Deno 2.9 HTTPS server (Deno.serve), official denoland/deno image. Deno's
# TLS is rustls; Deno.serve offers X25519MLKEM768 from Deno 2.4.2.
ARG PQASSAY_BASE_REGISTRY=mirror.gcr.io/library
# A throwaway self-signed certificate made in a separate stage.
FROM ${PQASSAY_BASE_REGISTRY}/ubuntu:26.04@sha256:a8417def3fc37c2d8cf513fe69ef871d415a45a27847779fae461c5047710edd AS cert
RUN apt-get -o Acquire::Retries=5 update \
 && DEBIAN_FRONTEND=noninteractive apt-get -o Acquire::Retries=5 install -y --no-install-recommends openssl \
 && openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes \
      -keyout /key.pem -out /cert.pem -subj /CN=js-runtime-example -days 3650 \
 && chmod 0444 /key.pem

FROM mirror.gcr.io/denoland/deno:2.9.9@sha256:e67caa938875cd44bfa65eb1eca61b5a3f8468da63180d0bdbec293523af3458
WORKDIR /app
COPY --from=cert /cert.pem /key.pem /app/
COPY server.ts /app/
# Deno writes its cache to DENO_DIR; the root file system is read-only.
ENV DENO_DIR=/tmp/deno
USER deno
EXPOSE 8443
ENTRYPOINT ["deno", "run", "--allow-net=0.0.0.0:8443", "--allow-read=/app", "/app/server.ts"]
