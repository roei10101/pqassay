# Broken: the same server on Deno 2.4.1, the last release whose Deno.serve
# has no post-quantum key exchange (checked 2.0.6 to 2.4.1; 2.4.2 and later
# offer X25519MLKEM768). Deno has no setting for it: only upgrading helps.
ARG PQASSAY_BASE_REGISTRY=mirror.gcr.io/library
# A throwaway self-signed certificate made in a separate stage.
FROM ${PQASSAY_BASE_REGISTRY}/ubuntu:26.04@sha256:a8417def3fc37c2d8cf513fe69ef871d415a45a27847779fae461c5047710edd AS cert
RUN apt-get -o Acquire::Retries=5 update \
 && DEBIAN_FRONTEND=noninteractive apt-get -o Acquire::Retries=5 install -y --no-install-recommends openssl \
 && openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes \
      -keyout /key.pem -out /cert.pem -subj /CN=js-runtime-example -days 3650 \
 && chmod 0444 /key.pem

FROM mirror.gcr.io/denoland/deno:2.4.1@sha256:1d1c1799f0bc5c63b61f54e07fbfe78a9fc364cb93437437464a0e5dd0769771
WORKDIR /app
COPY --from=cert /cert.pem /key.pem /app/
COPY server.ts /app/
# Deno writes its cache to DENO_DIR; the root file system is read-only.
ENV DENO_DIR=/tmp/deno
USER deno
EXPOSE 8443
ENTRYPOINT ["deno", "run", "--allow-net=0.0.0.0:8443", "--allow-read=/app", "/app/server.ts"]
