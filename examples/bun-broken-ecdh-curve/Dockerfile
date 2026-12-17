# Broken: Bun 1.4 running a server written for Node.js with a pre-PQC
# ecdhCurve hardening line. Bun honours the Node.js option (Deno ignores it).
ARG PQASSAY_BASE_REGISTRY=mirror.gcr.io/library
# A throwaway self-signed certificate made in a separate stage.
FROM ${PQASSAY_BASE_REGISTRY}/ubuntu:26.04@sha256:a8417def3fc37c2d8cf513fe69ef871d415a45a27847779fae461c5047710edd AS cert
RUN apt-get -o Acquire::Retries=5 update \
 && DEBIAN_FRONTEND=noninteractive apt-get -o Acquire::Retries=5 install -y --no-install-recommends openssl \
 && openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes \
      -keyout /key.pem -out /cert.pem -subj /CN=js-runtime-example -days 3650 \
 && chmod 0444 /key.pem

FROM mirror.gcr.io/oven/bun:1.4.5@sha256:3aa040e5445efa09d75bb428a64ba50db13e2b3ac9b6b0c7f145615f62b2ee18
WORKDIR /app
COPY --from=cert /cert.pem /key.pem /app/
COPY server.mjs /app/
USER bun
EXPOSE 8443
ENTRYPOINT ["bun", "/app/server.mjs"]
