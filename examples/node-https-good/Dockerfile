# Node.js 24 LTS HTTPS service. Node bundles its own OpenSSL (3.5.10 in this
# image), independent of the operating system's.
ARG PQLITMUS_BASE_REGISTRY=mirror.gcr.io/library
# The Node image has no openssl command; a throwaway stage makes the
# self-signed test certificate.
FROM ${PQLITMUS_BASE_REGISTRY}/ubuntu:26.04@sha256:a8417def3fc37c2d8cf513fe69ef871d415a45a27847779fae461c5047710edd AS cert
RUN for attempt in 1 2 3; do \
      apt-get -o Acquire::Retries=5 update && break; \
      [ "$attempt" = 3 ] && exit 1; sleep 20; \
    done \
 && DEBIAN_FRONTEND=noninteractive apt-get -o Acquire::Retries=5 install -y --no-install-recommends openssl \
 && openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes \
      -keyout /key.pem -out /cert.pem -subj /CN=node-https-example -days 3650

FROM ${PQLITMUS_BASE_REGISTRY}/node:24-bookworm-slim@sha256:115c0283a4266dd3efe6c0cd3841738842d8fd66fb8b4fd2eebbaee2ff7d27b8
WORKDIR /app
COPY --from=cert --chmod=0444 /cert.pem /key.pem /app/
COPY server.js .
USER node
EXPOSE 8443
ENTRYPOINT ["node", "/app/server.js"]
