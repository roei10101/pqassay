# Broken: the same HTTPS service on Node.js 20 (end of life since April
# 2026). Node bundles its own OpenSSL, and Node 20's is 3.0.19, which has no
# post-quantum groups, so no setting can offer X25519MLKEM768. Fix: Node 22
# or 24, whose bundled OpenSSL is 3.5.
ARG PQASSAY_BASE_REGISTRY=mirror.gcr.io/library
# The Node image has no openssl command; a throwaway stage makes the
# self-signed test certificate.
FROM ${PQASSAY_BASE_REGISTRY}/ubuntu:26.04@sha256:a8417def3fc37c2d8cf513fe69ef871d415a45a27847779fae461c5047710edd AS cert
RUN for attempt in 1 2 3; do \
      apt-get -o Acquire::Retries=5 update && break; \
      [ "$attempt" = 3 ] && exit 1; sleep 20; \
    done \
 && DEBIAN_FRONTEND=noninteractive apt-get -o Acquire::Retries=5 install -y --no-install-recommends openssl \
 && openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes \
      -keyout /key.pem -out /cert.pem -subj /CN=node-https-example -days 3650

FROM ${PQASSAY_BASE_REGISTRY}/node:20-bookworm-slim@sha256:2cf067cfed83d5ea958367df9f966191a942351a2df77d6f0193e162b5febfc0
WORKDIR /app
COPY --from=cert --chmod=0444 /cert.pem /key.pem /app/
COPY server.js .
USER node
EXPOSE 8443
ENTRYPOINT ["node", "/app/server.js"]
