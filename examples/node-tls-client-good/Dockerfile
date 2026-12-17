# Node.js 24 LTS TLS client. Node bundles its own OpenSSL (3.5.10 in this
# image), independent of the operating system's.
ARG PQLITMUS_BASE_REGISTRY=mirror.gcr.io/library
FROM ${PQLITMUS_BASE_REGISTRY}/node:24-bookworm-slim@sha256:115c0283a4266dd3efe6c0cd3841738842d8fd66fb8b4fd2eebbaee2ff7d27b8
WORKDIR /app
COPY client.js .
USER node
ENTRYPOINT ["node", "/app/client.js"]
