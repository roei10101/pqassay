# Baseline: an SSH client that has not migrated to ML-KEM: OpenSSH 9.6
# (Ubuntu 24.04 LTS) defaults, sntrup761x25519 first and no ML-KEM.
#
# The application is the OpenSSH client itself, driven by connect.sh with the
# connection details pqlitmus passes in PQLITMUS_* environment variables.
ARG PQLITMUS_BASE_REGISTRY=mirror.gcr.io/library
FROM ${PQLITMUS_BASE_REGISTRY}/ubuntu:24.04@sha256:b70dd3c4c01054b2d52f59986b17a9b070612a0a8eee1bc8a8dde885bd120e18
RUN apt-get -o Acquire::Retries=5 update \
 && DEBIAN_FRONTEND=noninteractive apt-get -o Acquire::Retries=5 install -y --no-install-recommends openssh-client \
 && rm -rf /var/lib/apt/lists/*
COPY connect.sh /app/connect.sh
USER nobody
ENTRYPOINT ["/bin/sh", "/app/connect.sh"]
