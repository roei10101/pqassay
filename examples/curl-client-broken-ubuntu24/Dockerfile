# Broken: the same script with curl from Ubuntu 24.04 LTS, whose OpenSSL
# 3.0 has no post-quantum groups. Ubuntu 24.04 is still the most common
# base for CI runners and build images. Fix: Ubuntu 26.04 (or another base
# with OpenSSL 3.5).
ARG PQASSAY_BASE_REGISTRY=mirror.gcr.io/library
FROM ${PQASSAY_BASE_REGISTRY}/ubuntu:24.04@sha256:b70dd3c4c01054b2d52f59986b17a9b070612a0a8eee1bc8a8dde885bd120e18
RUN apt-get -o Acquire::Retries=5 update \
 && DEBIAN_FRONTEND=noninteractive apt-get -o Acquire::Retries=5 install -y --no-install-recommends curl \
 && rm -rf /var/lib/apt/lists/*
COPY client.sh /client.sh
USER nobody
ENTRYPOINT ["/client.sh"]
