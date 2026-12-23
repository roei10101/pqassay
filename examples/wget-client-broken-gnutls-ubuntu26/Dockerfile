# Broken: GNU wget from Ubuntu 26.04. The image has OpenSSL 3.5, but wget is
# built with GnuTLS 3.8.12, which Ubuntu builds without ML-KEM: wget offers
# only classical groups and cannot be configured otherwise. The report names
# GnuTLS as the root cause.
ARG PQASSAY_BASE_REGISTRY=mirror.gcr.io/library
FROM ${PQASSAY_BASE_REGISTRY}/ubuntu:26.04@sha256:a8417def3fc37c2d8cf513fe69ef871d415a45a27847779fae461c5047710edd
RUN apt-get -o Acquire::Retries=5 update \
 && DEBIAN_FRONTEND=noninteractive apt-get -o Acquire::Retries=5 install -y --no-install-recommends wget \
 && rm -rf /var/lib/apt/lists/*
COPY client.sh /client.sh
USER nobody
ENTRYPOINT ["/client.sh"]
