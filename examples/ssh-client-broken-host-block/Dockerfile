# Broken: the OpenSSH 10.2 client (Ubuntu 26.04) offers mlkem768x25519-sha256
# first by default, but the application's ssh_config keeps a classical-only
# KexAlgorithms line in the Host block of the server it really connects to.
# A test that connects under any other name never reads that block.
#
# The application is the OpenSSH client itself, driven by connect.sh with the
# connection details pqassay passes in PQASSAY_* environment variables.
ARG PQASSAY_BASE_REGISTRY=mirror.gcr.io/library
FROM ${PQASSAY_BASE_REGISTRY}/ubuntu:26.04@sha256:a8417def3fc37c2d8cf513fe69ef871d415a45a27847779fae461c5047710edd
RUN apt-get -o Acquire::Retries=5 update \
 && DEBIAN_FRONTEND=noninteractive apt-get -o Acquire::Retries=5 install -y --no-install-recommends openssh-client \
 && rm -rf /var/lib/apt/lists/*
COPY connect.sh ssh_config /app/
USER nobody
ENTRYPOINT ["/bin/sh", "/app/connect.sh"]
