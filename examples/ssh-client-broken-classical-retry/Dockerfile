# Broken: the OpenSSH 10.2 client (Ubuntu 26.04) offers mlkem768x25519-sha256
# first, but its wrapper connects again with a classical key exchange when the
# first attempt fails "in case a middlebox chokes on it". Anyone on the
# network path can then get a classical key exchange by resetting the first
# connection.
#
# The application is the OpenSSH client itself, driven by connect.sh with the
# connection details pqassay passes in PQASSAY_* environment variables.
ARG PQASSAY_BASE_REGISTRY=mirror.gcr.io/library
FROM ${PQASSAY_BASE_REGISTRY}/ubuntu:26.04@sha256:a8417def3fc37c2d8cf513fe69ef871d415a45a27847779fae461c5047710edd
RUN apt-get -o Acquire::Retries=5 update \
 && DEBIAN_FRONTEND=noninteractive apt-get -o Acquire::Retries=5 install -y --no-install-recommends openssh-client \
 && rm -rf /var/lib/apt/lists/*
COPY connect.sh /app/connect.sh
USER nobody
ENTRYPOINT ["/bin/sh", "/app/connect.sh"]
