# Broken: ML-KEM only (no fallback), and the wrapper ignores ssh's exit status
# and always reports success, so a failed connection looks like a pass to any
# test that trusts the exit code.
#
# The application is the OpenSSH client itself, driven by connect.sh with the
# connection details pqlitmus passes in PQLITMUS_* environment variables.
ARG PQLITMUS_BASE_REGISTRY=mirror.gcr.io/library
FROM ${PQLITMUS_BASE_REGISTRY}/ubuntu:26.04@sha256:a8417def3fc37c2d8cf513fe69ef871d415a45a27847779fae461c5047710edd
RUN apt-get -o Acquire::Retries=5 update \
 && DEBIAN_FRONTEND=noninteractive apt-get -o Acquire::Retries=5 install -y --no-install-recommends openssh-client \
 && rm -rf /var/lib/apt/lists/*
COPY connect.sh /app/connect.sh
USER nobody
ENTRYPOINT ["/bin/sh", "/app/connect.sh"]
