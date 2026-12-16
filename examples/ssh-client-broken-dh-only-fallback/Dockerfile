# Broken: the client keeps a classical fallback, but only finite-field
# Diffie-Hellman group16/18. OpenSSH servers without post-quantum key exchange
# accept it, so every OpenSSH check passes; servers built on Go x/crypto/ssh
# without ML-KEM offer no group16/18 by default and the client cannot reach
# them. Only the peer matrix catches it.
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
