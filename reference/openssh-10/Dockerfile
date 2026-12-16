# Reference SSH peer: OpenSSH 10.x, whose default key exchange is the hybrid
# mlkem768x25519-sha256 (RFC 10042).
#
# Ubuntu 26.04 ships OpenSSH 10.2p1, built against OpenSSL 3.5. ML-KEM-768
# itself comes from OpenSSH's own bundled implementation (libcrux), not from
# OpenSSL. The base image is pinned by digest so that runs are reproducible.
# Registry that serves the Docker official images. The digest pin below makes
# the result identical whichever mirror is used; pqlitmus switches mirrors
# when one is rate-limited.
ARG PQLITMUS_BASE_REGISTRY=mirror.gcr.io/library
FROM ${PQLITMUS_BASE_REGISTRY}/ubuntu:26.04@sha256:a8417def3fc37c2d8cf513fe69ef871d415a45a27847779fae461c5047710edd

RUN apt-get -o Acquire::Retries=5 update \
 && DEBIAN_FRONTEND=noninteractive apt-get -o Acquire::Retries=5 install -y --no-install-recommends openssh-client \
 && rm -rf /var/lib/apt/lists/* \
 && ssh -V 2>&1 | grep -q '^OpenSSH_10\.' \
 && ssh -Q kex | grep -qx 'mlkem768x25519-sha256' \
 && ssh -Q kex | grep -qx 'sntrup761x25519-sha512@openssh.com'

LABEL org.opencontainers.image.title="pqlitmus SSH reference peer (OpenSSH 10, ML-KEM hybrid default)"
ENTRYPOINT ["ssh"]
