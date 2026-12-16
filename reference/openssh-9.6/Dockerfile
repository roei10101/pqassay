# SSH peer of the "NTRU class": OpenSSH 9.x, whose default key exchange is the
# hybrid sntrup761x25519-sha512@openssh.com and which has no ML-KEM.
#
# OpenSSH 9.0 to 9.8 behave like this; 9.6p1 is what Ubuntu 24.04 LTS ships,
# so it stands for a large installed base of clients that are post-quantum
# today, but only with Streamlined NTRU Prime. The base image is pinned by
# digest so that runs are reproducible.
# Registry that serves the Docker official images. The digest pin below makes
# the result identical whichever mirror is used; pqlitmus switches mirrors
# when one is rate-limited.
ARG PQLITMUS_BASE_REGISTRY=mirror.gcr.io/library
FROM ${PQLITMUS_BASE_REGISTRY}/ubuntu:24.04@sha256:b70dd3c4c01054b2d52f59986b17a9b070612a0a8eee1bc8a8dde885bd120e18

RUN apt-get -o Acquire::Retries=5 update \
 && DEBIAN_FRONTEND=noninteractive apt-get -o Acquire::Retries=5 install -y --no-install-recommends openssh-client \
 && rm -rf /var/lib/apt/lists/* \
 && ssh -V 2>&1 | grep -q '^OpenSSH_9\.6' \
 && ssh -Q kex | grep -qx 'sntrup761x25519-sha512@openssh.com' \
 && ! ssh -Q kex | grep -q 'mlkem'

LABEL org.opencontainers.image.title="pqlitmus SSH peer (OpenSSH 9.6, sntrup761 hybrid default, no ML-KEM)"
ENTRYPOINT ["ssh"]
