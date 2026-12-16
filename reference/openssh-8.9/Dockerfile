# Legacy SSH peer: OpenSSH 8.9 (Ubuntu 22.04 LTS).
#
# Its default key exchange is curve25519-sha256. It does know
# sntrup761x25519-sha512@openssh.com, so the checks that need a client
# without post-quantum key exchange remove that algorithm on the command line
# (KexAlgorithms=-sntrup761x25519-sha512@openssh.com); what remains is exactly
# the classical default list of a client that has not migrated. The base
# image is pinned by digest so that runs are reproducible.
# Registry that serves the Docker official images. The digest pin below makes
# the result identical whichever mirror is used; pqlitmus switches mirrors
# when one is rate-limited.
ARG PQLITMUS_BASE_REGISTRY=mirror.gcr.io/library
FROM ${PQLITMUS_BASE_REGISTRY}/ubuntu:22.04@sha256:f8094bc50f643efc04935a4bc01e4050c7e117cfaefc6653c8215aa876f7762f

RUN apt-get -o Acquire::Retries=5 update \
 && DEBIAN_FRONTEND=noninteractive apt-get -o Acquire::Retries=5 install -y --no-install-recommends openssh-client openssh-server \
 && rm -rf /var/lib/apt/lists/* \
 && useradd --uid 10001 --create-home --shell /bin/sh pqlitmus \
 && ssh -V 2>&1 | grep -q '^OpenSSH_8\.9' \
 && ! ssh -Q kex | grep -q 'mlkem'

# The image also serves as the reference SSH server when the application is
# tested as an SSH client: sshd runs as the unprivileged user pqlitmus
# (uid 10001), the only account a non-root sshd can log in.
LABEL org.opencontainers.image.title="pqlitmus legacy SSH peer (OpenSSH 8.9 client and server, classical default)"
ENTRYPOINT ["ssh"]
