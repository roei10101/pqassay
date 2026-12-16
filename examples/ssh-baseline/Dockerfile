# Baseline: an SSH server that has not migrated (OpenSSH 9.6, Ubuntu 24.04 LTS,
# default configuration). It offers sntrup761x25519 but not ML-KEM.
#
# OpenSSH server running as an unprivileged user, so that it works under the
# hardened container settings pqlitmus applies (no capabilities, read-only
# root file system). The host key is generated at build time and only used
# inside the test network.
ARG PQLITMUS_BASE_REGISTRY=mirror.gcr.io/library
FROM ${PQLITMUS_BASE_REGISTRY}/ubuntu:24.04@sha256:b70dd3c4c01054b2d52f59986b17a9b070612a0a8eee1bc8a8dde885bd120e18
RUN apt-get -o Acquire::Retries=5 update \
 && DEBIAN_FRONTEND=noninteractive apt-get -o Acquire::Retries=5 install -y --no-install-recommends openssh-server \
 && rm -rf /var/lib/apt/lists/*
RUN mkdir /app \
 && ssh-keygen -q -t ed25519 -N '' -f /app/ssh_host_ed25519_key \
 && chown -R nobody /app \
 && chmod 0600 /app/ssh_host_ed25519_key
COPY sshd_config /app/sshd_config
USER nobody
# Fail the build, not the check, if the configuration is invalid.
RUN /usr/sbin/sshd -t -f /app/sshd_config
EXPOSE 2222
ENTRYPOINT ["/usr/sbin/sshd", "-D", "-e", "-f", "/app/sshd_config"]
