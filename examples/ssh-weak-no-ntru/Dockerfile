# Weak: ML-KEM hybrid and classical fallback are both there, but the NTRU
# Prime hybrid was dropped. OpenSSH 9.0-9.8 clients (for example Ubuntu 24.04
# LTS) were post-quantum against the old server and now silently fall back to
# a classical key exchange. Some policies drop sntrup761 on purpose (it is not
# a NIST algorithm), so pqlitmus warns by default and fails in strict mode.
#
# OpenSSH server running as an unprivileged user, so that it works under the
# hardened container settings pqlitmus applies (no capabilities, read-only
# root file system). The host key is generated at build time and only used
# inside the test network.
ARG PQLITMUS_BASE_REGISTRY=mirror.gcr.io/library
FROM ${PQLITMUS_BASE_REGISTRY}/ubuntu:26.04@sha256:a8417def3fc37c2d8cf513fe69ef871d415a45a27847779fae461c5047710edd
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
