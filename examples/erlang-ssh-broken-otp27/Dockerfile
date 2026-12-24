# Broken: an SSH server built on Erlang/OTP's ssh application from the
# Ubuntu 26.04 packages (Erlang/OTP 27, ssh 5.2.11). Its key exchange list
# has no post-quantum method: ssh added mlkem768x25519-sha256 in 5.5
# (Erlang/OTP 28.4), and it has never implemented sntrup761x25519-sha512.
# No daemon option fixes it; the fix is a newer Erlang/OTP.
#
# The daemon runs as an unprivileged user under pqassay's hardened container
# settings. The host key is generated at build time and only used inside the
# test network; pqassay's SSH server checks do not log in.
ARG PQASSAY_BASE_REGISTRY=mirror.gcr.io/library
FROM ${PQASSAY_BASE_REGISTRY}/ubuntu:26.04@sha256:a8417def3fc37c2d8cf513fe69ef871d415a45a27847779fae461c5047710edd
RUN apt-get -o Acquire::Retries=5 update \
 && DEBIAN_FRONTEND=noninteractive apt-get -o Acquire::Retries=5 install -y --no-install-recommends \
      erlang-base erlang-ssh erlang-crypto erlang-public-key openssh-client \
 && rm -rf /var/lib/apt/lists/* \
 && mkdir -p /srv/ssh \
 && ssh-keygen -q -t ed25519 -N '' -f /srv/ssh/ssh_host_ed25519_key \
 && chmod 0444 /srv/ssh/ssh_host_ed25519_key
COPY server.escript /app/server.escript
USER nobody
ENV HOME=/tmp
EXPOSE 2222
ENTRYPOINT ["escript", "/app/server.escript"]
