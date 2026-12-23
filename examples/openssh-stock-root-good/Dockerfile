# OpenSSH 10.2 from Ubuntu 26.04 set up the way the distribution ships it:
# sshd starts as root on port 22 and, for every connection, chroots to
# /run/sshd and switches to its own user (privilege separation). Images
# from vendors often work like this and cannot be changed.
# pqassay's default container restrictions (every capability dropped) let
# it start but make it drop every client before the key exchange
# (pqassay.strict-sandbox.yml: an error whose hint names the capabilities);
# pqassay.yml grants exactly those, and the post-quantum checks pass.
# Registry that serves the Docker official images. The digest pin below makes
# the result identical whichever mirror is used; pqassay switches mirrors
# when one is rate-limited.
ARG PQASSAY_BASE_REGISTRY=mirror.gcr.io/library
FROM ${PQASSAY_BASE_REGISTRY}/ubuntu:26.04@sha256:a8417def3fc37c2d8cf513fe69ef871d415a45a27847779fae461c5047710edd
RUN apt-get -o Acquire::Retries=5 update \
 && DEBIAN_FRONTEND=noninteractive apt-get -o Acquire::Retries=5 install -y --no-install-recommends openssh-server \
 && rm -rf /var/lib/apt/lists/* \
 && ssh-keygen -A \
 && mkdir -p /run/sshd
EXPOSE 22
CMD ["/usr/sbin/sshd", "-D", "-e"]
