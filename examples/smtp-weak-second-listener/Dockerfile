# Dovecot 2.4 SMTP submission service (RFC 6409) from Ubuntu 26.04 (system
# OpenSSL 3.5) as the TLS server under test, reached with the SMTP STARTTLS
# command (RFC 3207).
# Registry that serves the Docker official images. The digest pin below makes
# the result identical whichever mirror is used; pqassay switches mirrors
# when one is rate-limited.
ARG PQASSAY_BASE_REGISTRY=mirror.gcr.io/library
FROM ${PQASSAY_BASE_REGISTRY}/ubuntu:26.04@sha256:a8417def3fc37c2d8cf513fe69ef871d415a45a27847779fae461c5047710edd
RUN apt-get -o Acquire::Retries=5 update \
 && DEBIAN_FRONTEND=noninteractive apt-get -o Acquire::Retries=5 install -y --no-install-recommends dovecot-submissiond openssl \
 && rm -rf /var/lib/apt/lists/* \
 && mkdir -p /etc/pqassay \
 && openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes \
      -keyout /etc/pqassay/key.pem -out /etc/pqassay/cert.pem \
      -subj /CN=mail-example -days 3650 \
 && chown dovecot /etc/pqassay/key.pem \
 && chmod 0600 /etc/pqassay/key.pem
COPY dovecot.conf dovecot-mx.conf users start.sh /etc/pqassay/
# Dovecot runs without root: every process as the dovecot user, its state
# in /tmp (the container's only writable directory) and no chroot.
USER dovecot
EXPOSE 1587 1025
ENTRYPOINT ["sh", "/etc/pqassay/start.sh"]
