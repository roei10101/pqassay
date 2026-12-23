# Broken: lighttpd with mod_openssl on Ubuntu 26.04 (system OpenSSL 3.5),
# but lighttpd.conf keeps a pre-PQC hardening line that lists the curves:
# ssl.openssl.ssl-conf-cmd = ("Curves" => "X25519:prime256v1:secp384r1").
# Registry that serves the Docker official images. The digest pin below makes
# the result identical whichever mirror is used; pqassay switches mirrors
# when one is rate-limited.
ARG PQASSAY_BASE_REGISTRY=mirror.gcr.io/library
FROM ${PQASSAY_BASE_REGISTRY}/ubuntu:26.04@sha256:a8417def3fc37c2d8cf513fe69ef871d415a45a27847779fae461c5047710edd
RUN apt-get -o Acquire::Retries=5 update \
 && DEBIAN_FRONTEND=noninteractive apt-get -o Acquire::Retries=5 install -y --no-install-recommends lighttpd lighttpd-mod-openssl openssl \
 && rm -rf /var/lib/apt/lists/* \
 && mkdir -p /srv/tls /srv/www \
 && openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes \
      -keyout /srv/tls/key.pem -out /srv/tls/cert.pem \
      -subj /CN=lighttpd-example -days 3650 \
 && chmod 0444 /srv/tls/key.pem \
 && echo hello > /srv/www/index.html
COPY lighttpd.conf /etc/lighttpd/pqassay.conf
USER nobody
EXPOSE 8443
ENTRYPOINT ["lighttpd", "-D", "-f", "/etc/lighttpd/pqassay.conf"]
