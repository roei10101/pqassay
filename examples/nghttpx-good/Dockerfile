# Good: nghttpx (nghttp2-proxy 1.68 from the Ubuntu 26.04 packages, OpenSSL
# 3.5) with the hybrid group first in its own --groups list. Without it,
# nghttpx uses its own classical list (see nghttpx-broken-default).
# Registry that serves the Docker official images. The digest pin below makes
# the result identical whichever mirror is used; pqassay switches mirrors
# when one is rate-limited.
ARG PQASSAY_BASE_REGISTRY=mirror.gcr.io/library
FROM ${PQASSAY_BASE_REGISTRY}/ubuntu:26.04@sha256:a8417def3fc37c2d8cf513fe69ef871d415a45a27847779fae461c5047710edd
RUN apt-get -o Acquire::Retries=5 update \
 && DEBIAN_FRONTEND=noninteractive apt-get -o Acquire::Retries=5 install -y --no-install-recommends nghttp2-proxy openssl \
 && rm -rf /var/lib/apt/lists/* \
 && mkdir -p /srv/tls \
 && openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes \
      -keyout /srv/tls/key.pem -out /srv/tls/cert.pem \
      -subj /CN=nghttpx-example -days 3650 \
 && chmod 0444 /srv/tls/key.pem
USER nobody
EXPOSE 8443
# Everything on the command line; --conf=/dev/null skips the package's
# /etc/nghttpx/nghttpx.conf. No backend runs: the checks only need the TLS
# handshake.
CMD ["nghttpx", "--conf=/dev/null", "--groups=X25519MLKEM768/X25519:P-256:P-384", "--frontend=0.0.0.0,8443", "--backend=127.0.0.1,8080", "--errorlog-file=/dev/stderr", "--accesslog-file=/dev/null", "/srv/tls/key.pem", "/srv/tls/cert.pem"]
