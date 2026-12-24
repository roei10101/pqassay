# Broken: etcd from the Ubuntu 26.04 packages (3.5.16) serving clients over
# TLS. The image's OpenSSL 3.5 does not matter: etcd is a Go program, and
# although it is built with Go 1.25, its go.mod declares go 1.22, so the
# build keeps that version's default tlsmlkem=0 (no X25519MLKEM768).
# Fix: GODEBUG=tlsmlkem=1 in its environment.
# Registry that serves the Docker official images. The digest pin below makes
# the result identical whichever mirror is used; pqassay switches mirrors
# when one is rate-limited.
ARG PQASSAY_BASE_REGISTRY=mirror.gcr.io/library
FROM ${PQASSAY_BASE_REGISTRY}/ubuntu:26.04@sha256:a8417def3fc37c2d8cf513fe69ef871d415a45a27847779fae461c5047710edd
RUN apt-get -o Acquire::Retries=5 update \
 && DEBIAN_FRONTEND=noninteractive apt-get -o Acquire::Retries=5 install -y --no-install-recommends etcd-server openssl \
 && rm -rf /var/lib/apt/lists/* \
 && mkdir -p /srv/tls \
 && openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes \
      -keyout /srv/tls/key.pem -out /srv/tls/cert.pem \
      -subj /CN=etcd-example -days 3650 \
 && chmod 0444 /srv/tls/key.pem
USER nobody
EXPOSE 2379
ENTRYPOINT ["etcd", "--data-dir", "/tmp/etcd", \
            "--listen-client-urls", "https://0.0.0.0:2379", \
            "--advertise-client-urls", "https://localhost:2379", \
            "--listen-peer-urls", "http://127.0.0.1:2380", \
            "--cert-file", "/srv/tls/cert.pem", "--key-file", "/srv/tls/key.pem"]
