# A Dockerfile whose last stage is not the server, as in many projects:
# CI builds stage "certificate" with `docker build --output` to publish the
# server certificate, and the image that ships is stage "release". A plain
# `docker build` makes the certificate stage, an image with no server in
# it, so pqassay.yml names the stage to check with `target: release`.
#
# Stage "noble" is the same server on Ubuntu 24.04, whose OpenSSL 3.0 has
# no post-quantum groups: pqassay.broken.yml checks it with
# `target: noble`, and the suggested fix (Ubuntu 26.04) edits that stage.
# Registry that serves the Docker official images. The digest pins below
# make the result identical whichever mirror is used; pqassay switches
# mirrors when one is rate-limited.
ARG PQASSAY_BASE_REGISTRY=mirror.gcr.io/library
FROM ${PQASSAY_BASE_REGISTRY}/ubuntu:24.04@sha256:b70dd3c4c01054b2d52f59986b17a9b070612a0a8eee1bc8a8dde885bd120e18 AS noble
RUN apt-get -o Acquire::Retries=5 update \
 && DEBIAN_FRONTEND=noninteractive apt-get -o Acquire::Retries=5 install -y --no-install-recommends openssl \
 && rm -rf /var/lib/apt/lists/* \
 && mkdir -p /srv/tls \
 && openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes \
      -keyout /srv/tls/key.pem -out /srv/tls/cert.pem \
      -subj /CN=openssl-example -days 3650 \
 && chmod 0444 /srv/tls/key.pem
USER nobody
EXPOSE 8443
ENTRYPOINT ["openssl", "s_server", "-accept", "8443", "-cert", "/srv/tls/cert.pem", "-key", "/srv/tls/key.pem", "-www"]

FROM ${PQASSAY_BASE_REGISTRY}/ubuntu:26.04@sha256:a8417def3fc37c2d8cf513fe69ef871d415a45a27847779fae461c5047710edd AS release
RUN apt-get -o Acquire::Retries=5 update \
 && DEBIAN_FRONTEND=noninteractive apt-get -o Acquire::Retries=5 install -y --no-install-recommends openssl \
 && rm -rf /var/lib/apt/lists/* \
 && mkdir -p /srv/tls \
 && openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes \
      -keyout /srv/tls/key.pem -out /srv/tls/cert.pem \
      -subj /CN=openssl-example -days 3650 \
 && chmod 0444 /srv/tls/key.pem
USER nobody
EXPOSE 8443
ENTRYPOINT ["openssl", "s_server", "-accept", "8443", "-cert", "/srv/tls/cert.pem", "-key", "/srv/tls/key.pem", "-www"]

FROM scratch AS certificate
COPY --from=release /srv/tls/cert.pem /
