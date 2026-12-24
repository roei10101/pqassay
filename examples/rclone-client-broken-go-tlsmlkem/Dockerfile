# Broken: rclone from the Ubuntu 26.04 packages, downloading a file over
# HTTPS as a TLS client. rclone is a Go program built with Go 1.26, but its
# go.mod declares an older Go version, so the build keeps that version's
# default tlsmlkem=0 and offers no X25519MLKEM768. The image starts it
# through a shell script, as client images often do.
# Fix: GODEBUG=tlsmlkem=1 in its environment.
# Registry that serves the Docker official images. The digest pin below makes
# the result identical whichever mirror is used; pqassay switches mirrors
# when one is rate-limited.
ARG PQASSAY_BASE_REGISTRY=mirror.gcr.io/library
FROM ${PQASSAY_BASE_REGISTRY}/ubuntu:26.04@sha256:a8417def3fc37c2d8cf513fe69ef871d415a45a27847779fae461c5047710edd
RUN apt-get -o Acquire::Retries=5 update \
 && DEBIAN_FRONTEND=noninteractive apt-get -o Acquire::Retries=5 install -y --no-install-recommends rclone \
 && rm -rf /var/lib/apt/lists/*
COPY fetch.sh /app/fetch.sh
USER nobody
ENV HOME=/tmp
ENTRYPOINT ["/bin/sh", "/app/fetch.sh"]
