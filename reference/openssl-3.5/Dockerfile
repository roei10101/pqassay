# Reference TLS peer: OpenSSL 3.5 with native ML-KEM hybrid groups.
#
# Ubuntu 26.04 ships OpenSSL 3.5.x in its main archive. X25519MLKEM768 is
# provided by the default provider; no oqs-provider is involved.
# The base image is pinned by digest so that runs are reproducible.
# Registry that serves the Docker official images. The digest pin below makes
# the result identical whichever mirror is used; pqlitmus switches mirrors
# when one is rate-limited.
ARG PQLITMUS_BASE_REGISTRY=mirror.gcr.io/library
FROM ${PQLITMUS_BASE_REGISTRY}/ubuntu:26.04@sha256:a8417def3fc37c2d8cf513fe69ef871d415a45a27847779fae461c5047710edd

# Acquire::Retries does not cover an index that fails its hash check while
# the Ubuntu mirror is mid-sync ("Mirror sync in progress?"), so the whole
# update is retried a few times before giving up.
RUN for attempt in 1 2 3; do \
      apt-get -o Acquire::Retries=5 update && break; \
      [ "$attempt" = 3 ] && exit 1; \
      echo "apt-get update failed (attempt $attempt), retrying in 20s"; sleep 20; \
    done \
 && DEBIAN_FRONTEND=noninteractive apt-get -o Acquire::Retries=5 install -y --no-install-recommends openssl \
 && rm -rf /var/lib/apt/lists/* \
 && openssl version | grep -q '^OpenSSL 3\.5\.' \
 && openssl list -kem-algorithms | grep -q 'X25519MLKEM768'

LABEL org.opencontainers.image.title="pqlitmus reference peer (OpenSSL 3.5)"
ENTRYPOINT ["openssl"]
