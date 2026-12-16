# Legacy TLS peer: OpenSSL 3.0 without any post-quantum key exchange.
#
# Used to check that a migrated application still falls back to a classical
# key exchange (X25519 or an ECDHE curve) for peers that have not migrated.
# The base image is pinned by digest so that runs are reproducible.
# Registry that serves the Docker official images. The digest pin below makes
# the result identical whichever mirror is used; pqlitmus switches mirrors
# when one is rate-limited.
ARG PQLITMUS_BASE_REGISTRY=mirror.gcr.io/library
FROM ${PQLITMUS_BASE_REGISTRY}/ubuntu:22.04@sha256:f8094bc50f643efc04935a4bc01e4050c7e117cfaefc6653c8215aa876f7762f

RUN apt-get -o Acquire::Retries=5 update \
 && DEBIAN_FRONTEND=noninteractive apt-get -o Acquire::Retries=5 install -y --no-install-recommends openssl \
 && rm -rf /var/lib/apt/lists/* \
 && openssl version | grep -q '^OpenSSL 3\.0\.' \
 && ! openssl list -kem-algorithms 2>/dev/null | grep -qi 'mlkem'

LABEL org.opencontainers.image.title="pqlitmus legacy peer (OpenSSL 3.0, no PQC)"
ENTRYPOINT ["openssl"]
