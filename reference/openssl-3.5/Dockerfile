# Reference TLS peer: OpenSSL 3.5 LTS built from the upstream release.
#
# Built from the release tarball published by the OpenSSL project, so the
# reference carries no distribution patches and its version is exactly the
# upstream tag. The download is checked against the SHA-256 that OpenSSL
# publishes next to it (openssl-<version>.tar.gz.sha256). X25519MLKEM768 is
# provided by the default provider; no oqs-provider is involved.
#
# Configure options: ssl-trace is off upstream by default and pqassay needs
# `s_server -trace` to see the groups a client offers; no-docs and no-tests
# only skip work. Base images are pinned by digest so runs are reproducible.
ARG OPENSSL_VERSION=3.5.10
ARG OPENSSL_SHA256=809c73022dfbda5dc7c6c6908cb838d59cbbace61c02f4e6b5cbf0b3c456ca03

# Registry that serves the Docker official images. The digest pin makes the
# result identical whichever mirror is used; pqassay switches mirrors when
# one is rate-limited.
ARG PQASSAY_BASE_REGISTRY=mirror.gcr.io/library
FROM ${PQASSAY_BASE_REGISTRY}/ubuntu:26.04@sha256:a8417def3fc37c2d8cf513fe69ef871d415a45a27847779fae461c5047710edd AS build
ARG OPENSSL_VERSION
ARG OPENSSL_SHA256

# Acquire::Retries does not cover an index that fails its hash check while
# the Ubuntu mirror is mid-sync ("Mirror sync in progress?"), so the whole
# update is retried a few times before giving up.
RUN for attempt in 1 2 3; do \
      apt-get -o Acquire::Retries=5 update && break; \
      [ "$attempt" = 3 ] && exit 1; \
      echo "apt-get update failed (attempt $attempt), retrying in 20s"; sleep 20; \
    done \
 && DEBIAN_FRONTEND=noninteractive apt-get -o Acquire::Retries=5 install -y --no-install-recommends \
      ca-certificates curl gcc make perl libc6-dev \
 && rm -rf /var/lib/apt/lists/*
# Downloaded with curl rather than ADD: ADD gives up on the first network
# error (a TLS handshake timeout broke a CI run), curl retries. The tarball
# must match the SHA-256 that OpenSSL publishes next to it.
RUN mkdir -p /src \
 && curl -fsSL --retry 5 --retry-all-errors --retry-delay 10 --connect-timeout 30 \
      -o /src/openssl.tar.gz \
      "https://github.com/openssl/openssl/releases/download/openssl-${OPENSSL_VERSION}/openssl-${OPENSSL_VERSION}.tar.gz" \
 && echo "${OPENSSL_SHA256}  /src/openssl.tar.gz" | sha256sum -c -
RUN tar -xzf /src/openssl.tar.gz -C /src \
 && cd /src/openssl-${OPENSSL_VERSION} \
 && ./Configure --prefix=/opt/openssl --openssldir=/opt/openssl/ssl --libdir=lib \
      enable-ssl-trace no-docs no-tests '-Wl,-rpath,/opt/openssl/lib' \
 && make -j"$(nproc)" \
 && make install_sw install_ssldirs \
 && rm -rf /opt/openssl/lib/*.a /opt/openssl/include

FROM ${PQASSAY_BASE_REGISTRY}/ubuntu:26.04@sha256:a8417def3fc37c2d8cf513fe69ef871d415a45a27847779fae461c5047710edd
ARG OPENSSL_VERSION
COPY --from=build /opt/openssl /opt/openssl
ENV PATH=/opt/openssl/bin:$PATH
# Fail the build unless the binary is the pinned release and has the hybrid
# group and the trace support pqassay relies on.
RUN openssl version | grep -q "^OpenSSL ${OPENSSL_VERSION} " \
 && openssl list -kem-algorithms | grep -q 'X25519MLKEM768' \
 && openssl s_server -help 2>&1 | grep -q -- '-trace'

LABEL org.opencontainers.image.title="pqassay reference peer (OpenSSL ${OPENSSL_VERSION})" \
      io.pqassay.upstream-tag="openssl-${OPENSSL_VERSION}"
ENTRYPOINT ["openssl"]
