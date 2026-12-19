# Reference TLS peer: the newest OpenSSL series (4.1), built from the
# upstream release, in the peer matrix's tls-probe format.
#
# The main reference stays on OpenSSL 3.5 LTS (reference/openssl-3.5); this
# peer tests against the defaults of the newest release, which reach
# distributions and language runtimes over the following years. The tarball
# is checked against the SHA-256 OpenSSL publishes next to it, and the probe
# is linked statically, so the final image holds one binary. Base images are
# pinned by digest so runs are reproducible.
ARG OPENSSL_VERSION=4.1.1
ARG OPENSSL_SHA256=cb6a1080edd2f71fd0cf785d57df479fe67998aa166151f407cb50e50db8fc62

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
 && ./Configure --prefix=/opt/openssl --libdir=lib no-shared no-docs no-tests no-apps \
 && make -j"$(nproc)" build_libs \
 && make install_dev
COPY tls_probe.c /src/
RUN gcc -O2 -Wall -Wextra -Werror -I/opt/openssl/include -o /tls-probe /src/tls_probe.c \
      /opt/openssl/lib/libssl.a /opt/openssl/lib/libcrypto.a -lpthread \
 && /tls-probe -connect 127.0.0.1:1 | grep -q "\"peer\":\"OpenSSL ${OPENSSL_VERSION}\""

FROM ${PQASSAY_BASE_REGISTRY}/ubuntu:26.04@sha256:a8417def3fc37c2d8cf513fe69ef871d415a45a27847779fae461c5047710edd
ARG OPENSSL_VERSION
COPY --from=build /tls-probe /usr/local/bin/tls-probe
USER 65534:65534
LABEL org.opencontainers.image.title="pqassay reference peer (OpenSSL ${OPENSSL_VERSION})" \
      io.pqassay.upstream-tag="openssl-${OPENSSL_VERSION}"
ENTRYPOINT ["/usr/local/bin/tls-probe"]
