# Builds kat/combiner/reference.c, the program that computes the expected
# values of the hybrid combiner vectors. Only tools/gen_combiner_vectors.py
# uses it, and the self-test job combiner-vectors checks that it reproduces
# the vendored files byte for byte.
#
# It links against OpenSSL built from the upstream release tarball (verified
# against the SHA-256 OpenSSL publishes), not a distribution package, so the
# vectors depend only on pinned inputs. The version is pinned here on its
# own: the vectors do not change with an OpenSSL patch release, and the
# weekly bump of the reference peers must not force a regeneration.
ARG OPENSSL_VERSION=3.5.10
ARG OPENSSL_SHA256=809c73022dfbda5dc7c6c6908cb838d59cbbace61c02f4e6b5cbf0b3c456ca03
ARG PQASSAY_BASE_REGISTRY=mirror.gcr.io/library
FROM ${PQASSAY_BASE_REGISTRY}/ubuntu:26.04@sha256:a8417def3fc37c2d8cf513fe69ef871d415a45a27847779fae461c5047710edd AS build
ARG OPENSSL_VERSION
ARG OPENSSL_SHA256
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
 && ./Configure --prefix=/opt/openssl --libdir=lib no-docs no-tests '-Wl,-rpath,/opt/openssl/lib' \
 && make -j"$(nproc)" \
 && make install_sw
COPY reference.c /src/reference.c
RUN gcc -O2 -Wall -Wextra -Werror -I/opt/openssl/include -L/opt/openssl/lib \
      -Wl,-rpath,/opt/openssl/lib -o /opt/openssl/bin/combiner-reference /src/reference.c -lcrypto

FROM ${PQASSAY_BASE_REGISTRY}/ubuntu:26.04@sha256:a8417def3fc37c2d8cf513fe69ef871d415a45a27847779fae461c5047710edd
ARG OPENSSL_VERSION
COPY --from=build /opt/openssl/lib /opt/openssl/lib
COPY --from=build /opt/openssl/bin /opt/openssl/bin
ENV PATH=/opt/openssl/bin:$PATH
# Fail the build unless the program runs on the pinned release.
RUN openssl version | grep -q "^OpenSSL ${OPENSSL_VERSION} " \
 && openssl list -kem-algorithms | grep -q 'X25519MLKEM768'
USER 65534:65534
ENTRYPOINT ["/opt/openssl/bin/combiner-reference"]
