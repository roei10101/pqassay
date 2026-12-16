# Reference TLS peer: BoringSSL, the TLS library of Chrome and Android.
#
# BoringSSL has no releases, so a specific commit is pinned; ADD verifies it.
# Its default groups are X25519MLKEM768, X25519, P-256 and P-384, and its
# default client sends key shares for X25519MLKEM768 and X25519, like
# Chrome. The base image is pinned by digest so that runs are reproducible.
ARG BORINGSSL_COMMIT=7ed38a89a1a489d77f5d1de84c68b0e14d427f4b

# Registry that serves the Docker official images. The digest pin makes the
# result identical whichever mirror is used; pqlitmus switches mirrors when
# one is rate-limited.
ARG PQLITMUS_BASE_REGISTRY=mirror.gcr.io/library
FROM ${PQLITMUS_BASE_REGISTRY}/ubuntu:26.04@sha256:a8417def3fc37c2d8cf513fe69ef871d415a45a27847779fae461c5047710edd AS build
ARG BORINGSSL_COMMIT
RUN apt-get -o Acquire::Retries=5 update \
 && DEBIAN_FRONTEND=noninteractive apt-get -o Acquire::Retries=5 install -y --no-install-recommends \
      cmake ninja-build g++ \
 && rm -rf /var/lib/apt/lists/*
ADD --keep-git-dir=false https://github.com/google/boringssl.git#${BORINGSSL_COMMIT} /boringssl
RUN cmake -S /boringssl -B /build -G Ninja -DCMAKE_BUILD_TYPE=Release -DBUILD_TESTING=OFF \
 && ninja -C /build ssl crypto
COPY tls_probe.c /src/
RUN gcc -O2 -Wall -Wextra -Werror -I/boringssl/include \
      -DBORINGSSL_COMMIT="\"$(echo "${BORINGSSL_COMMIT}" | cut -c1-12)\"" -o /tls-probe /src/tls_probe.c \
      /build/libssl.a /build/libcrypto.a -lstdc++ -lpthread

FROM ${PQLITMUS_BASE_REGISTRY}/ubuntu:26.04@sha256:a8417def3fc37c2d8cf513fe69ef871d415a45a27847779fae461c5047710edd
COPY --from=build /tls-probe /usr/local/bin/tls-probe
USER 65534:65534
LABEL org.opencontainers.image.title="pqlitmus reference peer (BoringSSL)"
ENTRYPOINT ["/usr/local/bin/tls-probe"]
