# Broken example: the C harness on OpenSSL 3.5 of kat-good-openssl, but the
# wrapper always uses ML-KEM-768, whatever size is asked for. The
# ML-KEM-512 and ML-KEM-1024 checks fail; ML-KEM-768 passes.
ARG PQLITMUS_BASE_REGISTRY=mirror.gcr.io/library
FROM ${PQLITMUS_BASE_REGISTRY}/ubuntu:26.04@sha256:a8417def3fc37c2d8cf513fe69ef871d415a45a27847779fae461c5047710edd AS build
RUN apt-get -o Acquire::Retries=5 update \
 && DEBIAN_FRONTEND=noninteractive apt-get -o Acquire::Retries=5 install -y --no-install-recommends \
      gcc libc6-dev libssl-dev libjson-c-dev \
 && rm -rf /var/lib/apt/lists/*
COPY harness.c /src/harness.c
RUN gcc -O2 -Wall -Wextra -Werror -o /kat-harness /src/harness.c -lcrypto -ljson-c

FROM ${PQLITMUS_BASE_REGISTRY}/ubuntu:26.04@sha256:a8417def3fc37c2d8cf513fe69ef871d415a45a27847779fae461c5047710edd
RUN apt-get -o Acquire::Retries=5 update \
 && DEBIAN_FRONTEND=noninteractive apt-get -o Acquire::Retries=5 install -y --no-install-recommends \
      libssl3t64 libjson-c5 \
 && rm -rf /var/lib/apt/lists/*
COPY --from=build /kat-harness /usr/local/bin/kat-harness
USER 65534:65534
ENTRYPOINT ["/usr/local/bin/kat-harness"]
