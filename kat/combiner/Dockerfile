# Builds kat/combiner/reference.c, the OpenSSL 3.5 program that computes the
# expected values of the hybrid combiner vectors. Only
# tools/gen_combiner_vectors.py uses it.
ARG PQASSAY_BASE_REGISTRY=mirror.gcr.io/library
FROM ${PQASSAY_BASE_REGISTRY}/ubuntu:26.04@sha256:a8417def3fc37c2d8cf513fe69ef871d415a45a27847779fae461c5047710edd
RUN apt-get -o Acquire::Retries=5 update \
 && DEBIAN_FRONTEND=noninteractive apt-get -o Acquire::Retries=5 install -y --no-install-recommends \
      gcc libc6-dev libssl-dev openssl \
 && rm -rf /var/lib/apt/lists/*
COPY reference.c /src/reference.c
RUN gcc -O2 -Wall -Wextra -Werror -o /usr/local/bin/combiner-reference /src/reference.c -lcrypto
USER 65534:65534
ENTRYPOINT ["/usr/local/bin/combiner-reference"]
