# Weak: the good migration client (demo-tls-client, system OpenSSL of Ubuntu
# 26.04) with a system-wide OpenSSL configuration that allows TLS 1.3
# session resumption without a key exchange (psk_ke).
# Registry that serves the Docker official images. The digest pin below makes
# the result identical whichever mirror is used; pqassay switches mirrors
# when one is rate-limited.
ARG PQASSAY_BASE_REGISTRY=mirror.gcr.io/library
FROM ${PQASSAY_BASE_REGISTRY}/ubuntu:26.04@sha256:a8417def3fc37c2d8cf513fe69ef871d415a45a27847779fae461c5047710edd AS build
RUN apt-get -o Acquire::Retries=5 update \
 && DEBIAN_FRONTEND=noninteractive apt-get -o Acquire::Retries=5 install -y --no-install-recommends gcc libc6-dev libssl-dev \
 && rm -rf /var/lib/apt/lists/*
WORKDIR /src
COPY client.c .
RUN gcc -O2 -Wall -Wextra -Werror -o demo-tls-client client.c -lssl -lcrypto

FROM ${PQASSAY_BASE_REGISTRY}/ubuntu:26.04@sha256:a8417def3fc37c2d8cf513fe69ef871d415a45a27847779fae461c5047710edd
RUN apt-get -o Acquire::Retries=5 update \
 && DEBIAN_FRONTEND=noninteractive apt-get -o Acquire::Retries=5 install -y --no-install-recommends libssl3t64 \
 && rm -rf /var/lib/apt/lists/*
COPY --from=build /src/demo-tls-client /app/demo-tls-client
COPY openssl.cnf /etc/pqassay-openssl.cnf
ENV OPENSSL_CONF=/etc/pqassay-openssl.cnf
USER nobody
ENTRYPOINT ["/app/demo-tls-client"]
