# Build and run demo-tls-server against the system OpenSSL of Ubuntu 26.04.
# Same server as good-mldsa-dual-cert, but it does 100 ms of blocking work
# before every handshake (server.c, HANDSHAKE_DELAY_US), so its median
# handshake time is far over the 50 ms budget in pqassay.yml.
# Registry that serves the Docker official images. The digest pin below makes
# the result identical whichever mirror is used; pqassay switches mirrors
# when one is rate-limited.
ARG PQASSAY_BASE_REGISTRY=mirror.gcr.io/library
FROM ${PQASSAY_BASE_REGISTRY}/ubuntu:26.04@sha256:a8417def3fc37c2d8cf513fe69ef871d415a45a27847779fae461c5047710edd AS build
RUN apt-get -o Acquire::Retries=5 update \
 && DEBIAN_FRONTEND=noninteractive apt-get -o Acquire::Retries=5 install -y --no-install-recommends gcc libc6-dev libssl-dev openssl \
 && rm -rf /var/lib/apt/lists/*
WORKDIR /src
COPY server.c .
RUN gcc -O2 -Wall -Wextra -Werror -o demo-tls-server server.c -lssl -lcrypto \
 && openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes \
      -keyout key.pem -out cert.pem -subj /CN=demo-tls-server -days 3650 \
 && openssl req -x509 -newkey mldsa65 -nodes \
      -keyout mldsa-key.pem -out mldsa-cert.pem -subj /CN=demo-tls-server -days 3650

FROM ${PQASSAY_BASE_REGISTRY}/ubuntu:26.04@sha256:a8417def3fc37c2d8cf513fe69ef871d415a45a27847779fae461c5047710edd
RUN apt-get -o Acquire::Retries=5 update \
 && DEBIAN_FRONTEND=noninteractive apt-get -o Acquire::Retries=5 install -y --no-install-recommends libssl3t64 \
 && rm -rf /var/lib/apt/lists/*
WORKDIR /app
COPY --from=build /src/demo-tls-server /src/cert.pem /src/key.pem /src/mldsa-cert.pem /src/mldsa-key.pem /app/
RUN chmod 0444 /app/key.pem /app/mldsa-key.pem
USER nobody
EXPOSE 4433
ENTRYPOINT ["/app/demo-tls-server", "4433"]
