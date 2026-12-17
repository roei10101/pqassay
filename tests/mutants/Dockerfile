# The mutation corpus server: examples/good-migration with settings from build args.
# Registry that serves the Docker official images. The digest pin below makes
# the result identical whichever mirror is used; pqlitmus switches mirrors
# when one is rate-limited.
ARG PQLITMUS_BASE_REGISTRY=mirror.gcr.io/library
FROM ${PQLITMUS_BASE_REGISTRY}/ubuntu:26.04@sha256:a8417def3fc37c2d8cf513fe69ef871d415a45a27847779fae461c5047710edd AS build
RUN apt-get -o Acquire::Retries=5 update \
 && DEBIAN_FRONTEND=noninteractive apt-get -o Acquire::Retries=5 install -y --no-install-recommends gcc libc6-dev libssl-dev openssl \
 && rm -rf /var/lib/apt/lists/*
WORKDIR /src
COPY server.c .
# One mutant per image; see mutants.json. Defaults are good-migration's.
ARG TLS_GROUPS="X25519MLKEM768 / X25519:P-256"
ARG SERVER_PREFERENCE=0
ARG MIN_PROTO=TLS1_2_VERSION
ARG MAX_PROTO=0
RUN gcc -O2 -Wall -Wextra -Werror \
      "-DTLS_GROUPS=\"$TLS_GROUPS\"" "-DUSE_SERVER_PREFERENCE=$SERVER_PREFERENCE" \
      "-DMIN_PROTO=$MIN_PROTO" "-DMAX_PROTO=$MAX_PROTO" -o demo-tls-server server.c -lssl -lcrypto \
 && openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes \
      -keyout key.pem -out cert.pem -subj /CN=demo-tls-server -days 3650

FROM ${PQLITMUS_BASE_REGISTRY}/ubuntu:26.04@sha256:a8417def3fc37c2d8cf513fe69ef871d415a45a27847779fae461c5047710edd
RUN apt-get -o Acquire::Retries=5 update \
 && DEBIAN_FRONTEND=noninteractive apt-get -o Acquire::Retries=5 install -y --no-install-recommends libssl3t64 \
 && rm -rf /var/lib/apt/lists/*
WORKDIR /app
COPY --from=build /src/demo-tls-server /src/cert.pem /src/key.pem /app/
RUN chmod 0444 /app/key.pem
USER nobody
EXPOSE 4433
ENTRYPOINT ["/app/demo-tls-server", "4433"]
