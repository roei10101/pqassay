# The client mutation corpus: examples/client-good-migration with settings from build args.
# Registry that serves the Docker official images. The digest pin below makes
# the result identical whichever mirror is used; pqlitmus switches mirrors
# when one is rate-limited.
ARG PQLITMUS_BASE_REGISTRY=mirror.gcr.io/library
FROM ${PQLITMUS_BASE_REGISTRY}/ubuntu:26.04@sha256:a8417def3fc37c2d8cf513fe69ef871d415a45a27847779fae461c5047710edd AS build
RUN apt-get -o Acquire::Retries=5 update \
 && DEBIAN_FRONTEND=noninteractive apt-get -o Acquire::Retries=5 install -y --no-install-recommends gcc libc6-dev libssl-dev \
 && rm -rf /var/lib/apt/lists/*
WORKDIR /src
COPY client.c .
# One mutant per image; see mutants.json. Defaults are client-good-migration's.
ARG TLS_GROUPS="X25519MLKEM768:X25519:P-256"
ARG MIN_PROTO=TLS1_2_VERSION
ARG MAX_PROTO=0
ARG ALWAYS_EXIT_ZERO=0
RUN gcc -O2 -Wall -Wextra -Werror \
      "-DTLS_GROUPS=\"$TLS_GROUPS\"" "-DMIN_PROTO=$MIN_PROTO" "-DMAX_PROTO=$MAX_PROTO" \
      "-DALWAYS_EXIT_ZERO=$ALWAYS_EXIT_ZERO" -o demo-tls-client client.c -lssl -lcrypto

FROM ${PQLITMUS_BASE_REGISTRY}/ubuntu:26.04@sha256:a8417def3fc37c2d8cf513fe69ef871d415a45a27847779fae461c5047710edd
RUN apt-get -o Acquire::Retries=5 update \
 && DEBIAN_FRONTEND=noninteractive apt-get -o Acquire::Retries=5 install -y --no-install-recommends libssl3t64 \
 && rm -rf /var/lib/apt/lists/*
COPY --from=build /src/demo-tls-client /app/demo-tls-client
USER nobody
ENTRYPOINT ["/app/demo-tls-client"]
