# Haskell HTTPS service on the pure-Haskell tls package (GHC 9.14).
ARG PQASSAY_BASE_REGISTRY=mirror.gcr.io/library
FROM ${PQASSAY_BASE_REGISTRY}/haskell:9.14.1-slim-bookworm@sha256:c81e5b148480cd1b72da75b948d49e513787b6f5f768de981a9ef81f82f55e17 AS build
WORKDIR /src
COPY pqassay-example.cabal cabal.project ./
RUN cabal update && cabal build --only-dependencies exe:server
COPY *.hs ./
RUN cabal install --installdir=/out --install-method=copy exe:server

FROM ${PQASSAY_BASE_REGISTRY}/ubuntu:26.04@sha256:a8417def3fc37c2d8cf513fe69ef871d415a45a27847779fae461c5047710edd
RUN apt-get -o Acquire::Retries=5 update \
 && DEBIAN_FRONTEND=noninteractive apt-get -o Acquire::Retries=5 install -y --no-install-recommends libgmp10 openssl \
 && rm -rf /var/lib/apt/lists/*
WORKDIR /app
COPY --from=build /out/server /app/server
RUN openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes \
      -keyout key.pem -out cert.pem -subj /CN=haskell-example -days 3650 \
 && chmod 0444 key.pem
USER nobody
EXPOSE 8443
ENTRYPOINT ["/app/server"]
