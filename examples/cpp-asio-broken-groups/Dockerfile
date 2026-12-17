# Broken: the same Boost.Asio service on OpenSSL 3.5, but it pins a pre-PQC
# groups list through ctx.native_handle() (see tls_groups.hpp).
ARG PQASSAY_BASE_REGISTRY=mirror.gcr.io/library
FROM ${PQASSAY_BASE_REGISTRY}/ubuntu:26.04@sha256:a8417def3fc37c2d8cf513fe69ef871d415a45a27847779fae461c5047710edd AS build
RUN apt-get -o Acquire::Retries=5 update \
 && DEBIAN_FRONTEND=noninteractive apt-get -o Acquire::Retries=5 install -y --no-install-recommends \
      g++ libboost-dev libssl-dev openssl \
 && rm -rf /var/lib/apt/lists/*
WORKDIR /src
COPY server.cpp tls_groups.hpp ./
RUN g++ -std=c++20 -O2 -o /server server.cpp -lssl -lcrypto \
 && openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes \
      -keyout /key.pem -out /cert.pem -subj /CN=cpp-asio-example -days 3650 \
 && chmod 0444 /key.pem

FROM ${PQASSAY_BASE_REGISTRY}/ubuntu:26.04@sha256:a8417def3fc37c2d8cf513fe69ef871d415a45a27847779fae461c5047710edd
RUN apt-get -o Acquire::Retries=5 update \
 && DEBIAN_FRONTEND=noninteractive apt-get -o Acquire::Retries=5 install -y --no-install-recommends libssl3t64 \
 && rm -rf /var/lib/apt/lists/*
COPY --from=build /server /app/server
COPY --from=build /cert.pem /key.pem /app/
USER nobody
EXPOSE 8443
ENTRYPOINT ["/app/server"]
