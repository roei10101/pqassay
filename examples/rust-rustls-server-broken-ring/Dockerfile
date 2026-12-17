# rustls 0.23 HTTPS-style service (versions fixed by Cargo.lock).
ARG PQLITMUS_BASE_REGISTRY=mirror.gcr.io/library
FROM ${PQLITMUS_BASE_REGISTRY}/rust:1.100.1@sha256:df62ac7989cb1de3fe91497ed50fdb5148534baafcb75bdabef0a5f7b965f7a2 AS build
WORKDIR /src
COPY Cargo.toml Cargo.lock ./
COPY src ./src
RUN cargo build --release --locked

# The distroless image has no openssl command; a throwaway stage makes the
# self-signed test certificate.
FROM ${PQLITMUS_BASE_REGISTRY}/ubuntu:26.04@sha256:a8417def3fc37c2d8cf513fe69ef871d415a45a27847779fae461c5047710edd AS cert
RUN for attempt in 1 2 3; do \
      apt-get -o Acquire::Retries=5 update && break; \
      [ "$attempt" = 3 ] && exit 1; sleep 20; \
    done \
 && DEBIAN_FRONTEND=noninteractive apt-get -o Acquire::Retries=5 install -y --no-install-recommends openssl \
 && openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes \
      -keyout /key.pem -out /cert.pem -subj /CN=rustls-example -days 3650

# Distroless: glibc and libgcc only, no shell, runs as an unprivileged user.
FROM gcr.io/distroless/cc-debian13:nonroot@sha256:147226966a55b5d45e282d5c504872f2b0abcc2ef2a3a7eba44f8e175f872bdd
COPY --from=build /src/target/release/rustls-server-example /app/server
COPY --from=cert --chmod=0444 /cert.pem /key.pem /app/
EXPOSE 8443
ENTRYPOINT ["/app/server"]
