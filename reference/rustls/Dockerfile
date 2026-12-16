# Reference TLS peer: rustls with the aws-lc-rs crypto provider.
#
# rustls offers X25519MLKEM768 with aws-lc-rs. The exact crate versions are
# fixed by Cargo.lock, and both images are pinned by digest so that runs are
# reproducible.

# Registry that serves the Docker official images. The digest pins make the
# result identical whichever mirror is used; pqlitmus switches mirrors when
# one is rate-limited.
ARG PQLITMUS_BASE_REGISTRY=mirror.gcr.io/library
FROM ${PQLITMUS_BASE_REGISTRY}/rust:1.100.1@sha256:df62ac7989cb1de3fe91497ed50fdb5148534baafcb75bdabef0a5f7b965f7a2 AS build
WORKDIR /src
COPY Cargo.toml Cargo.lock ./
COPY src ./src
RUN cargo build --release --locked \
 && rustc --version | grep -q '^rustc 1\.100\.1 '

# Distroless: glibc and libgcc only, no shell, runs as an unprivileged user.
FROM gcr.io/distroless/cc-debian13:nonroot@sha256:147226966a55b5d45e282d5c504872f2b0abcc2ef2a3a7eba44f8e175f872bdd
COPY --from=build /src/target/release/tls-probe /tls-probe
LABEL org.opencontainers.image.title="pqlitmus reference peer (rustls)"
ENTRYPOINT ["/tls-probe"]
