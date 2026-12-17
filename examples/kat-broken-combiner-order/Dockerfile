# Broken: the TLS X25519MLKEM768 secret is X25519 || ML-KEM instead of
# ML-KEM || X25519. kat.x25519mlkem768-decaps and -encaps must fail.
ARG PQASSAY_BASE_REGISTRY=mirror.gcr.io/library
FROM ${PQASSAY_BASE_REGISTRY}/golang:1.27.5@sha256:69a66737734b5ce5a8fd0d5f4a6f2cfa052d4c5771d9617947b0603680551deb AS build
WORKDIR /src
COPY go.mod main.go ./
RUN CGO_ENABLED=0 go build -trimpath -ldflags=-s -o /kat-harness .

FROM scratch
COPY --from=build /kat-harness /kat-harness
USER 65534:65534
ENTRYPOINT ["/kat-harness"]
