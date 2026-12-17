# Reference TLS peer: Go crypto/tls.
#
# Go has offered X25519MLKEM768 by default since Go 1.24. Running this image
# with GODEBUG=tlsmlkem=0 restores the pre-1.24 defaults (classical groups
# only), which is how Go clients and servers that have not migrated behave.
# Both images are pinned by digest so that runs are reproducible.

# Registry that serves the Docker official images. The digest pins make the
# result identical whichever mirror is used; pqassay switches mirrors when
# one is rate-limited.
ARG PQASSAY_BASE_REGISTRY=mirror.gcr.io/library
FROM ${PQASSAY_BASE_REGISTRY}/golang:1.27.5@sha256:69a66737734b5ce5a8fd0d5f4a6f2cfa052d4c5771d9617947b0603680551deb AS build
WORKDIR /src
COPY go.mod main.go hybridshare.go servershare.go bench.go ./
RUN CGO_ENABLED=0 go build -trimpath -ldflags=-s -o /tls-probe . \
 && go version | grep -q 'go1\.27\.5 '

FROM scratch
COPY --from=build /tls-probe /tls-probe
USER 65534:65534
LABEL org.opencontainers.image.title="pqassay reference peer (Go crypto/tls)"
ENTRYPOINT ["/tls-probe"]
