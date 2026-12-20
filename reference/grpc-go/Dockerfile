# Reference gRPC server for the client role: grpc-go on Go crypto/tls.
#
# Go has offered X25519MLKEM768 by default since Go 1.24; -groups limits
# the groups for the interop and fallback probes. Modules are pinned by
# go.sum, both images by digest.

# Registry that serves the Docker official images. The digest pins make the
# result identical whichever mirror is used; pqassay switches mirrors when
# one is rate-limited.
ARG PQASSAY_BASE_REGISTRY=mirror.gcr.io/library
FROM ${PQASSAY_BASE_REGISTRY}/golang:1.27.5@sha256:69a66737734b5ce5a8fd0d5f4a6f2cfa052d4c5771d9617947b0603680551deb AS build
WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download
COPY main.go ./
RUN CGO_ENABLED=0 go build -trimpath -ldflags=-s -o /grpc-probe . \
 && go version | grep -q 'go1\.27\.5 '

FROM scratch
COPY --from=build /grpc-probe /grpc-probe
USER 65534:65534
LABEL org.opencontainers.image.title="pqassay reference gRPC server (grpc-go)"
ENTRYPOINT ["/grpc-probe"]
