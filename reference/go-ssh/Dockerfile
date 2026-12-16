# Reference SSH peer: Go golang.org/x/crypto/ssh, a second SSH implementation
# next to OpenSSH.
#
# x/crypto/ssh offers mlkem768x25519-sha256 first by default (since Go 1.24)
# and implements no sntrup761: a "ML-KEM only" post-quantum client, unlike
# OpenSSH 9.x. ssh-probe connects once and prints the result as JSON.
# x/crypto is pinned by go.sum; the images are pinned by digest.

# Registry that serves the Docker official images. The digest pins make the
# result identical whichever mirror is used; pqlitmus switches mirrors when
# one is rate-limited.
ARG PQLITMUS_BASE_REGISTRY=mirror.gcr.io/library
FROM ${PQLITMUS_BASE_REGISTRY}/golang:1.27.5@sha256:69a66737734b5ce5a8fd0d5f4a6f2cfa052d4c5771d9617947b0603680551deb AS build
WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download
COPY main.go ./
RUN CGO_ENABLED=0 go build -trimpath -ldflags=-s -o /ssh-probe . \
 && go version | grep -q 'go1\.27\.5 '

FROM scratch
COPY --from=build /ssh-probe /ssh-probe
USER 65534:65534
LABEL org.opencontainers.image.title="pqlitmus SSH reference peer (Go x/crypto/ssh)"
ENTRYPOINT ["/ssh-probe"]
