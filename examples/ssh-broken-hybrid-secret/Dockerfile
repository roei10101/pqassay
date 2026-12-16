# Broken: a Go SSH server (golang.org/x/crypto/ssh v0.62.0) whose
# mlkem768x25519-sha256 implementation combines the two shared secrets with
# SHA3-256 instead of SHA-256. Algorithm negotiation succeeds and every field
# has the right length, so a test that only checks the negotiated name passes;
# the derived keys are wrong, so no real client can connect. This is the kind
# of bug seen in independent implementations of new hybrid key exchanges.
#
# The bug is applied as a patch to the vendored library (see
# hybrid-secret-sha3.patch); main.go itself is an ordinary server.
ARG PQLITMUS_BASE_REGISTRY=mirror.gcr.io/library
FROM ${PQLITMUS_BASE_REGISTRY}/golang:1.26@sha256:5f240956f965ebed294243ca174e775f8357e25d3a7bce8923d69c0909b08f7f AS build
WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download
COPY main.go hybrid-secret-sha3.patch ./
RUN go mod vendor \
 && git apply --verbose hybrid-secret-sha3.patch \
 && CGO_ENABLED=0 go build -mod=vendor -trimpath -o /demo-ssh-server .

FROM scratch
COPY --from=build /demo-ssh-server /demo-ssh-server
USER 65534:65534
EXPOSE 2222
ENTRYPOINT ["/demo-ssh-server", "2222"]
