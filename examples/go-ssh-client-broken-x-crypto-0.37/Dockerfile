# The same Go SSH client with golang.org/x/crypto pinned to v0.37.0 in
# go.mod: that release has no post-quantum key exchange, so the client
# offers only classical algorithms even on Go 1.27.
ARG PQASSAY_BASE_REGISTRY=mirror.gcr.io/library
FROM ${PQASSAY_BASE_REGISTRY}/golang:1.27.5@sha256:69a66737734b5ce5a8fd0d5f4a6f2cfa052d4c5771d9617947b0603680551deb AS build
WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download
COPY main.go ./
RUN CGO_ENABLED=0 go build -trimpath -ldflags=-s -o /client .

FROM scratch
COPY --from=build /client /client
USER 65534:65534
ENTRYPOINT ["/client"]
