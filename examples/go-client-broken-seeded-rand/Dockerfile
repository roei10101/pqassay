# Go TLS client with crypto/tls defaults (Go 1.27.5), BROKEN: a seeded
# tls.Config.Rand (see rand.go).
ARG PQASSAY_BASE_REGISTRY=mirror.gcr.io/library
FROM ${PQASSAY_BASE_REGISTRY}/golang:1.27.5@sha256:69a66737734b5ce5a8fd0d5f4a6f2cfa052d4c5771d9617947b0603680551deb AS build
WORKDIR /src
COPY go.mod main.go curves.go rand.go ./
RUN CGO_ENABLED=0 go build -trimpath -ldflags=-s -o /client .

FROM scratch
COPY --from=build /client /client
USER 65534:65534
ENTRYPOINT ["/client"]
