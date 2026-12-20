# An HTTP/3 client on quic-go (Go 1.27.5). Modules pinned by go.sum.
ARG PQASSAY_BASE_REGISTRY=mirror.gcr.io/library
FROM ${PQASSAY_BASE_REGISTRY}/golang:1.27.5@sha256:69a66737734b5ce5a8fd0d5f4a6f2cfa052d4c5771d9617947b0603680551deb AS build
WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download
COPY main.go ./
RUN CGO_ENABLED=0 go build -trimpath -ldflags=-s -o /quic-client .

FROM scratch
COPY --from=build /quic-client /quic-client
USER 65534:65534
ENTRYPOINT ["/quic-client"]
