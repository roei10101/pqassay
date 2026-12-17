# naive-tls-client (broken: never validates the server's key share).
# Registry that serves the Docker official images. The digest pin makes the
# result identical whichever mirror is used; pqlitmus switches mirrors when
# one is rate-limited.
ARG PQLITMUS_BASE_REGISTRY=mirror.gcr.io/library
FROM ${PQLITMUS_BASE_REGISTRY}/golang:1.27.5@sha256:69a66737734b5ce5a8fd0d5f4a6f2cfa052d4c5771d9617947b0603680551deb AS build
WORKDIR /src
COPY go.mod main.go ./
RUN CGO_ENABLED=0 go build -trimpath -ldflags=-s -o /naive-tls-client .

FROM scratch
COPY --from=build /naive-tls-client /naive-tls-client
USER 65534:65534
ENTRYPOINT ["/naive-tls-client"]
