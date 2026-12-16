# Broken: encapsulation keys with unreduced coefficients are accepted
# (no FIPS 203 modulus check). kat.mlkem768-encaps must fail.
ARG PQLITMUS_BASE_REGISTRY=mirror.gcr.io/library
FROM ${PQLITMUS_BASE_REGISTRY}/golang:1.27.5@sha256:69a66737734b5ce5a8fd0d5f4a6f2cfa052d4c5771d9617947b0603680551deb AS build
WORKDIR /src
COPY go.mod main.go ./
RUN CGO_ENABLED=0 go build -trimpath -ldflags=-s -o /kat-harness .

FROM scratch
COPY --from=build /kat-harness /kat-harness
USER 65534:65534
ENTRYPOINT ["/kat-harness"]
