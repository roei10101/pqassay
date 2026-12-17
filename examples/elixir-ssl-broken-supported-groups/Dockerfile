# Broken: Elixir 1.20 on Erlang/OTP 29, but the server pins a pre-PQC
# supported_groups list (see tls_groups.exs).
ARG PQASSAY_BASE_REGISTRY=mirror.gcr.io/library
FROM ${PQASSAY_BASE_REGISTRY}/elixir:1.20-otp-29-slim@sha256:88ed0635dc7159f4429349e4b941f06df01deb3e998d75f30386594f2ec19d3b
WORKDIR /app
COPY server.exs tls_groups.exs ./
ENV HOME=/tmp
USER nobody
EXPOSE 8443
ENTRYPOINT ["elixir", "server.exs"]
