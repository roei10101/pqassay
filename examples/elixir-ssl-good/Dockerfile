# Elixir 1.20 on Erlang/OTP 29 (ssl 11.8), official elixir image. Since
# ssl 11.7 (OTP 29), x25519mlkem768 is the most preferred default group.
# The ssl application uses OpenSSL (3.5.10 in this image) only through the
# crypto application; the TLS protocol itself is OTP's own code.
ARG PQASSAY_BASE_REGISTRY=mirror.gcr.io/library
FROM ${PQASSAY_BASE_REGISTRY}/elixir:1.20-otp-29-slim@sha256:88ed0635dc7159f4429349e4b941f06df01deb3e998d75f30386594f2ec19d3b
WORKDIR /app
COPY server.exs tls_groups.exs ./
ENV HOME=/tmp
USER nobody
EXPOSE 8443
ENTRYPOINT ["elixir", "server.exs"]
