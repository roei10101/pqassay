# Broken: the same server on Erlang/OTP 28 (OTP 28.5, ssl 11.6), the
# elixir:1.20-otp-28 images. OTP 28 implements x25519mlkem768 and has it in
# its default groups, but last, after x25519 and the NIST curves. A client
# that sends key shares for both X25519MLKEM768 and X25519 (OpenSSL 3.5,
# Chrome/BoringSSL, Go, rustls) gets X25519: the hybrid is used only by a
# client that offers nothing else. OTP 29 (ssl 11.7) made it the most
# preferred group. Fix: OTP 29, or on OTP 28 set
#   supported_groups: [:x25519mlkem768, :x25519, :secp256r1, :secp384r1]
ARG PQASSAY_BASE_REGISTRY=mirror.gcr.io/library
FROM ${PQASSAY_BASE_REGISTRY}/elixir:1.20-otp-28-slim@sha256:55653a6276a95281bd8e04750be4c63d9c04c0e0a6965ce1e84426ee5942b247
WORKDIR /app
COPY server.exs tls_groups.exs ./
ENV HOME=/tmp
USER nobody
EXPOSE 8443
ENTRYPOINT ["elixir", "server.exs"]
