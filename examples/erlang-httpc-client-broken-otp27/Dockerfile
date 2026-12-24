# Broken: an Erlang TLS client (httpc from inets) on the Ubuntu 26.04
# packages, Erlang/OTP 27.3 (ssl 11.2). Erlang's ssl application does not
# take its groups from the image's OpenSSL 3.5, and it added X25519MLKEM768
# only in ssl 11.5 (Erlang/OTP 28.3), so no option fixes it here; the fix is
# a newer Erlang/OTP.
#
# The client connects once to $PQASSAY_HOST:$PQASSAY_PORT, trusts the CA in
# $PQASSAY_CA_FILE and exits 0 only after a 200 response.
ARG PQASSAY_BASE_REGISTRY=mirror.gcr.io/library
FROM ${PQASSAY_BASE_REGISTRY}/ubuntu:26.04@sha256:a8417def3fc37c2d8cf513fe69ef871d415a45a27847779fae461c5047710edd
RUN apt-get -o Acquire::Retries=5 update \
 && DEBIAN_FRONTEND=noninteractive apt-get -o Acquire::Retries=5 install -y --no-install-recommends \
      erlang-base erlang-inets erlang-ssl erlang-public-key erlang-crypto \
 && rm -rf /var/lib/apt/lists/*
COPY client.escript /app/client.escript
USER nobody
ENV HOME=/tmp
ENTRYPOINT ["escript", "/app/client.escript"]
