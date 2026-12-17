# Perl 5.40 HTTPS service with IO::Socket::SSL from Ubuntu 26.04 packages
# (OpenSSL 3.5).
ARG PQASSAY_BASE_REGISTRY=mirror.gcr.io/library
FROM ${PQASSAY_BASE_REGISTRY}/ubuntu:26.04@sha256:a8417def3fc37c2d8cf513fe69ef871d415a45a27847779fae461c5047710edd
RUN apt-get -o Acquire::Retries=5 update \
 && DEBIAN_FRONTEND=noninteractive apt-get -o Acquire::Retries=5 install -y --no-install-recommends \
      libio-socket-ssl-perl openssl \
 && rm -rf /var/lib/apt/lists/*
WORKDIR /app
RUN openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes \
      -keyout key.pem -out cert.pem -subj /CN=perl-example -days 3650 \
 && chmod 0444 key.pem
COPY server.pl .
USER nobody
EXPOSE 8443
ENTRYPOINT ["perl", "/app/server.pl"]
