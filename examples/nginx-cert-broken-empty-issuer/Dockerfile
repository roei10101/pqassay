# nginx from Ubuntu 26.04 (OpenSSL 3.5) with a correct post-quantum group
# list and a self-signed certificate whose subject and issuer names are
# empty (the name is only in a critical subjectAltName), as some appliances
# and Go programs generate. OpenSSL and Go accept it; Java refuses to parse
# a certificate with an empty issuer, so Java clients cannot connect.
# Broken: the Java rows of the peer matrix fail, and must name the
# certificate rather than the key exchange.
# Registry that serves the Docker official images. The digest pin below makes
# the result identical whichever mirror is used; pqassay switches mirrors
# when one is rate-limited.
ARG PQASSAY_BASE_REGISTRY=mirror.gcr.io/library
FROM ${PQASSAY_BASE_REGISTRY}/ubuntu:26.04@sha256:a8417def3fc37c2d8cf513fe69ef871d415a45a27847779fae461c5047710edd
RUN apt-get -o Acquire::Retries=5 update \
 && DEBIAN_FRONTEND=noninteractive apt-get -o Acquire::Retries=5 install -y --no-install-recommends nginx-light openssl \
 && rm -rf /var/lib/apt/lists/*
WORKDIR /etc/nginx/tls
RUN openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-384 -sha384 -nodes \
      -keyout key.pem -out cert.pem -subj / -days 3650 \
      -addext basicConstraints=critical,CA:FALSE -addext keyUsage=critical,digitalSignature \
      -addext extendedKeyUsage=serverAuth -addext subjectAltName=critical,DNS:app \
 && chmod 0444 key.pem
COPY nginx.conf /etc/nginx/pqassay.conf
USER nobody
EXPOSE 8443
ENTRYPOINT ["nginx", "-c", "/etc/nginx/pqassay.conf"]
