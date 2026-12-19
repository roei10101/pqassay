# nginx from Ubuntu 26.04 (OpenSSL 3.5) serving a two-certificate chain, as a
# server with a certificate from a public CA does: an ECDSA P-256 leaf and the
# intermediate CA that issued it. The root signs the intermediate and is not
# sent, as usual.
# Weak: the issuing CA has an ECDSA P-256 key. Chrome plans to distrust P-256
# CA keys of publicly trusted CAs from 2027-03-15; server.certificate-chain
# warns (fails with pqassay.strict.yml).
# Registry that serves the Docker official images. The digest pin below makes
# the result identical whichever mirror is used; pqassay switches mirrors
# when one is rate-limited.
ARG PQASSAY_BASE_REGISTRY=mirror.gcr.io/library
FROM ${PQASSAY_BASE_REGISTRY}/ubuntu:26.04@sha256:a8417def3fc37c2d8cf513fe69ef871d415a45a27847779fae461c5047710edd
RUN apt-get -o Acquire::Retries=5 update \
 && DEBIAN_FRONTEND=noninteractive apt-get -o Acquire::Retries=5 install -y --no-install-recommends nginx-light openssl \
 && rm -rf /var/lib/apt/lists/*
WORKDIR /etc/nginx/tls
RUN printf 'basicConstraints=critical,CA:TRUE\nkeyUsage=critical,keyCertSign,cRLSign\n' > ca.ext \
 && printf 'basicConstraints=CA:FALSE\nextendedKeyUsage=serverAuth\nsubjectAltName=DNS:app\n' > leaf.ext \
 && openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-384 -sha256 -nodes \
      -keyout root-key.pem -out root.pem -subj "/CN=Example Root CA" -days 3650 \
      -addext basicConstraints=critical,CA:TRUE -addext keyUsage=critical,keyCertSign,cRLSign \
 && openssl req -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes \
      -keyout ca-key.pem -out ca.csr -subj "/CN=Example Issuing CA" \
 && openssl x509 -req -in ca.csr -CA root.pem -CAkey root-key.pem -sha256 \
      -days 1825 -extfile ca.ext -out ca.pem \
 && openssl req -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes \
      -keyout key.pem -out leaf.csr -subj /CN=app \
 && openssl x509 -req -in leaf.csr -CA ca.pem -CAkey ca-key.pem -sha256 \
      -days 365 -extfile leaf.ext -out leaf.pem \
 && cat leaf.pem ca.pem > cert.pem \
 && rm root-key.pem ca-key.pem ./*.csr \
 && chmod 0444 key.pem
COPY nginx.conf /etc/nginx/pqassay.conf
USER nobody
EXPOSE 8443
ENTRYPOINT ["nginx", "-c", "/etc/nginx/pqassay.conf"]
