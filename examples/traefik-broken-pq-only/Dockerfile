# Broken: Traefik 3.8 configured as its own start-up warning suggests,
# post-quantum only, which locks out clients without PQC (dynamic.yml).
ARG PQASSAY_BASE_REGISTRY=mirror.gcr.io/library
# A throwaway self-signed certificate; the traefik image has no openssl.
FROM ${PQASSAY_BASE_REGISTRY}/ubuntu:26.04@sha256:a8417def3fc37c2d8cf513fe69ef871d415a45a27847779fae461c5047710edd AS cert
RUN apt-get -o Acquire::Retries=5 update \
 && DEBIAN_FRONTEND=noninteractive apt-get -o Acquire::Retries=5 install -y --no-install-recommends openssl \
 && openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes \
      -keyout /key.pem -out /cert.pem -subj /CN=traefik-example -days 3650 \
 && chmod 0444 /key.pem

FROM ${PQASSAY_BASE_REGISTRY}/traefik:v3.8.2@sha256:941d9c397e4e3a22376d0c7d188c441375f42ff6314330a67ab9ea5a21c32968
COPY --from=cert /cert.pem /key.pem /etc/traefik/tls/
COPY traefik.yml dynamic.yml /etc/traefik/
USER nobody
EXPOSE 8443
ENTRYPOINT ["traefik", "--configfile=/etc/traefik/traefik.yml"]
