# Caddy 2.11 (built with Go 1.27) terminating TLS, official caddy image.
ARG PQASSAY_BASE_REGISTRY=mirror.gcr.io/library
# A throwaway self-signed certificate; the caddy image has no openssl.
FROM ${PQASSAY_BASE_REGISTRY}/ubuntu:26.04@sha256:a8417def3fc37c2d8cf513fe69ef871d415a45a27847779fae461c5047710edd AS cert
RUN apt-get -o Acquire::Retries=5 update \
 && DEBIAN_FRONTEND=noninteractive apt-get -o Acquire::Retries=5 install -y --no-install-recommends openssl \
 && openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes \
      -keyout /key.pem -out /cert.pem -subj /CN=caddy-example -days 3650 \
 && chmod 0444 /key.pem

FROM ${PQASSAY_BASE_REGISTRY}/caddy:2.11.9@sha256:ba5419d52b77fc3e52d78418342ed27f009d9d36dbae790d12a5dfbbde1b4ab7
COPY --from=cert /cert.pem /key.pem /etc/caddy/tls/
COPY Caddyfile /etc/caddy/Caddyfile
# Caddy keeps its state under XDG_DATA_HOME and XDG_CONFIG_HOME; the root
# file system is read-only under pqassay.
ENV XDG_DATA_HOME=/tmp/data XDG_CONFIG_HOME=/tmp/config
USER nobody
EXPOSE 8443
ENTRYPOINT ["caddy", "run", "--config", "/etc/caddy/Caddyfile", "--adapter", "caddyfile"]
