# nginx from Ubuntu 26.04 (OpenSSL 3.5) set up the way the distribution
# ships it: started as root, it writes /run/nginx.pid and /var/lib/nginx,
# changes their owner and switches its workers to www-data. Images from
# vendors often work like this and cannot be changed.
# pqassay's default container restrictions (read-only root, every capability
# dropped) stop it at start-up (pqassay.strict-sandbox.yml: an error whose
# hint names the exceptions); pqassay.yml grants exactly those exceptions,
# and the post-quantum checks pass.
# Registry that serves the Docker official images. The digest pin below makes
# the result identical whichever mirror is used; pqassay switches mirrors
# when one is rate-limited.
ARG PQASSAY_BASE_REGISTRY=mirror.gcr.io/library
FROM ${PQASSAY_BASE_REGISTRY}/ubuntu:26.04@sha256:a8417def3fc37c2d8cf513fe69ef871d415a45a27847779fae461c5047710edd
RUN apt-get -o Acquire::Retries=5 update \
 && DEBIAN_FRONTEND=noninteractive apt-get -o Acquire::Retries=5 install -y --no-install-recommends nginx-light openssl \
 && rm -rf /var/lib/apt/lists/* \
 && rm -f /etc/nginx/sites-enabled/default \
 && openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes \
      -keyout /etc/nginx/key.pem -out /etc/nginx/cert.pem -subj /CN=app -days 3650
COPY tls.conf /etc/nginx/conf.d/tls.conf
EXPOSE 8443
CMD ["nginx", "-g", "daemon off;"]
