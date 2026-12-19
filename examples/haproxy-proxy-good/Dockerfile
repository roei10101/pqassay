# HAProxy 3.2 LTS as a TLS-terminating reverse proxy in front of the
# application (official haproxy image, trixie variant: Debian 13, system
# OpenSSL 3.5.9).
ARG PQASSAY_BASE_REGISTRY=mirror.gcr.io/library
FROM ${PQASSAY_BASE_REGISTRY}/haproxy:3.2.28-trixie@sha256:1333a4043a1ede2a5573958dc4cd640248c14f67d046b4db25b7d089ab0dc30f
USER root
RUN mkdir -p /usr/local/etc/haproxy/tls \
 && openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes \
      -keyout /tmp/key.pem -out /tmp/cert.pem -subj /CN=haproxy-example -days 3650 \
 && cat /tmp/cert.pem /tmp/key.pem > /usr/local/etc/haproxy/tls/site.pem \
 && rm /tmp/key.pem /tmp/cert.pem \
 && chmod 0444 /usr/local/etc/haproxy/tls/site.pem
COPY haproxy.cfg /usr/local/etc/haproxy/haproxy.cfg
USER haproxy
EXPOSE 8443
ENTRYPOINT ["haproxy", "-W", "-db", "-f", "/usr/local/etc/haproxy/haproxy.cfg"]
