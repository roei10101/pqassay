# OpenResty 1.31 (nginx + LuaJIT) HTTPS service. OpenResty ships its own
# OpenSSL build (openresty-openssl3, 3.5.10 in this image) instead of the
# distribution's, so the Debian release under it does not decide PQC support.
# Pulled through Google's Docker Hub mirror (same digest): Docker Hub itself
# refuses or challenges CI runners at times, and this image has no
# PQASSAY_BASE_REGISTRY fallback, as it is not a Docker official image.
FROM mirror.gcr.io/openresty/openresty:1.31.9.1-2-bookworm@sha256:4e9c3324d331ce8ddb5359c7573db3415cbc539cfc65017b11ebcf1547483824
# The bundled OpenSSL has no openssl.cnf, so req gets a minimal one.
RUN mkdir -p /etc/openresty/tls \
 && printf '[req]\ndistinguished_name = dn\n[dn]\n' > /tmp/req.cnf \
 && /usr/local/openresty/openssl3/bin/openssl req -config /tmp/req.cnf \
      -x509 -newkey ec \
      -pkeyopt ec_paramgen_curve:P-256 -nodes \
      -keyout /etc/openresty/tls/key.pem -out /etc/openresty/tls/cert.pem \
      -subj /CN=openresty-example -days 3650 \
 && chmod 0444 /etc/openresty/tls/key.pem \
 && rm /tmp/req.cnf
COPY nginx.conf /etc/openresty/pqassay.conf
USER nobody
EXPOSE 8443
ENTRYPOINT ["openresty", "-c", "/etc/openresty/pqassay.conf"]
