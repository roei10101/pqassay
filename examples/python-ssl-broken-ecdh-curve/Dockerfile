# Broken: Python 3.15 HTTPS service pinned to one curve with set_ecdh_curve
# (http.server + ssl, OpenSSL 3.5 from Debian 13).
ARG PQLITMUS_BASE_REGISTRY=mirror.gcr.io/library
FROM ${PQLITMUS_BASE_REGISTRY}/python:3.15-slim@sha256:b70a7fb3e60ceaf202ec9643be7d05cfddd334840ec58c54cda64242d743e41d
WORKDIR /app
RUN openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes \
      -keyout key.pem -out cert.pem -subj /CN=python-ssl-example -days 3650 \
 && chmod 0444 key.pem
COPY server.py .
USER nobody
EXPOSE 8443
ENTRYPOINT ["python", "-u", "/app/server.py"]
