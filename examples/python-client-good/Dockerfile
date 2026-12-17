# Python 3.15 TLS client (ssl module, OpenSSL 3.5 from Debian 13: the
# default python:3.15-slim tag is trixie).
ARG PQASSAY_BASE_REGISTRY=mirror.gcr.io/library
FROM ${PQASSAY_BASE_REGISTRY}/python:3.15-slim@sha256:b70a7fb3e60ceaf202ec9643be7d05cfddd334840ec58c54cda64242d743e41d
WORKDIR /app
COPY client.py .
USER nobody
ENTRYPOINT ["python", "-u", "/app/client.py"]
