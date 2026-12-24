# BROKEN (one curve, see server.py): a Python HTTPS service on Ubuntu 26.04 (OpenSSL 3.5) that keeps its data in
# PostgreSQL: it connects to the database when it starts and exits if it
# cannot, as most real services do. pqassay.yml starts PostgreSQL next to it
# as service-db.
ARG PQASSAY_BASE_REGISTRY=mirror.gcr.io/library
FROM ${PQASSAY_BASE_REGISTRY}/ubuntu:26.04@sha256:a8417def3fc37c2d8cf513fe69ef871d415a45a27847779fae461c5047710edd
RUN apt-get -o Acquire::Retries=5 update \
 && DEBIAN_FRONTEND=noninteractive apt-get -o Acquire::Retries=5 install -y --no-install-recommends \
      python3 python3-psycopg2 openssl \
 && rm -rf /var/lib/apt/lists/* \
 && mkdir -p /app \
 && openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes \
      -keyout /app/key.pem -out /app/cert.pem -subj /CN=postgres-service-example -days 3650 \
 && chmod 0444 /app/key.pem
COPY server.py /app/server.py
USER nobody
EXPOSE 8443
ENTRYPOINT ["python3", "-u", "/app/server.py"]
