# Good migration: a Python gRPC service on grpcio 1.86.1. Since grpcio 1.83,
# gRPC core (BoringSSL) offers and accepts X25519MLKEM768, then X25519,
# P-256, P-384 and P-521.
ARG PQASSAY_BASE_REGISTRY=mirror.gcr.io/library
FROM ${PQASSAY_BASE_REGISTRY}/python:3.14-slim@sha256:03d49e06b761277805c529646a538515c22d7b1e2240fc62b704b0e027a2ae2e
WORKDIR /app
COPY requirements.txt .
RUN pip install --no-cache-dir --require-hashes --only-binary :all: -r requirements.txt \
 && openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes \
      -keyout key.pem -out cert.pem -subj /CN=python-grpc-example -days 3650 \
 && chmod 0444 key.pem
COPY server.py .
USER nobody
EXPOSE 50051
ENTRYPOINT ["python", "-I", "-u", "/app/server.py"]
