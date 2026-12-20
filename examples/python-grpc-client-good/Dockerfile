# Good migration: a Python gRPC client on grpcio 1.86.1. Since grpcio 1.83,
# gRPC core (BoringSSL) offers X25519MLKEM768 first, then X25519, P-256,
# P-384 and P-521.
ARG PQASSAY_BASE_REGISTRY=mirror.gcr.io/library
FROM ${PQASSAY_BASE_REGISTRY}/python:3.14-slim@sha256:03d49e06b761277805c529646a538515c22d7b1e2240fc62b704b0e027a2ae2e
WORKDIR /app
COPY requirements.txt .
RUN pip install --no-cache-dir --require-hashes --only-binary :all: -r requirements.txt
COPY client.py .
USER nobody
ENTRYPOINT ["python", "-I", "-u", "/app/client.py"]
