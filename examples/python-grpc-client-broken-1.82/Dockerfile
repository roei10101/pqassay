# BROKEN on purpose: the same client on grpcio 1.82.0. Up to 1.82, gRPC core
# set a single ephemeral curve, P-256, so the client offers only P-256: no
# X25519MLKEM768 and not even X25519. Upgrading grpcio is the fix.
ARG PQASSAY_BASE_REGISTRY=mirror.gcr.io/library
FROM ${PQASSAY_BASE_REGISTRY}/python:3.14-slim@sha256:03d49e06b761277805c529646a538515c22d7b1e2240fc62b704b0e027a2ae2e
WORKDIR /app
COPY requirements.txt .
RUN pip install --no-cache-dir --require-hashes --only-binary :all: -r requirements.txt
COPY client.py .
USER nobody
ENTRYPOINT ["python", "-I", "-u", "/app/client.py"]
