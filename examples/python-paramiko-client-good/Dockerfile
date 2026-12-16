# Good migration: a Python SSH client on paramiko 5.1 and cryptography 51,
# which offer mlkem768x25519-sha256 first and keep classical fallbacks.
ARG PQLITMUS_BASE_REGISTRY=mirror.gcr.io/library
FROM ${PQLITMUS_BASE_REGISTRY}/python:3.15-slim@sha256:b70a7fb3e60ceaf202ec9643be7d05cfddd334840ec58c54cda64242d743e41d
COPY requirements.txt /app/requirements.txt
RUN pip install --no-cache-dir --require-hashes --only-binary :all: -r /app/requirements.txt
COPY client.py /app/client.py
USER nobody
ENTRYPOINT ["python", "-I", "/app/client.py"]
