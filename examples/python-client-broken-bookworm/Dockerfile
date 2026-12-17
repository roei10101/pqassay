# Broken: the same Python 3.15 client on python:3.15-slim-bookworm
# (Debian 12, OpenSSL 3.0). The code and the Python version are unchanged,
# but OpenSSL 3.0 has no post-quantum groups, so every requests, httpx or
# urllib call from this image stays classical. Fix: use the default
# (trixie) tag.
ARG PQASSAY_BASE_REGISTRY=mirror.gcr.io/library
FROM ${PQASSAY_BASE_REGISTRY}/python:3.15-slim-bookworm@sha256:703fe652e2a2e47adbeaad9e7513221004a80f013c7c2e01a5ddccf2854c43cc
WORKDIR /app
COPY client.py .
USER nobody
ENTRYPOINT ["python", "-u", "/app/client.py"]
