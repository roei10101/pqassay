# pqassay as one container, for running the checks on a machine without
# Python or a clone of this repository. It drives the host's Docker daemon
# through its socket: the application, the reference peers and the test
# clients run as sibling containers on the host, exactly as in the GitHub
# Action. See docs/usage.md ("Run with Docker only") for the command.
ARG PQASSAY_BASE_REGISTRY=mirror.gcr.io/library
FROM ${PQASSAY_BASE_REGISTRY}/ubuntu:26.04@sha256:a8417def3fc37c2d8cf513fe69ef871d415a45a27847779fae461c5047710edd
# Python runs pqassay; the Docker CLI and buildx talk to the host's daemon
# (docker.io also brings a daemon, which this image never starts).
RUN apt-get -o Acquire::Retries=5 update \
 && DEBIAN_FRONTEND=noninteractive apt-get -o Acquire::Retries=5 install -y --no-install-recommends \
      python3 docker.io docker-buildx ca-certificates \
 && rm -rf /var/lib/apt/lists/*
COPY checks /opt/pqassay/checks
COPY reference /opt/pqassay/reference
COPY compliance /opt/pqassay/compliance
COPY schema /opt/pqassay/schema
COPY kat /opt/pqassay/kat
# Temporary files that pqassay mounts into containers must have the same
# path on the host, because the host's daemon resolves mount paths: run
# with -v /tmp/pqassay:/tmp/pqassay (pqassay checks that it is mounted).
ENV TMPDIR=/tmp/pqassay \
    PQASSAY_RUNNER_IMAGE=1 \
    PYTHONDONTWRITEBYTECODE=1
WORKDIR /work
ENTRYPOINT ["python3", "/opt/pqassay/checks/pqassay.py"]
