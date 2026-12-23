# A Python TLS server shipped as a PyInstaller one-file binary, as vendors
# ship command-line tools and agents. At start-up such a binary unpacks the
# Python runtime and its shared libraries (libssl, libcrypto, _ssl) to a
# directory under /tmp and loads them from there.
# pqassay mounts /tmp noexec by default, so the binary cannot start
# (pqassay.strict-sandbox.yml: an error whose hint names exec-tmp);
# pqassay.yml sets exec-tmp: true, and the post-quantum checks pass.
# Registry that serves the Docker official images. The digest pin below makes
# the result identical whichever mirror is used; pqassay switches mirrors
# when one is rate-limited.
ARG PQASSAY_BASE_REGISTRY=mirror.gcr.io/library
FROM ${PQASSAY_BASE_REGISTRY}/ubuntu:26.04@sha256:a8417def3fc37c2d8cf513fe69ef871d415a45a27847779fae461c5047710edd AS build
RUN apt-get -o Acquire::Retries=5 update \
 && DEBIAN_FRONTEND=noninteractive apt-get -o Acquire::Retries=5 install -y --no-install-recommends python3 python3-venv libpython3.14 binutils \
 && rm -rf /var/lib/apt/lists/*
RUN python3 -m venv /venv && /venv/bin/pip install --no-cache-dir pyinstaller==6.22.3
COPY server.py /src/server.py
RUN cd /src && /venv/bin/pyinstaller --onefile --name tls-server server.py

FROM ${PQASSAY_BASE_REGISTRY}/ubuntu:26.04@sha256:a8417def3fc37c2d8cf513fe69ef871d415a45a27847779fae461c5047710edd
COPY --from=build /src/dist/tls-server /usr/local/bin/tls-server
RUN apt-get -o Acquire::Retries=5 update \
 && DEBIAN_FRONTEND=noninteractive apt-get -o Acquire::Retries=5 install -y --no-install-recommends openssl \
 && rm -rf /var/lib/apt/lists/* \
 && mkdir -p /srv/tls \
 && openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes \
      -keyout /srv/tls/key.pem -out /srv/tls/cert.pem -subj /CN=app -days 3650 \
 && chmod 0444 /srv/tls/key.pem
USER nobody
EXPOSE 8443
ENTRYPOINT ["/usr/local/bin/tls-server"]
