# Reference SSH peers that run behind ssh-relay: Dropbear, the SSH
# implementation of most embedded Linux systems (OpenWrt, Buildroot, many
# routers and IoT devices), and PuTTY, the most widely used SSH client on
# Windows.
#
#   target dropbear-2025: Dropbear 2025.89 (Ubuntu 26.04). Offers
#                         sntrup761x25519-sha512 first, then
#                         mlkem768x25519-sha256, then classical methods.
#   target dropbear-2020: Dropbear 2020.81 (Ubuntu 22.04). Classical only:
#                         curve25519, ECDH and diffie-hellman-group14.
#   target putty-0.83:    PuTTY 0.83 plink (Ubuntu 26.04), client only.
#                         Offers sntrup761x25519 first, then
#                         mlkem768x25519, mlkem1024nistp384 and
#                         mlkem768nistp256, then classical methods.
#
# None of them can configure or log the key exchange method from the command
# line, so the probe runs them behind ssh-relay (relay/), a byte-for-byte TCP relay
# that records the clear-text KEXINIT proposals; see dropbear-probe.
# All base images are pinned by digest so that runs are reproducible.

# Registry that serves the Docker official images. The digest pins make the
# result identical whichever mirror is used; pqlitmus switches mirrors when
# one is rate-limited.
ARG PQLITMUS_BASE_REGISTRY=mirror.gcr.io/library
FROM ${PQLITMUS_BASE_REGISTRY}/golang:1.27.5@sha256:69a66737734b5ce5a8fd0d5f4a6f2cfa052d4c5771d9617947b0603680551deb AS relay
WORKDIR /src
COPY relay/go.mod relay/main.go ./
RUN CGO_ENABLED=0 go build -trimpath -ldflags=-s -o /ssh-relay . \
 && go version | grep -q 'go1\.27\.5 '

FROM ${PQLITMUS_BASE_REGISTRY}/ubuntu:26.04@sha256:a8417def3fc37c2d8cf513fe69ef871d415a45a27847779fae461c5047710edd AS dropbear-2025
RUN apt-get -o Acquire::Retries=5 update \
 && DEBIAN_FRONTEND=noninteractive apt-get -o Acquire::Retries=5 install -y --no-install-recommends dropbear-bin \
 && rm -rf /var/lib/apt/lists/* \
 && useradd --uid 10001 --home-dir /tmp/pqlitmus --no-create-home --shell /bin/sh pqlitmus \
 && dropbear -V 2>&1 | grep -q 'v2025\.89$'
COPY --from=relay /ssh-relay /usr/local/bin/ssh-relay
COPY dropbear-probe /usr/local/bin/dropbear-probe
ENV DBCLIENT_OPTS="-o BatchMode=yes -o PasswordAuthentication=no"
USER 65534:65534
LABEL org.opencontainers.image.title="pqlitmus SSH reference peer (Dropbear 2025.89)"
ENTRYPOINT ["/bin/sh", "/usr/local/bin/dropbear-probe"]

FROM ${PQLITMUS_BASE_REGISTRY}/ubuntu:22.04@sha256:f8094bc50f643efc04935a4bc01e4050c7e117cfaefc6653c8215aa876f7762f AS dropbear-2020
RUN apt-get -o Acquire::Retries=5 update \
 && DEBIAN_FRONTEND=noninteractive apt-get -o Acquire::Retries=5 install -y --no-install-recommends dropbear-bin \
 && rm -rf /var/lib/apt/lists/* \
 && useradd --uid 10001 --home-dir /tmp/pqlitmus --no-create-home --shell /bin/sh pqlitmus \
 && dropbear -V 2>&1 | grep -q 'v2020\.81$'
COPY --from=relay /ssh-relay /usr/local/bin/ssh-relay
COPY dropbear-probe /usr/local/bin/dropbear-probe
# dbclient 2020.81 has no -o options. Without a key or a terminal it tries
# empty passwords before giving up, which the server under test sees as
# failed password logins.
ENV DBCLIENT_OPTS=""
USER 65534:65534
LABEL org.opencontainers.image.title="pqlitmus SSH reference peer (Dropbear 2020.81, classical)"
ENTRYPOINT ["/bin/sh", "/usr/local/bin/dropbear-probe"]

FROM ${PQLITMUS_BASE_REGISTRY}/ubuntu:26.04@sha256:a8417def3fc37c2d8cf513fe69ef871d415a45a27847779fae461c5047710edd AS putty-0.83
RUN apt-get -o Acquire::Retries=5 update \
 && DEBIAN_FRONTEND=noninteractive apt-get -o Acquire::Retries=5 install -y --no-install-recommends putty-tools \
 && rm -rf /var/lib/apt/lists/* \
 && plink -V | grep -q '^plink: Release 0\.83$'
COPY --from=relay /ssh-relay /usr/local/bin/ssh-relay
COPY putty-probe /usr/local/bin/putty-probe
USER 65534:65534
LABEL org.opencontainers.image.title="pqlitmus SSH reference peer (PuTTY 0.83)"
ENTRYPOINT ["/bin/sh", "/usr/local/bin/putty-probe"]
