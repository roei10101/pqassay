# Reference SSH peers: libssh, the C library behind many SSH clients and
# servers that are not OpenSSH (curl's SFTP/SCP, KDE, GNOME, Ansible's
# pylibssh, libvirt, many appliances).
#
#   target libssh-0.12: libssh 0.12.2, built from the upstream tag against
#                       Ubuntu 26.04's OpenSSL 3.5. Prefers
#                       sntrup761x25519 and ML-KEM hybrids
#                       (mlkem768x25519, mlkem768nistp256,
#                       mlkem1024nistp384); an independent implementation
#                       of the hybrid key exchange on OpenSSL's ML-KEM.
#   target libssh-0.11: libssh 0.11.3 as packaged in Ubuntu 26.04 LTS:
#                       classical key exchange only. What libssh-based
#                       software on the current LTS release offers.
#
# libssh-probe (libssh-probe.c) has the interface and JSON output of the Go
# ssh-probe: it connects once (client) or accepts one login (-serve).
# All base images are pinned by digest and the libssh tag by commit.

# Registry that serves the Docker official images. The digest pins make the
# result identical whichever mirror is used; pqlitmus switches mirrors when
# one is rate-limited.
ARG PQLITMUS_BASE_REGISTRY=mirror.gcr.io/library
ARG UBUNTU=ubuntu:26.04@sha256:a8417def3fc37c2d8cf513fe69ef871d415a45a27847779fae461c5047710edd

FROM ${PQLITMUS_BASE_REGISTRY}/${UBUNTU} AS build-0.12
ARG LIBSSH_TAG=libssh-0.12.2
ARG LIBSSH_COMMIT=07430deb9b97b751ec5ea5a7fc307f40bf042e0a
RUN apt-get -o Acquire::Retries=5 update \
 && DEBIAN_FRONTEND=noninteractive apt-get -o Acquire::Retries=5 install -y --no-install-recommends \
      ca-certificates git cmake make gcc libc6-dev libssl-dev zlib1g-dev pkg-config \
 && rm -rf /var/lib/apt/lists/*
RUN git clone --quiet --depth 1 --branch "$LIBSSH_TAG" https://gitlab.com/libssh/libssh-mirror.git /src/libssh \
 && test "$(git -C /src/libssh rev-parse HEAD)" = "$LIBSSH_COMMIT" \
 && cmake -S /src/libssh -B /src/build -DCMAKE_BUILD_TYPE=Release -DCMAKE_INSTALL_PREFIX=/opt/libssh \
      -DWITH_EXAMPLES=OFF -DUNIT_TESTING=OFF -DCLIENT_TESTING=OFF -DWITH_GSSAPI=OFF \
      -DWITH_SFTP=OFF -DWITH_PCAP=OFF -DWITH_SERVER=ON >/dev/null \
 && cmake --build /src/build -j"$(nproc)" >/dev/null \
 && cmake --install /src/build >/dev/null
COPY libssh-probe.c /src/
RUN gcc -O2 -Wall -Wextra -Werror -Wno-deprecated-declarations -o /libssh-probe /src/libssh-probe.c \
      -I/opt/libssh/include -L/opt/libssh/lib -Wl,-rpath,/opt/libssh/lib -lssh

FROM ${PQLITMUS_BASE_REGISTRY}/${UBUNTU} AS libssh-0.12
RUN apt-get -o Acquire::Retries=5 update \
 && DEBIAN_FRONTEND=noninteractive apt-get -o Acquire::Retries=5 install -y --no-install-recommends \
      libssl3t64 zlib1g \
 && rm -rf /var/lib/apt/lists/*
COPY --from=build-0.12 /opt/libssh/lib /opt/libssh/lib
COPY --from=build-0.12 /libssh-probe /usr/local/bin/libssh-probe
RUN libssh-probe 2>&1 | grep -q usage && ldd /usr/local/bin/libssh-probe | grep -q '/opt/libssh/lib/libssh.so'
USER 65534:65534
LABEL org.opencontainers.image.title="pqlitmus SSH reference peer (libssh 0.12.2)"
ENTRYPOINT ["/usr/local/bin/libssh-probe"]

FROM ${PQLITMUS_BASE_REGISTRY}/${UBUNTU} AS build-0.11
RUN apt-get -o Acquire::Retries=5 update \
 && DEBIAN_FRONTEND=noninteractive apt-get -o Acquire::Retries=5 install -y --no-install-recommends \
      gcc libc6-dev libssh-dev \
 && rm -rf /var/lib/apt/lists/* \
 && dpkg-query -W -f='${Version}' libssh-dev | grep -q '^0\.11\.3-'
COPY libssh-probe.c /src/
RUN gcc -O2 -Wall -Wextra -Werror -Wno-deprecated-declarations -o /libssh-probe /src/libssh-probe.c -lssh

FROM ${PQLITMUS_BASE_REGISTRY}/${UBUNTU} AS libssh-0.11
RUN apt-get -o Acquire::Retries=5 update \
 && DEBIAN_FRONTEND=noninteractive apt-get -o Acquire::Retries=5 install -y --no-install-recommends libssh-4 \
 && rm -rf /var/lib/apt/lists/* \
 && dpkg-query -W -f='${Version}' libssh-4 | grep -q '^0\.11\.3-'
COPY --from=build-0.11 /libssh-probe /usr/local/bin/libssh-probe
USER 65534:65534
LABEL org.opencontainers.image.title="pqlitmus SSH reference peer (libssh 0.11.3, classical)"
ENTRYPOINT ["/usr/local/bin/libssh-probe"]
