# Reference TLS peers: Java's JSSE (SunJSSE) on two JDK releases.
#
#   target java27: Java 27, which offers X25519MLKEM768 by default (JEP 527).
#   target java21: Java 21 LTS, which has no post-quantum TLS groups. Java 21
#                  is the most widely deployed JDK, so it stands for clients and
#                  servers that have not migrated.
#
# The probe is compiled once for Java 21 and runs unchanged on both. Each
# runtime is cut down with jlink to the modules the probe needs. All images
# are pinned by digest so that runs are reproducible.


# Registry that serves the Docker official images. The digest pins make the
# result identical whichever mirror is used; pqlitmus switches mirrors when
# one is rate-limited.
ARG PQLITMUS_BASE_REGISTRY=mirror.gcr.io/library
FROM ${PQLITMUS_BASE_REGISTRY}/eclipse-temurin:27.0.1.1_4-jdk@sha256:aa7488aba88894cbf34bd8f278353741e7382aaa8e53599a21b74dde45bf5351 AS jdk27
FROM ${PQLITMUS_BASE_REGISTRY}/eclipse-temurin:21.0.13.1_2-jdk@sha256:a23dfdaf46f0fed2a5332565fe504fc02cfe0149ca68f6a58722ab96020cf68d AS jdk21

FROM jdk27 AS probe
COPY src/TlsProbe.java /src/
RUN javac -Xlint:all -Werror --release 21 -d /probe /src/TlsProbe.java

FROM jdk27 AS runtime27
RUN java -version 2>&1 | grep -q '"27\.0\.1' \
 && jlink --add-modules java.base,java.logging --strip-debug --no-man-pages \
      --no-header-files --output /runtime

# In Java 21 the elliptic curve and X25519 key exchange still live in the
# jdk.crypto.ec module (folded into java.base in later releases).
FROM jdk21 AS runtime21
RUN java -version 2>&1 | grep -q '"21\.0\.13' \
 && jlink --add-modules java.base,java.logging,jdk.crypto.ec --strip-debug --no-man-pages \
      --no-header-files --output /runtime

# Distroless: glibc only, no shell, runs as an unprivileged user.
FROM gcr.io/distroless/cc-debian13:nonroot@sha256:147226966a55b5d45e282d5c504872f2b0abcc2ef2a3a7eba44f8e175f872bdd AS java21
COPY --from=runtime21 /runtime /opt/java
COPY --from=probe /probe /opt/probe
LABEL org.opencontainers.image.title="pqlitmus reference peer (Java 21 SunJSSE)"
ENTRYPOINT ["/opt/java/bin/java", "-XX:TieredStopAtLevel=1", "-Xshare:auto", "-cp", "/opt/probe", "TlsProbe"]

FROM gcr.io/distroless/cc-debian13:nonroot@sha256:147226966a55b5d45e282d5c504872f2b0abcc2ef2a3a7eba44f8e175f872bdd AS java27
COPY --from=runtime27 /runtime /opt/java
COPY --from=probe /probe /opt/probe
LABEL org.opencontainers.image.title="pqlitmus reference peer (Java 27 SunJSSE)"
ENTRYPOINT ["/opt/java/bin/java", "-XX:TieredStopAtLevel=1", "-Xshare:auto", "-cp", "/opt/probe", "TlsProbe"]
