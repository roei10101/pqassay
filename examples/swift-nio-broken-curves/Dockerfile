# Broken: the same Swift server, deployed with a curve list from before
# post-quantum groups (TLS_CURVES below). Setting curves replaces
# BoringSSL's defaults, so X25519MLKEM768 is never negotiated. Fix: unset
# it, or put x25519_mlkem768 first. The build stage is identical to
# swift-nio-good.
ARG PQASSAY_BASE_REGISTRY=mirror.gcr.io/library
FROM ${PQASSAY_BASE_REGISTRY}/swift:6.4.4-noble@sha256:bebbd782deedca01bba833c13bc9c59fdedfe021d6ef297d257e2ea316998a64 AS build
WORKDIR /src
COPY Package.swift Package.resolved ./
# SwiftPM clones every dependency from GitHub and gives up on the first
# connection error; CI runners occasionally get "Couldn't connect to
# server" for one of several parallel clones. Retry the whole resolve.
RUN for attempt in 1 2 3; do \
      swift package resolve && exit 0; \
      echo "swift package resolve failed (attempt $attempt of 3)"; sleep $((attempt * 10)); \
    done; exit 1
COPY Sources ./Sources
RUN swift build -c release --static-swift-stdlib \
 && cp "$(swift build -c release --show-bin-path)/Server" /server \
 && openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes \
      -keyout /key.pem -out /cert.pem -subj /CN=swift-nio-example -days 3650 \
 && chmod 0444 /key.pem

FROM ${PQASSAY_BASE_REGISTRY}/ubuntu:24.04@sha256:b70dd3c4c01054b2d52f59986b17a9b070612a0a8eee1bc8a8dde885bd120e18
COPY --from=build /server /app/server
COPY --from=build /cert.pem /key.pem /app/
USER nobody
ENV TLS_CURVES=x25519,secp256r1,secp384r1
EXPOSE 8443
ENTRYPOINT ["/app/server"]
