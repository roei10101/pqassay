# The same Dart service built with Dart 3.13.6: its BoringSSL offers only
# classical groups, and dart:io has no setting to change that. Upgrading the
# SDK (3.13.7 or later) is the only fix.
ARG PQASSAY_BASE_REGISTRY=mirror.gcr.io/library
FROM ${PQASSAY_BASE_REGISTRY}/dart:3.13.6@sha256:bf07cd831c34d7cef047bcd50803fa38e3af59664a276440893ca9db77014ca0 AS build
WORKDIR /src
COPY pubspec.yaml .
RUN dart pub get --offline || dart pub get
COPY bin bin
RUN dart compile exe bin/server.dart -o /server \
 && openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes \
      -keyout /key.pem -out /cert.pem -subj /CN=dart-example -days 3650 \
 && chmod 0444 /key.pem

# The Dart image's /runtime holds the shared libraries a compiled Dart
# program needs, so the service runs from scratch.
FROM scratch
COPY --from=build /runtime/ /
COPY --from=build /server /cert.pem /key.pem /app/
USER 65534
EXPOSE 8443
ENTRYPOINT ["/app/server"]
