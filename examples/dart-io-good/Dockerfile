# Dart 3.14 HTTPS service, compiled ahead of time.
ARG PQASSAY_BASE_REGISTRY=mirror.gcr.io/library
FROM ${PQASSAY_BASE_REGISTRY}/dart:3.14.4@sha256:95c84167b55b857e846ed1b5d3642003aabc9fc26c737130db1391245a739823 AS build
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
