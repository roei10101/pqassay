# BROKEN: MongoDB 8 from the official mongo image as the TLS server under
# test. The image is built on Ubuntu 24.04 and mongod uses its system
# OpenSSL 3.0, which has no post-quantum key exchange, so no MongoDB setting
# can offer X25519MLKEM768.
# Registry that serves the Docker official images. The digest pin below makes
# the result identical whichever mirror is used; pqassay switches mirrors
# when one is rate-limited.
ARG PQASSAY_BASE_REGISTRY=mirror.gcr.io/library
FROM ${PQASSAY_BASE_REGISTRY}/mongo:8@sha256:34be06c7f5c32c92e765027e9a06b6dd7765906e724a809e3e988155695bf236
# mongod reads the certificate and its key from one PEM file.
RUN mkdir -p /etc/pqassay \
 && openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes \
      -keyout /tmp/key.pem -out /etc/pqassay/cert.pem \
      -subj /CN=mongodb-example -days 3650 \
 && cat /tmp/key.pem /etc/pqassay/cert.pem > /etc/pqassay/server.pem \
 && rm /tmp/key.pem \
 && chown mongodb /etc/pqassay/server.pem \
 && chmod 0600 /etc/pqassay/server.pem
COPY --chmod=0644 mongod.conf /etc/pqassay/
USER mongodb
EXPOSE 27017
ENTRYPOINT ["mongod", "--config", "/etc/pqassay/mongod.conf"]
