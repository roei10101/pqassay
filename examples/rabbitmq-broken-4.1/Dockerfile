# BROKEN: RabbitMQ 4.1 (official image: Erlang/OTP 27, OpenSSL 3.5) with AMQPS
# as the TLS server under test. The image's OpenSSL supports X25519MLKEM768,
# but TLS is Erlang's own ssl application, and OTP 27 has no hybrid group.
# Registry that serves the Docker official images. The digest pin below makes
# the result identical whichever mirror is used; pqassay switches mirrors
# when one is rate-limited.
ARG PQASSAY_BASE_REGISTRY=mirror.gcr.io/library
FROM ${PQASSAY_BASE_REGISTRY}/rabbitmq:4.1@sha256:4d1a709828e2413d603f83c188bc2ee50bac49ff7ad4a42a1abd192d67528d0a
RUN mkdir -p /etc/pqassay \
 && openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes \
      -keyout /etc/pqassay/key.pem -out /etc/pqassay/cert.pem \
      -subj /CN=rabbitmq-example -days 3650 \
 && chown rabbitmq /etc/pqassay/key.pem \
 && chmod 0600 /etc/pqassay/key.pem
COPY --chmod=0644 rabbitmq.conf /etc/pqassay/
# Everything RabbitMQ writes goes to /tmp, the only writable directory of a
# read-only root file system (the Erlang cookie lives in HOME).
ENV HOME=/tmp \
    RABBITMQ_CONFIG_FILE=/etc/pqassay/rabbitmq.conf \
    RABBITMQ_MNESIA_BASE=/tmp/mnesia \
    RABBITMQ_LOG_BASE=/tmp/log \
    RABBITMQ_ENABLED_PLUGINS_FILE=/tmp/enabled_plugins
USER rabbitmq
EXPOSE 5671
ENTRYPOINT ["rabbitmq-server"]
