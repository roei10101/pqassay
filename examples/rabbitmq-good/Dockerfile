# RabbitMQ 4.4 (official image: Erlang/OTP 29, OpenSSL 3.5) with AMQPS as the
# TLS server under test.
# Registry that serves the Docker official images. The digest pin below makes
# the result identical whichever mirror is used; pqassay switches mirrors
# when one is rate-limited.
ARG PQASSAY_BASE_REGISTRY=mirror.gcr.io/library
FROM ${PQASSAY_BASE_REGISTRY}/rabbitmq:4.4@sha256:adbc4978c0a963c7318bae4ba862473c9ed50d0383c647d27ee22de5af5e13e8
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
