ARG PQASSAY_BASE_REGISTRY=mirror.gcr.io/library
FROM ${PQASSAY_BASE_REGISTRY}/ubuntu:26.04@sha256:a8417def3fc37c2d8cf513fe69ef871d415a45a27847779fae461c5047710edd
RUN apt-get -o Acquire::Retries=5 update \
 && DEBIAN_FRONTEND=noninteractive apt-get -o Acquire::Retries=5 install -y --no-install-recommends openssh-server \
 && rm -rf /var/lib/apt/lists/*
RUN mkdir /app \
 && ssh-keygen -q -t ed25519 -N '' -f /app/ssh_host_ed25519_key \
 && chown -R nobody /app \
 && chmod 0600 /app/ssh_host_ed25519_key
COPY sshd_config sshd_deploy.conf start.sh /app/
USER nobody
RUN /usr/sbin/sshd -t -f /app/sshd_config && /usr/sbin/sshd -t -f /app/sshd_deploy.conf
EXPOSE 2222 2223
ENTRYPOINT ["/app/start.sh"]
