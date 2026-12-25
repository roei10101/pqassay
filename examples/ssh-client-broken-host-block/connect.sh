#!/bin/sh
# Connect once with the application's own ssh_config, verify the server's
# host key, log in with the provided key and run one command. The exit
# status is ssh's.
exec ssh -F /app/ssh_config \
  -i "$PQASSAY_SSH_KEY" \
  -o UserKnownHostsFile="$PQASSAY_KNOWN_HOSTS" \
  -o StrictHostKeyChecking=yes \
  -p "$PQASSAY_PORT" "$PQASSAY_SSH_USER@$PQASSAY_HOST" true
