#!/bin/sh
# Connect once, verify the server's host key, log in with the provided key
# and run one command. The exit status is ssh's.
exec ssh -F none \
  -i "$PQLITMUS_SSH_KEY" \
  -o UserKnownHostsFile="$PQLITMUS_KNOWN_HOSTS" \
  -o StrictHostKeyChecking=yes \
  -o BatchMode=yes \
  -o ConnectTimeout=10 \
  -o KexAlgorithms=sntrup761x25519-sha512@openssh.com,curve25519-sha256 \
  -p "$PQLITMUS_PORT" "$PQLITMUS_SSH_USER@$PQLITMUS_HOST" true
