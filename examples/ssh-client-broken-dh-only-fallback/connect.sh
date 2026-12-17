#!/bin/sh
# Connect once, verify the server's host key, log in with the provided key
# and run one command. The exit status is ssh's.
exec ssh -F none \
  -i "$PQASSAY_SSH_KEY" \
  -o UserKnownHostsFile="$PQASSAY_KNOWN_HOSTS" \
  -o StrictHostKeyChecking=yes \
  -o BatchMode=yes \
  -o ConnectTimeout=10 \
  -o KexAlgorithms=mlkem768x25519-sha256,sntrup761x25519-sha512,diffie-hellman-group16-sha512,diffie-hellman-group18-sha512 \
  -p "$PQASSAY_PORT" "$PQASSAY_SSH_USER@$PQASSAY_HOST" true
