#!/bin/sh
# Connect, verify the server's host key, log in with the provided key and run
# one command. Bug: when that fails, try again with a classical key exchange.
set -- -F none \
  -i "$PQASSAY_SSH_KEY" \
  -o UserKnownHostsFile="$PQASSAY_KNOWN_HOSTS" \
  -o StrictHostKeyChecking=yes \
  -o BatchMode=yes \
  -o ConnectTimeout=10 \
  -p "$PQASSAY_PORT" "$PQASSAY_SSH_USER@$PQASSAY_HOST" true
ssh "$@" && exit 0
echo "connect.sh: retrying with a classical key exchange" >&2
exec ssh -o KexAlgorithms=curve25519-sha256 "$@"
