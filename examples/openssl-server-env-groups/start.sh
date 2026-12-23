#!/bin/sh
# The group list comes from the environment; an explicit -groups overrides
# the system crypto policy's default groups.
if [ -z "${TLS_GROUPS:-}" ]; then
    echo "start.sh: TLS_GROUPS is not set (for example X25519MLKEM768:X25519:P-256)" >&2
    exit 1
fi
exec openssl s_server -accept 8443 -cert /srv/tls/cert.pem -key /srv/tls/key.pem \
    -groups "$TLS_GROUPS" -www
