#!/bin/sh
# A shell job that downloads from a service with GNU wget. On Debian and
# Ubuntu, wget is built with GnuTLS, not OpenSSL: the image's OpenSSL 3.5
# does not matter, and Ubuntu 26.04's GnuTLS 3.8.12 has no ML-KEM, so no
# option or priority string makes wget offer X25519MLKEM768.
set -eu
exec wget --quiet --timeout=10 --tries=1 --output-document=/dev/null \
    --ca-certificate="$PQASSAY_CA_FILE" "https://$PQASSAY_HOST:$PQASSAY_PORT/"
