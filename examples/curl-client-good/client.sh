#!/bin/sh
# A shell job that calls a service with curl, as deploy scripts, cron jobs
# and health checks do. curl (and libcurl, which PHP, R, git and many
# other tools use) takes its key exchange groups from the TLS library it
# is built with; on Ubuntu that is the system OpenSSL.
set -eu
exec curl --silent --show-error --fail --max-time 10 --output /dev/null \
    --cacert "$PQASSAY_CA_FILE" "https://$PQASSAY_HOST:$PQASSAY_PORT/"
