#!/bin/sh
# Download the reference server's page once with rclone, trusting pqassay's
# test CA. rclone exits non-zero when the download fails.
set -eu
exec rclone copyurl --ca-cert "$PQASSAY_CA_FILE" --contimeout 10s \
  --low-level-retries 1 --retries 1 \
  "https://$PQASSAY_HOST:$PQASSAY_PORT/" /tmp/page.html
