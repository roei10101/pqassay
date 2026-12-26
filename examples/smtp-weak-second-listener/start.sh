#!/bin/sh
# Starts two Dovecot instances as the dovecot user on a read-only root file
# system: the submission service (dovecot.conf, port 1587) in the
# foreground, and a second SMTP listener with its own TLS settings
# (dovecot-mx.conf, port 1025) in the background. Their runtime and state
# directories live in /tmp.
set -eu
mkdir -p /tmp/dovecot/run /tmp/dovecot/state /tmp/dovecot/mail \
         /tmp/dovecot-mx/run /tmp/dovecot-mx/state /tmp/dovecot-mx/mail
dovecot -F -c /etc/pqassay/dovecot-mx.conf &
exec dovecot -F -c /etc/pqassay/dovecot.conf
