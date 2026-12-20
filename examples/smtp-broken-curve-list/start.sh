#!/bin/sh
# Starts Dovecot in the foreground as the dovecot user on a read-only root
# file system: its runtime and state directories live in /tmp.
set -eu
mkdir -p /tmp/dovecot/run /tmp/dovecot/state /tmp/dovecot/mail
exec dovecot -F -c /etc/pqassay/dovecot.conf
