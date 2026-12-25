#!/bin/sh
# Two daemons: the migrated one on 2222 and the deploy one on 2223.
/usr/sbin/sshd -D -e -f /app/sshd_deploy.conf &
exec /usr/sbin/sshd -D -e -f /app/sshd_config
