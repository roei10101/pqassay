#!/bin/sh
# Starts PostgreSQL as the postgres user on a read-only root file system:
# the cluster lives in /tmp, the container's only writable directory. The
# database is a throwaway one for the checks (trust authentication).
set -eu
export PGDATA=/tmp/pgdata
initdb --auth=trust --username=postgres --no-sync >/dev/null
exec postgres -c listen_addresses='*' -c unix_socket_directories=/tmp \
  -c config_file=/etc/pqassay/postgresql.conf
