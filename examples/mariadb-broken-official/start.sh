#!/bin/sh
# Starts MariaDB as the mysql user on a read-only root file system: the data
# directory lives in /tmp, the container's only writable directory. The
# database is a throwaway one for the checks. MariaDB ends the connection
# before TLS for a client host that matches no account, so an account for
# any host is created at start-up.
set -eu
mkdir -p /tmp/mariadb
mariadb-install-db --defaults-file=/etc/pqassay/my.cnf --skip-test-db \
  --auth-root-authentication-method=normal >/tmp/mariadb/init.log 2>&1 \
  || { cat /tmp/mariadb/init.log >&2; exit 1; }
echo "CREATE USER IF NOT EXISTS 'app'@'%' IDENTIFIED BY 'app';" > /tmp/mariadb/init.sql
exec mariadbd --defaults-file=/etc/pqassay/my.cnf --init-file=/tmp/mariadb/init.sql
