#!/bin/sh
# Starts MySQL as the mysql user on a read-only root file system: the data
# directory lives in /tmp, the container's only writable directory. The
# database is a throwaway one for the checks. MySQL ends the connection
# before TLS for a client host that matches no account, so an account for
# any host is created at start-up.
set -eu
mkdir -p /tmp/mysql
mysqld --defaults-file=/etc/pqassay/my.cnf --initialize-insecure \
  --log-error=/tmp/mysql/init.log || { cat /tmp/mysql/init.log >&2; exit 1; }
echo "CREATE USER IF NOT EXISTS 'app'@'%' IDENTIFIED BY 'app';" > /tmp/mysql/init.sql
exec mysqld --defaults-file=/etc/pqassay/my.cnf --init-file=/tmp/mysql/init.sql
