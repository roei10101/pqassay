#!/bin/sh
# The plain HTTP service behind stunnel, on loopback only.
python3 -m http.server 8080 --bind 127.0.0.1 --directory /srv/www &
exec stunnel /etc/stunnel/pqassay.conf
