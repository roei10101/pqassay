STARTTLS for MySQL and MariaDB: `starttls: mysql` in the `server:` section.
Examples `mysql-good` (MySQL 26.10 prefers the hybrid group by default),
`mysql-broken-97` (MySQL 9.7 LTS accepts only P-256, P-384 and P-521 even
on OpenSSL 3.5) and `mariadb-broken-official` (the official MariaDB image
is built with OpenSSL 3.0). When the server never upgrades the connection
to TLS, the run now ends with an error that says why (for example a MySQL
account that does not allow the client's host, or PostgreSQL with `ssl`
off) instead of reporting failed TLS checks. The usage guide now states the
application container's 512 MB memory and 256 process limits.
