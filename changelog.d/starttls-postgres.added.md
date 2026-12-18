STARTTLS servers: `starttls: postgres` in the `server:` section makes
every OpenSSL probe upgrade the connection first (PostgreSQL's
`SSLRequest`). The peer matrix, invalid key share probes and handshake
time budget are left out over STARTTLS, and the report's scope says so.
Examples `postgres-good`, `postgres-broken-groups` (PostgreSQL 18,
`ssl_groups`) and `postgres-broken-17` (PostgreSQL 17 takes a single
curve, so it cannot offer the hybrid group even on OpenSSL 3.5).
