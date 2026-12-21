Verified fix for PostgreSQL 18 servers that leave `ssl_groups` unset: its
default, `X25519:prime256v1`, replaces OpenSSL's defaults and leaves the
hybrid group out, so pqassay adds
`ssl_groups = 'X25519MLKEM768 / X25519:prime256v1'` after `ssl = on`.
New example `postgres-broken-default-groups`.
