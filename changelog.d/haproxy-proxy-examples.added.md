Reverse proxy examples with HAProxy 3.2: `haproxy-proxy-good` and
`haproxy-proxy-broken-upstream-curves` (`ssl-default-server-curves
X25519:P-256` in front of an application that accepts only the hybrid
group: 503 behind a proxy whose own checks all pass), with a verified
one-line fix.
