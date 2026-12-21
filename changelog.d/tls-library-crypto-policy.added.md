Root cause for RHEL 9, its rebuilds and Amazon Linux 2023: they ship
OpenSSL 3.5, but the system crypto policy `DEFAULT` leaves ML-KEM out of
OpenSSL's default groups. A failed interop check now names the policy and
the fix (`update-crypto-policies --set DEFAULT:PQ`); examples
`openssl-server-broken-rhel9-crypto-policy` and
`openssl-server-good-rhel9-pq-subpolicy`.
