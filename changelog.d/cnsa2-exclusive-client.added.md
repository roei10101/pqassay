`profile: cnsa2-exclusive` now also covers the client role: the application
must connect to a server that accepts only TLS 1.3, ML-KEM-1024,
TLS_AES_256_GCM_SHA384 and an ML-DSA-87 certificate chain, and five more
`client.exclusive-*` checks read its ClientHello, which must offer nothing
else (groups, cipher suites, signature algorithms, versions, and
`psk_dhe_ke` only). New examples `client-cnsa2-exclusive-good` and
`client-cnsa2-exclusive-broken-sigalgs`.
