`profile: cnsa2` now checks the cipher suite in the client role too:
`client.cipher-suite` passes only if the application connects to a server
that accepts only `TLS_AES_256_GCM_SHA384` (CNSA 2.0 TLS profile, section
7.1). The CNSA 2.0 compliance row `cnsa2.tls-aes256` counts it as direct
evidence. Examples: `client-cnsa2-good`, `client-cnsa2-broken-cipher`.
