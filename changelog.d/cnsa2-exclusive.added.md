`profile: cnsa2-exclusive` checks a server or monitored endpoint that talks
only to CNSA 2.0 clients, as CNSA 2.0 requires of web servers by 2033. A
client offering only TLS 1.3, ML-KEM-1024, TLS_AES_256_GCM_SHA384 and
ML-DSA-87 must connect with exactly those. Clients that leave out any one of
them, and TLS 1.2 clients, must be refused, and resumed sessions must run a
new key exchange (no `psk_ke`). These six `server.exclusive-*`
checks replace the fallback checks and the peer matrix in this mode. The
compliance report now evidences `cnsa2.web-exclusive-2033`. New examples
`nginx-cnsa2-exclusive-good`, `nginx-cnsa2-exclusive-broken-tls12`,
`nginx-cnsa2-exclusive-broken-psk-ke` and
`nginx-cnsa2-good/pqassay.exclusive.yml`.
