`profile: cnsa2` also requires the cipher suite `TLS_AES_256_GCM_SHA384`
(CNSA 2.0 TLS profile, section 7.1): the new check `server.cipher-suite`
offers it last and fails when the server follows the client's order. The
compliance report uses it as direct evidence for `cnsa2.tls-aes256`. New
example `nginx-cnsa2-broken-cipher-order`.
