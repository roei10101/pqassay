ML-DSA signature policy (`require-signature: mldsa44|mldsa65|mldsa87`) for
the TLS server and client roles and monitored endpoints. Server: a client
that offers the required scheme first must get it
(`server.policy-signature`), and the report names the certificate's key
and issuer algorithm. Client: the application must verify a server whose
CA and certificate both use it (`client.policy-signature`). New example
`client-mldsa-broken-sigalgs`.
