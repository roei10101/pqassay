MongoDB example `mongodb-broken-official`: MongoDB 8 from the official
`mongo` image runs on Ubuntu 24.04 with OpenSSL 3.0, which has no
post-quantum key exchange, so the checks fail it.
