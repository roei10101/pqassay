Certificate chain check (`server.certificate-chain`, also in monitor
mode): reads the chain a browser gets and fails on expired or not yet
valid certificates, RSA keys under 2048 bits and SHA-1 or MD5 signatures;
warns (fails with `strict: true`) on ECDSA P-256 CA keys, which Chrome
plans to distrust from 2027-03-15, and on a leaf with less than 14 days or
a third of its lifetime left. Examples `nginx-cert-chain-good`,
`nginx-cert-chain-weak-p256-ca` and `nginx-cert-chain-broken-expired`.
