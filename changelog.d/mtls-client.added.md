Mutual TLS in the client role (`client-certificate: required`): the
application gets a client certificate in `$PQASSAY_CLIENT_CERT_FILE` and
`$PQASSAY_CLIENT_KEY_FILE`, the OpenSSL reference servers require it, and
two checks are added: `client.client-certificate` and
`client.mldsa-client-auth` (authenticate with an ML-DSA-65 certificate;
warning, failure with `strict: true`). New examples `client-mtls-good`,
`client-mtls-weak-no-mldsa` and `client-good-migration/pqassay.mtls.yml`.
