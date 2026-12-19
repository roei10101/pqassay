Verified fixes for a TLS 1.2 (or older) maximum in OpenSSL C code
(`SSL_CTX_set_max_proto_version`): hybrid key exchange needs TLS 1.3. Verified
end to end on `broken-tls12-only`.
