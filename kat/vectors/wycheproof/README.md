# Wycheproof test vectors

Unmodified copies of test vector files from Project Wycheproof
(https://github.com/C2SP/wycheproof), directory `testvectors_v1`, at commit
`cb2308fa39a7451e03405ef4796d62dc9924d82d` (2026-12-14). They are licensed
under the Apache License 2.0; see [LICENSE](LICENSE).

| File | Used by | What it tests |
| --- | --- | --- |
| `mlkem_768_keygen_seed_test.json` | `kat.mlkem768-keygen` | ML-KEM-768 key generation from a 64-byte seed (FIPS 203) |
| `mlkem_768_encaps_test.json` | `kat.mlkem768-encaps` | derandomized encapsulation, including encapsulation keys that fail the FIPS 203 modulus check |
| `mlkem_768_test.json` | `kat.mlkem768-decaps` | decapsulation from a seed, including implicit rejection of modified ciphertexts and malformed inputs |
| `x25519_test.json` | `kat.x25519` | X25519 (RFC 7748), including low-order and non-canonical public keys |

`SHA256SUMS` pins each file; pqlitmus refuses to run with a file that does
not match. To update, copy the new files from the same directory of the
Wycheproof repository, update the commit above, and regenerate `SHA256SUMS`
with `sha256sum *.json > SHA256SUMS`.
