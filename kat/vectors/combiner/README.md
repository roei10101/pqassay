# Hybrid combiner test vectors

Wycheproof tests ML-KEM and X25519 separately, but not the way the two
hybrids in pqassay's scope join them. These vectors do:

| File | Hybrid | Shared secret |
| --- | --- | --- |
| `x25519mlkem768_test.json` | TLS 1.3 `X25519MLKEM768` | ML-KEM-768 secret followed by the X25519 secret (64 bytes) |
| `mlkem768x25519_sha256_test.json` | SSH `mlkem768x25519-sha256` (RFC 10042) | SHA-256 of the ML-KEM-768 secret followed by the X25519 secret (32 bytes) |

In both, a key share is the ML-KEM part (encapsulation key or ciphertext)
followed by the 32-byte X25519 public key. Each file has two groups:

- `HybridDecaps` (the TLS client or SSH client side): the client's ML-KEM
  seed and X25519 private key and the server's share give the secret `k`.
  Four tests modify the ML-KEM ciphertext, which is not an error: the
  ML-KEM part becomes the implicit-rejection secret.
- `HybridEncaps` (the TLS server or SSH server side): the client's share,
  the ML-KEM encapsulation randomness `m` and the server's X25519 private
  key give the server's share and `k`.

Invalid tests (`"result": "invalid"`) must be refused: low-order X25519
public keys (the X25519 secret is all zero; RFC 8446 section 7.4.2, RFC
8731 section 3), shares one byte short or long, and ML-KEM encapsulation
keys that fail the FIPS 203 modulus check (taken from Wycheproof).

## Where the values come from

Inputs are SHAKE-256 of fixed labels, so the files are reproducible. Every
expected value comes from OpenSSL 3.5, built from the upstream 3.5.10
release tarball (checksum-pinned in
[`kat/combiner/Dockerfile`](../../combiner/Dockerfile)), through
[`kat/combiner/reference.c`](../../combiner/reference.c): the TLS secret
from OpenSSL's own `X25519MLKEM768` KEM, the combiner of its TLS 1.3 stack,
and the SSH secret from OpenSSL's SHA-256 of it. The generator also checks
that OpenSSL's secret equals the separately computed ML-KEM and X25519
secrets in the specified order, and that OpenSSL refuses every invalid
input. pqassay never computes an expected value itself.

To regenerate (Docker needed), run `python3 tools/gen_combiner_vectors.py`.
It rewrites both files and `SHA256SUMS`. Every input is pinned, so a run
gives identical files; the self-test job `combiner-vectors` regenerates them
on every change and fails on any difference. Ubuntu's OpenSSL 3.5.5 package
gave the same values; only the recorded version differed.
