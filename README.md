# pqproof

pqproof is an automated gate for pull requests that migrate code to
post-quantum cryptography (PQC). It checks that a migration actually works
against reference implementations, not only that it passes the project's own
tests. It does not matter whether the pull request was written by a person or
by an AI migration agent.

> **Status: MVP 0, work in progress.** Nothing here is ready for production use.
> Only what is listed as tested below has been tested.

## Scope of MVP 0

One protocol only: **TLS 1.3 with the hybrid group `X25519MLKEM768`**, with the
application under test acting as the TLS **server**.

Planned checks:

1. **Interoperability**: a reference client (OpenSSL 3.5) that offers only
   `X25519MLKEM768` must complete a TLS 1.3 handshake with the application, and
   the negotiated group must be `X25519MLKEM768`.
2. **Classic fallback**: a legacy client without PQC support (OpenSSL 3.0) must
   still connect, using a classical key exchange.
3. **No downgrade**: a reference client that supports both hybrid and classical
   groups must end up with `X25519MLKEM768`, not a classical group.

Out of scope for MVP 0: SSH, signatures (ML-DSA), the application as a TLS
client, known-answer tests (ACVP, Wycheproof), and pull requests from forks.

## License

Apache License 2.0. See [LICENSE](LICENSE).
