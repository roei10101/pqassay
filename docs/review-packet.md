# Cryptographer review packet

This document is for an independent reviewer of pqassay. It states, for
every check, what pqassay claims, how it gets the evidence, which peers it
uses, and what it cannot see. The detailed rules are in
[checks.md](checks.md); the threat model of the tool itself is in
[threat-model.md](threat-model.md). Every claim below has an example in
[`examples/`](../examples) that the self-test runs on every change
([examples.md](examples.md)), and a mutation corpus
([`tests/mutants/`](../tests/mutants)) measures missed and false failures.

## What we ask the reviewer

1. Are the claims below correct, and are they worded no stronger than the
   evidence supports?
2. Is the evidence for "handshake completed with group G" sound for each
   peer (see "How a handshake is judged")?
3. Which blind spots matter most for teams that rely on pqassay as a merge
   gate, and in what order should we close them?
4. Is the peer set (versions, settings) representative enough for the
   claims, or does any verdict rest on one implementation's quirk?
5. Is anything in the reports misleading to a developer who is not a
   cryptographer?

## Scope

In scope: the key exchange of TLS 1.3 (`X25519MLKEM768`, and other ML-KEM
groups as a policy option), the server's handshake signature with ML-DSA,
SSH key exchange (`mlkem768x25519-sha256`, `sntrup761x25519-sha512`), and
known-answer tests of ML-KEM-512/768/1024 and X25519 through a harness.

Not in this packet: the checks on a reverse proxy's second leg
(`server.proxy-forwarding`, `server.proxy-upstream-group`) and the static
check of load balancer TLS policies in infrastructure code
(`load-balancer.tls-policy`). They are described in
[checks.md](checks.md) and rest on the same handshake evidence or on
vendor documentation, not on new cryptographic claims.

Out of scope: pqassay implements no cryptography. It never generates keys
or shared secrets itself (except throwaway test certificates and SSH keys,
made with the reference OpenSSL and OpenSSH).

## How a handshake is judged

The core evidence is always produced by a reference implementation, never
by the application under test:

| Role of the application | Evidence of a completed handshake | Evidence of the group or method |
| --- | --- | --- |
| TLS server, OpenSSL peers | `openssl s_client` agreed a cipher (not `(NONE)`) | `Negotiated TLS1.3 group:` line of s_client |
| TLS server, Go / rustls / Java / BoringSSL peers | the probe's own API reports a completed handshake | the probe's API (Java: SunJSSE debug log, which has no API for it) |
| TLS client, OpenSSL peers | the reference server's `-trace` shows the client's Finished | the trace's `key_share` / ServerHello, IANA codepoints mapped to names |
| TLS client, other peers | the probe server's completed handshake, as JSON | the probe's API |
| SSH server, OpenSSH clients | the client logs `SSH2_MSG_SERVICE_ACCEPT`, the first message under the new keys | `kex: algorithm:` in the client's debug log |
| SSH server, Go / libssh | the server's answer to the "none" authentication request | the library's negotiated method |
| SSH server, Dropbear / PuTTY | the peer's own later messages (password prompt, "No auth methods could be used") | the first common entry of the two clear-text KEXINIT lists, recorded by a byte relay (RFC 4253, 7.1) |
| SSH client | sshd's debug log of the login (OpenSSH), the probe's JSON (Go, libssh), the server log (Dropbear) | the same logs |

A completed handshake implies both sides derived the same keys: in TLS 1.3
the Finished MACs and in SSH the first encrypted message would fail
otherwise. So a wrong hybrid combiner (for example the secrets concatenated
in the wrong order, or hashed with the wrong function) fails
interoperability; `examples/ssh-broken-hybrid-secret` shows it for SSH. There
is no TLS example with a wrong combiner yet, because none of the TLS stacks
we use can be configured into one. In the client role, the application's exit code
must agree with the reference server's evidence, so a client that swallows
errors fails.

## Checks, claims and blind spots

### TLS server

| Check | Claim when it passes | Method | Main blind spots |
| --- | --- | --- | --- |
| Interoperability | the server completes TLS 1.3 with `X25519MLKEM768` when it is the only group offered | OpenSSL 3.5 `s_client -groups X25519MLKEM768` | one handshake; malformed shares are a separate check |
| Rejects invalid hybrid key shares (warning) | an ML-KEM key with a coefficient of 4095 and a share one byte short both end the handshake | hand-built Go ClientHellos, with a valid share as control | two malformations only; see blind spot 1 |
| Fresh key exchange per connection (warning) | a resumed connection runs a key exchange (no `psk_ke`) and the server's X25519 share changes between connections | two OpenSSL 3.5 connections, the second resuming the first's ticket with `-allow_no_dhe_kex` | two connections; no 0-RTT, ticket lifetime or rotation |
| Classic fallback | a client without PQC still connects over TLS 1.3 | OpenSSL 3.0 client, default settings | OpenSSL implements more classical groups than most stacks; covered by the peer matrix |
| No downgrade | a default OpenSSL 3.5 client gets the hybrid group | default `s_client` | honest peers only, no active attacker |
| Key-share preference (warning) | a client that supports the hybrid but sends an X25519 key share first is asked for the hybrid | `s_client -groups X25519:X25519MLKEM768` | a policy choice (HelloRetryRequest cost), hence a warning |
| Certificate fallback (ML-DSA servers only) | a client without ML-DSA still gets a classical signature | `s_client` with classical `-sigalgs` | handshake signature only; no composite certificates |
| Certificate chain | no certificate a classical client gets is expired, not yet valid, RSA under 2048 bits, has an empty issuer name, or is signed with SHA-1 or MD5 (self-signed roots excepted); a P-256 CA key (Chrome distrusts them from 2027-03-15), an unsent issuer that signed with `ecdsa-with-SHA256` (so probably has a P-256 key) or a leaf close to expiry warns | `s_client -showcerts` with classical `-sigalgs`, each certificate parsed by OpenSSL `x509` | no path validation to a trust store, no names, no revocation; a lone self-signed certificate is not judged |
| QUIC (HTTP/3, optional): interop, default client, fallback | the same three claims as over TCP, for the UDP listener | `s_client -quic -alpn h3 -trace`; completed = client Finished sent and no CONNECTION_CLOSE with an error | OpenSSL and quic-go clients only; 0-RTT and connection migration not looked at |
| Client certificate required (mTLS, optional) | a client without a certificate is refused, one with the test P-256 certificate is let in | `s_client` without and with `-cert`, each sending `GET /`; refused = alert, or a different or missing HTTP answer | non-HTTP servers that refuse after the handshake look like they let the client in |
| ML-DSA client certificate (mTLS, warning) | a client authenticating with ML-DSA-65 is let in like the P-256 one | `s_client -cert` with an ML-DSA-65 certificate and CA | one parameter set; no composite certificates |
| Policy group (optional) | the server accepts the required group and keeps it for a client that prefers it | `s_client` with only that group, then with it first | only the groups OpenSSL 3.5 implements |
| ALPN route (reported only when it fails) | a default client offering ALPN `h2,http/1.1`, as browsers do, gets `X25519MLKEM768` whenever the same client without ALPN does, so a router that picks the listener by ALPN cannot leave browsers classical | default OpenSSL 3.5 `s_client` with and without `-alpn`; a classical group fails only when it repeats | other ALPN values; a handshake refused for its ALPN is not judged; not over STARTTLS |
| Other ports (warning) | every other TCP port bound outside loopback that speaks TLS, and every other UDP port that speaks QUIC, gives a post-quantum group; ports listed in `classical-ports` are shown as classical on purpose | the sockets in `/proc/net` of the application's network namespace, one handshake each; with `starttls:` set, a port that does not answer TLS from the first byte is tried again after an upgrade in that protocol | the first 10 ports only; ports that speak another protocol are listed, not judged; production reachability is unknown, hence a warning |
| CNSA 2.0 cipher suite (`profile: cnsa2`) | the server selects `TLS_AES_256_GCM_SHA384` even when a client lists it last | `s_client` offering every TLS 1.3 suite, AES-256 last | |
| CNSA 2.0 exclusive (`profile: cnsa2-exclusive`) | ML-KEM-1024 with AES-256 and ML-DSA-87 completes; other groups, cipher suites and signatures and TLS 1.2 are refused; a resumed session (offered with `psk_ke` allowed) runs a new ML-KEM-1024 exchange, or the server does not resume | one `s_client` connection per refusal | only the alternatives OpenSSL 3.5 can offer |
| Peer matrix | each listed real client gets what its row says | Go 1.27, rustls 0.23 (aws-lc-rs), Java 27 and 21, BoringSSL, OpenSSL 4.1, each with and without PQC, plus a Go client that splits its ClientHello across two TCP segments | pinned versions; a weekly job reports newer releases |

### TLS client

| Check | Claim | Method | Main blind spots |
| --- | --- | --- | --- |
| Interoperability | the client completes TLS 1.3 with a server that accepts only `X25519MLKEM768` | OpenSSL 3.5 `s_server -groups X25519MLKEM768 -trace` | the client is run once per probe; retries are reported but not modelled |
| Classic fallback | the client connects to a server without PQC | OpenSSL 3.0 `s_server` | as above |
| Prefers the hybrid | with a server that follows the client's order, the client ends up with the hybrid | `s_server` with one tuple of hybrid and classical groups | |
| Policy group (optional) | the client offers the required group and chooses it when the server lets it | two `s_server` configurations | |
| Rejects invalid hybrid key shares (warning) | the client aborts after a ServerHello whose share is one byte short, and after one with an all-zero X25519 key | hand-built Go ServerHellos, with a valid share as control | two malformations only; skipped when the client's first ClientHello carries no hybrid key share |
| No classical retry (warning) | after rejecting an invalid share, and after a TCP reset or close of a connection whose ClientHello carries the hybrid share (middlebox personas), the client does not connect again without offering the hybrid | the same Go server, recording every ClientHello | a client that never retries passes; resets and closes only, no modified packets |
| PSK modes (warning, reported only when it fires) | the client does not offer `psk_ke` (resumption with no key exchange) | the reference server's `-trace` of the first ClientHello | the offer only; whether a server accepts it is the server role's check |
| Fresh key shares (reported only when a key repeats) | no ML-KEM or ECDH key appears in two runs (failure) or in two connections of one run (warning) | fingerprints of every key share the reference servers saw, over eight or more runs | reuse inside one long-lived process is seen only when the client retries |
| Client certificate (mTLS, optional) | the client presents its P-256 certificate, and signs with ML-DSA-65 when given an ML-DSA-65 certificate (warning) | `s_server` requiring a certificate, read from its `-trace` | OpenSSL servers only |
| CNSA 2.0 cipher suite (`profile: cnsa2`) | the client completes a handshake with a server that accepts only `TLS_AES_256_GCM_SHA384` | OpenSSL 3.5 `s_server` | |
| CNSA 2.0 exclusive (`profile: cnsa2-exclusive`) | the client completes a handshake with a server that accepts only TLS 1.3, ML-KEM-1024, AES-256 and ML-DSA-87, and its ClientHello offers nothing else: no other group, cipher suite or signature, no TLS 1.2, and `psk_dhe_ke` alone | the reference server's `-trace` of that ClientHello | one connection |
| Peer matrix | each real server gets what its row says | Go, rustls, Java 27 and 21, BoringSSL, OpenSSL 4.1 servers | |

### SSH server and client

| Check | Claim | Method | Main blind spots |
| --- | --- | --- | --- |
| Interoperability | key exchange completes with `mlkem768x25519-sha256` | OpenSSH 10.2 offering only that method | no login; host key types not judged |
| Classic fallback | OpenSSH 8.9 without sntrup still connects | OpenSSH 8.9, classical methods only | |
| No downgrade | a default OpenSSH 10.2 peer gets a post-quantum method | default client or sshd | in SSH the client's order decides (RFC 4253, 7.1), so a server cannot downgrade by order |
| OpenSSH 9.x (warning) | a default OpenSSH 9.6 client gets a post-quantum method | OpenSSH 9.6 (sntrup only) | |
| Other ports (server, warning) | every other SSH port of the application gives a post-quantum method | the same socket listing, OpenSSH 10.2 client | as for TLS |
| No classical retry (client, warning) | after a middlebox resets the connection right after the client's KEXINIT, the client's next connection still offers a post-quantum method | Go `x/crypto/ssh` as the middlebox, reading each connection's KEXINIT | a client that does not reconnect passes; inconclusive when the first offer had no post-quantum method |
| Peer matrix | Go `x/crypto/ssh`, Dropbear 2025/2020, PuTTY 0.83 (client), libssh 0.12/0.11 | see the method table above | Dropbear and PuTTY evidence is indirect (relay plus their own messages) |

### Known-answer tests (optional)

| Check | Claim | Method | Main blind spots |
| --- | --- | --- | --- |
| ML-KEM keygen, encaps, decaps (512/768/1024), X25519 | the code under test returns the Wycheproof expected values and rejects invalid inputs | a JSON-lines harness in the repository; vectors pinned by checksum | only code that the repository exposes through the harness; not ACVP; no side channels |

## Blind spots we know about

Ordered by how much we think they matter; the reviewer's view on the order
is question 3.

1. **Malformed inputs in live handshakes: partly covered.** Servers get an
   ML-KEM encapsulation key with an out-of-range coefficient and a short
   share; clients get a short ciphertext and an all-zero X25519 key
   (`*.hybrid-share-validation`). A client that retries with classical
   groups after such an error, or after a middlebox persona resets or
   closes its connection, gets a warning, a failure with `strict: true`
   (`client.no-classical-retry`).
   Not covered: shares whose ML-KEM and X25519 parts are each well formed
   but inconsistent with the rest of the handshake, and malformed shares in
   a HelloRetryRequest flow. The IETF analysis of hybrid ML-KEM in TLS
   (draft-usama-tls-risks-of-mlkem) lists fail-open handling among the
   implementation risks.
2. **Large and fragmented ClientHellos: partly covered.** The Go peer
   `go-split-clienthello` sends the ClientHello in two TCP segments, which
   catches servers that read it with one `recv`
   (`broken-clienthello-one-read`). Not covered: middleboxes and proxies
   between real clients and the server, which pqassay never sees. A
   ClientHello split across several TLS records has no check: on
   2026-12-21 the 20 server stacks the examples had then, and HAProxy 3.2
   routing by SNI (`req.ssl_sni`), all accepted one that `s_client
   -max_send_frag 512` sent as three records, so such a check would catch
   only hand-written parsers. Stacks added since were not retested.
3. **Few connections per probe.** In the server role, session resumption
   (`psk_ke` versus `psk_dhe_ke`) and reuse of the server's ephemeral X25519
   share across two connections are checked (`server.session-keys`). In the
   client role, an offer of `psk_ke` (`client.psk-modes`) and keys reused
   across runs or retries (`client.key-shares`) are checked. Not looked at:
   0-RTT, ticket lifetime and rotation, and key reuse inside a long-lived
   client process that never retries.
4. **TLS 1.2** is reported but not judged, except under the
   `cnsa2-exclusive` profile: the server must refuse it and the client
   must not offer it.
5. **Certificates:** ML-DSA is checked for the handshake signature in the
   server role, and, with `require-signature`, for a full ML-DSA chain in
   the client role. The chain a classical client gets is checked for
   expiry, weak keys and signatures and P-256 CA keys, but it is not
   validated against a trust store. Client certificates (mutual TLS) are checked in
   both roles with `client-certificate: required`; in the server role,
   refusals after the handshake are recognised only for HTTP servers. Composite certificates
   (no peer supports them in TLS) are not. In the client role, mTLS is
   checked against the OpenSSL servers only.
6. **Peer drift:** verdicts are relative to pinned peer versions. The
   ecosystem watch reports new releases weekly, but defaults can change
   between a release and our update.
7. **Indirect evidence** for Dropbear and PuTTY (see the method table).

## Candidate reviewers

For decision D2 (Roei decides; prices are not known yet). Each has public
work relevant to this scope:

- **Trail of Bits**: published audits of the Go cryptography libraries
  (including ML-KEM) and of liboqs.
  https://go.dev/blog/tob-crypto-audit,
  https://trailofbits.com/library/open-quantum-safe-liboqs/
- **Cryspen**: formally verified ML-KEM (libcrux) and published work on
  verified post-quantum implementations. https://cryspen.com/post/ml-kem-verification/
- **NCC Group Cryptography Services**: cryptography review practice with
  public reports. https://cryptoservices.github.io/
- **An academic reviewer from the Open Quantum Safe project** (liboqs and
  the hybrid key exchange design work in the IETF), for the protocol-level
  questions 2 and 3.

Suggested scope for a quote: this packet, `checks/` (about 17,500 lines of
Python), the peer probes under `reference/`, and the examples; questions
1 to 5 above; a short public report.
