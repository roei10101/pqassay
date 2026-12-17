# Examples

Every check ships with a broken example that it must catch. The self-test
workflow fails if any example's result differs from
[`tests/expected.json`](../tests/expected.json).

| Example | Server groups (OpenSSL syntax) | Expected |
| --- | --- | --- |
| `baseline` | `X25519:P-256` (before migration) | interop and downgrade fail |
| `good-migration` | `X25519MLKEM768 / X25519:P-256` | all pass |
| `broken-no-fallback` | `X25519MLKEM768` | fallback fails |
| `broken-downgrade` | `X25519:X25519MLKEM768:P-256` with server preference | downgrade fails |
| `broken-interop` | `MLKEM768 / X25519:P-256` (pure ML-KEM, not the hybrid) | interop fails |
| `broken-tls12-only` | `X25519MLKEM768 / X25519:P-256`, but capped at TLS 1.2 | interop and downgrade fail, fallback warns |
| `weak-flat-list` | `X25519MLKEM768:X25519:P-256` | passes with a key-share preference warning; fails with `strict: true` |
| `broken-drops-p256` | `X25519MLKEM768 / X25519` (classical fallback trimmed to X25519) | every OpenSSL check passes; only the NIST-curves-only client fails |
| `broken-openssl-only-fallback` | `X25519MLKEM768 / X448` | all OpenSSL checks pass; the Go and rustls clients without PQC fail (only the peer matrix catches it) |
| `good-mldsa-dual-cert` | `X25519MLKEM768 / X25519:P-256`, ML-DSA-65 and ECDSA P-256 certificates | all pass; ML-DSA for clients that support it, ECDSA for the rest |
| `broken-mldsa-only` | `X25519MLKEM768 / X25519:P-256`, only an ML-DSA-65 certificate | certificate fallback and OpenSSL 3.0 fallback fail; the Go and Java clients fail, rustls and BoringSSL connect |
| `broken-nist-hybrid-only` | `SecP256r1MLKEM768 / X25519:P-256` | interop and downgrade fail, naming the accepted `SecP256r1MLKEM768`; the Go client gets it (warning), the rustls, Java 27 and BoringSSL clients fall back to `X25519` |
| `policy-cnsa-good` | `SecP384r1MLKEM1024:X25519MLKEM768 / X25519:P-256`, `require-group: SecP384r1MLKEM1024` | all pass |
| `policy-broken-missing-group` | `X25519MLKEM768 / X25519:P-256`, `require-group: SecP384r1MLKEM1024` | only the policy check fails |
| `policy-broken-tuple-order` | `X25519MLKEM768 / SecP384r1MLKEM1024 / X25519:P-256`, `require-group: SecP384r1MLKEM1024` | only the policy check fails: a client preferring ML-KEM-1024 gets `X25519MLKEM768` |
| `broken-clienthello-one-read` | `X25519MLKEM768 / X25519:P-256`, but the server peeks at the ClientHello once and rejects it if the record is incomplete | every OpenSSL check passes; only the Go client that splits its ClientHello fails |

nginx (Ubuntu 26.04 package, system OpenSSL 3.5), configured with
`ssl_ecdh_curve`:

| Example | `ssl_ecdh_curve` | Expected |
| --- | --- | --- |
| `nginx-good-migration` | `"X25519MLKEM768 / X25519:P-256"` | all pass |
| `nginx-broken-old-curves` | `X25519:secp384r1` (a pre-PQC hardening line) | interop and downgrade fail |
| `nginx-weak-flat-list` | `X25519MLKEM768:X25519:P-256` | passes with a key-share preference warning |
| `nginx-weak-psk-resumption` | `"X25519MLKEM768 / X25519:P-256"`, plus `ssl_conf_command Options AllowNoDHEKEX,PreferNoDHEKEX` | passes with a session-keys warning: resumed connections skip the key exchange (`psk_ke`) |

Client role:

| Example | Client groups (OpenSSL syntax) | Expected |
| --- | --- | --- |
| `client-baseline` | `X25519:P-256` (before migration) | interop and hybrid preference fail |
| `client-good-migration` | `X25519MLKEM768:X25519:P-256` | all pass |
| `client-broken-no-fallback` | `X25519MLKEM768` | fallback fails |
| `client-broken-downgrade` | `X25519:X25519MLKEM768:P-256` | hybrid preference fails |
| `client-broken-interop` | `MLKEM768:X25519:P-256` (pure ML-KEM) | interop and hybrid preference fail |
| `client-broken-ignores-errors` | `X25519MLKEM768`, always exits 0 | fallback fails despite exit code 0 |
| `client-broken-openssl-only-fallback` | `X25519MLKEM768:X448` | all OpenSSL checks pass; the Go and rustls servers without PQC are unreachable (only the peer matrix catches it) |
| `client-broken-nist-hybrid-only` | `SecP256r1MLKEM768:X25519:P-256` | interop and downgrade fail, listing the groups the client offered; the Go server agrees on `SecP256r1MLKEM768` (warning), the rustls, Java 27 and BoringSSL servers fall back to `X25519` |
| `client-policy-cnsa-good` | `SecP384r1MLKEM1024:X25519MLKEM768:X25519:P-256`, `require-group: SecP384r1MLKEM1024` | all pass; the Go server agrees on `SecP384r1MLKEM1024` (the policy group, so no warning) |
| `client-policy-broken-not-preferred` | `X25519MLKEM768:SecP384r1MLKEM1024:X25519:P-256`, `require-group: SecP384r1MLKEM1024` | only the policy check fails: the client takes `X25519MLKEM768` when the server lets it choose |
| `client-hostile-output` | `X25519MLKEM768`, prints text that tries to break out of the report and issue workflow commands | fallback fails; the text shows up only inside a code block |
| `client-broken-classical-retry` | `X25519MLKEM768:X25519:P-256`, but retries a failed handshake with `X25519:P-256` | every other check passes; no-classical-retry warns, and fails with `strict: true` (`pqassay.strict.yml`) |
| `client-broken-no-share-validation` | a hand-written Go client that offers only `X25519MLKEM768` and never checks the server's key share | invalid-share check warns; it never completes a handshake, so interop, fallback and the peer matrix fail too |

SSH server role (OpenSSH servers unless noted):

| Example | Server key exchange | Expected |
| --- | --- | --- |
| `ssh-baseline` | OpenSSH 9.6 defaults (Ubuntu 24.04, `sntrup761x25519` but no ML-KEM) | interop fails |
| `ssh-good-migration` | OpenSSH 10.2 defaults | all pass |
| `ssh-broken-no-fallback` | `mlkem768x25519-sha256` only | fallback fails, OpenSSH 9.x locked out |
| `ssh-broken-interop` | `sntrup761x25519-sha512@openssh.com` and classical, no ML-KEM | interop fails |
| `ssh-broken-downgrade` | OpenSSH 10.2 with a pre-PQC hardening `KexAlgorithms` line | interop and downgrade fail |
| `ssh-broken-hybrid-secret` | Go `x/crypto/ssh` patched to combine the secrets with SHA3-256 | interop and downgrade fail ("incorrect signature") |
| `ssh-weak-no-ntru` | `mlkem768x25519-sha256` and classical, no `sntrup761x25519` | passes with an OpenSSH 9.x warning; fails with `strict: true` |
| `ssh-broken-dh-only-fallback` | post-quantum methods and only `diffie-hellman-group16/18` and group exchange as classical fallback | all OpenSSH checks pass; the Go client without ML-KEM and Dropbear 2020.81 fail (only the peer matrix catches it) |

SSH client role (OpenSSH clients):

| Example | Client key exchange | Expected |
| --- | --- | --- |
| `ssh-client-baseline` | OpenSSH 9.6 defaults (no ML-KEM) | interop fails |
| `ssh-client-good-migration` | OpenSSH 10.2 defaults | all pass |
| `ssh-client-broken-no-fallback` | `mlkem768x25519-sha256` only | fallback fails |
| `ssh-client-broken-downgrade` | `curve25519-sha256,mlkem768x25519-sha256` | downgrade fails |
| `ssh-client-broken-dh-only-fallback` | post-quantum methods and only `diffie-hellman-group16/18` as classical fallback | all OpenSSH checks pass; the Go server without ML-KEM and Dropbear 2020.81 fail (only the peer matrix catches it) |
| `ssh-client-broken-interop` | `sntrup761x25519-sha512@openssh.com,curve25519-sha256` | interop fails |
| `ssh-client-broken-ignores-errors` | `mlkem768x25519-sha256` only, always exits 0 | fallback fails despite exit code 0 |

Real application stacks, each with a good migration and the most common way
the migration goes wrong in that stack:

| Example | Stack and setting | Expected |
| --- | --- | --- |
| `go-net-http-good` | Go 1.27 `net/http` server, default `tls.Config` | all pass |
| `go-net-http-broken-curve-preferences` | Go, `CurvePreferences: []tls.CurveID{tls.CurveP256, tls.X25519}` left over from older hardening | interop and downgrade fail |
| `python-ssl-good` | Python 3.15 `ssl` server, default groups | all pass |
| `python-ssl-broken-ecdh-curve` | Python, `ctx.set_ecdh_curve("prime256v1")` | interop and downgrade fail |
| `php-apache-good` | PHP 8.5 with mod_php on Apache httpd 2.4 (`php:8.5-apache-trixie`, system OpenSSL 3.5), no `SSLOpenSSLConfCmd Curves` line | all pass |
| `php-apache-broken-bookworm` | the same PHP service on the `php:8.5-apache-bookworm` tag (Debian 12, OpenSSL 3.0): code, PHP version and Apache configuration are unchanged | interop and downgrade fail |
| `php-apache-broken-curves` | the trixie image with a pre-PQC hardening line, `SSLOpenSSLConfCmd Curves X25519:prime256v1:secp384r1` | interop and downgrade fail |
| `ruby-puma-good` | Ruby 4.0 Rack app on Puma 8.2 terminating TLS itself (`ruby:4.0-trixie`/`4.0-slim-trixie`, OpenSSL 3.5); Puma has no group setting, so OpenSSL's defaults apply | all pass |
| `ruby-puma-broken-bookworm` | the same app and `Gemfile.lock` on the `ruby:4.0-bookworm` images (OpenSSL 3.0) | interop and downgrade fail |
| `elixir-ssl-good` | Elixir 1.20 on Erlang/OTP 29 (ssl 11.8) `:ssl` server, default groups; Phoenix (Bandit or Cowboy) passes the same options to `:ssl` | passes with a key-share preference warning: OTP accepts a client's first `X25519` key share instead of asking for the hybrid |
| `elixir-ssl-broken-otp28` | the same server on OTP 28.5 (ssl 11.6): `x25519mlkem768` is implemented and enabled but ranked last | downgrade fails; a client offering only the hybrid connects, but OpenSSL, Go, Java 27, BoringSSL and rustls clients get a classical group |
| `elixir-ssl-broken-supported-groups` | OTP 29 with `supported_groups: [:x25519, :secp256r1, :secp384r1]` | interop and downgrade fail |
| `node-https-good` | Node.js 24 LTS `https` server (bundled OpenSSL 3.5.10), default `ecdhCurve` | all pass |
| `node-https-broken-ecdh-curve` | Node.js, `ecdhCurve: "X25519:prime256v1:secp384r1"` (a pre-PQC hardening line) | interop and downgrade fail |
| `node-tls-client-good` | Node.js 24 `tls.connect`, default `ecdhCurve` | all pass |
| `node-tls-client-broken-ecdh-curve` | Node.js client, `ecdhCurve: "X25519:prime256v1:secp384r1"` | interop and downgrade fail |
| `rust-rustls-server-good` | rustls 0.23.49 server with the default aws-lc-rs provider | all pass |
| `rust-rustls-server-broken-ring` | the same server with the ring provider (`default-features = false, features = ["ring", ...]`); ring has no ML-KEM, and rustls only flags it with a deprecation warning | interop and downgrade fail |
| `rust-rustls-client-good` | rustls 0.23.49 client with the default aws-lc-rs provider | all pass |
| `rust-rustls-client-broken-ring` | the same client with the ring provider | interop and downgrade fail |
| `dotnet-kestrel-good` | ASP.NET Core 10 Kestrel on the `aspnet:10.0-resolute` image (Ubuntu 26.04, system OpenSSL 3.5) | all pass |
| `dotnet-kestrel-broken-default-tag` | the same code on `aspnet:10.0`, the default tag (Ubuntu 24.04, OpenSSL 3.0): .NET on Linux uses the system OpenSSL | interop and downgrade fail |
| `java-https-good` | Java 27 `HttpsServer`, default SunJSSE groups | passes with a key-share preference warning: SunJSSE accepts a client's first `X25519` key share instead of asking for the hybrid; also warns on invalid hybrid shares (SunJSSE answers a share one byte short with a ServerHello) |
| `java-https-broken-named-groups` | Java, `-Djdk.tls.namedGroups=x25519,secp256r1,secp384r1` | interop and downgrade fail |
| `python-paramiko-client-good` | paramiko 5.1 SSH client with cryptography 51 | all pass |
| `python-paramiko-client-broken-old-cryptography` | paramiko 5.1, but the lock file still pins cryptography 47 (no ML-KEM); paramiko then drops the hybrid without any error | interop and downgrade fail, Go and Dropbear 2025 fall back to `curve25519` |

Known-answer test harnesses (Go standard library, with one deliberate bug
each):

| Example | Bug | Expected |
| --- | --- | --- |
| `kat-good` | none (Go standard library; ML-KEM-512 unsupported) | all 1655 vectors pass |
| `kat-good-openssl` | none (C on OpenSSL 3.5.5, all three ML-KEM sizes) | all 2216 vectors pass |
| `kat-broken-openssl-fixed-param-set` | the C wrapper always uses ML-KEM-768, whatever size is asked for | every ML-KEM-512 and ML-KEM-1024 check fails; ML-KEM-768 passes |
| `kat-broken-seed-order` | ML-KEM seed read as z ‖ d instead of d ‖ z | key generation and decapsulation fail |
| `kat-broken-no-modulus-check` | encapsulation keys reduced mod q instead of rejected | encapsulation fails (112 invalid keys accepted) |
| `kat-broken-x25519-byte-order` | X25519 public keys read big-endian | X25519 fails |
