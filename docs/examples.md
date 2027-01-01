# Examples

Every check ships with a broken example that it must catch. The self-test
workflow fails if any example's result differs from
[`tests/expected.json`](../tests/expected.json).

A failing example must also list the fix pqassay proposes for it in
[`tests/autofix_expected.json`](../tests/autofix_expected.json). After adding
or changing a failing example, run `python3 tests/update_autofix_expected.py`
and review the diff: it is the change pqassay will suggest to users.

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
| `good-mldsa-dual-cert/pqassay.mldsa-policy.yml` | the same, with `require-signature: mldsa65` | all pass, including the signature policy |
| `good-migration/pqassay.mldsa-policy.yml` | `good-migration` (ECDSA certificate only) with `require-signature: mldsa65` | only the signature policy check fails |
| `perf-good-mldsa-leaf` | `good-mldsa-dual-cert` with a budget of 14,000 bytes and 50 ms | all pass; the handshake is about 10.2 KB |
| `perf-broken-mldsa-chain` | as above, but the ML-DSA-65 certificate comes with an ML-DSA-65 intermediate | performance fails: about 15.8 KB, over the budget and a TCP initial window |
| `perf-broken-slow-handshake` | `good-mldsa-dual-cert` doing 100 ms of blocking work per connection, budget 50 ms | performance fails: median handshake about 100 ms |
| `broken-mldsa-only` | `X25519MLKEM768 / X25519:P-256`, only an ML-DSA-65 certificate | certificate fallback and OpenSSL 3.0 fallback fail; the Go and Java clients fail, rustls and BoringSSL connect |
| `broken-nist-hybrid-only` | `SecP256r1MLKEM768 / X25519:P-256` | interop and downgrade fail, naming the accepted `SecP256r1MLKEM768`; the Go client gets it (warning), the rustls, Java 27 and BoringSSL clients fall back to `X25519` |
| `policy-cnsa-good` | `SecP384r1MLKEM1024:X25519MLKEM768 / X25519:P-256`, `require-group: SecP384r1MLKEM1024` | all pass |
| `policy-broken-missing-group` | `X25519MLKEM768 / X25519:P-256`, `require-group: SecP384r1MLKEM1024` | only the policy check fails |
| `policy-broken-tuple-order` | `X25519MLKEM768 / SecP384r1MLKEM1024 / X25519:P-256`, `require-group: SecP384r1MLKEM1024` | only the policy check fails: a client preferring ML-KEM-1024 gets `X25519MLKEM768` |
| `broken-clienthello-one-read` | `X25519MLKEM768 / X25519:P-256`, but the server peeks at the ClientHello once and rejects it if the record is incomplete | every OpenSSL check passes; only the Go client that splits its ClientHello fails |

nginx (Ubuntu 26.04 package, system OpenSSL 3.5), configured with
`ssl_ecdh_curve` (or, in the last two rows, another way to set the groups):

| Example | `ssl_ecdh_curve` | Expected |
| --- | --- | --- |
| `nginx-good-migration` | `"X25519MLKEM768 / X25519:P-256"` | all pass |
| `nginx-broken-alpn-route` | nginx stream routes by ALPN (`ssl_preread`): clients that ask for `h2` or `http/1.1` reach a listener with `ssl_ecdh_curve X25519:prime256v1`, the others a migrated one | `server.alpn-route` fails; every other check passes, since they send no ALPN |
| `nginx-good-late-tls` | `nginx-good-migration`, but port 8443 accepts and closes TCP connections for 15 s before nginx starts | passes: pqassay waits for a TLS answer, not only an accepted connection (before, every check failed) |
| `nginx-weak-second-port` | nginx with the migrated site on 8443 and an admin API on 9443 that keeps `ssl_ecdh_curve X25519:prime256v1` | every check on 8443 passes; `server.other-ports` warns on 9443 (fails with `pqassay.strict.yml`, verified fix) |
| `nginx-good-legacy-port` | the migrated site on 8443 and a TLS 1.2, P-256 endpoint on 9443 kept on purpose for old payment terminals, listed in `classical-ports`; `strict: true` | all pass; `server.other-ports` shows 9443 as classical on purpose |
| `nginx-weak-quic-listener` | nginx with the migrated TCP listener on 8443 and an HTTP/3 (QUIC) listener on UDP 8443, in its own server block, with `ssl_ecdh_curve X25519:prime256v1`; no `quic-port` | every TCP check passes; `server.other-ports` warns on 8443/udp and advises `quic-port` (fails with `pqassay.strict.yml`, verified fix) |
| `nginx-broken-old-curves` | `X25519:secp384r1` (a pre-PQC hardening line) | interop and downgrade fail |
| `nginx-broken-tls12-only` | nginx on OpenSSL 3.5 with default groups, `ssl_protocols TLSv1.2;` | interop and downgrade fail (post-quantum key exchange needs TLS 1.3) |
| `nginx-weak-flat-list` | `X25519MLKEM768:X25519:P-256` | passes with a key-share preference warning |
| `nginx-weak-psk-resumption` | `"X25519MLKEM768 / X25519:P-256"`, plus `ssl_conf_command Options AllowNoDHEKEX,PreferNoDHEKEX` | passes with a session-keys warning: resumed connections skip the key exchange (`psk_ke`) |
| `nginx-mtls-good` | as `nginx-good-migration`, plus `ssl_verify_client on` with `$PQASSAY_CLIENT_CA_FILE` (`client-certificate: required`) | all pass, including both mutual TLS checks |
| `nginx-mtls-broken-optional` | `ssl_verify_client optional` | fails: clients without a certificate are let in |
| `nginx-mtls-weak-no-mldsa` | `ssl_verify_client on`, plus `ssl_conf_command ClientSignatureAlgorithms` without ML-DSA | passes with a warning: ML-DSA client certificates are refused (fails with `pqassay.strict.yml`) |
| `nginx-cnsa2-good` | `"MLKEM1024:X25519MLKEM768 / X25519:P-256"`, `TLS_AES_256_GCM_SHA384` first with `ssl_prefer_server_ciphers on`, an ML-DSA-87 certificate next to the P-256 one, `profile: cnsa2` | all pass, including the policy group check for `MLKEM1024`, the cipher suite check and the policy signature check for `mldsa87` |
| `nginx-cnsa2-broken-cipher-order` | same, but nginx follows the client's order of cipher suites | only the cipher suite check fails: a client that prefers `TLS_AES_128_GCM_SHA256` gets it |
| `nginx-cnsa2-broken-mldsa65` | same as the good one, but the ML-DSA certificate is ML-DSA-65 | only the policy signature check fails: a client that offers ML-DSA-87 gets a P-256 signature |
| `nginx-cnsa2-exclusive-good` | TLS 1.3 only, `ssl_ecdh_curve MLKEM1024;`, only `TLS_AES_256_GCM_SHA384`, only an ML-DSA-87 certificate, `profile: cnsa2-exclusive` | all pass: the CNSA 2.0 client connects and every other client is refused |
| `nginx-cnsa2-exclusive-broken-tls12` | same, but it keeps CNSA 1.0 for old clients: TLS 1.2, ECDH P-384 and a P-384 certificate | the key exchange, signature and TLS 1.2 refusal checks fail |
| `nginx-cnsa2-exclusive-broken-psk-ke` | as `nginx-cnsa2-exclusive-good`, plus `ssl_conf_command Options AllowNoDHEKEX,PreferNoDHEKEX` | only the resumption check fails: a client that allows `psk_ke` resumes without a key exchange |
| `nginx-cnsa2-good/pqassay.exclusive.yml` | the CNSA 2.0 transition server checked with `profile: cnsa2-exclusive` | the key exchange, cipher suite and signature refusal checks fail; TLS 1.2 is refused |
| `nginx-good-migration/pqassay.cnsa2.yml` | `"X25519MLKEM768 / X25519:P-256"`, `profile: cnsa2` | the policy group check fails (no ML-KEM-1024), and so do the cipher suite and policy signature checks |
| `nginx-cert-chain-good` | `"X25519MLKEM768 / X25519:P-256"`, P-256 leaf from a P-384 issuing CA | all pass, including the certificate chain check |
| `nginx-cert-chain-weak-p256-ca` | same, but the issuing CA has a P-256 key | passes with a certificate chain warning (Chrome distrusts P-256 CA keys from 2027-03-15); `pqassay.strict.yml` fails |
| `nginx-cert-chain-broken-expired` | same as the good one, but the issuing CA certificate expired on 2025-01-01 | the certificate chain check fails |
| `nginx-stock-root-good` | Ubuntu's nginx as the distribution ships it (starts as root, writes under /var, switches to www-data), with `writable-root: true` and `cap-add: CHOWN DAC_OVERRIDE SETGID SETUID`; `pqassay.strict-sandbox.yml` has no exceptions | passes, naming the exceptions; without them the run ends in an error whose hint names `writable-root` |
| `python-memory-good` *(unreleased)* | a Python TLS server that fills a 1200 MB in-memory cache before it listens (more than the default 512 MB plus Docker's equal swap allowance); `pqassay.yml` sets `memory-mb: 1536`, `pqassay.strict-sandbox.yml` keeps the default 512 MB | passes, naming the exception; without it the kernel kills the server and the error's hint names `memory-mb` |
| `python-pyinstaller-exec-tmp-good` | a Python TLS server shipped as a PyInstaller one-file binary, which unpacks its shared libraries (libssl included) to /tmp and loads them there; `pqassay.yml` sets `exec-tmp: true`, `pqassay.strict-sandbox.yml` does not | passes, naming the exception; without it the run ends in an error whose hint names `exec-tmp` |
| `nginx-cert-broken-empty-issuer` | hybrid groups configured correctly, but a self-signed certificate with an empty issuer name (the host name only in a critical subjectAltName) | the certificate chain check fails, and the Java peer rows fail naming the certificate, not the key exchange |
| `nginx-broken-conf-command` | no `ssl_ecdh_curve`, but `ssl_conf_command Groups X25519:prime256v1` | interop and downgrade fail |
| `openssl-cnf-broken-groups` | no `ssl_ecdh_curve`; an `openssl.cnf` (via `OPENSSL_CONF`) whose `system_default` section sets `Groups = X25519:prime256v1:secp384r1` | interop and downgrade fail |
| `openssl-server-broken-rhel9-crypto-policy` | OpenSSL 3.5 `s_server` with default groups on AlmaLinux 9: the system crypto policy `DEFAULT` leaves ML-KEM out of OpenSSL's groups; the report names the policy as the root cause | interop and downgrade fail |
| `openssl-server-broken-rhel9-own-groups` | OpenSSL 3.5 `s_server -groups P-256:P-384` on AlmaLinux 9: the crypto policy `DEFAULT` also leaves ML-KEM out, but the server's own list decides; the report says the policy is not the cause, and `--suggest-fixes` does not propose the crypto-policy change | interop and downgrade fail |
| `openssl-server-good-rhel9-pq-subpolicy` | the same server after `update-crypto-policies --set DEFAULT:PQ` | pass |
| `openssl-server-env-groups` | OpenSSL 3.5 `s_server` that takes its group list from `$TLS_GROUPS`, set to a hybrid-first list with `env` in pqassay.yml; `pqassay.broken.yml` sets `X25519:P-256` | passes, naming `TLS_GROUPS` but not its value; the broken config fails interop and downgrade |
| `openssl-server-command` | OpenSSL 3.5 `s_server` as the image's entrypoint, its options given with `command:` in `pqassay.yml` (hybrid first) and `pqassay.broken.yml` (classical only); the report shows only the number of arguments | `pqassay.yml` passes; `pqassay.broken.yml` fails interop and downgrade |

Other TLS-terminating proxies and web servers, each with its defaults and
the setting that most often undoes the migration:

| Example | Server and setting | Expected |
| --- | --- | --- |
| `haproxy-good` | HAProxy 3.2 LTS (`haproxy:3.2-trixie`, OpenSSL 3.5), no `curves` setting | all pass |
| `haproxy-broken-curves` | `ssl-default-bind-curves X25519:prime256v1:secp384r1`, as generated by the Mozilla SSL Configuration Generator before guidelines 5.8 | interop and downgrade fail |
| `envoy-good` | Envoy 1.40 (BoringSSL), no `ecdh_curves`: the defaults include `X25519MLKEM768` from 1.40 | all pass |
| `envoy-broken-1.39` | the same `envoy.yaml` on Envoy 1.39: its defaults are `X25519` and `P-256` only (checked on 1.34 to 1.39) | interop and downgrade fail |
| `envoy-broken-ecdh-curves` | Envoy 1.40 with `ecdh_curves: [X25519, P-256]` | interop and downgrade fail |
| `caddy-good` | Caddy 2.11, no `curves`: Caddy's own defaults are `x25519mlkem768`, `x25519`, `secp256r1` since 2.10 | all pass |
| `caddy-broken-curves` | `curves x25519 secp256r1 secp384r1` in the `tls` block | interop and downgrade fail |
| `caddy-good/pqassay.quic.yml` | the same Caddy, also checked over QUIC (`quic-port: 8443`; Caddy serves HTTP/3 on the same port) | all pass, including the three QUIC checks |
| `caddy-broken-curves/pqassay.quic.yml` | the same broken Caddy over QUIC | QUIC interop and QUIC downgrade fail too: Caddy uses one TLS config for TCP and QUIC |
| `traefik-good` | Traefik 3.8, no `curvePreferences`: Go's defaults apply | all pass |
| `traefik-broken-curve-preferences` | `curvePreferences: [CurveP256, X25519]` | interop and downgrade fail |
| `traefik-broken-sni-options` | the default TLS options migrated, but the router for `app.example.com` keeps its own `legacy` options with `curvePreferences: [X25519, CurveP256]`; `server-name: app.example.com` makes the probes ask for that name | interop and downgrade fail; without `server-name` every check passes, because no router matches the name `app-under-test` |
| `traefik-broken-pq-only` | `minVersion: VersionTLS13` and `curvePreferences: [X25519MLKEM768]`, which is what Traefik's own start-up warning recommends | fallback fails: clients without post-quantum support are locked out |
| `openresty-good` | OpenResty 1.31 (`content_by_lua_block`), no `ssl_ecdh_curve`: OpenResty bundles its own OpenSSL (3.5.10 here; 3.5.4 in 1.27.1.2-9), whatever the distribution | all pass |
| `openresty-broken-ecdh-curve` | `ssl_ecdh_curve X25519:prime256v1:secp384r1` | interop and downgrade fail |

A reverse proxy in front of the application (`upstream:` in pqassay.yml):
nginx terminates TLS for clients and forwards each request over TLS to an
application that was migrated to accept only `X25519MLKEM768`:

| Example | Proxy's upstream TLS setting | Expected |
| --- | --- | --- |
| `proxy-good` | none: OpenSSL 3.5 defaults offer `X25519MLKEM768` upstream | all pass |
| `proxy-broken-upstream-groups` | `proxy_ssl_conf_command Groups X25519:P-256` | every check of the proxy itself passes; proxy forwarding fails with 502 Bad Gateway, and the upstream group check warns |
| `proxy-broken-upstream-tls12` | `proxy_ssl_protocols TLSv1.2` | every check of the proxy itself passes; proxy forwarding fails with 502 Bad Gateway, and the upstream group check warns |
| `proxy-weak-upstream-classical` | `proxy_ssl_conf_command Groups X25519:P-256`, with an application that also accepts classical groups | requests work; the upstream group check warns (fails with `strict: true`) |
| `proxy-weak-path-answered-by-proxy` | as `proxy-broken-upstream-groups`, but the application is under `/api/` and nginx answers `/` itself | proxy forwarding warns that the proxy answered the default path without reaching the application, and says to set `upstream.path` |

The same with HAProxy 3.2 LTS (`haproxy:3.2-trixie`, OpenSSL 3.5) as the proxy:

| Example | Proxy's upstream TLS setting | Expected |
| --- | --- | --- |
| `haproxy-proxy-good` | none: OpenSSL 3.5 defaults offer `X25519MLKEM768` to the server | all pass |
| `haproxy-proxy-broken-upstream-curves` | `ssl-default-server-curves X25519:P-256` | every check of the proxy itself passes; proxy forwarding fails with 503 Service Unavailable, and the upstream group check warns |

And with Envoy 1.40 (`envoyproxy/envoy:v1.40.2`, BoringSSL):

| Example | Cluster's `UpstreamTlsContext` | Expected |
| --- | --- | --- |
| `envoy-proxy-good` | `tls_maximum_protocol_version: TLSv1_3`; default `ecdh_curves` | all pass |
| `envoy-proxy-broken-default-upstream` | no `tls_params`: upstream connections allow TLS 1.2 at most by default | every check of the proxy itself passes; proxy forwarding fails with 503, and the upstream group check warns that the proxy offered at most TLS 1.2 |

PostgreSQL 18 (official `postgres:18` image, Debian trixie, OpenSSL 3.5),
reached over STARTTLS (`starttls: postgres`):

| Example | `ssl_groups` | Expected |
| --- | --- | --- |
| `postgres-good` | `'X25519MLKEM768 / X25519:P-256'` | all pass |
| `postgres-broken-groups` | `'X25519:prime256v1'` (PostgreSQL 18's default, written out) | interop and downgrade fail; verified fix `'X25519MLKEM768 / X25519:prime256v1'` |
| `postgres-broken-default-groups` | no `ssl_groups`: PostgreSQL 18's default (`X25519:prime256v1`) replaces OpenSSL's | interop and downgrade fail; verified fix adds `ssl_groups = 'X25519MLKEM768 / X25519:prime256v1'` |
| `postgres-broken-default-groups-cmd` | the official image with TLS turned on in `CMD` (`-c ssl=on`) and no `ssl_groups` | interop and downgrade fail; verified fix adds `-c ssl_groups=X25519MLKEM768/X25519:prime256v1` to the same command line |
| `postgres-broken-17` | PostgreSQL 17 on the same OpenSSL 3.5: no `ssl_groups`, and `ssl_ecdh_curve` takes one curve (default `prime256v1`) | interop and downgrade fail |

MySQL and MariaDB from their official images, reached over STARTTLS
(`starttls: mysql`):

| Example | Server | Expected |
| --- | --- | --- |
| `mysql-good` | MySQL 26.10 (Oracle Linux 9, OpenSSL 3.5), default `tls_kex` | all pass |
| `mysql-broken-97` | MySQL 9.7 LTS on the same OpenSSL 3.5: accepts only P-256, P-384 and P-521 | interop and downgrade fail |
| `mariadb-broken-official` | MariaDB 11.8 LTS (official image, Ubuntu 24.04, OpenSSL 3.0) | interop and downgrade fail |

Redis and Valkey with TLS (official `redis` and `valkey/valkey` images;
neither has a key exchange group setting, so the system OpenSSL decides):

| Example | Server | Expected |
| --- | --- | --- |
| `redis-good` | Redis 8 (Debian trixie, OpenSSL 3.5), `tls-protocols "TLSv1.2 TLSv1.3"` | all pass |
| `redis-broken-7.4` | Redis 7.4 (Debian bookworm, OpenSSL 3.0) | interop and downgrade fail |
| `redis-broken-tls12` | Redis 8 with `tls-protocols "TLSv1.2"` | interop and downgrade fail, classical clients connect with TLS 1.2 (warnings) |
| `valkey-broken-bookworm` | Valkey 8, the official image's bookworm variant (OpenSSL 3.0); the default `valkey:8` tag is trixie (OpenSSL 3.5) | interop and downgrade fail |

MongoDB with `net.tls.mode: requireTLS` (official `mongo` image; mongod uses
the system OpenSSL):

| Example | Server | Expected |
| --- | --- | --- |
| `mongodb-broken-official` | MongoDB 8 (official image, Ubuntu 24.04, OpenSSL 3.0) | interop and downgrade fail |

OpenLDAP 2.6 slapd, reached with LDAP StartTLS (`starttls: ldap`):

| Example | Server | Expected |
| --- | --- | --- |
| `ldap-good` | Ubuntu 26.04 (OpenSSL 3.5), `TLSECName "X25519MLKEM768 / X25519:P-256"` | all pass |
| `ldap-broken-ecname` | the same with `TLSECName prime256v1` | interop and downgrade fail |
| `ldap-broken-noble` | Ubuntu 24.04 (OpenSSL 3.0), no `TLSECName` | interop and downgrade fail |

Dovecot mail servers, reached with the IMAP STARTTLS command (`starttls:
imap`) and, for its SMTP submission service, with SMTP STARTTLS (`starttls:
smtp`). Dovecot runs without root, as pqassay's container requires:

| Example | Server | Expected |
| --- | --- | --- |
| `imap-good` | Dovecot 2.4 IMAP, Ubuntu 26.04 (OpenSSL 3.5), no `ssl_curve_list` | all pass |
| `imap-broken-curve-list` | the same with `ssl_curve_list = X25519:prime256v1` | interop and downgrade fail |
| `imap-broken-noble` | Dovecot 2.3 IMAP, Ubuntu 24.04 (OpenSSL 3.0) | interop and downgrade fail |
| `smtp-good` | Dovecot 2.4 submission (SMTP, RFC 6409), Ubuntu 26.04, `ssl_curve_list = X25519MLKEM768 / X25519:P-256` | all pass |
| `smtp-broken-curve-list` | the same with `ssl_curve_list = X25519:prime256v1` | interop and downgrade fail |
| `smtp-weak-second-listener` | `smtp-good` on 1587, and a second SMTP listener with its own TLS settings (another Dovecot instance) on 1025 (25 in production) with `ssl_curve_list = X25519:prime256v1` | every check on 1587 passes; `server.other-ports` upgrades with STARTTLS on 1025 and warns (fails with `pqassay.strict.yml`, verified fix) |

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
| `client-good-migration/pqassay.mldsa-policy.yml` | the same client with `require-signature: mldsa65` | all pass: OpenSSL 3.5 verifies an ML-DSA-65 chain by default |
| `client-mldsa-broken-sigalgs` | `X25519MLKEM768:X25519:P-256`, signature schemes limited to ECDSA and RSA-PSS (`SSL_CTX_set1_sigalgs_list`), `require-signature: mldsa65` | only the signature policy check fails |
| `client-mtls-good` | `X25519MLKEM768:X25519:P-256`, loads `$PQASSAY_CLIENT_CERT_FILE` (`client-certificate: required`) | all pass, including both client certificate checks |
| `client-good-migration/pqassay.mtls.yml` | the same client as `client-good-migration`, which ignores the client certificate | fails: no client certificate, so every OpenSSL handshake fails |
| `client-cnsa2-exclusive-good` | C client on OpenSSL 3.5: TLS 1.3 only, `MLKEM1024`, `TLS_AES_256_GCM_SHA384` and `mldsa87` only, `profile: cnsa2-exclusive` | all pass: it connects to a CNSA 2.0-only server and offers nothing else |
| `client-cnsa2-exclusive-broken-sigalgs` | same, but OpenSSL's default signature algorithms | only the signature check fails: it also offers ML-DSA-65, ML-DSA-44 and classical signatures |
| `client-mtls-weak-no-mldsa` | as `client-mtls-good`, signature schemes limited to ECDSA and RSA-PSS | passes with a warning: cannot authenticate with an ML-DSA certificate (fails with `pqassay.strict.yml`) |
| `quic-go-client-good` | HTTP/3 client on quic-go 0.66 (Go 1.27.5), default `tls.Config` (`quic: true`) | all pass |
| `quic-go-client-broken-curve-preferences` | the same client with `CurvePreferences: X25519, P-256` | QUIC interop and QUIC downgrade fail |
| `python-grpc-client-good` | gRPC client on grpcio 1.86.1, default `grpc.ssl_channel_credentials` (`grpc: true`) | all pass |
| `python-grpc-client-broken-1.82` | the same client on grpcio 1.82.0 | gRPC interop and gRPC downgrade fail: it offers only P-256 |
| `client-policy-cnsa-good` | `SecP384r1MLKEM1024:X25519MLKEM768:X25519:P-256`, `require-group: SecP384r1MLKEM1024` | all pass; the Go server agrees on `SecP384r1MLKEM1024` (the policy group, so no warning) |
| `client-cnsa2-good` | `MLKEM1024:X25519MLKEM768:X25519:P-256`, default cipher suites, `profile: cnsa2` | all pass, including the policy group, policy signature (ML-DSA-87) and cipher suite checks |
| `client-cnsa2-broken-cipher` | the same client with TLS 1.3 cipher suites limited to AES-128 and ChaCha20 (`SSL_CTX_set_ciphersuites`) | only the cipher suite check fails: it cannot connect to a server that accepts only `TLS_AES_256_GCM_SHA384` |
| `client-policy-broken-not-preferred` | `X25519MLKEM768:SecP384r1MLKEM1024:X25519:P-256`, `require-group: SecP384r1MLKEM1024` | only the policy check fails: the client takes `X25519MLKEM768` when the server lets it choose |
| `client-hostile-output` | `X25519MLKEM768`, prints text that tries to break out of the report and issue workflow commands | fallback fails; the text shows up only inside a code block |
| `client-broken-classical-keyshare` | `X25519MLKEM768:*X25519:P-256` (hybrid listed first, but the only key share is X25519) | hybrid preference fails and the Java 27 server falls back to `X25519`; interop and the Go, rustls, BoringSSL and OpenSSL 4.1 servers reach `X25519MLKEM768` only after a HelloRetryRequest, which the results name |
| `client-broken-classical-retry` | `X25519MLKEM768:X25519:P-256`, but retries a failed handshake with `X25519:P-256` | every other check passes; no-classical-retry warns, and fails with `strict: true` (`pqassay.strict.yml`) |
| `client-weak-psk-ke` | `client-good-migration` with a system-wide `openssl.cnf` that sets `Options = AllowNoDHEKEX` | every other check passes; psk-modes warns that it offers `psk_ke` (resumption without a key exchange), and fails with `strict: true` (`pqassay.strict.yml`) |
| `client-broken-middlebox-retry` | `X25519MLKEM768:X25519:P-256`, but retries with `X25519:P-256` when the connection is reset or closed mid-handshake ("a middlebox chokes on the large ClientHello") | every other check passes, including the invalid-share personas; no-classical-retry warns after the middlebox reset and close, and fails with `strict: true` (`pqassay.strict.yml`) |
| `client-broken-no-share-validation` | a hand-written Go client that offers only `X25519MLKEM768` and never checks the server's key share | invalid-share check warns; it never completes a handshake, so interop, fallback and the peer matrix fail too |

SSH server role (OpenSSH servers unless noted):

| Example | Server key exchange | Expected |
| --- | --- | --- |
| `erlang-ssh-broken-otp27` | Erlang/OTP 27 `ssh:daemon` from the Ubuntu 26.04 packages (ssh 5.2.11): no post-quantum method at all | interop and downgrade fail, the OpenSSH 9.x check warns; the report says ssh added `mlkem768x25519-sha256` in 5.5 (Erlang/OTP 28.4) and that Erlang has no sntrup761 *(unreleased)* |
| `ssh-baseline` | OpenSSH 9.6 defaults (Ubuntu 24.04, `sntrup761x25519` but no ML-KEM) | interop fails |
| `ssh-good-migration` | OpenSSH 10.2 defaults | all pass |
| `openssh-stock-root-good` | Ubuntu 26.04's OpenSSH 10.2 as the distribution ships it (starts as root on port 22; for every connection it chroots to /run/sshd and switches users), with `cap-add: SYS_CHROOT SETGID SETUID` in `ssh-server:`; `pqassay.strict-sandbox.yml` has no exceptions | passes, naming the exceptions; without them sshd drops every client before the key exchange, and the run ends in an error whose hint names the capabilities |
| `ssh-broken-no-fallback` | `mlkem768x25519-sha256` only | fallback fails, OpenSSH 9.x locked out |
| `ssh-broken-interop` | `sntrup761x25519-sha512@openssh.com` and classical, no ML-KEM | interop fails |
| `ssh-broken-downgrade` | OpenSSH 10.2 with a pre-PQC hardening `KexAlgorithms` line | interop and downgrade fail |
| `ssh-broken-hybrid-secret` | Go `x/crypto/ssh` patched to combine the secrets with SHA3-256 | interop and downgrade fail ("incorrect signature") |
| `ssh-weak-no-ntru` | `mlkem768x25519-sha256` and classical, no `sntrup761x25519` | passes with an OpenSSH 9.x warning; fails with `strict: true` |
| `ssh-weak-second-daemon` | OpenSSH 10.2 defaults on 2222 and a second sshd for deploy tooling on 2223 with `KexAlgorithms curve25519-sha256,ecdh-sha2-nistp256` | every check on 2222 passes; `ssh-server.other-ports` warns on 2223 (fails with `pqassay.strict.yml`, verified fix) |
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
| `ssh-client-broken-host-block` | OpenSSH 10.2 defaults, but the application's ssh_config keeps `KexAlgorithms curve25519-sha256` in the `Host git.example.com` block; `server-name: git.example.com` makes the application connect under that name | interop, downgrade and the post-quantum peers fail; with `pqassay.default-name.yml` (no `server-name`) every check passes and "Server names not tested" shows the `KexAlgorithms` line |
| `ssh-client-broken-ignores-errors` | `mlkem768x25519-sha256` only, always exits 0 | fallback fails despite exit code 0 |
| `ssh-client-broken-classical-retry` | OpenSSH 10.2 defaults, but the wrapper connects again with `-o KexAlgorithms=curve25519-sha256` when the first attempt fails | `ssh-client.no-classical-retry` warns (fails with `pqassay.strict.yml`); every other check passes |

Real application stacks, each with a good migration and the most common way
the migration goes wrong in that stack (summary per stack in
[support-matrix.md](support-matrix.md)):

| Example | Stack and setting | Expected |
| --- | --- | --- |
| `go-net-http-good` | Go 1.27 `net/http` server, default `tls.Config` | all pass |
| `go-net-http-broken-curve-preferences` | Go, `CurvePreferences: []tls.CurveID{tls.CurveP256, tls.X25519}` left over from older hardening | interop and downgrade fail |
| `go-net-http-broken-gomod-1.23` | Go 1.27 `net/http` server with default `tls.Config`, but `go.mod` still says `go 1.23`, so `tlsmlkem` defaults to 0 | interop and downgrade fail |
| `etcd-broken-go-tlsmlkem` | etcd 3.5.16 from the Ubuntu 26.04 packages: built with Go 1.25, but its `go.mod` says `go 1.22`, so the binary defaults to `tlsmlkem=0` | interop and downgrade fail, and the report names the program and its build default; the verified fix adds `ENV GODEBUG=${GODEBUG:+$GODEBUG,}tlsmlkem=1`, which keeps any inherited GODEBUG |
| `go-net-http-broken-godebug-env` | Go 1.27 `net/http` server with default `tls.Config`, deployed with `ENV GODEBUG=tlsmlkem=0` | interop and downgrade fail |
| `go-net-http-broken-max-tls12` | Go 1.27 `net/http` server with default curves but `MaxVersion: tls.VersionTLS12` | interop and downgrade fail (post-quantum key exchange needs TLS 1.3) |
| `cpp-asio-good` | C++ on Boost.Asio (`asio::ssl`, Ubuntu 26.04 packages, OpenSSL 3.5), no groups call | all pass |
| `cpp-asio-broken-groups` | the same service with `SSL_CTX_set1_groups_list(ctx.native_handle(), "X25519:P-256:P-384")` | interop and downgrade fail |
| `go-client-good` | Go 1.27 TLS client (`crypto/tls`, as used by `net/http`), default `tls.Config` | all pass |
| `go-client-broken-curve-preferences` | the same client with `CurvePreferences: []tls.CurveID{tls.X25519, tls.CurveP256}` | interop and downgrade fail |
| `go-client-broken-seeded-rand` | the `go-client-good` client with a seeded `tls.Config.Rand` (math/rand ChaCha8) and `godebug cryptocustomrand=1` in go.mod | key-shares fails: every run sends the same X25519 and P-384 keys (its ML-KEM keys stay fresh); every other check passes |
| `python-ssl-good` | Python 3.15 `ssl` server, default groups | all pass |
| `python-ssl-broken-ecdh-curve` | Python, `ctx.set_ecdh_curve("prime256v1")` | interop and downgrade fail |
| `python-ssl-broken-max-tls12` | Python 3.15 `ssl` server with default groups but `maximum_version = TLSVersion.TLSv1_2` | interop and downgrade fail (post-quantum key exchange needs TLS 1.3) |
| `postgres-service-good` | Python `ssl` server on Ubuntu 26.04 (OpenSSL 3.5) that connects to PostgreSQL when it starts; `service-db:` starts `postgres:18.7` next to it | all pass |
| `postgres-service-broken-ecdh-curve` | the same service with `ctx.set_ecdh_curve("prime256v1")` | interop and downgrade fail; without `service-db:` it would not start at all |
| `perl-io-socket-ssl-good` | Perl 5.40 `IO::Socket::SSL` server on Ubuntu 26.04 (OpenSSL 3.5), no `SSL_ecdh_curve` | all pass |
| `perl-io-socket-ssl-broken-ecdh-curve` | the same Perl server with `SSL_ecdh_curve => 'X25519:prime256v1:secp384r1'` | interop and downgrade fail |
| `haskell-tls-good` | Haskell `tls` 2.7 server (pure Haskell, no OpenSSL), default groups: hybrid first from `tls` 2.5.2 (2.4.18 on the 2.4 line) | all pass |
| `haskell-tls-broken-groups` | the same server with `supportedGroupsTLS13 = [[X25519, P256]]`; setting only `supportedGroups` does not change TLS 1.3 | interop and downgrade fail |
| `python-grpc-good` | Python gRPC service on grpcio 1.86.1, default `grpc.ssl_server_credentials` | passes with a key-share warning: gRPC core puts all groups in one list, so a client that sends an X25519 key share gets X25519 |
| `python-grpc-broken-1.82` | the same service on grpcio 1.82.0 | interop and downgrade fail: up to 1.82, gRPC core accepts only P-256 |
| `php-apache-good` | PHP 8.5 with mod_php on Apache httpd 2.4 (`php:8.5-apache-trixie`, system OpenSSL 3.5), no `SSLOpenSSLConfCmd Curves` line | all pass |
| `php-apache-broken-bookworm` | the same PHP service on the `php:8.5-apache-bookworm` tag (Debian 12, OpenSSL 3.0): code, PHP version and Apache configuration are unchanged | interop and downgrade fail |
| `php-apache-broken-curves` | the trixie image with a pre-PQC hardening line, `SSLOpenSSLConfCmd Curves X25519:prime256v1:secp384r1` | interop and downgrade fail |
| `php-apache-broken-tls12` | PHP 8.5 on Apache (trixie, OpenSSL 3.5, default groups) with `SSLProtocol -all +TLSv1.2` | interop and downgrade fail (post-quantum key exchange needs TLS 1.3) |
| `stunnel-good` | stunnel 5.77 (Ubuntu 26.04 packages, OpenSSL 3.5) in front of a plain HTTP service, no `curves` option | passes with a key-share warning: stunnel's default list is flat, so a client whose first key share is X25519 gets X25519 |
| `stunnel-broken-curves` | the same service with a pre-PQC hardening line, `curves = X25519:prime256v1:secp384r1` | interop and downgrade fail |
| `nghttpx-good` | nghttpx 1.68 (Ubuntu 26.04 packages, OpenSSL 3.5) with `--groups=X25519MLKEM768/X25519:P-256:P-384` | all pass |
| `nghttpx-broken-default` | the same server with no `--groups`: nghttpx sets `X25519:P-256:P-384:P-521` itself | interop and downgrade fail; the verified fix adds `--groups` to the `CMD` |
| `nghttpx-broken-groups-conf` | nghttpx configured by nghttpx.conf with `groups=P-256:P-384` | interop and downgrade fail; the verified fix rewrites the `groups=` line |
| `lighttpd-good` | lighttpd 1.4.82 with `mod_openssl` (Ubuntu 26.04 packages, OpenSSL 3.5) and `"Curves" => "X25519MLKEM768 / X25519:P-256:P-384"` in `ssl.openssl.ssl-conf-cmd` | all pass |
| `lighttpd-broken-default` | the same server with no `Curves` command: lighttpd up to 1.4.82 sets `X25519:P-256:P-384:X448` itself | interop and downgrade fail |
| `lighttpd-broken-curves` | the same server with a pre-PQC hardening line, `"Curves" => "X25519:prime256v1:secp384r1"` | interop and downgrade fail |
| `php-client-good` | PHP 8.5 `stream_socket_client("tls://...")` on the trixie image (OpenSSL 3.5.10) | all pass |
| `php-client-broken-bookworm` | the same PHP client on `php:8.5-cli-bookworm` (OpenSSL 3.0.22, no post-quantum groups) | interop and downgrade fail |
| `ruby-puma-good` | Ruby 4.0 Rack app on Puma 8.2 terminating TLS itself (`ruby:4.0-trixie`/`4.0-slim-trixie`, OpenSSL 3.5); Puma has no group setting, so OpenSSL's defaults apply | all pass |
| `ruby-puma-broken-bookworm` | the same app and `Gemfile.lock` on the `ruby:4.0-bookworm` images (OpenSSL 3.0) | interop and downgrade fail |
| `ruby-client-good` | Ruby 4.0 `OpenSSL::SSL::SSLSocket` on `ruby:4.0-slim` (trixie, OpenSSL 3.5.9) | all pass |
| `ruby-client-broken-bookworm` | the same Ruby client on `ruby:4.0-slim-bookworm` (OpenSSL 3.0.22, no post-quantum groups) | interop and downgrade fail |
| `elixir-ssl-good` | Elixir 1.20 on Erlang/OTP 29 (ssl 11.8) `:ssl` server, default groups; Phoenix (Bandit or Cowboy) passes the same options to `:ssl` | passes with a key-share preference warning: OTP accepts a client's first `X25519` key share instead of asking for the hybrid (and a certificate chain warning: the throwaway test CA made at start-up has a P-256 key) |
| `elixir-ssl-broken-otp28` | the same server on OTP 28.5 (ssl 11.6): `x25519mlkem768` is implemented and enabled but ranked last | downgrade fails; a client offering only the hybrid connects, but OpenSSL, Go, Java 27, BoringSSL and rustls clients get a classical group |
| `elixir-ssl-broken-supported-groups` | OTP 29 with `supported_groups: [:x25519, :secp256r1, :secp384r1]` | interop and downgrade fail |
| `node-https-good` | Node.js 24 LTS `https` server (bundled OpenSSL 3.5.10), default `ecdhCurve` | all pass |
| `node-https-broken-node20` | the same server on Node.js 20 (bundled OpenSSL 3.0.19) | interop and downgrade fail; no setting can fix it, only Node 22 or 24 |
| `node-https-broken-ecdh-curve` | Node.js, `ecdhCurve: "X25519:prime256v1:secp384r1"` (a pre-PQC hardening line) | interop and downgrade fail |
| `node-tls-client-good` | Node.js 24 `tls.connect`, default `ecdhCurve` | all pass |
| `node-tls-client-broken-ecdh-curve` | Node.js client, `ecdhCurve: "X25519:prime256v1:secp384r1"` | interop and downgrade fail |
| `python-client-good` | Python 3.15 client on the `ssl` module (what requests, httpx, urllib3 and aiohttp use), `python:3.15-slim` (trixie, OpenSSL 3.5) | all pass |
| `python-client-broken-bookworm` | the same client on `python:3.15-slim-bookworm` (OpenSSL 3.0) | interop and downgrade fail |
| `curl-client-good` | curl 8.18 on Ubuntu 26.04 (OpenSSL 3.5), default groups | all pass |
| `curl-client-broken-ubuntu24` | the same curl call on Ubuntu 24.04 (OpenSSL 3.0, no post-quantum groups) | interop and downgrade fail |
| `erlang-httpc-client-broken-otp27` | Erlang `httpc` on the Ubuntu 26.04 packages: Erlang/OTP 27.3 (ssl 11.2), which has no X25519MLKEM768 although the image ships OpenSSL 3.5; the report names Erlang/OTP as the root cause | interop and downgrade fail *(unreleased)* |
| `rclone-client-broken-go-tlsmlkem` | rclone from the Ubuntu 26.04 packages, started by a shell script: a Go 1.26 client whose build defaults to `tlsmlkem=0` | interop and downgrade fail, and the report names the program the script runs and its build default; the verified fix adds `ENV GODEBUG=${GODEBUG:+$GODEBUG,}tlsmlkem=1` *(unreleased)* |
| `wget-client-broken-gnutls-ubuntu26` | GNU wget on Ubuntu 26.04: built with GnuTLS 3.8.12, which Ubuntu builds without ML-KEM, so the image's OpenSSL 3.5 does not help; the report names GnuTLS as the root cause | interop and downgrade fail, `client.psk-modes` warns |
| `deno-good` | Deno 2.9 `Deno.serve` (rustls); Deno has no group setting and offers `X25519MLKEM768` from 2.4.2 | passes with a key-share preference warning: Deno accepts a client's first `X25519` key share |
| `deno-broken-2.4.1` | the same server on Deno 2.4.1, the last release without the hybrid (2.0.6 to 2.4.1 checked) | interop and downgrade fail |
| `bun-good` | Bun 1.4 `Bun.serve` (BoringSSL); hybrid by default from Bun 1.4.1 (1.4.0 and 1.3 have none) | all pass |
| `bun-broken-ecdh-curve` | a Node.js `https` server with `ecdhCurve: "X25519:prime256v1:secp384r1"` run on Bun 1.4, which honours the option (Deno ignores it) | interop and downgrade fail |
| `dart-io-good` | Dart 3.14 `HttpServer.bindSecure` (BoringSSL inside the Dart VM; no group setting exists) | passes with a key-share preference warning: Dart accepts a client's first `X25519` key share |
| `dart-io-broken-3.13.6` | the same service built with Dart 3.13.6: hybrid support arrived in 3.13.7 (none in 3.6, 3.9, 3.11, 3.12 or 3.13.0 to 3.13.6) | interop and downgrade fail |
| `swift-nio-good` | Swift 6.4 on SwiftNIO 2.106 with swift-nio-ssl 2.39 (bundled BoringSSL), `curves` unset | all pass |
| `swift-nio-broken-curves` | the same binary with `curves` set to `x25519, secp256r1, secp384r1` from the service's configuration | interop and downgrade fail |
| `rust-rustls-server-good` | rustls 0.23.49 server with the default aws-lc-rs provider | all pass |
| `rust-rustls-server-broken-ring` | the same server with the ring provider (`default-features = false, features = ["ring", ...]`); ring has no ML-KEM, and rustls only flags it with a deprecation warning | interop and downgrade fail |
| `rust-rustls-client-good` | rustls 0.23.49 client with the default aws-lc-rs provider | all pass |
| `rust-rustls-client-broken-ring` | the same client with the ring provider | interop and downgrade fail |
| `dotnet-kestrel-good` | ASP.NET Core 10 Kestrel on the `aspnet:10.0-resolute` image (Ubuntu 26.04, system OpenSSL 3.5) | all pass |
| `dotnet-kestrel-broken-default-tag` | the same code on `aspnet:10.0`, the default tag (Ubuntu 24.04, OpenSSL 3.0): .NET on Linux uses the system OpenSSL | interop and downgrade fail |
| `dotnet-client-good` | .NET 10 TLS client (`SslStream`, as used by `HttpClient` and gRPC) on `runtime:10.0-resolute` (OpenSSL 3.5) | all pass |
| `dotnet-client-broken-default-tag` | the same client on `runtime:10.0`, the default tag (Ubuntu 24.04, OpenSSL 3.0) | interop and downgrade fail |
| `powershell-client-good` | PowerShell 7.6 `Invoke-WebRequest` on the .NET 10 `-resolute` images (Ubuntu 26.04, OpenSSL 3.5) | all pass |
| `powershell-client-broken-noble` | the same script on the default .NET 10 tags (Ubuntu 24.04, OpenSSL 3.0.13, no post-quantum groups) | interop and downgrade fail |
| `java-https-good` | Java 27 `HttpsServer`, default SunJSSE groups | passes with a key-share preference warning: SunJSSE accepts a client's first `X25519` key share instead of asking for the hybrid; also warns on invalid hybrid shares (SunJSSE answers a share one byte short with a ServerHello) |
| `java-https-broken-named-groups` | Java, `-Djdk.tls.namedGroups=x25519,secp256r1,secp384r1` | interop and downgrade fail |
| `java-client-good` | Java TLS client (SunJSSE defaults, as used by `java.net.http.HttpClient`, Apache HttpClient and OkHttp) on Java 25.0.5 LTS | all pass |
| `java-client-broken-java21` | the same class on Java 21.0.13 LTS (no post-quantum groups) | interop and downgrade fail |
| `kotlin-spring-boot-good` | Kotlin 2.5 + Spring Boot 4.2 (embedded Tomcat 11, SunJSSE) on Java 25.0.5 LTS: SunJSSE offers `X25519MLKEM768` by default from 25.0.5 (October 2026) and Java 27 | passes with the SunJSSE key-share preference and invalid-share warnings, and the split-records warning of embedded Tomcat 11.0 *(unreleased)* |
| `kotlin-spring-boot-broken-java21` | the same jar on Java 21.0.13 LTS (no post-quantum groups in SunJSSE; 25.0.4 has none either) | interop and downgrade fail |
| `java-openjdk-broken-21` | Java `HttpsServer` on Ubuntu 26.04 with the distribution's `openjdk-21-jdk-headless` (the image's OpenSSL 3.5 does not matter: SunJSSE is Java's own); `JAVA_HOME` names the JDK 21 directory | interop and downgrade fail; the verified fix installs `openjdk-25-jdk-headless` (25.0.5) and points `JAVA_HOME` at it |
| `tomcat-broken-jdk21` | Apache Tomcat 10.1, official image with Temurin JDK 21, one HTTPS connector (NIO, JSSE) | interop and downgrade fail; the verified fix moves the image to `tomcat:10.1-jdk25-temurin-noble` (Java 25.0.5) |
| `tomcat-weak-split-records` *(unreleased)* | the verified fix of `tomcat-broken-jdk21`: Tomcat 10.1.63 on Temurin JDK 25 | every check passes except `server.split-records`, which warns: Tomcat closes the connection when the ClientHello continues in a second TLS record (Tomcat's changelog lists the fix for 10.1.64) |
| `kotlin-spring-boot-good-java25-openssl` | the same service with Tomcat terminating TLS through OpenSSL 3.5 (`tomcat-coyote-ffm`, Java 22+), independent of SunJSSE | passes without the SunJSSE warnings; Tomcat still reads the first record itself, so the split-records warning remains *(unreleased)* |
| `python-paramiko-client-good` | paramiko 5.1 SSH client with cryptography 51 | all pass |
| `python-paramiko-client-broken-old-cryptography` | paramiko 5.1, but the lock file still pins cryptography 47 (no ML-KEM); paramiko then drops the hybrid without any error | interop and downgrade fail, Go and Dropbear 2025 fall back to `curve25519` |
| `java-jsch-client-good` | JSch 2.28.9 (`com.github.mwiede:jsch`) on Java 25.0.5: `mlkem768x25519-sha256` first (JSch 0.2.25 and later), ML-KEM from the JDK | all pass |
| `java-jsch-client-broken-java21` | the same JSch client on Java 21 without Bouncy Castle: JSch silently drops the hybrid, because nothing implements ML-KEM | interop and downgrade fail |
| `rust-russh-client-good` | Rust SSH client on russh 0.66.2 with default features: `mlkem768x25519-sha256` first (from 0.54.6 and 0.55) | all pass |
| `rust-russh-client-broken-default-features` | the same client with `default-features = false` and the `ring` backend: the default `kex-mlkem` feature is gone and the client offers only `curve25519-sha256` | interop and downgrade fail |
| `dotnet-ssh-client-good` | .NET 10 SSH client on SSH.NET 2026.0.1 (own key exchange code, no OpenSSL): `mlkem768x25519-sha256` from 2025.0.0 | all pass |
| `dotnet-ssh-client-broken-2024.2` | the same client on SSH.NET 2024.2.0, which has no post-quantum key exchange | interop and downgrade fail |
| `go-ssh-client-good` | Go SSH client on `golang.org/x/crypto/ssh` v0.62.0: `mlkem768x25519-sha256` first by default from v0.38.0 (with Go 1.24 or later) | all pass |
| `go-ssh-client-broken-x-crypto-0.37` | the same client with `go.mod` still pinning `golang.org/x/crypto` v0.37.0, which has no post-quantum key exchange | interop and downgrade fail |

RabbitMQ (AMQP over TLS on port 5671; TLS is Erlang's own `ssl` application,
so the Erlang/OTP version decides, not the image's OpenSSL):

| Example | Server | Expected |
| --- | --- | --- |
| `rabbitmq-good` | RabbitMQ 4.4 (official image, Erlang/OTP 29) | passes; key share preference warns like every Erlang server: a client that sends an X25519 share first gets X25519 |
| `rabbitmq-broken-4.1` | RabbitMQ 4.1 (official image, Erlang/OTP 27, although its OpenSSL is 3.5) | interop and downgrade fail |

AWS and Google Cloud load balancer TLS policies in infrastructure code
(`load-balancers:`; nothing is built or run):

| Example | Infrastructure code | Expected |
| --- | --- | --- |
| `lb-aws-good` | Terraform ALB listener with `ELBSecurityPolicy-TLS13-1-2-Res-PQ-2025-09`, a CloudFormation (YAML) NLB listener with the FIPS PQ policy, and an Ingress with the PQ `ssl-policy` | pass |
| `lb-aws-broken-default` | Terraform HTTPS listener with no `ssl_policy`, so `ELBSecurityPolicy-2016-08` | fails |
| `lb-aws-broken-cloudformation` | CloudFormation (JSON) listener with `ELBSecurityPolicy-TLS13-1-2-2021-06`, TLS 1.3 but no post-quantum group | fails |
| `lb-aws-broken-ingress` | Ingress with a certificate and no `ssl-policy`, and an NLB Service with `ELBSecurityPolicy-TLS13-1-2-2021-06` (no post-quantum group) | fails |
| `lb-aws-broken-alb-module` | `terraform-aws-modules/alb` HTTPS listener with no `ssl_policy` (the module's default `ELBSecurityPolicy-TLS13-1-3-2021-06`), next to an NLB listener resource with a PQ policy | fails |
| `lb-aws-broken-commented-policy` | Terraform HTTPS listener with `ELBSecurityPolicy-TLS13-1-2-2021-06`; the PQ policy after it is inside a `/* */` comment | fails |
| `lb-aws-broken-terraform-json` | Terraform ALB listener with the PQ policy, and an NLB listener in Terraform JSON (`edge/listeners.tf.json`) with `ELBSecurityPolicy-TLS13-1-2-2021-06` | fails |
| `lb-aws-broken-ingress-class-params` | Ingress with the PQ `ssl-policy` annotation, overridden by its IngressClassParams `spec.sslPolicy: ELBSecurityPolicy-TLS13-1-2-2021-06` | fails |
| `lb-aws-warn-variable` | Terraform `ssl_policy = var.ssl_policy`: the value is not known from the code | warns |
| `lb-aws-good-api-gateway` | *(unreleased)* Terraform Regional REST API and custom domain name with `SecurityPolicy_TLS13_1_2_PQ_2025_09`, and a private REST API with the PQ FIPS policy, each with an endpoint access mode | pass |
| `lb-aws-broken-api-gateway` | *(unreleased)* SAM template: the named API and its domain use the PQ policy, but an `Api` event without `RestApiId` creates the implicit `ServerlessRestApi`, edge-optimized with the default `TLS_1_0` | fails |
| `lb-aws-broken-http-api` | *(unreleased)* Terraform Regional REST API with the PQ policy, next to an HTTP API (API Gateway v2) and its domain name, which have only `TLS_1_2` (`strict: true`) | fails |
| `lb-gcp-good` | Google Cloud SSL policy with `post_quantum_key_exchange = "ENABLED"` on an HTTPS target proxy | pass |
| `lb-gcp-broken-deferred` | regional Google Cloud SSL policy with `post_quantum_key_exchange = "DEFERRED"`: no hybrid until October 2027 | fails |
| `lb-azure-good` | Azure Front Door custom domain (Bicep) with the `Standard` TLS key exchange policy (`X25519MLKEM768`, `SecP256r1MLKEM768`) | pass |
| `lb-azure-broken-custom-groups` | Azure Front Door custom domain (ARM template) with a `Custom` policy listing only `X25519` and `prime256v1` | fails |
| `lb-kubernetes-good` | Traefik `TLSOption` and Envoy Gateway `ClientTrafficPolicy` that list `X25519MLKEM768` first | pass |
| `lb-kubernetes-broken-tls12` | Traefik default TLSOption with X25519MLKEM768 in `curvePreferences` but `maxVersion: VersionTLS12` | fails |
| `lb-kubernetes-broken-ingress-nginx` | ingress-nginx ConfigMap with `ssl-ecdh-curve: "X25519:prime256v1:secp384r1"` | fails |
| `lb-kubernetes-broken-envoy-gateway` | Envoy Gateway `ClientTrafficPolicy` with `tls.ecdhCurves` X25519 and P-256 only | fails |

Known-answer test harnesses (Go standard library, with one deliberate bug
each):

| Example | Bug | Expected |
| --- | --- | --- |
| `kat-good` | none (Go standard library; ML-KEM-512 unsupported) | all 1749 vectors pass, the hybrid combiners included |
| `kat-good-openssl` | none (C on OpenSSL 3.5.5, all three ML-KEM sizes) | all 2216 vectors pass |
| `kat-broken-openssl-fixed-param-set` | the C wrapper always uses ML-KEM-768, whatever size is asked for | every ML-KEM-512 and ML-KEM-1024 check fails; ML-KEM-768 passes |
| `kat-broken-seed-order` | ML-KEM seed read as z ‖ d instead of d ‖ z | key generation and decapsulation fail |
| `kat-broken-no-modulus-check` | encapsulation keys reduced mod q instead of rejected | encapsulation fails (112 invalid keys accepted) |
| `kat-broken-x25519-byte-order` | X25519 public keys read big-endian | X25519 fails |
| `kat-broken-combiner-order` | TLS hybrid secret as X25519 ‖ ML-KEM instead of ML-KEM ‖ X25519 | both `X25519MLKEM768` combiner checks fail |
| `kat-broken-ssh-sha3` | SSH hybrid secret hashed with SHA3-256 instead of SHA-256 | both `mlkem768x25519-sha256` combiner checks fail |
