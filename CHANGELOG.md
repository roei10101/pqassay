# Changelog

All notable changes to pqassay are listed here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/) and versions follow
[Semantic Versioning](https://semver.org/). The release workflow publishes the
section of a version as its release notes, so every release needs one.

## [Unreleased]

### Added

- QUIC (HTTP/3) checks in the server role (`quic-port`):
  `server.quic-interop`, `server.quic-downgrade` and `server.quic-fallback`,
  run with OpenSSL 3.5's QUIC client; the report says how many Initial
  datagrams the hybrid ClientHello took. A quic-go peer
  (`server.peer.quic-go-default`, `server.peer.quic-go-classical`) joins the
  peer matrix for the QUIC port. New example configs
  `caddy-good/pqassay.quic.yml` and `caddy-broken-curves/pqassay.quic.yml`.
- The application as a gRPC client (`grpc: true` in the client section):
  it calls a grpc-go reference server (`reference/grpc-go`); checks
  `client.grpc-interop`, `client.grpc-fallback` and `client.grpc-downgrade`.
  New examples `python-grpc-client-good` and
  `python-grpc-client-broken-1.82` (grpcio 1.82 offers only P-256).
- The application as a QUIC (HTTP/3) client (`quic: true` in the client
  section): it connects to quic-go HTTP/3 servers; checks
  `client.quic-interop`, `client.quic-fallback` and `client.quic-downgrade`.
  New examples `quic-go-client-good` and
  `quic-go-client-broken-curve-preferences`.
- Mutual TLS in the server role (`client-certificate: required`): the
  application gets throwaway client CAs in `$PQASSAY_CLIENT_CA_FILE`, every
  OpenSSL probe and the Go and OpenSSL 4.1 peers present a client
  certificate, and two checks are added: `server.client-certificate-required`
  (a client without a certificate must be refused, in the handshake or by a
  different HTTP answer) and `server.mldsa-client-auth` (an ML-DSA-65 client
  certificate should be accepted; warning, failure with `strict: true`).
  New examples `nginx-mtls-good`, `nginx-mtls-broken-optional` and
  `nginx-mtls-weak-no-mldsa`.
- Mutual TLS in the client role (`client-certificate: required`): the
  application gets a client certificate in `$PQASSAY_CLIENT_CERT_FILE` and
  `$PQASSAY_CLIENT_KEY_FILE`, the OpenSSL reference servers require it, and
  two checks are added: `client.client-certificate` and
  `client.mldsa-client-auth` (authenticate with an ML-DSA-65 certificate;
  warning, failure with `strict: true`). New examples `client-mtls-good`,
  `client-mtls-weak-no-mldsa` and `client-good-migration/pqassay.mtls.yml`.
- ML-DSA signature policy (`require-signature: mldsa44|mldsa65|mldsa87`) for
  the TLS server and client roles and monitored endpoints. Server: a client that offers the required
  scheme first must get it (`server.policy-signature`), and the report names
  the certificate's key and issuer algorithm. Client: the application must
  verify a server whose CA and certificate both use it
  (`client.policy-signature`). New example `client-mldsa-broken-sigalgs`.
- The report explains why Go 1.27 clients cannot use a certificate signed
  with ML-DSA (they leave ML-DSA out of `signature_algorithms_cert`).
- The CBOM marks client-role signatures as verified (`pqassay:verified-in`)
  rather than signed.
- STARTTLS servers: `starttls: postgres` in the `server:` section makes
  every OpenSSL probe upgrade the connection first (PostgreSQL's
  `SSLRequest`). The peer matrix, invalid key share probes and handshake
  time budget are left out over STARTTLS, and the report's scope says so.
  Examples `postgres-good`, `postgres-broken-groups` (PostgreSQL 18,
  `ssl_groups`) and `postgres-broken-17` (PostgreSQL 17 takes a single
  curve, so it cannot offer the hybrid group even on OpenSSL 3.5).
- Verified fixes upgrade Node.js before 22 (bundled OpenSSL 3.0) to Node 24
  LTS. New example `node-https-broken-node20`.

### Changed

- When a docker command times out (a stalled image build, for example), the
  error now ends with the last 40 lines the command wrote, so it shows the
  step that stalled. It used to say only that the command timed out.
- When a client application never sends a ClientHello to the reference
  server (it timed out or exited first), the client checks now say so,
  instead of saying that it does not offer X25519MLKEM768. The result
  records the count in `probe.client_hellos`.

### Fixed

- A client application that ran past the probe timeout kept running after
  pqassay stopped waiting for it; its container is now removed.
- Waiting for a server application to accept connections no longer aborts
  the run (exit 2) when one readiness attempt stalls for 20 s on a loaded
  machine. A stalled attempt now counts as "not ready yet" and is removed,
  and the wait goes on until the start-up timeout.

## [0.1.3] - 2026-12-18

0.1.2 was tagged but never released: the release workflow failed to start
(see Fixed below). 0.1.3 is the first release with these changes.

### Added

- Known-answer tests of the hybrid combiners (`kat:` harness, issue #38):
  TLS `X25519MLKEM768` and SSH `mlkem768x25519-sha256`, client and server
  side. 47 vectors each, with every expected value from OpenSSL 3.5's own
  hybrid KEM (`tools/gen_combiner_vectors.py`). The broken examples
  `kat-broken-combiner-order` and `kat-broken-ssh-sha3` fail them.

- MCP server (`mcp-server/pqassay_mcp.py`): AI coding agents run the full
  check matrix from their editor before opening a pull request. Tools
  `pqassay_check`, `pqassay_explain` and `pqassay_check_endpoint`; paths are
  confined to the workspace. See docs/mcp.md.
- docs/ai-agents.md: gating post-quantum migrations written by AI coding
  agents (required check in secure mode, CODEOWNERS on the gate, an
  instruction-file snippet) and the mistakes that pass local tests, each
  with the example that catches it.
- Monitor mode: the TLS server checks against a live endpoint, from the
  command line (`--endpoint HOST[:PORT]`), the action input `endpoint`, or
  an `endpoint:` section in pqassay.yml (with `require-group`, budgets and
  `strict`). The action input `monitor-issue` keeps one issue per endpoint
  open while it fails, comments only when the outcome changes, and closes it
  when the checks pass again. The invalid hybrid key share probes are left
  out in this mode. See docs/monitoring.md.
- Performance budget for the TLS server role: `max-handshake-bytes` and
  `max-handshake-ms` in `server:` turn on the check `server.performance`.
  Size is what an OpenSSL 3.5 client reads during the handshake (the
  server's whole flight, ML-DSA chains included); time is the median of 50
  full handshakes from a Go client, with the classical X25519 time for
  comparison. New Go peer mode `-bench N`. Examples
  `perf-good-mldsa-leaf`, `perf-broken-mldsa-chain`,
  `perf-broken-slow-handshake`. OpenSSL probes now record the handshake byte
  counts in the result, and `compare-base` reports when a pull request
  changes the server's handshake size by 10% and 500 bytes or more.
- Compliance report for auditors (action input `compliance`, e.g.
  `cnsa2,omb` or `all`; `--compliance` and `--compliance-pdf` on the command
  line; `checks/compliance.py` to render it from any `result.json`). Maps the
  checks to 36 cited requirements of NSA CNSA 2.0, OMB M-26-15, NIST
  (FIPS 203, SP 800-227, IR 8547), RFC 10024 and RFC 10042, the EU PQC
  roadmap and the UK NCSC timelines, and marks each as evidenced, partly
  evidenced, failed, not shown by the run, or not covered by pqassay, with a
  "what this report does not prove" section. Written into the evidence pack
  as Markdown, HTML, JSON and, with Chrome, PDF. The mapping is
  `compliance/frameworks.json` with its own schema.
- The result names each TLS role's `require-group` (`policy`).
- gRPC examples: `python-grpc-good` (grpcio 1.86.1: hybrid by default, with
  a key-share warning) and `python-grpc-broken-1.82` (grpcio 1.82 and older
  accept only P-256), and a gRPC row in the support matrix.
- SARIF 2.1.0 output (`--sarif-out`, action output `sarif-path`) and the
  action input `code-scanning`, which uploads failed and warned checks to
  GitHub code scanning as alerts on the configuration lines. In secure mode
  the alerts are filed under the pull request, not the base branch. Every
  example run validates its SARIF log against the OASIS schema.
- Verified fixes: when checks fail, pqassay rewrites the key exchange
  setting that causes it (nginx, Apache, HAProxy, `openssl.cnf`, Caddy,
  Envoy, Traefik, Go, Node, Python, Java, Erlang/Elixir, OpenSSL group lists
  in C, OpenSSH `KexAlgorithms`), rebuilds the application with the change
  and runs every check again. Only a change that makes the run pass, with no
  check getting worse, is offered: as a patch in the report and as GitHub
  suggested changes on the pull request (`checks/suggest.py`). Action input
  `suggest-fixes` (default `"true"`), `--suggest-fixes` on the command line,
  `fixes` in the JSON result. Nothing is ever committed.
- Examples `nginx-broken-conf-command` and `openssl-cnf-broken-groups`.
- Verified fixes can upgrade a base image: Debian bookworm tags become
  trixie (OpenSSL 3.0 to 3.5), keeping digest pins with the new tag's
  digest. Configuration changes are tried first.
- Verified fixes upgrade Eclipse Temurin images before 25.0.5 (no
  X25519MLKEM768 by default) to the Temurin 25 line of the same variant.
- Verified fixes upgrade Erlang/OTP before 29 (OTP 28 lists
  x25519mlkem768 last) to OTP 29 in the `elixir` and `erlang` images.
- Verified fixes upgrade Envoy before 1.40 (X25519 and P-256 only by
  default) to the 1.40 release line of the same image flavour.
- Verified fixes move .NET 10 runtime images (`aspnet`, `runtime`,
  `runtime-deps`) to the `10.0-resolute` tags, whose system OpenSSL 3.5
  offers X25519MLKEM768.
- Verified fixes move Deno before 2.4.2 (no post-quantum key exchange, no
  setting for it) to the current Deno image of the same flavour.
- Offline verifier for evidence packs: `python3 checks/attestation.py
  verify PACK` checks that every file matches `SHA256SUMS` and, for a signed
  pack, the in-toto statement and its signature, and says which layers it
  could check.
- Examples for more languages and servers, each a good and a broken
  variant: Swift (SwiftNIO), C++ (Boost.Asio), Dart, Perl, OpenResty,
  Elixir/Erlang, Deno, Bun, Ruby (Puma), Kotlin/Spring Boot, HAProxy,
  Envoy, Caddy and Traefik servers; curl, Python, PHP, Ruby, Java and .NET
  clients. docs/support-matrix.md lists what each needs.

### Changed

- Reports no longer prefix the scope with the internal milestone name
  ("MVP 0"); a report without a scope leaves the Scope line out.

### Fixed

- The evidence pack recorded no pqassay version when run from the action
  (the runner leaves the action ref empty in composite actions); it now
  uses the action path like the report does.
- A build step that crashes with SIGSEGV (exit code 139) is retried once.
  The Swift toolchain occasionally crashed this way on loaded CI runners,
  which turned a correct migration into an error report.
- The pull request comment is shortened (at a line break, with open code
  blocks and `<details>` closed) when the report exceeds GitHub's 65,536
  character limit, instead of failing to post. The monitoring issue uses the
  same shortening.
- A comment that someone else started with pqassay's marker can no longer
  keep the report off a pull request: comments written by a bot are updated
  first, and one the token cannot edit is skipped.
- The Java peers (`java27-default`, `java21-default`) sent a
  `user_canceled` alert before `close_notify`, so curl-based clients failed
  both Java peer checks although the handshake succeeded. They now send
  only `close_notify`.
- Every Python 3.13+ client on the standard `ssl` module failed the client
  checks with "CA cert does not include key usage extension": pqassay's
  test CA now has the key usage extensions that strict verification
  requires.
- The release workflow did not start for v0.1.2 (startup_failure): it calls
  self-test.yml, whose code scanning job asks for `security-events: write`,
  which the calling job did not grant. The job now grants it, and a test
  checks that every caller grants what the workflows it calls ask for.

## [0.1.2] - 2026-12-17

Tagged, not released; its changes are in 0.1.3.

## [0.1.1] - 2026-12-17

### Added

- Session resumption and key freshness in the TLS server role
  (`server.session-keys`, a warning by default, a failure with
  `strict: true`): a resumed connection must still run a key exchange (no
  `psk_ke`), and the server's ephemeral X25519 share must change between
  connections. New example `nginx-weak-psk-resumption`.
- Evidence pack for auditors: `evidence.md` with the commit, run, peers,
  every check and the observed handshakes, plus the raw results and an
  unsigned `SHA256SUMS`. Action inputs `evidence`, `evidence-artifact-name`
  and `evidence-retention-days`, output `evidence-path`; `--evidence-out`
  on the command line.
- Reports name the pqassay version that produced them ("How this was
  tested").
- PHP on Apache examples: `php-apache-good`, `php-apache-broken-curves` and
  `php-apache-broken-bookworm` (Debian 12 ships OpenSSL 3.0, which has no
  post-quantum groups).
- Issue forms for wrong results and bugs; security reports go to private
  advisories. SECURITY.md says which release is supported.

### Changed

- The README quick start has a copy-paste workflow for the secure mode and
  says how long a run takes (2 to 6 minutes).

### Fixed

- The report's "Run these checks on your machine" commands cloned `main`
  and the report said "local checkout" even when the action ran from a
  release, because the runner leaves the action ref empty inside composite
  actions. Both now read the repository and ref from the action path, and
  fall back to the newest release instead of `main`.
- `--print-reference-tags` no longer prints a traceback when its output is
  piped into a command that exits early.

## [0.1.0] - 2026-12-17

First public version, released as a beta: the configuration format and
the report layout may still change before 1.0. Everything below is tested
by an example in `examples/` that the check must pass or catch, run on
every pull request.

### TLS 1.3 with X25519MLKEM768

- Application as a TLS server: interoperability with OpenSSL 3.5 offering
  only the hybrid group, classic fallback for an OpenSSL 3.0 client without
  post-quantum support, no downgrade when both sides support the hybrid
  group, and hybrid preference when the client's first key share is
  classical (warning; failure with `strict: true`).
- Application as a TLS client: interoperability, classic fallback and
  preference for the hybrid group against OpenSSL 3.5 and 3.0 reference
  servers. The result comes from the server's own handshake trace, and the
  client's exit code must agree with it.
- Peer matrix in both roles: Go `crypto/tls`, rustls, Java 27 and 21, and
  BoringSSL, each with post-quantum support and without it.
- When interoperability fails, the report names the other post-quantum
  groups the application does support (NIST-curve hybrids, pure ML-KEM) and
  which real clients or servers would still work with them.
- ML-DSA server certificates: a server that signs with ML-DSA must still
  serve a classical certificate to clients that cannot verify ML-DSA.
- Failed runs annotate the configuration lines the report points to, so
  they are marked in the pull request's "Files changed" view.
- Invalid hybrid key shares: hand-built ClientHellos with an ML-KEM
  encapsulation key that fails the FIPS 203 check, and with a share one
  byte short, must end the handshake (warning; failure with `strict: true`).
- The same in the client role: hand-built ServerHellos with a share one
  byte short and with an all-zero X25519 key must end the handshake, and a
  client that rejects them must not then connect again without the hybrid
  group (a classical retry on error is an active downgrade). Both are
  warnings, failures with `strict: true`.
- Split ClientHello: a Go client sends its hybrid ClientHello in two TCP
  segments, catching servers and proxies that expect it from one read
  (the tldr.fail class of bugs, which hybrid ClientHellos of 1.5 KB and
  more trigger on real networks).
- A weekly ecosystem watch reports reference peers that have newer
  releases, so the peers stay the versions users actually run.
- Policy groups: `require-group` in the `server:` or `client:` section (for
  example `SecP384r1MLKEM1024` for a CNSA 2.0-style policy) adds a check
  that the application accepts that group and uses it whenever the peer
  prefers it or leaves the choice to the application.

### SSH key exchange with mlkem768x25519-sha256

- Application as an SSH server: interoperability with an OpenSSH 10 client
  offering only `mlkem768x25519-sha256`, classic fallback for OpenSSH 8.9, no
  downgrade, and a warning for OpenSSH 9.x clients. A wrong hybrid shared
  secret is detected.
- Application as an SSH client: interoperability, classic fallback and
  preference for post-quantum against OpenSSH 10.2 and 8.9 servers, read from
  sshd's own log; the client's exit code must agree with it.
- Peer matrix in both roles: Go `x/crypto/ssh` with and without ML-KEM,
  Dropbear 2025.89 and 2020.81, and libssh 0.12.2 and 0.11.3; PuTTY 0.83
  `plink` as a client.

### Known-answer tests

- Optional `kat:` harness: ML-KEM-512, ML-KEM-768 and ML-KEM-1024 key
  generation, encapsulation and decapsulation, and X25519, against pinned Wycheproof vectors, including
  invalid keys, implicit rejection and low-order points.

### Running it

- GitHub Action with a PR comment, a job summary and `result`, `report-path`
  and `json-path` outputs.
- Secure mode for `pull_request_target`: workflow, action and configuration
  come from the base branch; the pull request's code is only a build context.
- Optional comparison with the base branch (`compare-base`): new and fixed
  failures, and peers that now agree on a classical (or post-quantum) group.
- The application runs in a container with no network access beyond the
  reference peers, no capabilities, a read-only root file system and no
  secrets. Output from the pull request cannot inject Markdown into the
  report or issue workflow commands.
- Prebuilt reference images on GHCR, tagged by a hash of their build files.
- Each reference image published to GHCR gets a signed SLSA build
  provenance attestation (`gh attestation verify`), and the report records
  the digest every pulled image had, or that it was built locally.
- The OpenSSL 3.5 reference is built from the upstream release tarball
  (3.5.10, SHA-256 verified) instead of the Ubuntu package, so it carries no
  distribution patches; the report names the upstream tag it was built from.
- OpenSSL 4.1.1, the newest series, joins the peer matrix in both roles,
  built from the upstream release next to the 3.5 LTS reference.
- CycloneDX 1.7 CBOM of the cryptography observed in the run (`--cbom-out`,
  action output `cbom-path`): protocols per role, the key exchange groups,
  SSH methods and signatures negotiated, offered or accepted, with their
  post-quantum security category and the check and peer that saw each one.
  Every example's CBOM is validated against the official schema in CI.
- Evidence pack for auditors (`--evidence-out`, action inputs `evidence`,
  `evidence-artifact-name` and `evidence-retention-days`, output
  `evidence-path`): an evidence record with the commit, workflow run, pqassay
  version, every check, the peers and their image digests, the observed
  cryptographic inventory and the run's limits, next to the result, report,
  CBOM and run metadata, with SHA-256 checksums.
- Versioned JSON result (`schema/result.schema.json`) and a JSON Schema for
  `pqassay.yml` for editor completion; duplicate and misspelled keys are
  errors.
- `startup-timeout` for the `server` and `ssh-server` roles (default 30
  seconds, at most 600) for applications that take long to start; the
  timeout error says which setting to raise.
- Every report ends with the commands to rerun the same checks locally.
- Working and broken examples for nginx, Go `net/http`, Java HTTPS, Python
  `ssl`, Node.js, .NET Kestrel, rustls (server and client; the broken pair
  uses the ring crypto provider, which has no ML-KEM) and paramiko, each
  catching a real-world misconfiguration.
- Client role: the reference servers now use a certificate signed by a
  throwaway CA instead of a self-signed one, so clients that refuse a CA
  certificate as the server's own (rustls/webpki) can connect, and P-384
  and P-521 in OpenSSL 3.0 traces are recognised as classical groups.
- Client role: a TLS 1.2 handshake now reports its exact version and the
  ECDHE group from the ServerKeyExchange ("Connected, but with TLSv1.2
  (secp256r1)") instead of "TLSv1.2 or older" without a group.

### Not covered yet

- Active attackers on the network (the downgrade checks look at what honest
  peers negotiate).
- ML-DSA beyond the server's handshake signature (certificate chains,
  composite certificates, client certificates), and other post-quantum
  signatures.
- TLS 1.2, other hybrid groups as the target, liboqs and ACVP vectors.
