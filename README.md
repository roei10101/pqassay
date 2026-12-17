# pqlitmus

pqlitmus is an automated gate for pull requests that migrate code to
post-quantum cryptography (PQC). It checks that a migration actually works
against reference implementations, not only that it passes the project's own
tests. It does not matter whether the pull request was written by a person or
by an AI migration agent.

> **Status: MVP 0, work in progress.** Not ready for production use. Only what
> is listed under "What is tested" has been tested.

## What MVP 0 checks

Two protocols:

- **TLS 1.3 with the hybrid group `X25519MLKEM768`**. The application can be
  tested as a TLS **server**, as a TLS **client**, or both.
- **SSH key exchange with `mlkem768x25519-sha256`** (RFC 10042). The
  application can be tested as an SSH **server**, as an SSH **client**, or
  both.

Application as a server:

| Check | Reference peer | Passes when |
| --- | --- | --- |
| Interoperability | OpenSSL 3.5 client offering only `X25519MLKEM768` | TLS 1.3 handshake completes with `X25519MLKEM768` |
| Classic fallback | OpenSSL 3.0 client (no PQC) | TLS 1.3 handshake completes with a classical group |
| No downgrade | OpenSSL 3.5 client, default settings | the negotiated group is `X25519MLKEM768` |
| Key-share preference (warning; failure with `strict: true`) | OpenSSL 3.5 client listing `X25519` first but supporting `X25519MLKEM768` | the server still selects `X25519MLKEM768` |

When the interoperability check fails, pqlitmus also offers each other
post-quantum group OpenSSL 3.5 implements (`SecP256r1MLKEM768`,
`SecP384r1MLKEM1024`, `MLKEM768`, `MLKEM1024`) on its own and names the ones
the server accepts. A server that only offers a NIST-curve hybrid, for
example for a FIPS or CNSA 2.0 policy, gets post-quantum key exchange with
Go 1.27 clients but not with BoringSSL (Chrome), rustls, Java 27 or default
OpenSSL 3.5 clients, which offer `X25519MLKEM768` only. In the client role,
the interoperability check lists the groups the application offered in its
ClientHello and explains the same case from the other side: only Go servers
accept the NIST-curve hybrids by default.

### ML-DSA certificates (application as a server)

If the server signs the handshake with ML-DSA for a default OpenSSL 3.5
client, pqlitmus adds one check:

| Check | Reference peer | Passes when |
| --- | --- | --- |
| Classical certificate for clients without ML-DSA | OpenSSL 3.5 client offering only classical signature algorithms | the handshake completes with a classical signature |

Most clients cannot verify ML-DSA yet. Against a server with only an
ML-DSA-65 certificate, the rustls 0.23 (aws-lc-rs) and BoringSSL clients
connect, but the Go 1.27, Java 27 and 21, and OpenSSL 3.0 clients fail. Serve
a classical certificate next to the ML-DSA one (OpenSSL keeps one per key
type; nginx accepts several `ssl_certificate` directives), and the TLS
library picks the one each client supports. When this check fails, the
failed fallback and peer matrix handshakes say that the certificate alone
explains them. Servers without an ML-DSA certificate get no extra probe.

### Policy: a required post-quantum group (optional)

A team whose policy needs a specific group (for example ML-KEM-1024 under a
CNSA 2.0-style policy, or a NIST-curve hybrid in a FIPS stack) names it with
`require-group` in the `server:` or `client:` section. Allowed values:
`X25519MLKEM768`, `SecP256r1MLKEM768`, `SecP384r1MLKEM1024`, `MLKEM768`,
`MLKEM1024`. pqlitmus then adds one check per role, and the failure names the
required and the negotiated group:

| Check | Reference peer | Passes when |
| --- | --- | --- |
| Server: policy group | OpenSSL 3.5 client offering only the required group, then one offering the required group first (with its key share), `X25519MLKEM768` and `X25519` | both handshakes use the required group |
| Client: policy group | OpenSSL 3.5 server accepting only the required group, then one accepting it, `X25519MLKEM768`, `X25519` and `P-256` and following the client's preference | the application connects and uses the required group both times |

The second probe catches a server that accepts the policy group but lists it
in a later tuple than `X25519MLKEM768`: OpenSSL then moves a client that
prefers the policy group to `X25519MLKEM768` with a HelloRetryRequest. Put
both hybrids in the first tuple, e.g. `SecP384r1MLKEM1024:X25519MLKEM768 /
X25519:P-256`: policy clients get ML-KEM-1024, and browsers and other default
clients keep `X25519MLKEM768`. The other checks are unchanged, so a server
with only the policy group still fails interoperability with the clients
that offer `X25519MLKEM768` only. A peer matrix row that negotiates the
required group passes instead of warning.

### Peer matrix (application as a server)

A server that works with OpenSSL can still fail real clients: TLS stacks
differ in the groups they implement, the key shares they send first and how
they handle a HelloRetryRequest. One reference client is not enough to gate a
migration ([arXiv 2609.07849](https://arxiv.org/abs/2609.07849)), so the
server is also tested against these clients, one report row each:

| Client | Version | Must get | Why it is in the matrix |
| --- | --- | --- | --- |
| Go `crypto/tls`, default settings | Go 1.27.5 | `X25519MLKEM768` over TLS 1.3 | hybrid by default since Go 1.24; much API and service traffic is Go |
| Go `crypto/tls`, `GODEBUG=tlsmlkem=0` | Go 1.27.5 | a classical group over TLS 1.3 | a Go program that has not migrated; Go implements only X25519 and P-256/384/521 and sends a P-384 key share first |
| Go `crypto/tls`, `secp256r1:secp384r1` only | Go 1.27.5 | a classical group over TLS 1.3 | clients in FIPS mode and many embedded stacks offer only NIST curves (X25519 was not FIPS-approved before SP 800-186), so a server whose only classical group is X25519 locks them out |
| rustls, default settings (aws-lc-rs) | rustls 0.23.49 | `X25519MLKEM768` over TLS 1.3 | sends a key share for the hybrid group only, so the server's HelloRetryRequest path is exercised |
| rustls, `X25519:secp256r1:secp384r1` | rustls 0.23.49 | a classical group over TLS 1.3 | a rustls program that has not migrated; no X448 or ffdhe groups |
| Java (SunJSSE), default settings | Java 27.0.1 | `X25519MLKEM768` over TLS 1.3 | hybrid first by default since Java 27 (JEP 527) |
| Java (SunJSSE), default settings | Java 21.0.13 LTS | a classical group over TLS 1.3 | the most widely deployed JDK; no post-quantum groups |
| BoringSSL, default settings | commit `7ed38a89a1a4` | `X25519MLKEM768` over TLS 1.3 | the TLS library of Chrome and Android; sends X25519MLKEM768 and X25519 key shares, like Chrome |
| BoringSSL, `X25519:P-256:P-384` | commit `7ed38a89a1a4` | a classical group over TLS 1.3 | a browser or service that has not enabled post-quantum key exchange |
| OpenSSL, default settings | OpenSSL 4.1.1 (upstream) | `X25519MLKEM768` over TLS 1.3 | the newest OpenSSL series, whose defaults reach distributions and runtimes next; unlike 3.5 its default client also accepts `SecP256r1MLKEM768` |

A failed handshake, TLS 1.2 or a classical group for a hybrid-capable client
is a failure. For a client without post-quantum support, a failed handshake
is a failure and TLS 1.2 or an unrecognised group is a warning. Every peer is
a small `tls-probe` program under `reference/` that acts as a client
(`-connect`) or a server (`-accept`) and prints one line of JSON per handshake
(`ok`, `version`, `group`, `hello_retry_request`, `error`); it runs in the same
isolated container setup as the OpenSSL peers.
The Java probe reads the negotiated group from the JDK's own handshake debug
log, because JSSE has no API for it.

### Peer matrix (application as a client)

The same TLS stacks also run as servers, and the client application connects
to each of them once, one report row each:

| Server | Version | Must get | Why it is in the matrix |
| --- | --- | --- | --- |
| Go `crypto/tls`, default settings | Go 1.27.5 | `X25519MLKEM768` over TLS 1.3 | imposes its own preference for the hybrid group, with a HelloRetryRequest if needed |
| Go `crypto/tls`, `GODEBUG=tlsmlkem=0` | Go 1.27.5 | a classical group over TLS 1.3 | a Go server that has not migrated; only X25519 and P-256/384/521 |
| rustls, default settings (aws-lc-rs) | rustls 0.23.49 | `X25519MLKEM768` over TLS 1.3 | imposes its own order (X25519MLKEM768, P-384, X25519, P-256) |
| rustls, `X25519:secp256r1:secp384r1` | rustls 0.23.49 | a classical group over TLS 1.3 | a rustls server that has not migrated; no X448 or ffdhe groups |
| Java (SunJSSE), default settings | Java 27.0.1 | `X25519MLKEM768` over TLS 1.3 | follows the client's order of groups |
| Java (SunJSSE), default settings | Java 21.0.13 LTS | a classical group over TLS 1.3 | the most widely deployed JDK; no post-quantum groups |
| BoringSSL, default settings | commit `7ed38a89a1a4` | `X25519MLKEM768` over TLS 1.3 | prefers the hybrid group, with a HelloRetryRequest if needed |
| BoringSSL, `X25519:P-256:P-384` | commit `7ed38a89a1a4` | a classical group over TLS 1.3 | a BoringSSL server that has not migrated |
| OpenSSL, default settings | OpenSSL 4.1.1 (upstream) | `X25519MLKEM768` over TLS 1.3 | the newest OpenSSL series; prefers the hybrid group in its own tuple, with a HelloRetryRequest if needed |

The rules are those of the server-role matrix, plus the rule shared by all
client-role checks: the application's exit code must agree with what the
server saw.

Application as a client:

| Check | Reference peer | Passes when |
| --- | --- | --- |
| Interoperability | OpenSSL 3.5 server accepting only `X25519MLKEM768` | the client completes a TLS 1.3 handshake with `X25519MLKEM768` |
| Classic fallback | OpenSSL 3.0 server (no PQC) | the client completes a TLS 1.3 handshake with a classical group |
| Prefers the hybrid group | OpenSSL 3.5 server supporting both, following the client's preference | the negotiated group is `X25519MLKEM768` |

For the client role, the group and the completion of the handshake are read
from the reference server's protocol trace (`openssl s_server -trace`). The
client's exit code must agree with it: a client that exits 0 without a
completed handshake fails, so swallowed errors are caught.

Application as an SSH server:

| Check | Reference peer | Passes when |
| --- | --- | --- |
| Interoperability | OpenSSH 10.2 client offering only `mlkem768x25519-sha256` | the key exchange completes with `mlkem768x25519-sha256` |
| Classic fallback | OpenSSH 8.9 client without `sntrup761x25519` (classical methods only) | the key exchange completes with a classical method |
| No downgrade | OpenSSH 10.2 client, default settings | the negotiated method is post-quantum |
| OpenSSH 9.x clients (warning; failure with `strict: true`) | OpenSSH 9.6 client, default settings (`sntrup761x25519` hybrid, no ML-KEM) | the negotiated method is post-quantum |

An SSH key exchange counts as completed only when the reference client logs
`SSH2_MSG_SERVICE_ACCEPT`, the first message the server sends under the new
keys. A server that negotiates `mlkem768x25519-sha256` but derives the wrong
shared secret therefore fails, and the report says so. The clients never log
in. In SSH the client's preference order decides (RFC 4253, section 7.1), so
the server's order of `KexAlgorithms` cannot downgrade a client; what can is a
server list without any post-quantum method, which the downgrade check catches.

The SSH server is also tested against Go `golang.org/x/crypto/ssh`
(v0.62.0, built with Go 1.27.5), Dropbear, PuTTY and libssh, one report row each:

| Client | Must get | Why it is in the matrix |
| --- | --- | --- |
| Go `x/crypto/ssh`, default settings | `mlkem768x25519-sha256` | Go's default list puts ML-KEM first; no `sntrup761x25519`, so a server that only added sntrup leaves Go clients classical |
| Go `x/crypto/ssh` without ML-KEM | a classical method | a Go program that has not migrated; it knows only ECDH (P-256/384/521), `curve25519-sha256` and `diffie-hellman-group14`, no group16/18 or group exchange |
| Dropbear 2025.89 (Ubuntu 26.04), default settings | a post-quantum method | the SSH implementation of most embedded Linux systems; offers `sntrup761x25519-sha512` first, then `mlkem768x25519-sha256`, an independent implementation of both |
| Dropbear 2020.81 (Ubuntu 22.04) | a classical method | embedded devices that will not be updated: `curve25519`, ECDH and `diffie-hellman-group14` only |
| PuTTY 0.83 `plink` (Ubuntu 26.04), default settings | a post-quantum method | the most widely used SSH client on Windows, with its own implementation of every hybrid; offers `sntrup761x25519-sha512` first, then `mlkem768x25519-sha256`, `mlkem1024nistp384-sha384` and `mlkem768nistp256-sha256` |
| libssh 0.12.2 (built from the upstream tag), default settings | a post-quantum method | the C library behind many non-OpenSSH programs (curl's SFTP/SCP, KDE, GNOME, libvirt, Ansible's pylibssh); prefers `mlkem768x25519-sha256`, an independent implementation on OpenSSL's ML-KEM |
| libssh 0.11.3 (Ubuntu 26.04 LTS package) | a classical method | libssh-based software on the current LTS release has no post-quantum key exchange at all |

The Go and libssh probes stop right after the key exchange (when the server
answers the "none" authentication request, the first message under the new
keys), so they never log in, and print one line of JSON with the negotiated
method.

Dropbear and PuTTY can neither log the key exchange method under its SSH
name nor configure it on the command line, so they run
behind `ssh-relay` (`reference/ssh-relay/relay`), a TCP relay that copies
every byte unchanged and records the two KEXINIT proposals, which are sent in
clear text. The method is the first one on the client's list that the server
also offers (RFC 4253, section 7.1). The key exchange counts as completed
only when the peer's own messages show that it got past it: Dropbear's
"No auth methods could be used" or password prompt, or its server log of
an authentication attempt; PuTTY's password prompt or "No supported
authentication methods available". PuTTY accepts the host key once
without storing it. Dropbear 2020.81 cannot turn off password
authentication, so it tries a few empty passwords, which the server under
test sees as failed logins.

Application as an SSH client:

| Check | Reference peer | Passes when |
| --- | --- | --- |
| Interoperability | OpenSSH 10.2 sshd accepting only `mlkem768x25519-sha256` | the client logs in after a key exchange with `mlkem768x25519-sha256` |
| Classic fallback | OpenSSH 8.9 sshd without `sntrup761x25519` | the client logs in after a classical key exchange |
| Prefers post-quantum | OpenSSH 10.2 sshd, default settings | the negotiated method is post-quantum |

For the SSH client role, the method, the completion of the key exchange and
the login are read from sshd's own debug log. As for TLS, the client's exit
code must agree with it.

The SSH client also connects to Go `golang.org/x/crypto/ssh`, Dropbear and
libssh servers, one report row each:

| Server | Must get | Why it is in the matrix |
| --- | --- | --- |
| Go `x/crypto/ssh`, default settings | `mlkem768x25519-sha256` | Go has no `sntrup761x25519`, so a client that offers only sntrup as its post-quantum method gets a classical key exchange from Go servers |
| Go `x/crypto/ssh` without ML-KEM | a classical method | a Go server that has not migrated; no group16/18 or group exchange |
| Dropbear 2025.89, default settings | a post-quantum method | embedded Linux servers; supports both `sntrup761x25519` and `mlkem768x25519` |
| Dropbear 2020.81 | a classical method | embedded devices that will not be updated; no group16/18 |
| libssh 0.12.2 (built from the upstream tag), default settings | a post-quantum method | the C library behind many non-OpenSSH servers and appliances; prefers `mlkem768x25519-sha256`, an independent implementation on OpenSSL's ML-KEM |
| libssh 0.11.3 (Ubuntu 26.04 LTS package) | a classical method | libssh-based servers on the current LTS release has no post-quantum key exchange at all |

The Go and libssh servers let the application log in with its key and
answer every command with exit status 0 without running anything; they
report the method and whether the login succeeded as JSON. Dropbear runs unprivileged behind
`ssh-relay`, and the login is read from its log.

The downgrade checks look at which group or method honest peers end up with.
They do not simulate an active attacker on the network.

### Known-answer tests (optional)

A handshake with honest peers never sends an encapsulation key that fails
the ML-KEM modulus check, a modified ciphertext that needs implicit
rejection, or a low-order X25519 point. If your repository implements or
wraps these primitives itself, add a `kat:` harness and pqlitmus feeds it
the [Wycheproof](https://github.com/C2SP/wycheproof) test vectors
(vendored and pinned by checksum in [`kat/vectors`](kat/vectors/wycheproof)):

| Check | Vectors | Passes when |
| --- | --- | --- |
| ML-KEM-768 key generation | 100 seeds | the encapsulation key from each 64-byte seed matches FIPS 203 |
| ML-KEM-768 encapsulation | 265, 132 of them invalid | ciphertext and shared secret match for fixed randomness; keys that fail the modulus check or have the wrong length are rejected |
| ML-KEM-768 decapsulation | 201, 40 of them invalid | the shared secret matches, including implicit rejection of modified ciphertexts; malformed keys and ciphertexts are rejected |
| ML-KEM-1024 key generation, encapsulation, decapsulation | 100, 269 (136 invalid), 202 (40 invalid) | as for ML-KEM-768; the size of CNSA 2.0 and of the NIST-curve hybrids `SecP384r1MLKEM1024` and `mlkem1024nistp384-sha384` |
| ML-KEM-512 key generation, encapsulation, decapsulation | 100, 261 (128 invalid), 200 (40 invalid) | as for ML-KEM-768; in FIPS 203, though no hybrid uses it |
| X25519 | 518 | the shared secret matches RFC 7748, including twist and low-order points (rejecting those marked acceptable is allowed) |

The harness is a container that reads one JSON request per line on stdin and
writes one JSON response per line on stdout, in any order, matched by `id`.
Byte strings are hex:

| Request | Response |
| --- | --- |
| `{"id": "…", "op": "mlkem768.keygen", "seed": "…"}` | `{"id": "…", "ek": "…"}` |
| `{"id": "…", "op": "mlkem768.encaps", "ek": "…", "m": "…"}` | `{"id": "…", "c": "…", "k": "…"}` |
| `{"id": "…", "op": "mlkem768.decaps", "seed": "…", "c": "…"}` | `{"id": "…", "k": "…"}` |
| `{"id": "…", "op": "x25519", "private": "…", "public": "…"}` | `{"id": "…", "shared": "…"}` |

ML-KEM-1024 and ML-KEM-512 use the same three requests with `mlkem1024.` and
`mlkem512.` instead of `mlkem768.`.

Answer `{"id": "…", "error": "…"}` for a rejected input and
`{"id": "…", "unsupported": true}` for an operation your code does not
implement; a check whose operation is unsupported for every vector is left
out of the report. The harness runs once, with no network, a read-only file
system and no capabilities. [`examples/kat-good`](examples/kat-good) is a
complete harness on the Go standard library (no ML-KEM-512 there), and
[`examples/kat-good-openssl`](examples/kat-good-openssl) one in C on
OpenSSL 3.5 with all three sizes. pqlitmus never computes these
values itself: every expected value comes from the vector files.

A wrong hybrid combiner (for example the wrong concatenation order or hash)
needs no harness: it already fails the interoperability checks, because the
reference peers derive a different shared secret.

The result is a single comment on the pull request with pass/fail, an
explanation for every failure, and the source lines that look like TLS group
or SSH key exchange configuration.

## Usage

New here? [docs/quickstart.md](docs/quickstart.md) walks through checking an
nginx server in five minutes.

Add `pqlitmus.yml` to your repository:

```yaml
version: 0
strict: false              # optional; true turns warnings into failures
server:
  dockerfile: Dockerfile   # builds an image that starts your TLS server
  context: .
  port: 4433               # port the server listens on inside the container
  # require-group: SecP384r1MLKEM1024   # optional policy group (see above)
client:                    # optional; the client role
  dockerfile: Dockerfile.client
  context: .
ssh-server:                # optional; the application as an SSH server
  dockerfile: Dockerfile.ssh
  context: .
  port: 2222               # port the SSH server listens on inside the container
ssh-client:                # optional; the application as an SSH client
  dockerfile: Dockerfile.ssh-client
  context: .
kat:                       # optional; known-answer test harness
  dockerfile: Dockerfile.kat
  context: .
```

At least one of `server`, `client`, `ssh-server`, `ssh-client` and `kat` is
required. `dockerfile` and `context` default to `Dockerfile` and the directory
of `pqlitmus.yml`; paths are relative to that directory and must stay inside
the repository.
Unknown or repeated keys are errors, with a suggestion for likely typos, so a
misspelled option never goes unnoticed.

For completion and checking in editors that use the YAML language server
(VS Code, JetBrains, Neovim), start the file with:

```yaml
# yaml-language-server: $schema=https://raw.githubusercontent.com/roei10101/pqproof/main/schema/pqlitmus.schema.json
```

The client image is run
once per check with these environment variables, and must connect once and
exit 0 only if the TLS handshake succeeded:

| Variable | Value |
| --- | --- |
| `PQLITMUS_HOST` | host name of the reference server (matches its certificate) |
| `PQLITMUS_PORT` | its port |
| `PQLITMUS_CA_FILE` | PEM file with the certificate to trust |

The SSH client image is also run once per check. It must connect, verify the
host key, log in with the given key, and exit 0 only if that succeeded:

| Variable | Value |
| --- | --- |
| `PQLITMUS_HOST`, `PQLITMUS_PORT` | the reference SSH server |
| `PQLITMUS_SSH_USER` | user name to log in as |
| `PQLITMUS_SSH_KEY` | private ed25519 key (OpenSSH format) |
| `PQLITMUS_KNOWN_HOSTS` | `known_hosts` file with the server's host key |

Add a workflow. There are two ways to run the gate.

### Recommended: secure mode (`pull_request_target`)

A gate is only useful if the pull request it checks cannot switch it off. In
secure mode the workflow, the action and `pqlitmus.yml` come from the base
branch, so a pull request (from a person, a fork or a migration agent) cannot
edit or skip them. The pull request's code is checked out into a separate
directory and is only used as a `docker build` context; it is never executed
on the runner and never sees the token. This mode also comments on pull
requests from forks.

```yaml
name: pqlitmus
on: pull_request_target
permissions:
  contents: read
  pull-requests: write
jobs:
  pqlitmus:
    runs-on: ubuntu-24.04
    timeout-minutes: 15
    steps:
      - uses: actions/checkout@v7          # base revision: trusted
        with:
          persist-credentials: false
      - uses: actions/checkout@v7          # pull request: untrusted
        with:
          ref: ${{ github.event.pull_request.head.sha }}
          path: .pqlitmus-pr
          persist-credentials: false
      - uses: roei10101/pqlitmus@main      # no release tag exists yet
        with:
          source: .pqlitmus-pr
```

Rules for this mode, because `pull_request_target` runs with a write token:

- Never add a step that runs code from `.pqlitmus-pr` on the runner (no
  `make`, `npm install`, scripts, or actions from that directory).
- Keep `persist-credentials: false` on both checkouts.
- Changes to `pqlitmus.yml` itself only take effect once merged into the base
  branch.

pqlitmus rejects a build context or Dockerfile that resolves (after following
symlinks) outside the pull request checkout, and the source-line hints ignore
symlinks.

#### Show what the pull request changed

In secure mode the base revision is already checked out, so pqlitmus can run
the same checks on it and compare:

```yaml
      - uses: roei10101/pqlitmus@main
        with:
          source: .pqlitmus-pr
          compare-base: "true"
```

The report then opens with a line such as "Compared with the base branch, this
PR introduces 1 new failure(s), fixes 2 failure(s)" and adds a Base branch
column to the table. Failures that already exist on the base branch are listed
as such, so a reviewer can tell a regression from an old problem. Where a
peer still connects but agrees on a different group or SSH method than on
the base branch, the row says so, for example "✅ Pass (now classical:
`X25519`)" next to "✅ Pass, `X25519MLKEM768`", and the opening line counts
the peers the PR moves from post-quantum to classical (or the other way). The pass or
fail result still depends only on the pull request's own checks, and if the
base branch cannot be checked (for example, it has no `pqlitmus.yml` yet) the
comparison is left out. This roughly doubles the run time. The base revision is
built from the base branch's own code, which is trusted in this mode.

### Simple: `pull_request`

```yaml
name: pqlitmus
on: pull_request
permissions:
  contents: read
  pull-requests: write
jobs:
  pqlitmus:
    runs-on: ubuntu-24.04
    timeout-minutes: 15
    steps:
      - uses: actions/checkout@v7
        with:
          persist-credentials: false   # keeps the token out of the build context
      - uses: roei10101/pqlitmus@main   # no release tag exists yet
```

This is the usual setup and needs no extra care, but the pull request controls
the workflow file and `pqlitmus.yml`, so it can change or skip the gate, and
pull requests from forks get a read-only token, so no comment is posted (the
report is still in the job summary; the next section shows how to comment
anyway). Use it when every pull request author is trusted.

### Pull requests from forks in simple mode

A `pull_request` run for a fork gets a read-only token, so it cannot
comment. Two workflows solve that without giving the fork's code a write
token: the first runs the checks and uploads the result, the second runs in
your repository's context and posts it.

```yaml
# .github/workflows/pqlitmus.yml
name: pqlitmus
on: pull_request
permissions:
  contents: read
jobs:
  pqlitmus:
    runs-on: ubuntu-24.04
    timeout-minutes: 15
    steps:
      - uses: actions/checkout@v7
        with:
          persist-credentials: false
      - uses: roei10101/pqlitmus@main
        with:
          comment: artifact
```

```yaml
# .github/workflows/pqlitmus-comment.yml
name: pqlitmus comment
on:
  workflow_run:
    workflows: [pqlitmus]
    types: [completed]
permissions:
  actions: read
  pull-requests: write
jobs:
  comment:
    runs-on: ubuntu-24.04
    timeout-minutes: 15
    steps:
      - uses: roei10101/pqlitmus/fork-comment@main
```

The second workflow never checks out or runs code from the pull request, and
trusts nothing in the uploaded result: it posts only if the pull request's
head is the commit the run tested, and the comment holds only the overall
result and each check's id and status, which are validated against fixed
values. The explanations stay in the first run's job summary, which the
comment links to. Like the rest of simple mode, the pull request can still
change the first workflow and so its own result; use secure mode when that
matters.

### Pinning the version

No release has been published yet, so the examples above use `@main`. Once
releases exist ([CHANGELOG.md](CHANGELOG.md)), pin the action by its full
commit SHA, with the version in a comment, so that the gate cannot change
under you:

```yaml
      - uses: roei10101/pqlitmus@<full commit SHA>   # v0.1.0
```

`@v0` follows the latest 0.x release, if you prefer to get fixes without
updating the workflow. Releases are made only from `main` after the full
self-test passes ([docs/releasing.md](docs/releasing.md)).

Run locally (requires Docker and Python 3.10+):

```sh
python3 checks/pqlitmus.py --config path/to/pqlitmus.yml
```

Every report ends with these commands, filled in for the run, so a developer
can rerun a failing check on their own machine.

### Outputs

The action sets `result` (`pass`, `fail` or `error`), `report-path` (the
Markdown report, also written to the job summary) and `json-path`. The JSON
follows [`schema/result.schema.json`](schema/result.schema.json) and carries
`schema_version`. The version only changes when a field is removed or changes
meaning, so tools can rely on it. Check ids such as `server.interop` and
`client.fallback` are stable.

When the result is `fail`, the action also adds a warning annotation to each
line the report lists under "Where to look" (lines that look like key
exchange configuration, at most 10), so they are marked in the pull
request's "Files changed" view. The annotation text is pqlitmus's own; file
names from the pull request are escaped.

## How it runs your code

- Your image is built with `docker build` and started on a Docker network
  created with `--internal`, so the running application has no route outside
  that network.
- The container runs with all capabilities dropped, `no-new-privileges`, a
  read-only root filesystem (with a writable `/tmp`), and memory and process
  limits. No environment variables or secrets are passed to it.
- The GitHub token is only available to the step that writes the PR comment,
  never to the step that builds and runs your application.
- `docker build` itself has network access (to install packages), as in any
  CI build.
- Output from the pull request cannot add Markdown to the comment or issue
  workflow commands to the runner.

[docs/threat-model.md](docs/threat-model.md) explains what this protects,
from whom, and where it stops. To report a vulnerability, see
[SECURITY.md](SECURITY.md).

## Reference images

The reference peers are built from `reference/*/Dockerfile`. To save time, a
run first tries to pull a prebuilt copy from
`ghcr.io/roei10101/pqlitmus/<image>:<tag>`, where the tag is a hash of that
image's build directory. A pulled image is therefore always built from the
same Dockerfile as the one in the checkout. If the tag does not exist (or the
package is not public), the image is built locally. `--no-pull` always builds.
The images are published by `.github/workflows/publish-reference.yml` on
pushes to `main`.

Every Monday, `.github/workflows/ecosystem-watch.yml` compares the pinned
peers (Go, `golang.org/x/crypto`, rustls, Java 27 and 21, libssh, BoringSSL)
with the newest releases from each project's own feed, and lists upstream
OpenSSL, OpenSSH and Dropbear releases for information. When a peer is
behind, it keeps one issue, "Reference peer updates available", up to date,
and closes it once everything is current. Run it locally with
`python3 tools/ecosystem_watch.py`.

## Examples

Every check ships with a broken example that it must catch. The self-test
workflow fails if any example's result differs from
[`tests/expected.json`](tests/expected.json).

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

nginx (Ubuntu 26.04 package, system OpenSSL 3.5), configured with
`ssl_ecdh_curve`:

| Example | `ssl_ecdh_curve` | Expected |
| --- | --- | --- |
| `nginx-good-migration` | `"X25519MLKEM768 / X25519:P-256"` | all pass |
| `nginx-broken-old-curves` | `X25519:secp384r1` (a pre-PQC hardening line) | interop and downgrade fail |
| `nginx-weak-flat-list` | `X25519MLKEM768:X25519:P-256` | passes with a key-share preference warning |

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
| `node-https-good` | Node.js 24 LTS `https` server (bundled OpenSSL 3.5.10), default `ecdhCurve` | all pass |
| `node-https-broken-ecdh-curve` | Node.js, `ecdhCurve: "X25519:prime256v1:secp384r1"` (a pre-PQC hardening line) | interop and downgrade fail |
| `node-tls-client-good` | Node.js 24 `tls.connect`, default `ecdhCurve` | all pass |
| `node-tls-client-broken-ecdh-curve` | Node.js client, `ecdhCurve: "X25519:prime256v1:secp384r1"` | interop and downgrade fail |
| `java-https-good` | Java 27 `HttpsServer`, default SunJSSE groups | passes with a key-share preference warning: SunJSSE accepts a client's first `X25519` key share instead of asking for the hybrid |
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

## What is tested

- Unit tests for parsing real `openssl s_client` output and for each check's
  decision logic: `python3 -m unittest discover -s tests`.
- Parsing of real `openssl s_server -trace` output from OpenSSL 3.5 and 3.0,
  including a HelloRetryRequest.
- Parsing of real `ssh -vv` logs from OpenSSH 10.2, 9.6 and 8.9: completed,
  refused, unreachable, and a wrong hybrid secret; and of real `sshd` logs from
  OpenSSH 10.2 and 8.9.
- Parsing of real output of the Go, rustls and Java TLS peers and of the Go
  SSH peer (client and server), of real `ssh-relay` reports for Dropbear
  2025.89 and 2020.81 (both roles) and PuTTY 0.83, of the libssh peer, and the peer matrix decision logic.
- Known-answer test logic (expected values, rejections, missing and
  unsupported answers) and the checksum pinning of the vector files.
- End-to-end runs of every example against OpenSSL 3.5.10 (built from the
  upstream release),
  OpenSSL 3.0.2 (Ubuntu 22.04), the peer matrix (Go 1.27.5, rustls 0.23.49,
  Java 27.0.1, Java 21.0.13, BoringSSL 7ed38a89a1a4,
  OpenSSL 4.1.1), and OpenSSH 10.2p1,
  9.6p1 and 8.9p1 (Ubuntu 26.04, 24.04, 22.04), Go `x/crypto/ssh` v0.62.0
  Dropbear 2025.89 and 2020.81, PuTTY 0.83, and libssh 0.12.2 and 0.11.3:
  `python3 tests/run_examples.py`.
- Mutation corpora of 30 TLS servers and 22 TLS clients, each the good
  migration with one key exchange setting changed (group list, order, tuples,
  server preference, protocol versions, and for clients an exit code that
  hides failures). For each one, [`tests/mutants/server/mutants.json`](tests/mutants/server/mutants.json)
  and [`tests/mutants/client/mutants.json`](tests/mutants/client/mutants.json)
  record which real peers it breaks, worked out from how those peers behave.
  Every mutant that breaks a peer must fail and every harmless one must pass;
  the job summary shows the confusion matrix:
  `python3 tests/run_mutants.py --corpus server|client`.

## Known limitations

- Only TLS 1.3, and `X25519MLKEM768` unless `require-group` names another
  group; for SSH, only key exchange, with
  OpenSSH, Go `x/crypto/ssh`, Dropbear, PuTTY (client only) and libssh as
  reference implementations.
- For TLS 1.2 handshakes in the client role, the group is not reported.
- In simple mode, pull requests from forks get a comment only through the
  fork comment workflow, and that comment shows results without the
  explanations. Neither secure mode nor the fork comment workflow has been
  exercised on a real fork pull request yet.
- BoringSSL has no releases; the peer is a pinned commit of its main branch.
- ML-DSA certificates are checked in the server role only, and only for the
  handshake signature: the reference clients do not validate certificate
  chains. Composite (hybrid) ML-DSA certificates are not covered, because
  OpenSSL 3.5 offers only `mldsa44`, `mldsa65` and `mldsa87` in TLS. Client
  certificates (mutual TLS) are not checked.
- Not covered yet: liboqs as a peer, and ACVP vectors. Known-answer tests
  cover ML-KEM-512, ML-KEM-768, ML-KEM-1024 and X25519, and only for
  repositories that provide a `kat:` harness.

## License

Apache License 2.0. See [LICENSE](LICENSE).
