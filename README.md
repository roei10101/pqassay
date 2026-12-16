# pqproof

pqproof is an automated gate for pull requests that migrate code to
post-quantum cryptography (PQC). It checks that a migration actually works
against reference implementations, not only that it passes the project's own
tests. It does not matter whether the pull request was written by a person or
by an AI migration agent.

> **Status: MVP 0, work in progress.** Not ready for production use. Only what
> is listed under "What is tested" has been tested.

## What MVP 0 checks

One protocol: **TLS 1.3 with the hybrid group `X25519MLKEM768`**, with the
application under test acting as the TLS **server**.

| Check | Peer | Passes when |
| --- | --- | --- |
| Interoperability | OpenSSL 3.5 client offering only `X25519MLKEM768` | TLS 1.3 handshake completes with `X25519MLKEM768` |
| Classic fallback | OpenSSL 3.0 client (no PQC) | TLS 1.3 handshake completes with a classical group |
| No downgrade | OpenSSL 3.5 client, default settings | the negotiated group is `X25519MLKEM768` |
| Key-share preference (warning; failure with `strict: true`) | OpenSSL 3.5 client listing `X25519` first but supporting `X25519MLKEM768` | the server still selects `X25519MLKEM768` |

The downgrade checks look at which group the server selects for honest
clients. They do not simulate an active attacker on the network.

The result is a single comment on the pull request with pass/fail, an
explanation for every failure, and the source lines that look like TLS group
configuration.

## Usage

Add `pqproof.yml` to your repository:

```yaml
version: 0
strict: false              # optional; true turns warnings into failures
server:
  dockerfile: Dockerfile   # builds an image that starts your TLS server
  context: .
  port: 4433               # port the server listens on inside the container
```

Add a workflow:

```yaml
name: pqproof
on: pull_request
permissions:
  contents: read
  pull-requests: write
jobs:
  pqproof:
    runs-on: ubuntu-24.04
    steps:
      - uses: actions/checkout@v7
      - uses: roei10101/pqproof@main   # no release tag exists yet
```

Run locally (requires Docker and Python 3.10+):

```sh
python3 checks/pqproof.py --config path/to/pqproof.yml
```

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

## What is tested

- Unit tests for parsing real `openssl s_client` output and for each check's
  decision logic: `python3 -m unittest discover -s tests`.
- End-to-end runs of every example against OpenSSL 3.5.5 (Ubuntu 26.04) and
  OpenSSL 3.0.2 (Ubuntu 22.04): `python3 tests/run_examples.py`.

## Known limitations

- Only TLS 1.3, only `X25519MLKEM768`, only the application as a server.
- The reference peer is the Ubuntu 26.04 OpenSSL package, not a build from an
  upstream release.
- Pull requests from forks get a read-only token, so no comment is posted; the
  report is still in the job summary.
- Not covered yet: SSH, ML-DSA signatures, liboqs as a peer, and known-answer
  tests (ACVP, Wycheproof).

## License

Apache License 2.0. See [LICENSE](LICENSE).
