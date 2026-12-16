# pqlitmus

pqlitmus is an automated gate for pull requests that migrate code to
post-quantum cryptography (PQC). It checks that a migration actually works
against reference implementations, not only that it passes the project's own
tests. It does not matter whether the pull request was written by a person or
by an AI migration agent.

> **Status: MVP 0, work in progress.** Not ready for production use. Only what
> is listed under "What is tested" has been tested.

## What MVP 0 checks

One protocol: **TLS 1.3 with the hybrid group `X25519MLKEM768`**. The
application can be tested as a TLS **server**, as a TLS **client**, or both.

Application as a server:

| Check | Reference peer | Passes when |
| --- | --- | --- |
| Interoperability | OpenSSL 3.5 client offering only `X25519MLKEM768` | TLS 1.3 handshake completes with `X25519MLKEM768` |
| Classic fallback | OpenSSL 3.0 client (no PQC) | TLS 1.3 handshake completes with a classical group |
| No downgrade | OpenSSL 3.5 client, default settings | the negotiated group is `X25519MLKEM768` |
| Key-share preference (warning; failure with `strict: true`) | OpenSSL 3.5 client listing `X25519` first but supporting `X25519MLKEM768` | the server still selects `X25519MLKEM768` |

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

The downgrade checks look at which group honest peers end up with. They do
not simulate an active attacker on the network.

The result is a single comment on the pull request with pass/fail, an
explanation for every failure, and the source lines that look like TLS group
configuration.

## Usage

Add `pqlitmus.yml` to your repository:

```yaml
version: 0
strict: false              # optional; true turns warnings into failures
server:
  dockerfile: Dockerfile   # builds an image that starts your TLS server
  context: .
  port: 4433               # port the server listens on inside the container
client:                    # optional; the client role
  dockerfile: Dockerfile.client
  context: .
```

At least one of `server` and `client` is required. The client image is run
once per check with these environment variables, and must connect once and
exit 0 only if the TLS handshake succeeded:

| Variable | Value |
| --- | --- |
| `PQLITMUS_HOST` | host name of the reference server (matches its certificate) |
| `PQLITMUS_PORT` | its port |
| `PQLITMUS_CA_FILE` | PEM file with the certificate to trust |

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
as such, so a reviewer can tell a regression from an old problem. The pass or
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
    steps:
      - uses: actions/checkout@v7
      - uses: roei10101/pqlitmus@main   # no release tag exists yet
```

This is the usual setup and needs no extra care, but the pull request controls
the workflow file and `pqlitmus.yml`, so it can change or skip the gate, and
pull requests from forks get a read-only token, so no comment is posted (the
report is still in the job summary). Use it when every pull request author is
trusted.

Run locally (requires Docker and Python 3.10+):

```sh
python3 checks/pqlitmus.py --config path/to/pqlitmus.yml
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

## Reference images

The reference peers are built from `reference/*/Dockerfile`. To save time, a
run first tries to pull a prebuilt copy from
`ghcr.io/roei10101/pqlitmus/<image>:<tag>`, where the tag is a hash of that
image's build directory. A pulled image is therefore always built from the
same Dockerfile as the one in the checkout. If the tag does not exist (or the
package is not public), the image is built locally. `--no-pull` always builds.
The images are published by `.github/workflows/publish-reference.yml` on
pushes to `main`.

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

Client role:

| Example | Client groups (OpenSSL syntax) | Expected |
| --- | --- | --- |
| `client-baseline` | `X25519:P-256` (before migration) | interop and hybrid preference fail |
| `client-good-migration` | `X25519MLKEM768:X25519:P-256` | all pass |
| `client-broken-no-fallback` | `X25519MLKEM768` | fallback fails |
| `client-broken-downgrade` | `X25519:X25519MLKEM768:P-256` | hybrid preference fails |
| `client-broken-interop` | `MLKEM768:X25519:P-256` (pure ML-KEM) | interop and hybrid preference fail |
| `client-broken-ignores-errors` | `X25519MLKEM768`, always exits 0 | fallback fails despite exit code 0 |

## What is tested

- Unit tests for parsing real `openssl s_client` output and for each check's
  decision logic: `python3 -m unittest discover -s tests`.
- Parsing of real `openssl s_server -trace` output from OpenSSL 3.5 and 3.0,
  including a HelloRetryRequest.
- End-to-end runs of every example against OpenSSL 3.5.5 (Ubuntu 26.04) and
  OpenSSL 3.0.2 (Ubuntu 22.04): `python3 tests/run_examples.py`.

## Known limitations

- Only TLS 1.3 and only `X25519MLKEM768`.
- For TLS 1.2 handshakes in the client role, the group is not reported.
- The reference peer is the Ubuntu 26.04 OpenSSL package, not a build from an
  upstream release.
- In simple mode, pull requests from forks get no comment (secure mode
  comments on them). Secure mode has not yet been exercised on a real fork
  pull request.
- Not covered yet: SSH, ML-DSA signatures, liboqs as a peer, and known-answer
  tests (ACVP, Wycheproof).

## License

Apache License 2.0. See [LICENSE](LICENSE).
