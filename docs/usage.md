# Using pqlitmus

New here? [The quick start](quickstart.md) walks through checking an
nginx server in five minutes.

Add `pqlitmus.yml` to your repository:

```yaml
version: 0
strict: false              # optional; true turns warnings into failures
server:
  dockerfile: Dockerfile   # builds an image that starts your TLS server
  context: .
  port: 4433               # port the server listens on inside the container
  # require-group: SecP384r1MLKEM1024   # optional policy group (docs/checks.md)
  # startup-timeout: 120   # optional; seconds to wait for the port (default 30)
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
`startup-timeout` (server roles only, 1 to 600 seconds, default 30) is how
long pqlitmus waits for the application to accept TCP connections on `port`
after its container starts; raise it for servers that take long to start,
such as a JVM or one that loads data first. The checks themselves start only
once the port accepts connections, so a higher value costs nothing when the
server is quick.
Unknown or repeated keys are errors, with a suggestion for likely typos, so a
misspelled option never goes unnoticed.

For completion and checking in editors that use the YAML language server
(VS Code, JetBrains, Neovim), start the file with:

```yaml
# yaml-language-server: $schema=https://raw.githubusercontent.com/roei10101/pqlitmus/main/schema/pqlitmus.schema.json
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

## Recommended: secure mode (`pull_request_target`)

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

### Time limit

Composite actions cannot put `timeout-minutes` on their own steps, so
pqlitmus enforces a deadline for the whole run itself: the `timeout-minutes`
input, 12 minutes by default (`"0"` turns it off). When it passes, pqlitmus
writes an error report (also as the PR comment), removes the containers and
networks it started and fails the step. Keep the job's own `timeout-minutes`
a few minutes higher, as in the examples above (15), so the report is
written before GitHub cancels the job. A typical run takes 2 to 6 minutes,
most of it building the application's image.

## Show what the pull request changed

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

## Simple: `pull_request`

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

## Pull requests from forks in simple mode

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

## Pinning the version

No release has been published yet, so the examples above use `@main`. Once
releases exist ([CHANGELOG.md](../CHANGELOG.md)), pin the action by its full
commit SHA, with the version in a comment, so that the gate cannot change
under you:

```yaml
      - uses: roei10101/pqlitmus@<full commit SHA>   # v0.1.0
```

`@v0` follows the latest 0.x release, if you prefer to get fixes without
updating the workflow. Releases are made only from `main` after the full
self-test passes ([docs/releasing.md](releasing.md)).

Run locally (requires Docker and Python 3.10+):

```sh
python3 checks/pqlitmus.py --config path/to/pqlitmus.yml
```

Every report ends with these commands, filled in for the run, so a developer
can rerun a failing check on their own machine.

## Outputs

The action sets `result` (`pass`, `fail` or `error`), `report-path` (the
Markdown report, also written to the job summary), `json-path` and
`cbom-path` (see [CBOM](#cbom)). The JSON
follows [`schema/result.schema.json`](../schema/result.schema.json) and carries
`schema_version`. The version only changes when a field is removed or changes
meaning, so tools can rely on it. Check ids such as `server.interop` and
`client.fallback` are stable.

### CBOM

`cbom-path` points to a [CycloneDX 1.7](https://cyclonedx.org/docs/1.7/json/)
CBOM (cryptography bill of materials) of what the run observed:

- one `protocol` component per protocol, version and role (for example
  "TLS 1.3 (application as TLS server)"), with its cipher suites and groups;
- one `algorithm` component per key exchange group or SSH method the
  application negotiated, offered or accepted, and per signature scheme its
  server signed with, with the primitive, family, parameter set, curve and
  NIST post-quantum security category (0 for classical algorithms);
- with a `kat:` section, one `algorithm` component per algorithm the
  known-answer tests exercised (for example ML-KEM-768), listing only the
  functions whose suite passed and the result of every suite;
- evidence for each one as properties: `pqlitmus:negotiated-with` names the
  check and the peer and its version, `pqlitmus:offered-in` and
  `pqlitmus:accepted-in` the check that saw it offered or accepted, and
  `pqlitmus:known-answer-test` the suite, its status and the vector set;
- in `metadata.properties`, the status of every check and the version of
  every peer.

It describes behaviour seen in handshakes with the reference peers, not every
algorithm in your code: something the application supports but never used
or offered in a test does not appear. It is meant as evidence for a
cryptographic inventory (for example the one OMB M-26-15 asks agencies to
keep), to merge with an inventory from source or binary scanning. Upload it
with the rest of the run:

```yaml
      - id: pqlitmus
        uses: roei10101/pqlitmus@main   # no release tag exists yet
      - uses: actions/upload-artifact@cf430e030ddbb5b0abf93d22962f4752f3646cd9 # v7.0.2
        if: always()
        with:
          name: pqlitmus-cbom
          path: ${{ steps.pqlitmus.outputs.cbom-path }}
```

Locally: `python3 checks/pqlitmus.py --config pqlitmus.yml --cbom-out cbom.json`.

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

[docs/threat-model.md](threat-model.md) explains what this protects,
from whom, and where it stops. To report a vulnerability, see
[SECURITY.md](../SECURITY.md).

## Reference images

The reference peers are built from `reference/*/Dockerfile`. To save time, a
run first tries to pull a prebuilt copy from
`ghcr.io/roei10101/pqlitmus/<image>:<tag>`, where the tag is a hash of that
image's build directory. A pulled image is therefore always built from the
same Dockerfile as the one in the checkout. If the tag does not exist (or the
package is not public), the image is built locally. `--no-pull` always builds.
The images are published by `.github/workflows/publish-reference.yml` on
pushes to `main`.

Under "How this was tested", the report names the source of every reference
image the run used: the registry digest it was pulled at
(`ghcr.io/roei10101/pqlitmus/<image>@sha256:...`) or "built locally from
`reference/<dir>`". The JSON result has the same under
`environment.reference_images`.

The publish workflow also creates a signed
[SLSA build provenance](https://slsa.dev/spec/v1.0/provenance) attestation
for each image it pushes, so you can check that a pulled image was built by
this repository's workflow from a given commit, and not pushed by hand:

```sh
gh attestation verify \
  oci://ghcr.io/roei10101/pqlitmus/<image>@sha256:<digest> \
  --owner roei10101
```

Use the digest from the report. Images published before attestations were
added have none; each gets one the next time its build directory changes.

Every Monday, `.github/workflows/ecosystem-watch.yml` compares the pinned
peers (Go, `golang.org/x/crypto`, rustls, Java 27 and 21, libssh, BoringSSL)
with the newest releases from each project's own feed, and lists upstream
OpenSSL, OpenSSH and Dropbear releases for information. When a peer is
behind, it keeps one issue, "Reference peer updates available", up to date,
and closes it once everything is current. Run it locally with
`python3 tools/ecosystem_watch.py`.
