# Threat model

pqassay runs code from pull requests, and often from pull requests written
by people or agents you do not fully trust. This document lists what it
protects, from whom, how, and where the protection ends. If you find a gap,
please report it as described in [SECURITY.md](../SECURITY.md).

## Assets

- The **repository token** of the workflow (`GITHUB_TOKEN` or the
  `github-token` input), which can write pull request comments, and in
  `pull_request_target` workflows runs with the base repository's
  permissions.
- **Secrets** of the repository and organization.
- The **runner**: its file system, its Docker daemon, and the other jobs'
  results.
- The **gate's verdict** itself: a pull request should not be able to turn a
  failing migration into a passing check, in the modes that promise that.
- The **readers** of the pull request comment, who should not be shown
  content the pull request author injected into it.

## Adversary

The author of the pull request under test. They control the code, the
Dockerfiles and, in simple mode, the workflow files and `pqassay.yml` of the
pull request. They do not control the base branch.

## What pqassay does

### The application under test

- It is built from the pull request's Dockerfile and only ever **runs inside
  a container**, never on the runner itself.
- The container gets **no secrets and no token**: none are passed as
  environment variables, files or build arguments. The only variables it
  gets besides pqassay's own `PQASSAY_*` ones are those a `server:`
  section sets with `env`: literal values written in `pqassay.yml`,
  never read from the runner's environment. Reports name the variables,
  not their values; the application's own output that a report quotes
  (start-up errors, its log tail) can still contain them.
  A `server:` section's `command` (the container's arguments, replacing
  the image's `CMD`) is literal text too; it goes to `docker run` after the
  image name, so no word of it can become a Docker option or change the
  image, and no shell runs it. Reports show only its program and length.
  On the runner, the arguments are visible to other processes (`ps`) while
  `docker run` starts the container, and both the arguments and the `env`
  values are visible in `docker inspect` while the container exists, so
  neither may hold a real secret.
- It runs on an **internal Docker network** (`--internal`) whose only other
  members are the reference peers, so it has no route to the internet, the
  runner or cloud metadata endpoints. The KAT harness runs with no network
  at all.
- It runs with `--cap-drop ALL`, `no-new-privileges`, a read-only root file
  system with a small `/tmp`, and limits on processes and memory.
  A `server:` or `ssh-server:` section can lift three of these explicitly, for stock images
  that cannot be changed: `writable-root: true` (the container's own file
  system becomes writable), `cap-add` (named capabilities from Docker's
  default set only, never `NET_RAW` or `MKNOD`) and `exec-tmp: true`
  (`/tmp` without `noexec`; the application can already run any program
  in its image, so this adds running what it writes to `/tmp`). The memory
  limit can be raised with `memory-mb` *(unreleased)*, to at most 2048 MB
  per container and 4096 MB for the application and its services
  together, so a run still fits a standard GitHub-hosted runner. All are in the
  configuration file, which secure mode reads from the base branch, so
  there a pull request cannot grant them to itself. In simple mode a pull
  request can, as it can change anything else in the configuration; this
  gives it nothing its own `docker build` steps do not already have, since
  they run with Docker's default capabilities, a writable file system and
  network access. The report names the exceptions, also when the run ends
  in an error.
- Every Docker call has a timeout, so a hanging application cannot keep the
  job running indefinitely. The whole run also has a deadline (the
  `timeout-minutes` input, 12 minutes by default): when it passes, pqassay
  writes an error report, removes the containers and networks it started
  and exits.

### The build

- `docker build` runs the pull request's `RUN` steps on the runner's Docker
  daemon. **Build steps have network access**, because real Dockerfiles
  install packages. They run in build containers, not on the runner, and see
  only the build context, which is the pull request's own checkout. Check it
  out with `persist-credentials: false`, as every workflow in docs/usage.md
  does: otherwise `actions/checkout` stores the token in `.git/config`
  inside that directory, where a Dockerfile could copy it. Paths in
  `pqassay.yml` must stay inside the repository, also after symlinks are
  followed, so a pull request cannot send other runner files as its build
  context.
- What a build step can do with network access: reach the internet, for
  example to download packages or to send out the pull request's own code,
  which the author already has. It cannot read the token or secrets, which
  are not in the build.

### The workflow token and the verdict

- In **secure mode** (`pull_request_target`), the workflow, the action and
  `pqassay.yml` come from the base branch. The pull request's code is
  checked out into a separate directory with `persist-credentials: false`,
  and is used only as a Docker build context. The token is passed only to
  the step that writes the comment. The pull request therefore cannot change
  the checks, skip them or reach the token.
- In **simple mode** (`pull_request`), the pull request controls its own
  workflow file and configuration. It can skip or change the gate. The token
  is read-only for forks. This mode is for repositories where every author is
  trusted, and docs/usage.md says so.
- **Fork comments**: the `workflow_run` poster never checks out or runs the
  pull request's code and trusts nothing in the uploaded result. It posts
  only to the open pull request whose head is the commit that was tested,
  and only the overall result and each check's validated id and status.

- **Suggested fixes** (`suggest-fixes`): the verification run builds and
  runs a changed copy of the pull request's code exactly like the first run
  (same isolation, no token, no secrets). Suggestions are posted by a
  separate step that gets the token and only the JSON result; it never runs
  the pull request's code. It posts only review comments on the pull
  request's own head commit, prints only sanitized file names (workflow
  commands are on in that step), and puts the changed lines, which come from
  the pull request's files, only inside a fenced suggestion block. The fork
  comment workflow does not post suggestions.
- **Regenerating a Cargo.lock** for the rustls provider switch runs
  `cargo metadata` on a copy of the pull request's crate, in the Rust image
  its own Dockerfile builds with, as the runner's user, with no token or
  secrets and with network access (to read the crate index, as the build
  itself would). `cargo metadata` resolves dependencies and runs no build
  script or other project code.

### Output from the pull request

- The application's output, build logs and source lines are shown only
  inside fenced code blocks whose fence is longer than any backtick run in
  the text, with terminal control sequences removed and lines capped. They
  cannot add Markdown, HTML, links or images to the comment. Mentions inside
  code blocks do not notify anyone.
- While pqassay runs, **workflow commands are turned off**
  (`::stop-commands::` with a random marker), so a pull request that prints
  `::set-output`, `::add-mask` or `::error` cannot drive the runner.
- Names chosen by the application under test that appear outside code blocks
  (for example SSH algorithm names) are reduced to the characters such names
  use.

### Reference peers

- Reference images are built from this repository's `reference/` directory
  and published to GHCR under a tag that is a hash of their build files. A
  run uses a prebuilt image only if its tag matches the files it would build
  from, and otherwise builds it locally.
- The tag ties an image to its build files, but not to who pushed it. Each
  image the publish workflow pushes therefore gets a signed build provenance
  attestation (`gh attestation verify`, see
  [usage.md](usage.md#reference-images)), and the report records the exact
  digest of every pulled image, so a verdict can be traced to the binaries
  that produced it. The run itself does not verify attestations yet.
- Base images are pinned by digest.

### Third-party actions

- Every third-party action, in `action.yml` and in this repository's
  workflows, is pinned to a full commit SHA with the version in a comment, so
  a moved tag cannot change code that runs in users' workflows.
  `tests/test_workflows.py` fails on any unpinned `uses:`, and Dependabot
  proposes updates weekly.
- Every workflow sets a top-level `permissions:` block; jobs ask only for
  what they need.
- The OpenSSF Scorecard workflow (`.github/workflows/scorecard.yml`) checks
  these practices weekly and on every push to `main`, and publishes the
  result.

## Limits

- **Active network attackers are not simulated.** The downgrade checks look
  at what honest peers negotiate.
- **Simple mode is bypassable** by design, as described above.
- **Build steps have network access** (see above). If that is unacceptable
  for your repository, build the image yourself without network
  (`docker build --network none`) and name it with `image:` in pqassay.yml
  ([Testing a prebuilt image](usage.md#testing-a-prebuilt-image)).
- **Monitor mode connects out.** With `endpoint`, the probes run on a Docker
  network with outside access, because the endpoint is on the internet.
  Nothing from a pull request runs then. In simple mode a pull request could
  add an `endpoint:` section and make the runner probe a host of its
  choice; it can already reach the network from its own build steps, so
  this adds nothing an attacker did not have. In secure mode the
  configuration comes from the base branch.
- **Docker itself is the isolation boundary.** A container escape through a
  kernel or Docker vulnerability would reach the runner. GitHub-hosted
  runners are single-use virtual machines, which limits the impact; on
  self-hosted runners, run pqassay only on ephemeral machines.
- **Resource use**: a pull request can make the job slow or large up to the
  limits of the runner and the timeouts. Set `timeout-minutes` on the job,
  a little above the action's own `timeout-minutes`, so the report is
  still written before the job is cancelled.
- The reference peers are third-party software (OpenSSL, OpenSSH, Go,
  rustls, Java, BoringSSL, Dropbear). pqassay pins their versions but does
  not audit them.
