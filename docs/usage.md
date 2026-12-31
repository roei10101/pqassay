# Using pqassay

New here? [The quick start](quickstart.md) walks through checking an
nginx server in five minutes.

Add `pqassay.yml` to your repository. `pqassay init`
writes a first one from your Dockerfiles (`Dockerfile`, `Dockerfile.*`,
`Dockerfile-*`, `*.dockerfile` and Podman's `Containerfile`, in any case,
up to three directories deep; templates such as `Dockerfile.template` are
skipped): it picks the server's
Dockerfile and its TLS (or SSH) port from `EXPOSE` (with `ARG` and `ENV`
variables filled in, and a `# SSH` comment above an `EXPOSE` line marking
an SSH port), recognises SSH servers that are not OpenSSH (SFTPGo,
Soft Serve), notices PostgreSQL,
MySQL, LDAP, SMTP and IMAP servers that upgrade to TLS inside their protocol, adds a
`load-balancers:` section for the directory that holds AWS or Google Cloud
load balancer TLS settings (Terraform, CloudFormation, Kubernetes), and
marks every guess with a comment. A Dockerfile with no `EXPOSE` whose start
command or copied files read `PQASSAY_HOST` or `PQASSAY_CA_FILE` (or the
SSH client variables) gets a `client:` (or `ssh-client:`) section
instead of a server with a guessed port *(unreleased)*. When no exposed port is a usual TLS port
(only 80, for example, or a port set by a command-line flag), it says so and
asks for the port the TLS listener uses. When the server is nginx and its
configuration forwards (`proxy_pass`) to a service that the repository's
compose file builds (or, without a compose file, to a directory of that
name with a Dockerfile), init adds an `upstream:` section for it, with
`path` set to the location that forwards, so the proxy starts next to its
application and the request through it reaches the application. When it
forwards to two or more such services, init cannot tell which one is meant
and adds no `upstream:` section *(unreleased)*.
It builds and runs nothing, and does not overwrite an existing
file without `--force` (`--stdout` prints the file instead):

```sh
python3 <your pqassay checkout>/checks/pqassay.py init
```

The full set of settings:

```yaml
version: 0
strict: false              # optional; true turns warnings into failures
# profile: cnsa2           # optional; requires ML-KEM-1024 and ML-DSA-87 (docs/checks.md);
#                          # cnsa2-exclusive: the server must refuse non-CNSA 2.0 clients
server:
  dockerfile: Dockerfile   # builds an image that starts your TLS server
  context: .
  port: 4433               # port the server listens on inside the container
  # require-group: SecP384r1MLKEM1024   # optional policy group (docs/checks.md)
  # require-signature: mldsa87           # optional ML-DSA signature policy
  # client-certificate: required         # optional; mutual TLS (see below)
  # quic-port: 4433        # optional; UDP port of an HTTP/3 (QUIC) listener
  # startup-timeout: 120   # optional; seconds to wait for the port (default 60)
  # max-handshake-bytes: 14000   # optional performance budget (docs/checks.md)
  # max-handshake-ms: 50         # optional performance budget (docs/checks.md)
  # starttls: postgres     # optional; postgres, mysql, ldap, smtp or imap: the server upgrades to TLS inside its protocol
  # server-name: app.example.com   # optional; the name clients use, sent as SNI (see below)
  # classical-ports: 9443  # optional; other ports kept classical on purpose (see below)
client:                    # optional; the client role
  dockerfile: Dockerfile.client
  context: .
  # client-certificate: required         # optional; mutual TLS (see below)
  # quic: true             # optional; the application is an HTTP/3 (QUIC) client
  # grpc: true             # optional; the application is a gRPC client
  # server-name: api.example.com   # optional; the name it connects to in production (see below)
ssh-server:                # optional; the application as an SSH server
  dockerfile: Dockerfile.ssh
  context: .
  port: 2222               # port the SSH server listens on inside the container
ssh-client:                # optional; the application as an SSH client
  dockerfile: Dockerfile.ssh-client
  context: .
  # server-name: git.example.com   # optional; the name it connects to in production (see below)
kat:                       # optional; known-answer test harness
  dockerfile: Dockerfile.kat
  context: .
upstream:                  # optional; the application behind a reverse proxy
  dockerfile: Dockerfile.app   # (server: is then the proxy)
  port: 9443
  # host: app              # name the proxy uses to reach it (default: app)
  # path: /                # HTTP path requested through the proxy
load-balancers:            # optional; cloud load balancer TLS policies in infrastructure code
  path: infra              # directory to read (default: the directory of pqassay.yml)
service-db:                # optional, up to three; a service the application needs, such as
  image: postgres:18.7     # its database, started first under the name "db" (see below)
  port: 5432
  # env: POSTGRES_PASSWORD=test   # test values only, never a real secret
```

At least one of `server`, `client`, `ssh-server`, `ssh-client`, `kat` and
`load-balancers` is required. `dockerfile` and `context` default to `Dockerfile` and the directory
of `pqassay.yml`; paths are relative to that directory and must stay inside
the repository.
`startup-timeout` (server roles only, 1 to 600 seconds, default 60; 30 up to v0.3.0) is how
long pqassay waits for the application to accept TCP connections on `port`
after its container starts; raise it for servers that take long to start,
such as a JVM or one that loads data first. The checks themselves start only
once the port accepts connections, so a higher value costs nothing when the
server is quick. If the time runs out, the error shows how many connection
attempts were made and the application's last 30 lines of output, which
usually say whether it was still starting. *(unreleased)* An accepted
connection alone is not enough: pqassay waits until the port answers in its
protocol, so that a launcher that binds the port first, or a server still
loading its certificates, is not probed too early (before, every check
failed and blamed the group list; `examples/nginx-good-late-tls`). Any
answer counts, a TLS alert or a refusal included: a TLS server must send
some TLS bytes back to a ClientHello, an SSH server its `SSH-` banner, and
a STARTTLS server its greeting (SMTP, IMAP, MySQL) or a reply to the upgrade
request (PostgreSQL's SSLRequest, LDAP's StartTLS). A port that accepts
connections but never answers within `startup-timeout` is probed anyway
once that time has passed, and the checks judge it (a server that drops a
ClientHello it does not expect, or waits for a PROXY protocol header, fails
them as before). Services
(`service-NAME`) still count as ready once they accept connections.
`upstream` (needs `server`) is the application behind a TLS-terminating
reverse proxy; the server role then builds the proxy, the check
`server.proxy-forwarding` sends a request through it, and
`server.proxy-upstream-group` reads which groups the proxy offers the
application; see
[Behind a reverse proxy](checks.md#behind-a-reverse-proxy-optional).
`starttls` (TLS server role only) is for servers that do not speak TLS from
the first byte but upgrade inside their own protocol; see
[STARTTLS servers](checks.md#starttls-servers-optional). It cannot be
combined with `max-handshake-ms`, `client-certificate` or `quic-port`, whose
probes speak TLS (and, for mutual TLS, HTTP) from the first byte or over QUIC.
When the port answers the ClientHello with data that is not
TLS (for example NATS, which sends a plaintext `INFO` line first), pqassay
stops with an error (exit code 2) that says so, instead of failing every
check; set `starttls`, point `port` at a TLS port, or make the server start
with TLS (NATS: `handshake_first: true`).
`server-name` *(unreleased)* (TLS server role only) is the host name clients use to reach
the server. Every probe sends it as the TLS server name (SNI) and, through a
proxy, as the HTTP `Host`, and the server's container answers to it on the
internal network. Set it when the server picks its TLS settings by name:
Traefik TLS options per router, per-name settings in nginx, HAProxy or
Envoy, or SNI routing to other listeners. Without it every probe sends
`app-under-test`, which such a server serves with its default settings, so
a migration of the default alone passes while the real site keeps its old
groups (`examples/traefik-broken-sni-options`). It must be a host name, not
an IP address, and not the name of a service or of `upstream.host`. The
report's "How this was tested" names the server name the probes sent.
Without `server-name`, a server that passes while its configuration still
has a group list with only classical groups (found by the same text search
as "Where to look", nginx's `proxy_ssl_*` settings for its upstream left
out) gets a "Server names not tested" section with those lines: they may
be the settings of a real host name. It is a note, not a warning, since the
lines can also be unrelated (a TLS 1.2 fallback, a file not in use).
In the `client:` and `ssh-client:` sections, `server-name` *(unreleased)* is
the host name the application connects to in production. `$PQASSAY_HOST`
is then that name, and the reference servers answer to it: their TLS
certificate names it, and `$PQASSAY_KNOWN_HOSTS` lists the SSH host key
under it. Set it when the client picks its settings by the name it
connects to, such as an ssh_config `Host` block: without it the application
connects to `pqassay-server` (TLS) or `pqassay-ssh-server` (SSH), and a
classical-only setting for its real server is never read
(`examples/ssh-client-broken-host-block`). The same rules apply as in the
server section, and it cannot be combined with `quic`, `grpc` or
`profile: cnsa2-exclusive` yet. A client that passes without it while its
configuration still has a classical-only group list or `KexAlgorithms`
line gets the same "Server names not tested" section, unless its
`no-classical-retry` check warned or failed: that check already points at
the retry's classical-only list.
`classical-ports` *(unreleased)* (server and SSH server roles) lists the
application's other ports that keep a classical key exchange on purpose,
for example a legacy endpoint for clients that cannot be upgraded:
`classical-ports: 9443`, separated by spaces or commas, with `/udp` for a
QUIC listener (`8443/udp`, server role only). `server.other-ports` and
`ssh-server.other-ports` (docs/checks.md) then show such a port as
"classical on purpose" instead of warning, even with `strict: true`, and
still warn for every port not listed (`examples/nginx-good-legacy-port`).
An entry that gives a post-quantum key exchange now, no longer speaks the
protocol or is no longer open gets a stale note in the check's details, so
that the exception does not quietly cover a port that comes back later. In
secure mode the list comes from the base branch's `pqassay.yml`, like every
other setting, so a pull request cannot exempt the port it weakens. The
ports the checks test (`port`, and `quic-port` as `/udp`) cannot be listed,
nor can any port with `profile: cnsa2-exclusive`, and the compliance report
does not count a pass with such a port as evidence: the requirement that only
acceptable algorithms are used gets "needs attention".
`max-handshake-bytes` and `max-handshake-ms` (TLS server role only) set a
performance budget and turn on the check `server.performance`; see
[Performance budget](checks.md#performance-budget-optional).
`load-balancers` reads the AWS load balancer listeners
declared in Terraform, CloudFormation and Kubernetes manifests, and the
Google Cloud SSL policies declared in Terraform, under `path`, and checks
that each one allows post-quantum key exchange; it builds and runs
nothing, so it can be the only section. See
[Load balancers in infrastructure code](checks.md#load-balancers-in-infrastructure-code-optional).
Instead of `dockerfile` and `context`, any role can name a prebuilt image
with `image:`; see [Testing a prebuilt image](#testing-a-prebuilt-image).
Unknown or repeated keys are errors, with a suggestion for likely typos, so a
misspelled option never goes unnoticed.

For completion and checking in editors that use the YAML language server
(VS Code, JetBrains, Neovim), start the file with:

```yaml
# yaml-language-server: $schema=https://raw.githubusercontent.com/roei10101/pqassay/main/schema/pqassay.schema.json
```

With `client-certificate: required` (server role), pqassay tests a server
that requires client certificates (mutual TLS). It creates throwaway client
CAs for each run and starts the server with them:

| Variable | Value |
| --- | --- |
| `PQASSAY_CLIENT_CA_FILE` | PEM file with the client CAs to trust (`/pqassay/client-ca.pem`): one P-256 CA and one ML-DSA-65 CA |

Configure the server to trust exactly that file as its client CA list (for
nginx: `ssl_client_certificate /pqassay/client-ca.pem;`). Every OpenSSL probe
then presents a P-256 client certificate, two checks are added (see
[checks.md](checks.md#mutual-tls-client-certificates-optional)), and the
peer matrix keeps only the peers that can present a certificate (Go and
OpenSSL 4.1). Without the setting, a server that asks for a client
certificate still gets every check, because the TLS 1.3 key exchange is
complete before the request, and `server.interop` notes that mutual TLS
was not tested.

The client image is run
once per check with these environment variables, and must connect once and
exit 0 only if the TLS handshake succeeded:

| Variable | Value |
| --- | --- |
| `PQASSAY_HOST` | host name of the reference server (matches its certificate) |
| `PQASSAY_PORT` | its port |
| `PQASSAY_CA_FILE` | PEM file with the certificate to trust |
| `PQASSAY_CLIENT_CERT_FILE`, `PQASSAY_CLIENT_KEY_FILE` | only with `client-certificate: required`: PEM client certificate and key to authenticate with (mutual TLS) |

With `client-certificate: required` in the `client:` section, every OpenSSL
reference server requires a client certificate, the application gets a
throwaway P-256 one, and one more run gives it an ML-DSA-65 one. In TLS 1.3
the client's handshake ends before the server checks the certificate, so
exit 0 only after the server has answered (the first read succeeded), not
right after the handshake.

The SSH client image is also run once per check. It must connect, verify the
host key, log in with the given key, and exit 0 only if that succeeded:

| Variable | Value |
| --- | --- |
| `PQASSAY_HOST`, `PQASSAY_PORT` | the reference SSH server |
| `PQASSAY_SSH_USER` | user name to log in as |
| `PQASSAY_SSH_KEY` | private ed25519 key (OpenSSH format) |
| `PQASSAY_KNOWN_HOSTS` | `known_hosts` file with the server's host key |

Add a workflow. There are two ways to run the gate.

## Recommended: secure mode (`pull_request_target`)

A gate is only useful if the pull request it checks cannot switch it off. In
secure mode the workflow, the action and `pqassay.yml` come from the base
branch, so a pull request (from a person, a fork or a migration agent) cannot
edit or skip them. The pull request's code is checked out into a separate
directory and is only used as a `docker build` context; it is never executed
on the runner and never sees the token. This mode also comments on pull
requests from forks.

```yaml
name: pqassay
on: pull_request_target
permissions:
  contents: read
  pull-requests: write
jobs:
  pqassay:
    runs-on: ubuntu-24.04
    timeout-minutes: 15
    steps:
      - uses: actions/checkout@v7          # base revision: trusted
        with:
          persist-credentials: false
      - uses: actions/checkout@v7          # pull request: untrusted
        with:
          ref: ${{ github.event.pull_request.head.sha }}
          path: .pqassay-pr
          persist-credentials: false
      - uses: roei10101/pqassay@v0
        with:
          source: .pqassay-pr
```

Rules for this mode, because `pull_request_target` runs with a write token:

- Never add a step that runs code from `.pqassay-pr` on the runner (no
  `make`, `npm install`, scripts, or actions from that directory).
- Keep `persist-credentials: false` on both checkouts.
- Changes to `pqassay.yml` itself only take effect once merged into the base
  branch.

### Public repositories: allow `pull_request_target` first

Since 2 December 2026, GitHub blocks the `pull_request_target` event by
default in public repositories
([GitHub changelog](https://blog.github.com/changelog/2026-11-02-pull_request_target-blocked-by-default-december-2/)).
Without an Actions policy that allows it, the workflow above does not start:
the run ends with `startup_failure`, no job runs and pqassay posts no
comment. Private and internal repositories are not affected.

To allow it for this workflow only, open the repository's **Settings >
Actions > Policies**, choose **New policy**, allow the `pull_request_target`
event and target the workflow file `.github/workflows/pqassay.yml`. An
organization owner can set the same policy for all repositories at once. If
you cannot change the policy, use the [simple mode](#simple-pull_request)
instead; it does not need it.

pqassay rejects a build context or Dockerfile that resolves (after following
symlinks) outside the pull request checkout, and the source-line hints ignore
symlinks.

## Time limit

Composite actions cannot put `timeout-minutes` on their own steps, so
pqassay enforces a deadline for the whole run itself: the `timeout-minutes`
input, 12 minutes by default (`"0"` turns it off). When it passes, pqassay
writes an error report (also as the PR comment), removes the containers and
networks it started and fails the step. Keep the job's own `timeout-minutes`
a few minutes higher, as in the examples above (15), so the report is
written before GitHub cancels the job. A typical run takes 2 to 6 minutes,
most of it building the application's image.

## Building one stage of a multi-stage Dockerfile

A plain `docker build` makes the last stage of a Dockerfile.
When that is not the image you ship, for example a last stage that exports
files with `docker build --output` or runs tests, name the stage to check
with `target:` (`docker build --target`). Every role that pqassay builds
(`server`, `client`, `ssh-server`, `ssh-client`, `kat` and `upstream`)
takes it:

```yaml
version: 0
server:
  dockerfile: Dockerfile
  target: release       # FROM ... AS release
  port: 8443
```

The name must be a stage of the Dockerfile (`FROM image AS release`). Docker
compares stage names without regard to case, and so does pqassay. A name
that is not a stage stops the run before anything is built, and the error
lists the stages that exist. `target` cannot be combined with `image`.
[Verified fixes](#verified-fixes) build the same stage, and they change only
that stage and the stages before it, so a base image upgrade or a setting
in a stage that is not built is never proposed. `pqassay init` writes a
`target` only when the last stage exposes no port and the Dockerfile shows
clearly which stage is the server: the only stage with an `EXPOSE` line, or
the only one of them with a release-like name (`release`, `prod`,
`production`, `runtime`, `final`, `server`, `app`). Otherwise it names the
stages it found and leaves the choice to you. The example
`examples/openssl-server-target` checks stage `release` of a Dockerfile
whose last stage only exports a certificate.

## Testing a prebuilt image

By default pqassay builds each role's image from `dockerfile` and `context`.
If your image needs more than a plain `docker build` (a build system of its
own, build arguments, a private base image), build it in
an earlier step of the same job and name it with `image:` instead:

```yaml
version: 0
server:
  image: my-app:pr      # instead of dockerfile/context
  port: 8443
```

pqassay uses the image as it is on the runner's Docker daemon, or pulls it
from its registry if it is not there, and runs it under the same
restrictions as an image it built itself. `image` cannot be combined with
`dockerfile` or `context` in the same role, and `compare-base` needs a build
for the base revision, so it is refused with `image`. File and line hints
for failing checks, and [verified fixes](#verified-fixes), come from a build
context, so a role with `image` gets neither; the other roles of the same
configuration still do.

The report names the image that was tested under "How this was tested", and
the JSON result and the [evidence pack](#evidence-pack) have it under
`environment.app_images`: the digest Docker records for the image's
repository (`ghcr.io/acme/app@sha256:...`), which for an image pulled from a
registry is the reference to pull exactly the image that was tested, or,
when Docker records none (an image built on the runner with the classic
image store), the reference with its local image ID.

To check one image's TLS server without writing a `pqassay.yml`, for example
an image from a vendor, name it on the command line:

```sh
python3 checks/pqassay.py --image ghcr.io/acme/gateway:4.2 --port 8443
python3 checks/pqassay.py --image postgres-tls:17 --port 5432 --starttls postgres
```

This is the same as a configuration with only a `server:` section that has
`image`, `port` and, if given, `starttls`; `--config` is not read. Use a
`pqassay.yml` for anything more (a client role, a policy, a profile).

An image that starts as root and drops privileges, or unpacks libraries to
`/tmp`, stops under pqassay's restrictions; the error names the restriction.
The same narrow exceptions as in the `server:` section are flags here:
`--writable-root`, `--cap-add CAPS` (comma-separated, from
the same allowed list), `--exec-tmp` and `--memory-mb MB` *(unreleased)*. The report and the reproduce
command name them, for example:

```sh
python3 checks/pqassay.py --image redis:7.4 --port 6380 --cap-add SETGID,SETUID
```

In secure mode, the step that builds the pull request's image runs the pull
request's code: give it no secrets and no write token, exactly as pqassay
does for its own builds, for example:

```yaml
      - name: Build the pull request's image (untrusted code: no secrets)
        run: docker build --tag my-app:pr .pqassay-pr
      - uses: roei10101/pqassay@v0
        with:
          source: .pqassay-pr
```

To take the network away from the build as well, build with
`docker build --network none` (every dependency must then come from the
build context or a cached base image).

## Verified fixes

When checks fail, pqassay looks for the setting that most likely causes it
and tries to fix it (input `suggest-fixes`, on by default; `--suggest-fixes`
on the command line). It knows these key exchange settings:

<!-- One line per stack, in this order, so that new fix templates do not
     edit the same lines. -->
- nginx: `ssl_ecdh_curve`, `ssl_conf_command Groups`, `ssl_protocols` without TLSv1.3,
  and `proxy_ssl_conf_command Groups` and `proxy_ssl_protocols` for the proxied
  application
- Apache: `SSLOpenSSLConfCmd Curves|Groups`, `SSLProtocol` without TLSv1.3
- stunnel: `curves` (or the older `curve`) in a configuration with an `accept =` service
- nghttpx: `groups=` (or `ecdh-curves=`) in nghttpx.conf and `--groups=` in a Dockerfile's exec-form `CMD` or `ENTRYPOINT`, and the setting added when there is none (nghttpx otherwise uses its own classical list)
- lighttpd: `"Curves"` or `"Groups"` in `ssl.openssl.ssl-conf-cmd`, and a `Curves` command added when there is none (lighttpd 1.4.82 and older replace OpenSSL's defaults with a classical list)
- HAProxy: `ssl-default-bind-curves`, `curves` on a `bind` line, and
  `ssl-default-server-curves` or `curves` on a `server` line for its backends
- `openssl.cnf`: `Groups =`
- Caddy: `curves`
- Envoy: `ecdh_curves`, and a TLS 1.3 maximum for upstream connections in YAML
  (`tls_maximum_protocol_version`)
- Traefik: `curvePreferences`
- Go: `CurvePreferences`, `MaxVersion` below TLS 1.3, a `go.mod` go line older than 1.24,
  `tlsmlkem=0` in `go.mod`, `//go:debug` or a Dockerfile `ENV GODEBUG`; when the
  report finds that the program the container starts is a Go binary built with `tlsmlkem=0` as its
  default (a prebuilt program whose `go.mod` is older than 1.24 or sets `tlsmlkem=0`), `tlsmlkem=1` added to the
  GODEBUG of the Dockerfile's built stage, keeping the settings it has or inherits
- Node: `ecdhCurve`
- Python: `set_ecdh_curve`, `set_groups`, `maximum_version` below TLS 1.3; if `set_groups` (Python 3.15+) does not verify, the `set_ecdh_curve` call is removed instead
- Perl: `SSL_ecdh_curve`
- Java: `jdk.tls.namedGroups`; the `openjdk-21` (or older) packages in a Dockerfile on Ubuntu 24.04 or 26.04 become `openjdk-25` (25.0.5), and paths naming the old JDK's directory (`JAVA_HOME=/usr/lib/jvm/java-21-openjdk-amd64`) follow; a package pinned to a version is left alone. It is a major Java upgrade: test the application on it
- OpenLDAP: `TLSECName`, `olcTLSECName`
- Dovecot (IMAP, SMTP submission): `ssl_curve_list`
- Erlang/Elixir: `supported_groups`
- PostgreSQL 18+: `ssl_groups`, added after `ssl = on` when it is missing (the default leaves the hybrid out); also on the command line (`postgres -c ssl=on`, or the official image's `CMD ["-c", "ssl=on", ...]`, in a Dockerfile, shell script or compose file)
- Redis and Valkey: `tls-protocols` without TLSv1.3
- C: OpenSSL group lists (`#define ...GROUPS`, `SSL_CTX_set1_groups_list`), a
  TLS 1.2 maximum (`SSL_CTX_set_max_proto_version`)
- OpenSSH: `KexAlgorithms`, `-o KexAlgorithms=`
- AlmaLinux 9 and Rocky Linux 9 images: the system crypto policy, with
  `RUN update-crypto-policies --set DEFAULT:PQ` after the final `FROM`

A change is offered only after it was verified: pqassay applies it to a copy
of the code, rebuilds the application and runs every check again. It counts
as a fix only if the run then passes and no check that passed before got
worse. The report then shows a patch for `git apply`, and with `comment:
"true"` pqassay also posts it as a GitHub suggested change on the line, so a
reviewer can apply it with one click. pqassay never commits anything.

- GitHub allows suggestions only on lines the pull request changed. A fix
  for another line is only in the report.
- If no setting matches, or the change does not make the checks pass (for
  example because the TLS library itself is too old), the report says that
  no verified fix was found, and shows what was tried, marked as not
  verified. When the change stops the application from starting (a
  setting its version does not know, for example), the report shows the
  application's last output lines instead.
- Rewrites keep the classical groups you had, put `X25519MLKEM768` first in
  its own group tuple (OpenSSL) or first in the list, and add `X25519` and
  `P-256` (or `curve25519-sha256` and `sntrup761x25519` for SSH) when they
  are missing. With `require-group`, the policy group goes first. If an
  OpenSSL-style list with group tuples does not pass (BoringSSL-based stacks
  such as Bun do not accept tuples), pqassay tries the same list once more
  as one plain list. Lists
  with syntax pqassay does not fully understand (`DEFAULT`, `?`, `*`, `-`,
  OpenSSH `+`/`-`/`^`) are left alone.
- When the TLS library in the base image is too old, pqassay upgrades the
  `FROM` line of the role's Dockerfile: Debian bookworm tags (OpenSSL 3.0)
  become trixie (OpenSSL 3.5); Eclipse Temurin before 25.0.5 becomes the
  Temurin 25 line of the same variant (and the JDK in a final-stage `maven`
  or `gradle` tag, and the Temurin JDK or JRE in a `tomcat`
  tag such as `10.1-jdk21-temurin-noble`); Erlang/OTP before 29 in the `elixir` and `erlang`
  images becomes OTP 29; Envoy before 1.40 becomes the 1.40 line; .NET 10
  runtime images on Ubuntu 24.04, Debian or Azure Linux (OpenSSL 3.0 or
  3.3) become `10.0-resolute` (Ubuntu 26.04, OpenSSL 3.5); Deno before
  2.4.2 becomes the current Deno image of the same flavour; Node.js before
  22 (bundled OpenSSL 3.0) becomes Node 24 LTS; Debian `redis` images
  before 8 (bookworm, OpenSSL 3.0) become Redis 8 (trixie, OpenSSL 3.5);
  RabbitMQ 4.1 to 4.3 (Erlang/OTP 27) becomes the 4.4 line (OTP 29);
  `ubuntu` 20.04, 22.04 and 24.04 (OpenSSL 3.0 or older, OpenSSH without
  ML-KEM) become 26.04 (OpenSSL 3.5, OpenSSH 10.2).
  RabbitMQ 3.x is left alone, as moving to 4.x needs feature flags enabled
  first.
- Library pins in pip requirements files are upgraded the same way:
  `cryptography` before 48 (no ML-KEM, so paramiko silently leaves
  `mlkem768x25519-sha256` out) becomes the newest release from PyPI.
  Hash-pinned lines stay hash-pinned, with the hashes of the new release's
  files for the same platforms. Rust crates that build rustls with the
  `ring` crypto provider (no ML-KEM) switch to `aws-lc-rs`, rustls'
  default: the Cargo.toml feature, the `rustls::crypto::ring` paths in the
  code, and Cargo.lock, which cargo regenerates in the Dockerfile's own
  Rust image (existing pins kept). If the lock file cannot be regenerated,
  nothing of the switch is offered; the lock file part is only in the
  report's patch, not posted as suggestions. A line pinned by digest stays pinned: pqassay
  looks up the digest of the new tag in the registry (`docker buildx
  imagetools inspect`) and drops the upgrade if it cannot. Configuration
  changes are always tried first; if they are not enough, the upgrade is
  tried alone, and then both together, so a verified patch
  holds no configuration change it does not need. When `timeout-minutes`
  leaves time for only one more run, the upgrade alone is skipped and both
  are tried together.
- Verifying adds one more run of the checks, only when they fail. It is
  skipped, and the report says so, when not enough of `timeout-minutes` is
  left.
- Pull requests from forks: the fork comment workflow says whether the run
  found a verified fix; the patch itself stays in the job summary, because
  the comment uses nothing from the pull request.

Every fix template has a broken example it must fix, verified end to end in
CI (`tests/autofix_expected.json`).

## Show what the pull request changed

In secure mode the base revision is already checked out, so pqassay can run
the same checks on it and compare:

```yaml
      - uses: roei10101/pqassay@v0
        with:
          source: .pqassay-pr
          compare-base: "true"
```

The report then opens with a line such as "Compared with the base branch, this
PR introduces 1 new failure(s), fixes 2 failure(s)" and adds a Base branch
column to the table. Failures that already exist on the base branch are listed
as such, so a reviewer can tell a regression from an old problem. A check
that goes from pass to warning, or back, is counted too ("adds 1 new
warning(s)") and marked in its row *(unreleased)*. Where a
peer still connects but agrees on a different group or SSH method than on
the base branch, the row says so, for example "✅ Pass (now classical:
`X25519`)" next to "✅ Pass, `X25519MLKEM768`", and the opening line counts
the peers the PR moves from post-quantum to classical (or the other way). The pass or
fail result still depends only on the pull request's own checks, and if the
base branch cannot be checked (for example, it has no `pqassay.yml` yet) the
comparison is left out. This roughly doubles the run time. The base revision is
built from the base branch's own code, which is trusted in this mode.

## Simple: `pull_request`

```yaml
name: pqassay
on: pull_request
permissions:
  contents: read
  pull-requests: write
jobs:
  pqassay:
    runs-on: ubuntu-24.04
    timeout-minutes: 15
    steps:
      - uses: actions/checkout@v7
        with:
          persist-credentials: false   # keeps the token out of the build context
      - uses: roei10101/pqassay@v0
```

This is the usual setup and needs no extra care, but the pull request controls
the workflow file and `pqassay.yml`, so it can change or skip the gate, and
pull requests from forks get a read-only token, so no comment is posted (the
report is still in the job summary; the next section shows how to comment
anyway). Use it when every pull request author is trusted.

## Pull requests from forks in simple mode

A `pull_request` run for a fork gets a read-only token, so it cannot
comment. Two workflows solve that without giving the fork's code a write
token: the first runs the checks and uploads the result, the second runs in
your repository's context and posts it.

```yaml
# .github/workflows/pqassay.yml
name: pqassay
on: pull_request
permissions:
  contents: read
jobs:
  pqassay:
    runs-on: ubuntu-24.04
    timeout-minutes: 15
    steps:
      - uses: actions/checkout@v7
        with:
          persist-credentials: false
      - uses: roei10101/pqassay@v0
        with:
          comment: artifact
```

```yaml
# .github/workflows/pqassay-comment.yml
name: pqassay comment
on:
  workflow_run:
    workflows: [pqassay]
    types: [completed]
permissions:
  actions: read
  pull-requests: write
jobs:
  comment:
    runs-on: ubuntu-24.04
    timeout-minutes: 15
    steps:
      - uses: roei10101/pqassay/fork-comment@v0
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

The examples above use `@v0`, which follows the latest 0.x release
([CHANGELOG.md](../CHANGELOG.md)). To make sure the gate cannot change under
you, pin the action by its full commit SHA instead, with the version in a
comment:

```yaml
      - uses: roei10101/pqassay@<full commit SHA>   # v0.4.0
```

Use `@v0` if you prefer to get fixes without updating the workflow.
Releases are made only from `main` after the full
self-test passes ([docs/releasing.md](releasing.md)).

Run locally (requires Docker and Python 3.10+):

```sh
python3 checks/pqassay.py --config path/to/pqassay.yml
```

Every report ends with these commands, filled in for the run, so a developer
can rerun a failing check on their own machine.

## Outputs

The action sets `result` (`pass`, `fail` or `error`), `report-path` (the
Markdown report, also written to the job summary), `json-path` and
`cbom-path` (see [CBOM](#cbom)), `sarif-path` (see
[Code scanning](#code-scanning-sarif)) and `evidence-path` (see
[Evidence pack](#evidence-pack)). The JSON
follows [`schema/result.schema.json`](../schema/result.schema.json) and carries
`schema_version`. The version only changes when a field is removed or changes
meaning, so tools can rely on it. Check ids such as `server.interop` and
`client.fallback` are stable.

Every check also carries `level`: the post-quantum parameter sets its
handshake used, with their NIST security categories (FIPS 203 and FIPS 204),
for example `ML-KEM-768 (NIST category 3), ML-DSA-65 (NIST category 3)`, or
`classical key exchange (X25519)` for a classical handshake. The Markdown
report shows it in the Parameters column. It is `null` when no handshake
completed and for known-answer tests.

### CBOM

`cbom-path` points to a [CycloneDX 1.7](https://cyclonedx.org/docs/1.7/json/)
CBOM (cryptography bill of materials) of what the run observed:

- one `protocol` component per protocol, version and role (for example
  "TLS 1.3 (application as TLS server)"), with its cipher suites and groups;
- one `algorithm` component per key exchange group or SSH method the
  application negotiated, offered or accepted, and per handshake signature
  scheme the application signed with (server role) or verified (client
  role), with the primitive, family, parameter set, curve and
  NIST post-quantum security category (0 for classical algorithms);
- with a `kat:` section, one `algorithm` component per algorithm the
  known-answer tests exercised (for example ML-KEM-768), listing only the
  functions whose suite passed and the result of every suite;
- evidence for each one as properties: `pqassay:negotiated-with` names the
  check and the peer and its version, `pqassay:offered-in` and
  `pqassay:accepted-in` the check that saw it offered or accepted, and
  `pqassay:known-answer-test` the suite, its status and the vector set;
- in `metadata.properties`, the status of every check and the version of
  every peer.

It describes behaviour seen in handshakes with the reference peers, not every
algorithm in your code: something the application supports but never used
or offered in a test does not appear. It is meant as evidence for a
cryptographic inventory (for example the one OMB M-26-15 asks agencies to
keep), to merge with an inventory from source or binary scanning. Upload it
with the rest of the run:

```yaml
      - id: pqassay
        uses: roei10101/pqassay@v0
      - uses: actions/upload-artifact@cf430e030ddbb5b0abf93d22962f4752f3646cd9 # v7.0.2
        if: always()
        with:
          name: pqassay-cbom
          path: ${{ steps.pqassay.outputs.cbom-path }}
```

Locally: `python3 checks/pqassay.py --config pqassay.yml --cbom-out cbom.json`.

### Evidence pack

For auditors and compliance reviews, every run also writes an evidence pack
to the directory in `evidence-path`. With `evidence: "true"` the action
uploads it as a workflow artifact (`pqassay-evidence` unless
`evidence-artifact-name` says otherwise, kept for `evidence-retention-days`,
default 90):

```yaml
      - uses: roei10101/pqassay@v0
        with:
          evidence: "true"
```

| File | Content |
| --- | --- |
| `evidence.md` | The record: result, scope, date, repository, commit, workflow run and pqassay version; every check with its requirement, result and observation; the reference peers and their versions and image digests; the cryptographic inventory that was observed; what the run does not show; SHA-256 of the other files |
| `result.json` | The full result ([schema](../schema/result.schema.json)) |
| `report.md` | The report posted on the pull request |
| `cbom.json` | The [CBOM](#cbom) |
| `run.json` | When and where the run happened (time, repository, commit, ref, event, workflow run URL, runner OS, pqassay repository and ref) |
| `SHA256SUMS` | Checksums of all of the above; check with `sha256sum -c SHA256SUMS` |

`evidence.md` contains only text pqassay wrote; output of the application
under test stays in `result.json` and `report.md`. The checksums show that
the files belong together and were not edited after the run; they are not
signed, so on their own they do not prove which run produced them. The
workflow run URL and GitHub's artifact retention do. Runs outside GitHub
Actions record only the time.

Locally: `python3 checks/pqassay.py --config pqassay.yml --evidence-out evidence/`.

With `compliance` (for example `compliance: cnsa2,omb`, or `all`), the pack
also holds a compliance report (`compliance.md`, `.html`, `.json` and,
where Chrome is installed, `.pdf`): every requirement of the chosen
frameworks with what this run evidences, what failed, and what pqassay does
not cover. See [docs/compliance.md](compliance.md).

With `sign: "true"` (and `id-token: write`, `attestations: write`) the
action also signs the pack with a GitHub artifact attestation and adds
`attestation.sigstore.json`; `python3 checks/attestation.py verify <pack>`
checks it, offline if needed. For the strongest signature, call the
reusable workflow `roei10101/pqassay/.github/workflows/pqassay.yml` instead
of the action, so that pqassay's workflow, not yours, is the signer. See
[docs/signed-evidence.md](signed-evidence.md) for both, and for what a
signature does and does not prove.

### Code scanning (SARIF)

Every run writes a [SARIF 2.1.0](https://docs.oasis-open.org/sarif/sarif/v2.1.0/sarif-v2.1.0.html)
log to `sarif-path`. With `code-scanning: "true"` the action uploads it to
GitHub code scanning (category `pqassay`), so problems become alerts:

- each check is a rule with its stable id (`server.fallback`,
  `server.peer.go-default`, ...); a failed check is an alert of severity
  "error", a warning one of severity "warning", and a passing check closes
  the alert from an earlier run;
- an alert points at the first configuration line the report lists under
  "Where to look" (the other lines are related locations), or at line 1 of
  `pqassay.yml` when no such line was found;
- the message is the check's summary and details and the peer it was tested
  against; the full report stays in the job summary and PR comment.

```yaml
permissions:
  contents: read
  pull-requests: write
  security-events: write   # for code-scanning
jobs:
  pqassay:
    runs-on: ubuntu-latest
    steps:
      # ... checkouts as in secure mode above ...
      - uses: roei10101/pqassay@v0
        with:
          source: .pqassay-pr
          code-scanning: "true"
```

Things to know:

- Code scanning is free for public repositories; private and internal
  repositories need GitHub Code Security. Without it, or without
  `security-events: write`, the upload step fails on its own and the gate's
  result does not change.
- In secure mode the action files the alerts under the pull request
  (`refs/pull/<number>/head` and its head commit), because
  `pull_request_target` itself runs on the base branch.
- In simple mode, pull requests from forks get a read-only token, so their
  upload fails; the report and comment work as before.
- A run that ended in an error (the application did not build or start) is
  not uploaded, because an analysis with no results would close every open
  alert.
- The upload does not wait for GitHub to process the log, so it adds only
  a few seconds to the run.

Locally: `python3 checks/pqassay.py --config pqassay.yml --sarif-out results.sarif`,
then view it with any SARIF viewer.

When the result is `fail`, the action also adds a warning annotation to each
line the report lists under "Where to look" (lines that look like key
exchange configuration, at most 10), so they are marked in the pull
request's "Files changed" view. The annotation text is pqassay's own; file
names from the pull request are escaped.

### JUnit XML for other CI systems

`--junit-out report.xml` writes a JUnit XML test report, the format GitLab
(the merge request test report), Jenkins, Azure Pipelines, CircleCI and
Buildkite read:

- each check is a test case named by its stable id (`server.fallback`,
  `client.downgrade`, ...), with the role (`server`, `client`, `ssh-server`,
  `load-balancer`, ...) as its class name;
- a failed check is a failure whose message is the check's summary and whose
  text holds its details;
- a warning is a passing test case whose output starts with `Warning:`,
  because JUnit has no warning state (with `strict: true` warnings are
  already failures);
- a run that ended in an error (the application did not build or start) is
  one test case, `pqassay.run`, with an error, so the CI does not show an
  empty, green report.

The exit code does not change: 0 pass, 1 fail, 2 error.

## Run with Docker only

Without Python or a clone of pqassay, the checks run from its container
image. It drives your Docker daemon through its socket: your application,
the reference peers and the test clients run as ordinary containers next
to it, exactly as in the GitHub Action. From the root of your repository:

```sh
docker build -t pqassay https://github.com/roei10101/pqassay.git#v0.4.0
docker run --rm -v /var/run/docker.sock:/var/run/docker.sock \
  -v /tmp/pqassay:/tmp/pqassay -v "$PWD:/work" pqassay --config pqassay.yml
```

`--image` works the same way:
`docker run ... pqassay --image ghcr.io/acme/gateway:4.2 --port 8443`.

From 0.3.0 on, releases also publish the image as
`ghcr.io/roei10101/pqassay:<version>` (and `:<major>`), so the first
command is not needed.

- The socket mount gives the container full control of your Docker
  daemon, as the `docker` command itself has. Run only images you trust
  this way.
- `/tmp/pqassay` must be mounted at the same path: pqassay mounts
  temporary directories into the test containers, and your daemon looks
  those paths up on your machine. pqassay stops with a message that says
  so when it, or the working directory, is not mounted.
- Every other option works the same. Files the run writes into the
  mounted directory are owned by root.

The same image runs pqassay in GitLab CI, with a Docker-in-Docker service:
see [GitLab CI](gitlab.md).

On GitHub Enterprise Server the action skips the steps the server cannot
run and says how to replace them: see
[GitHub Enterprise Server](ghes.md).

## Services the application needs *(unreleased)*

An application that connects to its database or cache when it starts exits
if that service is not there, and pqassay starts only the application's own
container. A `service-NAME:` section starts a prebuilt image next to it, for
example PostgreSQL for an application whose `server:` section sets
`env: DATABASE_URL=postgresql://app:test@db:5432/app`:

```yaml
service-db:
  image: mirror.gcr.io/library/postgres:18.7@sha256:5bf055c7e002b432aea71501b03b09c53097f68e4456a87529efb48637fae579
  port: 5432               # pqassay waits until this port accepts connections
  env: POSTGRES_USER=app POSTGRES_PASSWORD=test POSTGRES_DB=app
  writable-root: true      # the official image prepares its data directory as root,
  cap-add: CHOWN SETGID SETUID   # then switches to the postgres user
  # command: postgres -c fsync=off
  # startup-timeout: 60
```

- `NAME` is the service's host name on the application's network: lowercase
  letters, digits and `-`, not `localhost`, `app-under-test` or the
  `upstream.host`. At most three services. They start for the server and
  client roles (not the SSH roles), and cannot be combined with `endpoint:`.
- A service is a prebuilt image only, never built from the repository. A
  digest pin keeps it the same on every run; the report names the digest
  that was used.
- Each service runs with the same restrictions as the application (internal
  network, every capability dropped, read-only root, the same limits), and
  may lift the same three, `writable-root`, `cap-add` and `exec-tmp`, and
  raise its memory limit with `memory-mb` (below); the report lists what
  each service lifted. `env` and `command` follow the
  `server:` rules: literal values from this file, kept out of the report,
  so use test credentials for a throwaway container, never a real secret.
- The services start once for each run (the pull request, the base branch
  with `compare-base`, and each verification of a proposed fix), fresh, and
  are removed afterwards. Every network the application runs on reaches
  them under their names. With the official PostgreSQL image this adds
  about 2.5 seconds per run on a 4-core machine.
- A service that does not start stops the run with its own error (exit
  code 2), "service-db (...) did not start, so the application was not
  run", with the service's output and what to change; it is never reported
  as a failure of the application.
- In secure mode the sections come from the base branch's `pqassay.yml`
  like every other setting, so a pull request cannot add, remove or change
  a service.

Examples: `postgres-service-good` and `postgres-service-broken-ecdh-curve`
(a Python service that exits without its database; the broken one limits
TLS to P-256).

## How it runs your code

- Your image is built with `docker build` and started on a Docker network
  created with `--internal`, so the running application has no route outside
  that network.
- The container runs with all capabilities dropped, `no-new-privileges`, a
  read-only root filesystem (with a writable `/tmp`), and limits of 512 MB of
  memory and 256 processes. Files written to `/tmp` are kept in memory and
  count against the limit, so a database that keeps its data there needs
  small buffers (see `examples/mysql-good/my.cnf`). An application or
  service that needs more memory can raise its own limit with `memory-mb`
  *(unreleased)* in its `server:`, `ssh-server:` or `service-NAME:` section,
  from 512 up to 2048 (MB). A raised limit is the container's whole
  allowance: it gets no swap on top. The default keeps Docker's swap
  allowance, as in earlier versions: where the host has swap (GitHub's
  runners do), a container may use as much swap again. The application and its services together may use at
  most 4096, counting each container at its limit (the application behind
  a proxy and a client role's container at 512), which leaves room for the
  runner on a standard GitHub-hosted runner (8 GB for private
  repositories). The report names a raised limit like the other
  exceptions, and a container that Docker reports killed for memory gets a
  hint that names the setting (`examples/python-memory-good`); exit code
  137 without that report gets a hedged version. No secrets are passed
  to it, and no environment variables except the ones its `server:`
  section sets with `env` (below).
- A server image that cannot be changed (a vendor's or a distribution's
  stock image that starts as root) can get three exceptions in its
  `server:` or `ssh-server:` section, and only there (a `service-NAME:`
  section can lift the same three for its own service *(unreleased)*):
  `writable-root: true` lets it write to its own container file system
  (still discarded after the run), and `cap-add: CHOWN DAC_OVERRIDE SETGID
  SETUID` gives back named capabilities from Docker's default set
  (`AUDIT_WRITE`, `CHOWN`, `DAC_OVERRIDE`, `FOWNER`, `FSETID`, `KILL`,
  `NET_BIND_SERVICE`, `SETFCAP`, `SETGID`, `SETPCAP`, `SETUID`,
  `SYS_CHROOT`; never `NET_RAW`, `MKNOD` or anything outside the default
  set), and `exec-tmp: true` mounts `/tmp` without `noexec`, for programs
  that unpack and load native code there (PyInstaller one-file binaries,
  Java libraries such as Netty and JNA). The internal network, `no-new-privileges`, the limits and the
  absence of secrets do not change, and the report names every exception
  under "How this was tested". When a server stops at start-up because of
  a restriction, the error says which one and which exception would allow
  it (`examples/nginx-stock-root-good`,
  `examples/python-pyinstaller-exec-tmp-good`). So does an SSH server that
  starts but drops every client before the key exchange because of one
  (OpenSSH started as root needs `cap-add: SYS_CHROOT SETGID SETUID` for its
  privilege separation, `examples/openssh-stock-root-good`). pqassay starts only the
  application's own container and the services of its `service-NAME:`
  sections: when a server stops because a database, cache or other compose
  service is not there (a refused connection or a host name that does not
  resolve), the error says that instead and names the section to add
  *(unreleased)*. Prefer changing the image to run
  unprivileged where you can.
- An image configured through its environment (a vendor image that reads
  its TLS settings or start-up options from variables) gets them from
  `env` in the `server:` section:
  `env: TLS_GROUPS='X25519MLKEM768 / X25519:P-256' MARIADB_ALLOW_EMPTY_ROOT_PASSWORD=1`.
  The pairs go on one line: a compose file's `environment:` mapping or list
  is not read, and the error shows the one-line form *(unreleased)*. Values are literal text from `pqassay.yml`, with shell-style quoting
  for spaces and no `#` (it starts a comment); nothing is read from the
  runner's environment, so never put a real secret there. They reach the
  container through a private env file, and the report and the evidence
  pack name the variables, never their values; only the application's
  own output that a report quotes (start-up errors, its log tail) can
  show a value, if the application prints it. Names starting with
  `PQASSAY_` are reserved (`examples/openssl-server-env-groups`).
- An image started with other arguments (an official image whose `CMD`
  does not turn TLS on, or a server program as `ENTRYPOINT`) gets them
  from `command` in the `server:` section, as
  `docker run IMAGE ARGS...` or a compose file's `command:` would:
  `command: redis-server --port 0 --tls-port 6380 --tls-cert-file /tls/cert.pem --tls-key-file /tls/key.pem`.
  The words go on one line; a list form (`["redis-server", ...]` or one
  `- word` per line) is an error that shows the one-line form *(unreleased)*.
  It replaces the image's `CMD` and keeps its `ENTRYPOINT`. The words are
  split like shell words, but no shell runs them and nothing (`$VAR`,
  `*`) is expanded. The report and the evidence pack show only the
  program and the number of arguments (or only the number, when the
  command starts with an option), since a command line can hold
  passwords; still, never put a real secret there: on the runner the
  arguments are visible in the process list (`ps`) while `docker run`
  starts the container and in `docker inspect` while it exists, and the
  application's own output that a report quotes (start-up errors, its log
  tail) shows them if the application prints them
  (`examples/openssl-server-command`).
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
`ghcr.io/roei10101/pqassay/<image>:<tag>`, where the tag is a hash of that
image's build directory. A pulled image is therefore always built from the
same Dockerfile as the one in the checkout. If the tag does not exist (or the
package is not public), the image is built locally. `--no-pull` always builds.
The images are published by `.github/workflows/publish-reference.yml` on
pushes to `main`.

Under "How this was tested", the report names the source of every reference
image the run used: the registry digest it was pulled at
(`ghcr.io/roei10101/pqassay/<image>@sha256:...`) or "built locally from
`reference/<dir>`". The JSON result has the same under
`environment.reference_images`.

The publish workflow also creates a signed
[SLSA build provenance](https://slsa.dev/spec/v1.0/provenance) attestation
for each image it pushes, so you can check that a pulled image was built by
this repository's workflow from a given commit, and not pushed by hand:

```sh
gh attestation verify \
  oci://ghcr.io/roei10101/pqassay/<image>@sha256:<digest> \
  --owner roei10101
```

Use the digest from the report. Images published before attestations were
added have none; each gets one the next time its build directory changes.

Every Monday, `.github/workflows/ecosystem-watch.yml` compares the pinned
peers (Go, `golang.org/x/crypto`, rustls, Java 27 and 21, libssh, BoringSSL)
with the newest releases from each project's own feed, and lists upstream
OpenSSL, OpenSSH and Dropbear releases for information. When a peer is
behind, it keeps one issue, "Reference peer updates available", up to date,
and closes it once everything is current. A feed that cannot be read
fails the run (job `feeds`) but does not hold back the issue or the bump
for the updates the other feeds found. Run it locally with
`python3 tools/ecosystem_watch.py`.

It also opens a pull request, `ecosystem/bump-<date>`, that rewrites the
pins it can update mechanically (`tools/bump_peers.py`): Go and the two
Temurin JDKs (tag and image digest), OpenSSL 3.5 and the newest-series peer
within their series (version and tarball SHA-256), libssh (tag and commit)
and BoringSSL (commit). Each checksum, commit and digest comes from the
project's own source. `golang.org/x/crypto`, rustls (their lock files) and
a new OpenSSL series are listed in the pull request for a person to do. The
self-test runs on the branch, and a changed result in `tests/expected.json`
is what to review. Only one bump pull request is open at a time. The
repository setting "Allow GitHub Actions to create and approve pull
requests" must be on for the pull request to be opened.
