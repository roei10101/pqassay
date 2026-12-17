# Monitoring a live endpoint

A pull request can pass every check and the deployment can still lose
post-quantum key exchange later: a load balancer or CDN that terminates TLS
with its own settings, a base image rolled back to an older OpenSSL, a
configuration management run that rewrites the group list. Monitor mode runs
the same TLS server checks against the live endpoint on a schedule and keeps
one GitHub issue per endpoint open while it fails.

## Workflow

```yaml
# .github/workflows/pqassay-monitor.yml
name: pqassay monitor
on:
  schedule:
    - cron: "17 6 * * *"   # daily; pick your own minute
  workflow_dispatch:
permissions:
  contents: read
  issues: write
jobs:
  monitor:
    runs-on: ubuntu-latest
    strategy:
      fail-fast: false
      matrix:
        endpoint: ["www.example.com", "api.example.com:8443"]
    steps:
      - uses: roei10101/pqassay@v0
        with:
          endpoint: ${{ matrix.endpoint }}
          monitor-issue: "true"
          evidence-artifact-name: pqassay-evidence-${{ strategy.job-index }}
```

No checkout is needed. With `monitor-issue: "true"`:

- when the checks fail, or cannot run (the endpoint is unreachable), an issue
  titled "pqassay: <endpoint> fails post-quantum checks" (or "cannot check")
  is opened with the full report;
- while it keeps failing the same way, each run only refreshes the issue's
  report, so a daily schedule does not add a comment a day; when other checks
  fail, or it starts or stops being reachable, the run adds one comment;
- when everything passes again, the run comments with its link and closes the
  issue. Warnings never open an issue.

The job itself also fails while the endpoint fails, so GitHub's own
notifications for failed scheduled runs apply too.

## Budgets, policy and strict mode

`endpoint` takes `HOST` or `HOST:PORT` (443 by default). For the options of
the server role, use a configuration file with an `endpoint:` section instead
and point `config` at it:

```yaml
# monitor/pqassay.yml
version: 0
strict: true                        # warnings become failures
endpoint:
  host: www.example.com
  port: 443
  require-group: SecP384r1MLKEM1024 # optional policy group
  require-signature: mldsa65         # optional ML-DSA signature policy
  quic-port: 443                      # optional; also check HTTP/3 (QUIC) on UDP
  max-handshake-bytes: 14000        # optional performance budget
  max-handshake-ms: 300             # optional; includes the network path
```

```yaml
      - uses: actions/checkout@v7
      - uses: roei10101/pqassay@v0
        with:
          config: monitor/pqassay.yml
          monitor-issue: "true"
```

An `endpoint:` section cannot be combined with the sections that build an
application; keep it in its own file. The handshake time of a live endpoint
includes the network between the GitHub runner and the endpoint, so set
`max-handshake-ms` with that in mind.

## What runs, and what does not

The checks are those of an application tested as a TLS server (interop,
classic fallback, no downgrade, key-share preference, session resumption,
policy group, ML-DSA certificate fallback, the peer matrix and the budgets),
with one exception: the invalid hybrid key share check is left out, because
it sends deliberately malformed ClientHellos, which a production firewall or
IDS may report as an attack. Each run makes a few dozen ordinary TLS
connections, plus 50 to 150 when `max-handshake-ms` is set.

The probes run in containers on a Docker network with outside access, since
the endpoint is on the internet. Nothing from a pull request runs in this
mode. The endpoint must be reachable from GitHub-hosted runners (or from
your self-hosted runner); IPv6-only endpoints are not supported yet.

Locally: `python3 checks/pqassay.py --endpoint www.example.com`.
