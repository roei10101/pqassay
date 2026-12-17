# Verifying migrations written by AI coding agents

Coding agents now open pull requests on their own: you assign an issue such
as "migrate our TLS to post-quantum key exchange" and a pull request comes
back. For this kind of change the usual signals say little. The code
compiles, the unit tests pass, and a quick `curl` from a current machine
works, because that machine is post-quantum capable itself. Whether old
clients still connect, whether capable clients actually get the hybrid group,
and whether the code really computes the hybrid secret only shows when the
built application talks to other TLS and SSH stacks. That is what pqassay
does on every pull request, so an agent's migration is held to the same bar
as a person's.

## Mistakes that pass local tests

Each row is a change that is easy to make, from a person or an agent, and
that builds and runs. Each has an example that pqassay must catch on every
pull request ([docs/examples.md](examples.md) has the full list).

| The change | Example | What pqassay reports |
| --- | --- | --- |
| Replace the classical group with the hybrid one: `X25519MLKEM768` alone | `broken-no-fallback`, `traefik-broken-pq-only` | classic fallback fails: clients without post-quantum support are locked out |
| Add the hybrid to the front of a flat list: `X25519MLKEM768:X25519:P-256` | `nginx-weak-flat-list` | a client that sends an X25519 key share first stays on X25519 (warning; failure with `strict: true`) |
| Use pure `MLKEM768` instead of the hybrid `X25519MLKEM768` | `broken-interop` | interop fails: no mainstream client offers pure ML-KEM |
| Drop P-256 while adding the hybrid: `X25519MLKEM768:X25519` | `broken-drops-p256` | FIPS-style clients that only offer NIST curves fail |
| Keep a classical group first and turn on server preference: `X25519:X25519MLKEM768:P-256` | `broken-downgrade` | no downgrade fails: capable clients get a classical group |
| Order the tuples of a stricter policy wrongly: `X25519MLKEM768 / SecP384r1MLKEM1024 / ...` with `require-group: SecP384r1MLKEM1024` | `policy-broken-tuple-order` | the policy check fails: clients preferring ML-KEM-1024 get `X25519MLKEM768` |
| Change the configuration but not the runtime: an older base image, OpenSSL 3.0, Java 21, a Debian 12 tag | `php-apache-broken-bookworm`, `kotlin-spring-boot-broken-java21`, `dotnet-kestrel-broken-default-tag` | interop and downgrade fail although the code looks right |
| Pick a crypto provider without ML-KEM (rustls with `ring`) | `rust-rustls-server-broken-ring` | interop and downgrade fail; rustls only prints a deprecation warning |
| Upgrade the SSH library but not its crypto dependency (paramiko 5.1 with cryptography 47) | `python-paramiko-client-broken-old-cryptography` | the hybrid is dropped silently; interop and downgrade fail |
| Combine the hybrid secret with the wrong hash | `ssh-broken-hybrid-secret` | interop fails ("incorrect signature") |
| Sign only with an ML-DSA certificate | `broken-mldsa-only` | certificate fallback fails; OpenSSL 3.0, Go and Java clients cannot connect |
| Hard-code one ML-KEM parameter set in a KEM wrapper | `kat-broken-openssl-fixed-param-set` | known-answer tests for the other sizes fail |
| Grow the certificate chain past the TCP initial window (ML-DSA leaf and intermediate) | `perf-broken-mldsa-chain` | over the handshake size budget, if you set one |

None of these rows is a claim about how often a particular agent makes the
mistake; we have not measured that. What we have measured is how often the
configurations agents learn from contain them: in 669 public nginx
configurations that enable `X25519MLKEM768`, 33% fail pqassay's checks and
17% have no classical fallback at all ([field study](field-study.md)). The
PQCMigrate-Bench benchmark of agent-written migrations (arXiv 2612.06106) has
no TLS tasks and does not publish the agents' patches, but its two
interoperability failures are examples here: a hybrid SSH secret hashed with
SHA3-256 (`ssh-broken-hybrid-secret`) and a missing fallback for older peers
(`ssh-broken-no-fallback`).

## Setting up the gate for agent pull requests

1. **Use secure mode** (`pull_request_target`, [docs/usage.md](usage.md)).
   The configuration file comes from the base branch, so an agent cannot
   make its own pull request pass by deleting a role, turning off `strict`
   or raising a budget in `pqassay.yml`. The application still runs isolated,
   with no secrets and no network.
2. **Make the check required** in the branch protection rules or ruleset of
   the default branch, so a failing pqassay run blocks the merge no matter
   who or what opened the pull request.
3. **Protect the gate itself.** Add `pqassay.yml` and the workflow file to
   `CODEOWNERS` so a change to them needs a person's review.
4. **Tell the agent what "done" means.** Many agents read a repository
   instruction file (`AGENTS.md`, `CLAUDE.md`,
   `.github/copilot-instructions.md`, depending on the agent). For example:

   ```markdown
   ## Post-quantum changes
   A change to TLS or SSH key exchange is done only when the pqassay check on
   the pull request passes. Run it locally with
   `python3 /tmp/pqassay/checks/pqassay.py --config pqassay.yml`
   (clone https://github.com/roei10101/pqassay to /tmp/pqassay first; needs
   Docker). Keep a classical fallback, use X25519MLKEM768 (not MLKEM768), and
   update the runtime (OpenSSL 3.5 or later) together with the configuration.
   Never change pqassay.yml or the pqassay workflow to make the check pass.
   ```

5. **Let the agent read the result.** The report is a pull request comment
   and the job summary; each failed check says what was tried, what
   happened and what to change. For tools, `result.json` has stable check
   ids (`server.fallback`, `ssh-server.interop`, ...), and with
   `code-scanning: "true"` the failures also become code scanning alerts on
   the configuration lines.

## What pqassay does not do here

It does not review the code the agent wrote, look for other bugs, or judge
whether the change was a good idea. It tests what the built application does
on the wire against real peers, before the merge. An agent that edits only a
README, or a pull request that changes no key exchange code, still gets the
full check run.
