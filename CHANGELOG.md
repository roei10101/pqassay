# Changelog

All notable changes to pqassay are listed here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/) and versions follow
[Semantic Versioning](https://semver.org/). The release workflow publishes the
section of a version as its release notes, so every release needs one.

Changes not released yet are in [changelog.d/](changelog.d/), one file per
change; `tools/changelog.py release` moves them here when a version is cut.

## [Unreleased]

## [0.4.0] - 2026-12-24

GitLab CI and GitHub Enterprise Server are still checked only as described for 0.3.0: neither has run on GitLab.com or on a real GHES instance.

### Added

- `target:` in every role that pqassay builds checks one stage of a multi-stage Dockerfile (`docker build --target`), for a Dockerfile whose last stage is not the image that ships. A misspelt stage name stops the run before the build and lists the stages. Verified fixes build the same stage and change only it and the stages before it. `pqassay init` writes `target:` when the last stage exposes no port and one stage is clearly the server. Example: `examples/openssl-server-target`.
- The `server:` section takes `command`: the arguments the server container starts with, replacing the image's `CMD` (its `ENTRYPOINT` stays), so official images can be tested without a wrapper Dockerfile. No shell runs them, and the report shows only the program and the number of arguments. Example `openssl-server-command`.
- `--image` mode takes the sandbox exceptions as flags: `--writable-root`, `--cap-add CAPS` and `--exec-tmp`, with the same limits as the `server:` keys; the report and the reproduce command name them.
- Prebuilt Go servers that keep post-quantum key exchange off get a cause and a fix. Go offers X25519MLKEM768 by default from Go 1.24, but only when the program's `go.mod` declares go 1.24 or later; a program built with a newer toolchain from an older `go.mod` records `tlsmlkem=0` as its default (Ubuntu 26.04's `etcd` 3.5.16: Go 1.25, `go 1.22`). The report now reads the build information of the program the container starts, names it under "How this was tested", and when it has no post-quantum key exchange says why before the OpenSSL notes, which do not apply to Go. The failed check's `probe.root_cause` is then `go-tlsmlkem-off`, a new value in the result schema. When the cause is that build default, a new verified fix adds `GODEBUG=tlsmlkem=1` to the Dockerfile's final stage. `pqassay init` also counts etcd's client port 2379 as a TLS port. Example: `etcd-broken-go-tlsmlkem`.
- Java servers get advice that can work. The report names the image's Java runtime (from its packages or a Temurin JDK's release file), and when it has no post-quantum key exchange (JDK 21, or 25 before 25.0.5) the failed interoperability check says so first: Java's TLS does not use the system OpenSSL, so the OpenSSL note alone pointed at a base image upgrade that cannot help (Ubuntu 26.04 installs Java 21 too). A new verified fix replaces the `openjdk-21` (or older) packages in a Dockerfile on Ubuntu 24.04 or 26.04 with `openjdk-25`, which is 25.0.5 there, and moves paths that name the old JDK's directory (`JAVA_HOME`) along with it; a major Java upgrade the application must be tested on. Example: `java-openjdk-broken-21`.
- The report names the GnuTLS package of the application image, and a failed interop check says when that GnuTLS is built without ML-KEM (as on Ubuntu 26.04), so that no setting can add X25519MLKEM768 to an application that uses it.
- Client role: `client.key-shares` compares the keys in the application's
  key shares across its runs and connections. The same key in separate runs
  (fixed keys or a broken random source) fails; the same key in two
  connections of one run warns (fails with `strict: true`). Reported only
  when a key repeats. Example: `go-client-broken-seeded-rand`.
- When a server asks for a client certificate (a CertificateRequest) but `client-certificate: required` is not set, `server.interop` now says so: the key exchange results stand, because the TLS 1.3 key exchange is complete before the request, but mutual TLS was not tested.
- Tomcat on JDK 21 gets a verified fix. The official `tomcat` images carry their Temurin JDK or JRE in the tag (`10.1-jdk21-temurin-noble`, `9.0-jre17`), and a failing Tomcat server got no fix at all; the Temurin upgrade now moves such a tag to the same Tomcat line with Temurin 25 (25.0.5 or later), whose TLS offers X25519MLKEM768 by default. Tags that name another JDK vendor are left alone. Example: `tomcat-broken-jdk21`. From Java 21 this is a major Java version upgrade, which the fix says: the application must be tested on it.
- Verified fixes set PostgreSQL 18's `ssl_groups` on the command line too (`postgres -c ssl=on`, or the official image's `CMD ["-c", "ssl=on", ...]`, in a Dockerfile, a shell script or a compose file), where PostgreSQL's default leaves the hybrid group out. Example `postgres-broken-default-groups-cmd`.
- nghttpx gets verified fixes. nghttpx (nghttp2's proxy) sets its own group list, `X25519:P-256:P-384:P-521`, when `--groups` is not set, so it offers no post-quantum group even with OpenSSL 3.5. A classical `groups=` (or `ecdh-curves=`) line in nghttpx.conf, or `--groups=` in a Dockerfile's exec-form `CMD` or `ENTRYPOINT`, gets the hybrid list, and the setting is added where there is none. Examples: `nghttpx-good`, `nghttpx-broken-default`, `nghttpx-broken-groups-conf`.
- Verified fixes for lighttpd: a `"Curves"` or `"Groups"` command in `ssl.openssl.ssl-conf-cmd` gets the hybrid group first, and a configuration with TLS on and no such command gets one. lighttpd 1.4.82 and older (the Ubuntu 26.04 package is 1.4.82) replace OpenSSL's default groups with their own classical list, `X25519:P-256:P-384:X448`, so they offer no post-quantum group even with OpenSSL 3.5. Examples: `lighttpd-good`, `lighttpd-broken-default`, `lighttpd-broken-curves`.
- Verified fix for stunnel: `curves = X25519:prime256v1` (or the older `curve`) gets the hybrid group first in its own tuple. stunnel 5.76 and later offer X25519MLKEM768 by default with OpenSSL 3.5, but an explicit list replaces that default. Examples: `stunnel-good`, `stunnel-broken-curves`.

### Changed

- `pqassay init` now warns when no exposed port is a usual TLS port (only port 80, for example, while a command-line flag sets the TLS listener), instead of writing that port as a plain guess, and points at `command:` and `env:`. It also counts 4433 (the `openssl s_server` default) and 50051 (gRPC) as TLS ports.
- When the configured port serves plain HTTP (for example traefik/whoami before it is given a certificate), the not-a-TLS-port error now says so and quotes the server's answer to a plain HTTP request. It points at the HTTPS port or at `command:` and `env:` to turn TLS on, instead of suggesting STARTTLS.
- The default `startup-timeout` is now 60 seconds instead of 30: a database's first-run initialisation on a busy shared runner could go past 30 seconds. A quick server loses no time, because the checks start as soon as the port accepts connections.
- When a server does not accept TCP connections within `startup-timeout`, the error now names the number of connection attempts and shows the application's last 30 lines of output, which usually say whether it was still starting or listens on another port.
- The report's "How this was tested" section now adds a line under the system OpenSSL line: Go, Java and rustls programs, and the official Node.js builds, bring their own TLS library and do not use the system OpenSSL.
- SSH client role: when the client does not offer `mlkem768x25519-sha256`, the advice now names what to change for Go `golang.org/x/crypto/ssh`, SSH.NET, russh and paramiko, recognised by the software version they send. For example, upgrade SSH.NET to 2025.0.0, add russh's `kex-mlkem` feature, or upgrade pyca/cryptography to 48 for paramiko 5.1. Before, every client got the generic `KexAlgorithms` advice.

### Fixed

- Verified fixes: a base image or library upgrade is no longer dropped when the build context holds eight or more setting-like lines (for example a TLS server's own C sources), and it is tried alone before it is combined with configuration changes, so the patch holds only the changes that are needed.
- Verified fixes: the `SSL_CTX_set_max_proto_version` template no longer rewrites a branch of a conditional expression. Such a branch sets a version that the configuration picks: haproxy maps each `ssl-max-ver` value that way, and the rewrite made every configured version mean TLS 1.3.
- The fix for Python's `ctx.set_ecdh_curve(...)` no longer fails on Python 3.14 and older. Those versions have no `set_groups()`, so the suggested line stopped the server with an AttributeError (Ubuntu 26.04 ships Python 3.14). When `set_groups()` does not verify, pqassay now tries removing the `set_ecdh_curve` call, which leaves OpenSSL 3.5's default groups (hybrid first).
- Verified fixes no longer propose changes to test code (`*_test.go`, `testdata/`, `tests/` and similar), which is not part of the running server (a test directory that holds the application's Dockerfile is still searched): ghostunnel's Go and Python tests set TLS 1.2 on purpose.
- When a suggested fix does not pass verification, the report now says what kind of change pqassay tried (a configuration change, a base image or library upgrade, or both). After an upgrade that did not help, it points to settings or code that list classical groups only, instead of blaming the TLS library, which the upgrade had already replaced.
- A server that exits with code 127 because a program is not found now gets a hint that names the image's own program paths (and versioned paths after a base image upgrade), instead of the general note that blames pqassay's container restrictions, which cannot cause this.
- A server that exits with code 0 during start-up is no longer blamed on pqassay's restrictions. That exit code means the program ended normally: a server that went to the background, or one that logged its error to syslog or a file (nghttpx with Ubuntu's packaged configuration). The error now says so and asks for the server in the foreground with its errors on standard error, instead of suggesting `writable-root` and `cap-add`.
- When an application that runs as a non-root user exits with "permission denied", the start-up hint now says that the image's own file permissions are the likely cause (the same failure happens with a plain `docker run`) and how to fix them. Before, it suggested `cap-add: DAC_OVERRIDE`, which does not help a non-root user.
- The official postgres image no longer gets a generic start-up hint under pqassay's read-only root. The hint now says that its socket directory /var/run/postgresql is read-only, and gives the two Dockerfile lines that fix it: a link from /var/run/postgresql to /tmp, and `PGDATA` in /tmp.
- `pqassay init` finds Dockerfiles named `Dockerfile-<variant>` (such as `Dockerfile-debian`), and skips backup copies such as `Dockerfile.old` and `Dockerfile.bak`.
- `pqassay init` reads `EXPOSE` lines that use `ARG` or `ENV` variables (`EXPOSE $HTTPS_PORT`), as Docker substitutes them, and only counts the stages the image is built from. It used to say the Dockerfile had no `EXPOSE` line; a variable with no value in the Dockerfile is now named.
- `pqassay init` no longer picks a Dockerfile template that cannot be built. It skips names such as `Dockerfile.template`, `.tmpl`, `.j2` and `.in`, and FROM lines with placeholders such as `%%VERSION%%` or `{{ }}`. nginx's official repository picked `Dockerfile-alpine-slim.template` instead of a generated `mainline/*/Dockerfile`.
- `pqassay init` recognises SSH servers that are not OpenSSH: a `# SSH` or `# SFTP` comment above an `EXPOSE` line marks its ports as SSH (Soft Serve), and SFTPGo and Soft Serve are recognised by their image or start command, with their default port when there is no `EXPOSE` line. They used to be written as TLS servers.
- A server that does not speak TLS 1.3 is now told so. Its interoperability failure said the server's group list lacked X25519MLKEM768 and how to spell it, which sent people to a group list that was never the problem (coturn 4.6.1 on Ubuntu 26.04, and every TLS 1.2-only example). When the classic fallback client connected below TLS 1.3, the failure now says that the server does not speak TLS 1.3, that hybrid ML-KEM needs it, and what to look for first.
- A missing reference or peer image now ends the run with an infrastructure error (exit code 2) that names the image, instead of counting that peer as a failed handshake against the application.
- A server that answers the TLS handshake with an error caused by pqassay's restrictions is no longer treated as a plaintext protocol. vsftpd with every capability dropped sends `500 OOPS: setgroups`, and the report advised STARTTLS or another port. When what the server sent names a restriction, the error now quotes it and gives the same hints as a server that stops during start-up (here, `cap-add: SETGID SETUID`). `setgroups` and `initgroups` alone are now recognised as a failed user switch.
- SSH client role: an OpenSSH client older than 9.9 (Ubuntu 24.04 ships 9.6) that does not offer `mlkem768x25519-sha256` was told to add it to `KexAlgorithms`, which those versions cannot do. The advice now names the client's version and says to upgrade OpenSSH. Other clients still get the setting advice, plus an upgrade note when they report non-OpenSSH software.

## [0.3.0] - 2026-12-23

Not yet run on real instances: the GitHub Enterprise Server support follows GitHub's
documentation and is checked by the workflow tests only, and the GitLab CI job was run
in a local copy of GitLab's Docker executor layout only. Neither has run on a GHES
instance or on GitLab.com; docs/ghes.md and docs/gitlab.md say what was verified.

### Added

- The report, the JSON result (`environment.app_images`) and the evidence pack name the prebuilt application image (`image:`) that was tested: the digest Docker records for its repository, otherwise the reference with its local image ID.
- Verified fix for AlmaLinux 9 and Rocky Linux 9 images: after the final
  `FROM`, `RUN update-crypto-policies --set DEFAULT:PQ` adds the ML-KEM
  hybrid groups that the system crypto policy `DEFAULT` leaves out of
  OpenSSL 3.5's default groups.
- Verified fix for `ubuntu` 20.04, 22.04 and 24.04 base images (OpenSSL 3.0
  or older, OpenSSH without ML-KEM): the `FROM` line moves to Ubuntu 26.04
  LTS (OpenSSL 3.5, OpenSSH 10.2), pinned to its digest. This fixes TLS and
  SSH applications that use the system libraries.
- Verified fix for PostgreSQL 18 servers that leave `ssl_groups` unset: its
  default, `X25519:prime256v1`, replaces OpenSSL's defaults and leaves the
  hybrid group out, so pqassay adds
  `ssl_groups = 'X25519MLKEM768 / X25519:prime256v1'` after `ssl = on`.
  New example `postgres-broken-default-groups`.
- Client role: `client.psk-modes` warns (fails with `strict: true`) when the
  application offers TLS 1.3 session resumption without a key exchange
  (`psk_ke`), which lets a server resume with neither `X25519MLKEM768` nor
  forward secrecy. Reported only when `psk_ke` is offered. Example:
  `client-weak-psk-ke`.
- `profile: cnsa2` now checks the cipher suite in the client role too:
  `client.cipher-suite` passes only if the application connects to a server
  that accepts only `TLS_AES_256_GCM_SHA384` (CNSA 2.0 TLS profile, section
  7.1). The CNSA 2.0 compliance row `cnsa2.tls-aes256` counts it as direct
  evidence. Examples: `client-cnsa2-good`, `client-cnsa2-broken-cipher`.
- `profile: cnsa2-exclusive` now also covers the client role: the application
  must connect to a server that accepts only TLS 1.3, ML-KEM-1024,
  TLS_AES_256_GCM_SHA384 and an ML-DSA-87 certificate chain, and five more
  `client.exclusive-*` checks read its ClientHello, which must offer nothing
  else (groups, cipher suites, signature algorithms, versions, and
  `psk_dhe_ke` only). A ClientHello without one of the lists (a TLS 1.2
  client) fails them. New examples `client-cnsa2-exclusive-good` and
  `client-cnsa2-exclusive-broken-sigalgs`.
- `profile: cnsa2-exclusive` checks a server or monitored endpoint that talks
  only to CNSA 2.0 clients, as CNSA 2.0 requires of web servers by 2033. A
  client offering only TLS 1.3, ML-KEM-1024, TLS_AES_256_GCM_SHA384 and
  ML-DSA-87 must connect with exactly those. Clients that leave out any one of
  them, and TLS 1.2 clients, must be refused, and resumed sessions must run a
  new key exchange (no `psk_ke`). These six `server.exclusive-*`
  checks replace the fallback checks and the peer matrix in this mode. The
  compliance report now evidences `cnsa2.web-exclusive-2033`. New examples
  `nginx-cnsa2-exclusive-good`, `nginx-cnsa2-exclusive-broken-tls12`,
  `nginx-cnsa2-exclusive-broken-psk-ke` and
  `nginx-cnsa2-good/pqassay.exclusive.yml`.
- Compliance framework `vendors`: the 31 questions of "Post-quantum questions
  to ask your vendors" (ASD's ACSC with CISA and NSA, November 2026), each
  mapped to the evidence a run gives or marked as needing other evidence, so a
  vendor can attach the report to its answers. A source checked later than the
  rest of the mapping now shows its own date in the report.
- Valkey example `valkey-broken-bookworm`: the bookworm variant of the
  official Valkey 8 image runs on OpenSSL 3.0, so the checks fail it, and
  the verified fix moves it to the trixie variant (OpenSSL 3.5).
- Verified fixes for Dovecot's `ssl_curve_list` without a hybrid group (puts
  `X25519MLKEM768` first in its own tuple). Examples `imap-broken-curve-list`
  and `smtp-broken-curve-list`.
- GitHub Enterprise Server support: on GHES the action skips the steps the server cannot run (`comment: artifact`, the evidence pack upload and signing, which need `actions/upload-artifact` v4 or later and artifact attestations) instead of failing, warns about each one, and `docs/ghes.md` explains what an instance needs and how to upload the evidence pack with `actions/upload-artifact` v3.2.2.
- GitLab CI guide: a job that runs pqassay from its container image with a
  Docker-in-Docker service, and shows failed checks in the merge request's
  test report (`docs/gitlab.md`).
- `load-balancer.tls-policy` also reads Azure Front Door custom domains in ARM
  templates, Bicep and Terraform (`azapi_resource`, `azurerm_cdn_frontdoor_custom_domain`)
  and fails a `Custom` TLS key exchange policy (`serverTlsGroupPolicy`) that
  lists no hybrid group. The default `Standard` policy passes.
- `load-balancer.tls-policy` also reads Google Cloud SSL policies in Terraform
  (`google_compute_ssl_policy`, `google_compute_region_ssl_policy`) and fails
  one that sets `post_quantum_key_exchange = "DEFERRED"`, which keeps
  `X25519MLKEM768` off until October 2027. Examples `lb-gcp-good` and
  `lb-gcp-broken-deferred`.
- `load-balancer.tls-policy` also reads explicit key exchange lists of
  Kubernetes ingress controllers and gateways (ingress-nginx `ssl-ecdh-curve`,
  Envoy Gateway `ClientTrafficPolicy` `tls.ecdhCurves`, Traefik
  `curvePreferences`, Istio `meshConfig.tlsDefaults.ecdhCurves`) and fails a
  list without an ML-KEM group, or one that a TLS 1.2 maximum makes useless
  (ingress-nginx `ssl-protocols` without TLSv1.3, Traefik
  `maxVersion: VersionTLS12`, Envoy Gateway `tls.maxVersion: "1.2"`, Istio
  Gateway `maxProtocolVersion: TLSV1_2`). Example `lb-kubernetes-broken-tls12`.
- Check `load-balancer.tls-policy` (`load-balancers:` in `pqassay.yml`): reads
  AWS Application and Network Load Balancer listeners from Terraform,
  CloudFormation and AWS Load Balancer Controller manifests and fails a listener
  without a post-quantum (`-PQ-`) security policy, including one that sets none
  and so gets `ELBSecurityPolicy-2016-08`. It also finds listeners in the
  `listeners` map of the `terraform-aws-modules/alb` module, HTTPS Ingresses
  that use certificate discovery, and listeners whose protocol is a variable
  but that have a certificate; an `IngressClassParams` `spec.sslPolicy`
  overrides the `ssl-policy` annotation of the Ingresses of its class.
  Examples `lb-aws-*`.
- `--image IMAGE --port N [--starttls PROTOCOL]` checks the TLS server in a prebuilt image without a `pqassay.yml`, for example a vendor's image; the report's reproduce command repeats the same arguments.
- `pqassay init` adds a `load-balancers:` section when the repository holds
  AWS or Google Cloud load balancer TLS settings in Terraform, CloudFormation
  or Kubernetes files (the deepest directory that holds all of them), and
  works for repositories with only such files and no Dockerfile.
- `pqassay.py init` writes a first `pqassay.yml` from the repository's
  Dockerfiles: the server's Dockerfile and build context, its TLS or SSH
  port from `EXPOSE`, and `starttls:` for PostgreSQL, MySQL and LDAP
  servers, each guess marked with a comment. It builds and runs nothing,
  validates the file like a run would, and does not overwrite an existing
  file without `--force`. It finds lowercase `dockerfile`, `*.dockerfile`
  and Podman `Containerfile` files, and knows the unprivileged LDAP ports of
  the Bitnami (1389, 1636) and osixia (3890, 6360) OpenLDAP images,
  preferring LDAPS.
- `--junit-out` writes a JUnit XML test report, one test case per check (a
  failed check is a failure, a run that ended in an error is one errored test
  case), for GitLab, Jenkins and other CI systems that read JUnit.
- A container image of pqassay (Dockerfile at the repository root) runs the
  checks with Docker only, without Python or a clone: it drives the host's
  Docker daemon through its socket. pqassay stops with the exact command
  when the temporary directory or the working directory is not mounted
  from the host (a working directory and `TMPDIR` inside a mounted volume
  work too, as in GitLab's `/builds/<group>/<project>`). Releases publish it
  as `ghcr.io/<owner>/<repo>:<version>`.
- Middlebox personas for the client role: `client.no-classical-retry` now
  also checks what the application does when a middlebox resets (TCP RST) or
  closes the connection on a ClientHello that carries the hybrid key share.
  An application that then connects again without `X25519MLKEM768` can be
  downgraded by anyone who can inject a reset. A persona that never saw a
  hybrid ClientHello makes the check inconclusive (a warning, a failure with
  `strict: true`). Example: `client-broken-middlebox-retry`.
- `checks/org_report.py`: an organisation report from the evidence packs of
  many repositories (newest result per repository and scope, totals, most
  failed checks, stale results, `SHA256SUMS` integrity), as Markdown and
  JSON, with `--check` for a non-zero exit code on problems. A pack whose
  `SHA256SUMS` does not list `result.json` or `run.json` counts as altered,
  and a run dated in the future as undated.
- A `server:` section can lift three container restrictions for stock images that cannot be changed: `writable-root: true`, `cap-add` (named capabilities from Docker's default set only) and `exec-tmp: true`, which mounts `/tmp` without `noexec` for programs that unpack and load native code there (PyInstaller one-file binaries, Netty, JNA). The defaults are unchanged, the report and evidence pack name every exception, and a server stopped at start-up by a restriction gets a hint naming the exception that allows it (including `DAC_OVERRIDE` for "Permission denied"). Examples `nginx-stock-root-good` and `python-pyinstaller-exec-tmp-good`.
- A `server:` section can set environment variables for images configured through their environment (`env: NAME=value ...`). Values are literal text from `pqassay.yml`, reach the container through a private env file and never appear in the report, which names only the variables; pqassay's own configuration files are no longer listed among the configuration hints. Example `openssl-server-env-groups`.
- `ssh-server:` takes the same container exceptions as `server:` (`writable-root`, `cap-add` and `exec-tmp`), with the same allowed capabilities, and the report names them. Stock SSH server images that start as root or write outside `/tmp`, such as the distribution's OpenSSH or SFTPGo, can now be checked. Example `openssh-stock-root-good`.
- `starttls: smtp` and `starttls: imap` for mail servers. A server that offers
  no STARTTLS ends the run with an error that says so, even though s_client
  sends a ClientHello anyway. Examples `imap-good`, `imap-broken-curve-list`,
  `imap-broken-noble`, `smtp-good` and `smtp-broken-curve-list` (Dovecot,
  run without root).
- Root cause for RHEL 9, its rebuilds and Amazon Linux 2023: they ship
  OpenSSL 3.5, but the system crypto policy `DEFAULT` leaves ML-KEM out of
  OpenSSL's default groups. A failed interop check now names the policy and
  the fix (`update-crypto-policies --set DEFAULT:PQ`); examples
  `openssl-server-broken-rhel9-crypto-policy` and
  `openssl-server-good-rhel9-pq-subpolicy`. When the server sets its own
  group list (MySQL 9.7 on Oracle Linux 9, for one), the note says that the
  policy is not what decides, and `--suggest-fixes` does not propose
  changing it. The JSON result records the cause in `probe.root_cause`
  (`old-openssl`, `crypto-policy` or `application-groups`). Example
  `openssl-server-broken-rhel9-own-groups`.
- The system OpenSSL root-cause hint also reads rpm package databases
  (Fedora, RHEL 9 and 10 and their rebuilds, Amazon Linux 2023), so a failed
  interop check on an image with OpenSSL older than 3.5 there names it too.

### Changed

- The BoringSSL reference peer moves to commit `f82522929104` (2026-12-18)
  from `7ed38a89a1a4`. Its results are unchanged on the examples run against it.
- Support matrix: new section for databases, message brokers and
  directories (PostgreSQL, MySQL, MariaDB, Redis, RabbitMQ, MongoDB,
  OpenLDAP), and the SSH table has its heading back. PostgreSQL 18 does not
  offer the hybrid group by default: its default `ssl_groups` is
  `X25519:prime256v1`.
- GitHub releases are no longer marked as pre-releases, so the newest
  version is shown as "Latest" and on the Marketplace listing. The beta
  status is stated in the README.
- The end-to-end self-test (`tests/run_examples.py`) runs each example as soon as its images are built, instead of waiting for every build of its job; a failed build now skips only the examples that need it.
- When an SSH server's list lacks mlkem768x25519-sha256, the advice now depends on the software it reports: OpenSSH before 9.9 is told to upgrade (no setting can add the method), unless its list has `sntrup761x25519-sha512`, a name OpenSSH added in 9.9 together with ML-KEM (then the version string was changed and the method was configured away); other servers are told to upgrade if they have no such setting. The setting advice also names `update-crypto-policies --set DEFAULT:PQ` where the system crypto policy sets the list (RHEL 9.8).

### Fixed

- When a tried fix stops the application from starting, the "No verified
  fix" report now shows the application's last output lines (for example a
  setting its version does not know) instead of guessing that the TLS
  library is too old. The JSON result carries them in `fixes.error_output`.
- The report's "where to look" lines now also point at Dovecot `ssl_curve_list`, quoted OpenSSL group lists in any language, PostgreSQL turning `ssl` on (where its default `ssl_groups` leaves the hybrid out), and settings that cap TLS below 1.3 (nginx `ssl_protocols`, Apache `SSLProtocol`, Go `MaxVersion`, Python `maximum_version`, OpenSSL `set_max_proto_version`/`MaxProtocol`, `GODEBUG=tlsmlkem`). Before, a failing Dovecot, PostgreSQL 18 or TLS 1.2-only server could get none. The key-exchange lines now come first, then those settings, then comments that mention them, so code scanning puts an alert on the group list rather than on a comment or on `ssl_protocols TLSv1.3` above it.
- A server port that answers the TLS ClientHello with data that is not TLS (for example NATS, which sends a plaintext `INFO` line first) now stops the run with an error that says so and how to fix the setup, instead of failing every check with advice about the server's group list. When the server greets with `SSH-2.0-...`, the error says it is an SSH server and to check it with an `ssh-server:` section; for other plaintext protocols it quotes the server's first line.
- A peer matrix client that refuses the server's certificate (Java, for an empty issuer name) no longer reports a post-quantum or group-list problem: its row names the certificate. The certificate chain check fails a certificate with an empty issuer name, and an empty subject or issuer no longer reads as the next line of the certificate. Example `nginx-cert-broken-empty-issuer`.
- Documented that GitHub blocks `pull_request_target` by default in public
  repositories since 2 December 2026, and how to allow it for the pqassay
  workflow. Without that policy the secure-mode workflow ends with
  `startup_failure` and posts no comment.
- A server that exits during start-up without naming a restriction (SQLite only says "unable to open database file") now gets a hint that lists pqassay's container restrictions and the setting to try first. Hints for `ssh-server:` containers name that section, and hints for `upstream:` containers no longer suggest `writable-root`, `cap-add` or `exec-tmp`, which that section does not accept. A program that cannot be started at all because it carries file capabilities (step-ca's binary has `cap_net_bind_service`) now gets a hint naming the program and `cap-add: NET_BIND_SERVICE`, instead of the advice to run as an unprivileged user, which it already did.
- The SSH client role now counts the application's 30-second limit from the moment its container runs, as the TLS client role does, so a busy Docker daemon that is slow to create the container no longer fails a check with "the application did not exit within 30s". When the application does time out, the report keeps what it printed and how long its container took to start.
- The OpenSSH 9.x warning for an SSH server built on Go's `golang.org/x/crypto/ssh` (banner `Go` or `SFTPGo_...`) no longer tells you to add sntrup761x25519-sha512 to KexAlgorithms, which Go does not implement. It now says that no server setting fixes this, and that those clients need OpenSSH 9.9 or later.
- SSH servers that let anyone log in (soft-serve, for example) no longer fail the Dropbear 2020 and PuTTY peers: the client getting a session, and the server then rejecting the probe's command, is now counted as a completed key exchange.
- An SSH server that starts but drops every client before the key exchange because of a container restriction (OpenSSH started as root cannot `chroot` for its privilege separation) now stops the run with an error that names the capabilities to grant, instead of failing every key exchange check.

### Security

- Package databases copied out of the application image are no longer read
  through symbolic links, which could point at files of the machine running
  pqassay.

## [0.2.0] - 2026-12-20

### Added

- Verified fixes for Apache `SSLProtocol` without TLSv1.3 (adds `+TLSv1.3` last,
  following mod_ssl's left-to-right rules). Example `php-apache-broken-tls12`.
- Verified fixes: Envoy upstream connections limited to TLS 1.2 (Envoy
  1.40's default when a cluster's `UpstreamTlsContext` sets no
  `tls_maximum_protocol_version`, or an explicit `TLSv1_0`..`TLSv1_2`)
  get `tls_maximum_protocol_version: TLSv1_3`, inserted at the right place
  in the YAML (example `envoy-proxy-broken-default-upstream`).
- Verified fixes for `GODEBUG=tlsmlkem=0` set with `ENV` in a Dockerfile. Example
  `go-net-http-broken-godebug-env`.
- Verified fixes for Go `MaxVersion` below TLS 1.3. Example
  `go-net-http-broken-max-tls12`.
- Verified fixes for Go modules whose `go.mod` go line is older than 1.24: Go
  then keeps `tlsmlkem=0` even when a newer toolchain builds it, so the default
  curves have no X25519MLKEM768. pqassay adds `godebug tlsmlkem=1`, or flips an
  explicit `tlsmlkem=0` (`go.mod` or `//go:debug`). Example
  `go-net-http-broken-gomod-1.23`.
- Verified fix for RabbitMQ 4.1 to 4.3 images (Erlang/OTP 27, no hybrid
  group): the `FROM` line moves to the 4.4 line of the same variant (OTP
  29), pinned to its digest. RabbitMQ 3.x is left alone, as moving to 4.x
  needs all stable feature flags enabled first.
- Verified fix for Redis 7 Debian images (OpenSSL 3.0): the `FROM` line
  moves to Redis 8 of the same variant (Debian trixie, OpenSSL 3.5), pinned
  to its digest. Alpine tags are left alone, as their OpenSSL follows the
  Alpine release.
- Verified fixes for nginx in front of an application:
  `proxy_ssl_conf_command Groups` (the groups nginx offers the proxied
  application) gets the hybrid group first, as `ssl_conf_command Groups`
  already did for nginx's clients (examples `proxy-broken-upstream-groups`
  and the strict `proxy-weak-upstream-classical`).
- Verified fixes: nginx `proxy_ssl_protocols` without TLSv1.3 (the versions
  nginx uses towards the proxied application) gets TLSv1.3 added, like
  `ssl_protocols`. New example `proxy-broken-upstream-tls12`.
- Verified fixes for nginx `ssl_protocols` without TLSv1.3 (adds it, keeps the
  listed versions). Example `nginx-broken-tls12-only`.
- Verified fixes upgrade Node.js before 22 (bundled OpenSSL 3.0) to Node 24
  LTS. New example `node-https-broken-node20`.
- Verified fixes: OpenLDAP `TLSECName` (slapd.conf, quoted) and
  `olcTLSECName` (cn=config LDIF) get the hybrid group first in its own
  tuple (example `ldap-broken-ecname`). `.ldif` files are now searched for
  configuration hints too.
- Verified fixes for Perl IO::Socket::SSL `SSL_ecdh_curve` (verified end to end
  on `perl-io-socket-ssl-broken-ecdh-curve`).
- Verified fixes for PostgreSQL 18+: `ssl_groups` in `postgresql.conf`
  gets the hybrid group first in its own tuple (example
  `postgres-broken-groups`).
- Verified fixes upgrade `cryptography` pins before 48 in pip
  requirements files to the newest release, keeping `--hash` pins for the
  same platforms.
- Verified fixes for Python `ssl` `maximum_version` below TLS 1.3. Example
  `python-ssl-broken-max-tls12`.
- Verified fixes: Redis and Valkey `tls-protocols` without TLSv1.3 gets it
  added (example `redis-broken-tls12`).
- Verified fixes for rustls built with the `ring` crypto provider, which has
  no ML-KEM: the Cargo.toml feature, the `rustls::crypto::ring` paths and the
  regenerated Cargo.lock switch to `aws-lc-rs` together. Verified end to end
  on `rust-rustls-server-broken-ring` and `rust-rustls-client-broken-ring`.
- Verified fixes for a TLS 1.2 (or older) maximum in OpenSSL C code
  (`SSL_CTX_set_max_proto_version`): hybrid key exchange needs TLS 1.3. Verified
  end to end on `broken-tls12-only`.
- `--build-context NAME=DIR` (repeatable) passes a named build context to
  every application build, including the builds that verify a fix.
- Certificate chain check (`server.certificate-chain`, also in monitor
  mode): reads the chain a browser gets and fails on expired or not yet
  valid certificates, RSA keys under 2048 bits and SHA-1 or MD5 signatures;
  warns (fails with `strict: true`) on ECDSA P-256 CA keys, which Chrome
  plans to distrust from 2027-03-15, and on a leaf with less than 14 days or
  a third of its lifetime left. Examples `nginx-cert-chain-good`,
  `nginx-cert-chain-weak-p256-ca` and `nginx-cert-chain-broken-expired`.
- Known-answer controls for the client role: two OpenSSL clients with a
  known answer connect to every server that tests the application as a
  client, and the server's report must agree with the known answer and with
  the control client's own view.
- `profile: cnsa2` also requires the cipher suite `TLS_AES_256_GCM_SHA384`
  (CNSA 2.0 TLS profile, section 7.1): the new check `server.cipher-suite`
  offers it last and fails when the server follows the client's order. The
  compliance report uses it as direct evidence for `cnsa2.tls-aes256`. New
  example `nginx-cnsa2-broken-cipher-order`.
- `profile: cnsa2` also requires ML-DSA-87 signatures (CNSA 2.0 TLS profile,
  section 8), as if each TLS role set `require-signature: mldsa87`: a server
  needs an ML-DSA-87 certificate next to its classical one. When a server's
  ML-DSA certificate uses another parameter set, the policy signature check
  says so. The result's `policy` now carries `require_signature`, and the
  compliance report uses the policy signature check as direct evidence for
  `cnsa2.mldsa87`. New example `nginx-cnsa2-broken-mldsa65`.
- `profile: cnsa2`: one word that requires ML-KEM-1024 (by default the pure
  `MLKEM1024` group of NSA's CNSA 2.0 TLS profile, or
  `SecP384r1MLKEM1024` when set with `require-group`) in every TLS section,
  and names the profile in the report. Examples `nginx-cnsa2-good` and
  `nginx-good-migration/pqassay.cnsa2.yml`.
- The weekly ecosystem watch opens a pull request that bumps the reference
  peers it can update mechanically (Go, Temurin, OpenSSL within a series,
  libssh, BoringSSL), with checksums, commits and image digests from each
  project's own source, and runs the self-test on it (issue #31).
- Reverse proxy examples with Envoy 1.40: `envoy-proxy-good` and
  `envoy-proxy-broken-default-upstream`. Envoy offers clients the hybrid
  group by default, but its upstream connections allow TLS 1.2 at most
  unless the cluster sets `tls_maximum_protocol_version: TLSv1_3`, so an
  application that accepts only the hybrid group gets no requests.
- Examples `dotnet-ssh-client-good` and `dotnet-ssh-client-broken-2024.2`:
  an SSH.NET client (2026.0.1) on .NET 10, and the same client on SSH.NET
  2024.2.0, which has no post-quantum key exchange (SSH.NET has
  `mlkem768x25519-sha256` from 2025.0.0).
- Examples `go-client-good` and `go-client-broken-curve-preferences`: a Go
  `crypto/tls` client (Go 1.27.5) with default settings, and one with a
  `CurvePreferences` list that drops `X25519MLKEM768`.
- Examples `go-ssh-client-good` and `go-ssh-client-broken-x-crypto-0.37`:
  an SSH client on `golang.org/x/crypto/ssh` v0.62.0, and the same client
  with `go.mod` still pinning v0.37.0, which has no post-quantum key
  exchange (x/crypto offers `mlkem768x25519-sha256` from v0.38.0).
- Examples `haskell-tls-good` and `haskell-tls-broken-groups`: a Haskell
  HTTPS server on the pure-Haskell `tls` package (2.7.0, GHC 9.14) with
  default groups, and one whose `supportedGroupsTLS13` list drops
  `X25519MLKEM768`.
- Examples `java-jsch-client-good` and `java-jsch-client-broken-java21`: a
  JSch 2.28.9 SSH client on Java 25, and the same client on Java 21
  without Bouncy Castle, where JSch drops `mlkem768x25519-sha256` without
  an error because nothing implements ML-KEM.
- MongoDB example `mongodb-broken-official`: MongoDB 8 from the official
  `mongo` image runs on Ubuntu 24.04 with OpenSSL 3.0, which has no
  post-quantum key exchange, so the checks fail it.
- Examples `powershell-client-good` and `powershell-client-broken-noble`:
  PowerShell 7.6 `Invoke-WebRequest` on the .NET 10 `-resolute` images
  (OpenSSL 3.5), and on the default .NET 10 tags (Ubuntu 24.04, OpenSSL
  3.0).
- RabbitMQ AMQPS examples: `rabbitmq-good` (RabbitMQ 4.4 on Erlang/OTP 29,
  which negotiates X25519MLKEM768 by default) and `rabbitmq-broken-4.1`
  (Erlang/OTP 27, no hybrid group). RabbitMQ 4.4 keeps the client's first
  key share, so an X25519-first client gets X25519 (key share preference
  warning, as for every Erlang server).
- Redis examples: `redis-good` (Redis 8, official image on Debian trixie
  with OpenSSL 3.5: the hybrid group by default), `redis-broken-7.4` (the
  official 7.4 image is Debian bookworm with OpenSSL 3.0) and
  `redis-broken-tls12` (`tls-protocols "TLSv1.2"`).
- Examples `rust-russh-client-good` and `rust-russh-client-broken-default-
  features`: a russh 0.66.2 SSH client with default features, and the same
  client built with `default-features = false`, which drops the `kex-
  mlkem` feature and with it the hybrid key exchange.
- The application as a gRPC client (`grpc: true` in the client section):
  it calls a grpc-go reference server (`reference/grpc-go`); checks
  `client.grpc-interop`, `client.grpc-fallback` and `client.grpc-downgrade`.
  New examples `python-grpc-client-good` and
  `python-grpc-client-broken-1.82` (grpcio 1.82 offers only P-256).
- Handshake size in the report: a collapsed table of the bytes client and
  server sent in each OpenSSL handshake of the TLS server checks, and how
  much the hybrid key exchange adds over the classical fallback.
- Reverse proxy examples with HAProxy 3.2: `haproxy-proxy-good` and
  `haproxy-proxy-broken-upstream-curves` (`ssl-default-server-curves
  X25519:P-256` in front of an application that accepts only the hybrid
  group: 503 behind a proxy whose own checks all pass), with a verified
  one-line fix.
- Results name a HelloRetryRequest: a passing interop, hybrid preference or
  peer matrix check says when `X25519MLKEM768` was reached only after one
  extra round trip, and why. New example `client-broken-classical-keyshare`
  (hybrid group listed first, classical key share only).
- MCP server: `pqassay_check` returns pqassay's verified fix when checks
  fail (`suggest_fixes`, on by default): the patch, written to a file for
  `git apply`, only when every check passed with it applied.
- The report explains why Go 1.27 clients cannot use a certificate signed
  with ML-DSA (they leave ML-DSA out of `signature_algorithms_cert`).
- The CBOM marks client-role signatures as verified (`pqassay:verified-in`)
  rather than signed.
- ML-DSA signature policy (`require-signature: mldsa44|mldsa65|mldsa87`) for
  the TLS server and client roles and monitored endpoints. Server: a client
  that offers the required scheme first must get it
  (`server.policy-signature`), and the report names the certificate's key
  and issuer algorithm. Client: the application must verify a server whose
  CA and certificate both use it (`client.policy-signature`). New example
  `client-mldsa-broken-sigalgs`.
- Mutual TLS in the client role (`client-certificate: required`): the
  application gets a client certificate in `$PQASSAY_CLIENT_CERT_FILE` and
  `$PQASSAY_CLIENT_KEY_FILE`, the OpenSSL reference servers require it, and
  two checks are added: `client.client-certificate` and
  `client.mldsa-client-auth` (authenticate with an ML-DSA-65 certificate;
  warning, failure with `strict: true`). New examples `client-mtls-good`,
  `client-mtls-weak-no-mldsa` and `client-good-migration/pqassay.mtls.yml`.
- Mutual TLS in the server role (`client-certificate: required`): the
  application gets throwaway client CAs in `$PQASSAY_CLIENT_CA_FILE`, every
  OpenSSL probe and the Go and OpenSSL 4.1 peers present a client
  certificate, and two checks are added: `server.client-certificate-required`
  (a client without a certificate must be refused, in the handshake or by a
  different HTTP answer) and `server.mldsa-client-auth` (an ML-DSA-65 client
  certificate should be accepted; warning, failure with `strict: true`).
  New examples `nginx-mtls-good`, `nginx-mtls-broken-optional` and
  `nginx-mtls-weak-no-mldsa`.
- The report names the system OpenSSL of each TLS application image (read
  from its dpkg or apk database without running it), and a failed interop
  check points at it when it is older than OpenSSL 3.5.
- Parameter level in every result: each check's `level` names the
  post-quantum parameter sets of its handshake with their NIST security
  category (for example `ML-KEM-768 (NIST category 3)`), and the report
  shows it in a new Parameters column.
- Reusable workflow `.github/workflows/pqassay.yml`: runs the gate with
  pqassay's own steps (secure mode on `pull_request_target`) and signs the
  pack, so the signing certificate names pqassay's workflow rather than the
  caller's, and a verifier can require it with `--signer-workflow`.
- `image:` in any role of pqassay.yml: test a prebuilt image (from the
  runner's Docker daemon, or pulled) instead of building one from
  `dockerfile` and `context`, for images that need their own build steps.
  Cannot be combined with `dockerfile`/`context` or with `compare-base`.
  See "Testing a prebuilt image" in docs/usage.md.
- `server.proxy-upstream-group` (with `upstream:`): pqassay starts the
  proxy again with an OpenSSL 3.5 server in the application's place and
  reads the proxy's ClientHello. Only classical groups, or plain HTTP, is a
  warning (a failure with `strict: true`). New example
  `proxy-weak-upstream-classical`.
- QUIC (HTTP/3) checks in the server role (`quic-port`):
  `server.quic-interop`, `server.quic-downgrade` and `server.quic-fallback`,
  run with OpenSSL 3.5's QUIC client; the report says how many Initial
  datagrams the hybrid ClientHello took. New example configs
  `caddy-good/pqassay.quic.yml` and `caddy-broken-curves/pqassay.quic.yml`.
- The application as a QUIC (HTTP/3) client (`quic: true` in the client
  section): it connects to quic-go HTTP/3 servers; checks
  `client.quic-interop`, `client.quic-fallback` and `client.quic-downgrade`.
  New examples `quic-go-client-good` and
  `quic-go-client-broken-curve-preferences`.
- QUIC (HTTP/3) checks in the server role (`quic-port`):
  `server.quic-interop`, `server.quic-downgrade` and `server.quic-fallback`,
  run with OpenSSL 3.5's QUIC client; the report says how many Initial
  datagrams the hybrid ClientHello took. A quic-go peer
  (`server.peer.quic-go-default`, `server.peer.quic-go-classical`) joins the
  peer matrix for the QUIC port. New example configs
  `caddy-good/pqassay.quic.yml` and `caddy-broken-curves/pqassay.quic.yml`.
- Signed evidence: action input `sign` attests the evidence pack with a
  GitHub artifact attestation (Sigstore, `actions/attest`), covering every
  file in `SHA256SUMS` (the CBOM included) and a predicate with the result
  and every check status, and stores the bundle as
  `attestation.sigstore.json`. `checks/attestation.py verify` checks
  integrity, the signed statement and, with `gh`, the signature, offline
  with `--trusted-root`. Trust model in `docs/signed-evidence.md`.
- A build that takes two minutes or more logs its three slowest steps
  (base image pulls included), so a slow run shows where the time went.
- STARTTLS for LDAP: `starttls: ldap` (the StartTLS extended operation).
  Examples `ldap-good` (OpenLDAP 2.6 on OpenSSL 3.5, `TLSECName` with the
  hybrid group first), `ldap-broken-ecname` (`TLSECName prime256v1`) and
  `ldap-broken-noble` (Ubuntu 24.04, OpenSSL 3.0). A server that refuses
  StartTLS (OpenLDAP without a certificate) ends the run with an error that
  says so.
- STARTTLS for MySQL and MariaDB: `starttls: mysql` in the `server:` section.
  Examples `mysql-good` (MySQL 26.10 prefers the hybrid group by default),
  `mysql-broken-97` (MySQL 9.7 LTS accepts only P-256, P-384 and P-521 even
  on OpenSSL 3.5) and `mariadb-broken-official` (the official MariaDB image
  is built with OpenSSL 3.0). When the server never upgrades the connection
  to TLS, the run now ends with an error that says why (for example a MySQL
  account that does not allow the client's host, or PostgreSQL with `ssl`
  off) instead of reporting failed TLS checks. The usage guide now states the
  application container's 512 MB memory and 256 process limits.
- STARTTLS servers: `starttls: postgres` in the `server:` section makes
  every OpenSSL probe upgrade the connection first (PostgreSQL's
  `SSLRequest`). The peer matrix, invalid key share probes and handshake
  time budget are left out over STARTTLS, and the report's scope says so.
  Examples `postgres-good`, `postgres-broken-groups` (PostgreSQL 18,
  `ssl_groups`) and `postgres-broken-17` (PostgreSQL 17 takes a single
  curve, so it cannot offer the hybrid group even on OpenSSL 3.5).
- Known-answer controls before every TLS server run (server role and monitor
  mode): each client pqassay uses connects to a migrated and a
  classical-only reference server first, and a wrong answer makes the run
  inconclusive (`inconclusive:` error, exit code 2) instead of passing or
  failing the application.

### Changed

- When a client application never sends a ClientHello to the reference
  server (it timed out or exited first), the client checks now say so,
  instead of saying that it does not offer X25519MLKEM768. The result
  records the count in `probe.client_hellos`.
- Compliance report: the certificate chain check is shown as context for
  the ML-DSA signature requirements (CNSA 2.0 ML-DSA-87, OMB 2031
  signatures), the run's `profile` is listed with the run facts, and a
  requirement for which a run produced only context stays "Not shown".
- When a docker command times out (a stalled image build, for example), the
  error now ends with the last 40 lines the command wrote, so it shows the
  step that stalled. It used to say only that the command timed out.
- docs/support-matrix.md: rows for C++, Perl, Dart, Haskell and OpenResty,
  a clients table (Python, Go, Java, .NET, PowerShell, Node.js, curl, PHP,
  Ruby, rustls, Zig) and SSH library rows (Go x/crypto/ssh, SSH.NET, JSch,
  russh, Node.js ssh2). Rows marked "(source)" took their version boundary
  from the released sources.
- `server.proxy-upstream-group` names a TLS 1.2 maximum on the proxy's
  connection to the application ("offered at most TLS 1.2"), with the
  setting to change, instead of only "classical groups": the hybrid group
  exists only in TLS 1.3, so no group list fixes it. Envoy 1.40 does this by
  default for upstream connections (`tls_maximum_protocol_version` is
  `TLSv1_2` for clients).
- The out-of-memory start-up hint now also says that files written to `/tmp`
  count against the application's 512 MB memory limit (`/tmp` is a
  memory-backed tmpfs).

### Fixed

- A client application's 30-second budget no longer includes the time docker
  takes to create its container and attach it to the probe's network. On a
  busy machine that start-up alone could use up the budget, so a working
  application could be reported as never connecting. The time the container took to
  start is now part of the timeout message.
- A client application that ran past the probe timeout kept running after
  pqassay stopped waiting for it; its container is now removed.
- Over STARTTLS (`starttls:`), the known-answer controls ran the Go, rustls,
  Java and BoringSSL clients, whose images such a run does not pull, so a
  PostgreSQL run could end inconclusive on a fresh machine. The controls now
  use the same clients as the checks.
- A missing or stopped Docker daemon is reported as such ("cannot reach the
  Docker daemon ...") before anything is built, instead of as a failed
  build of the application's Dockerfile.
- With `require-signature`, the server role ran the signature policy probe
  twice and reported `server.policy-signature` twice. It now runs once.
- Verified fixes no longer propose a newer base image for a build stage
  whose files are only copied into the final image (such a stage's OpenSSL
  is not the one the application runs with). A build stage still moves
  together with the runtime stage it builds for, so both stay on one
  distribution release.
- `--suggest-fixes` with an `upstream:` section crashed with `KeyError:
  'upstream'` while building the fixed application, so a proxy whose
  upstream settings broke the migration never got a verified fix.
- Client role: a HelloRetryRequest from the reference server was never
  recorded, because the trace parser consumed the flag while pairing it
  with the second ClientHello.
- Client role: the hybrid preference check blamed the group order when the
  group order was right and the first ClientHello carried only a classical
  key share; it now names the key share.
- An unexpected exception inside pqassay no longer ends the run without a result: it is reported as an "internal error" result (exit code 2) with the traceback in the log, and the containers the run started are removed.
- The probe result no longer declares its `certificate` field twice (a merge
  leftover; the second declaration replaced the first).
- `server.proxy-forwarding` quoted HAProxy's failed *client* handshakes,
  logged for pqassay's own probes, as if they were about the application
  behind the proxy, and missed the lines that are. It now quotes only lines
  about the backend: health check "Server ... is DOWN" reasons, "backend
  ... has no server available", and request log lines with a 502, 503 or
  504 from a backend server.
- Waiting for a server application to accept connections no longer aborts
  the run (exit 2) when one readiness attempt stalls for 20 s on a loaded
  machine. A stalled attempt now counts as "not ready yet" and is removed,
  and the wait goes on until the start-up timeout.
- The report's "How this was tested" section no longer says that certificate
  chains are not checked; it says which chain the certificate chain check
  judges and what is still not validated (ML-DSA chains, client
  certificates).
- The "How this was tested" section of the report no longer says that client
  certificates are never checked: they are tested with `client-certificate:
  required` (mutual TLS).
- `tests/run_examples.py` reports an example whose pqassay run wrote no result file as a failure, with the exit code and the last lines of its stderr, instead of crashing the whole shard and hiding the cause.
- When the application exits during start-up, the report gives its exit
  code and, where the output shows it, the restriction that stopped it:
  out of memory (512 MB limit), the read-only root file system, or the
  dropped capabilities (the official nginx image hits the last two).

## [0.1.3] - 2026-12-18

0.1.2 was tagged but never released: the release workflow failed to start
(see Fixed below). 0.1.3 is the first release with these changes.

### Added

- Reverse proxy in the path: an `upstream:` section in pqassay.yml describes
  the application behind a TLS-terminating proxy. pqassay starts it next to
  the proxy (the `server:` section) and the new check
  `server.proxy-forwarding` sends an HTTP request through the proxy over a
  hybrid handshake; a gateway error (502, 503, 504) fails it and the report
  quotes the proxy's upstream log lines. Examples `proxy-good` and
  `proxy-broken-upstream-groups` (nginx with
  `proxy_ssl_conf_command Groups X25519:P-256` in front of an application
  that accepts only `X25519MLKEM768`).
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
