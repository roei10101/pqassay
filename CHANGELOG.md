# Changelog

All notable changes to pqlitmus are listed here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/) and versions follow
[Semantic Versioning](https://semver.org/). The release workflow publishes the
section of a version as its release notes, so every release needs one.

## [Unreleased]

First public version. Everything below is tested by an example in
`examples/` that the check must pass or catch, run on every pull request.

### TLS 1.3 with X25519MLKEM768

- Application as a TLS server: interoperability with OpenSSL 3.5 offering
  only the hybrid group, classic fallback for an OpenSSL 3.0 client without
  post-quantum support, no downgrade when both sides support the hybrid
  group, and hybrid preference when the client's first key share is
  classical (warning; failure with `strict: true`).
- Peer matrix for the server role: Go `crypto/tls` and rustls, each with its
  default and classical-only settings, plus Java 27 (hybrid support) and
  Java 21 (none) with their defaults.
- Application as a TLS client: interoperability, classic fallback and no
  downgrade against OpenSSL 3.5 and 3.0 reference servers. The result comes
  from the server's own handshake trace, not only from the client's exit code.

### SSH key exchange

- Application as an SSH server: interoperability with an OpenSSH 10 client
  offering only `mlkem768x25519-sha256`, classic fallback for OpenSSH 8.9, no
  downgrade, and a warning for OpenSSH 9.x clients. A wrong hybrid shared
  secret is detected.

### Running it

- GitHub Action with a PR comment, a job summary and `result`, `report-path`
  and `json-path` outputs.
- Secure mode for `pull_request_target`: workflow, action and configuration
  come from the base branch; the pull request's code is only a build context.
- Optional comparison with the base branch (`compare-base`).
- The application runs in a container with no network access beyond the
  reference peers, no capabilities, a read-only root file system and no
  secrets. Output from the pull request cannot inject Markdown into the
  report or issue workflow commands.
- Prebuilt reference images on GHCR, tagged by a hash of their build files.
- Versioned JSON result (`schema/result.schema.json`) and a JSON Schema for
  `pqlitmus.yml` for editor completion.
- Every report ends with the commands to rerun the same checks locally.

### Not covered yet

- Active attackers on the network (the downgrade checks look at what honest
  peers negotiate).
- ML-DSA and other post-quantum signatures, and known-answer tests.
- The application as an SSH client.
