# Field study: post-quantum key exchange in public nginx configurations

Issue #30 asked for evidence that pqlitmus catches migration mistakes that
pass local tests. The obvious source, the PQCMigrate-Bench benchmark
(arXiv 2612.06106, December 2026), turned out to have no TLS tasks, and its
agents' patches are not published. Its two interoperability failures are
already broken examples here: a hybrid SSH secret hashed with SHA3-256
(`ssh-broken-hybrid-secret`, from the SSH.NET task) and a missing fallback
for older peers (`ssh-broken-no-fallback`, `broken-no-fallback`).

This study uses real-world settings instead: the TLS key exchange settings
of public nginx configurations that turn on `X25519MLKEM768`. Each one ran
through the same TLS server checks a pull request gets.

## Method

1. GitHub code search for `ssl_ecdh_curve X25519MLKEM768` on 2026-12-17,
   split by file type (conf, md, j2, template, nix, yml, yaml, sh, Nginx).
   That gave 899 files from default branches, 624 of them with a literal
   `ssl_ecdh_curve` value that contains MLKEM; 10 templated values were
   skipped. Documentation, templates and Ansible roles count like deployed
   configs, because people copy them.
2. From each file: the `ssl_ecdh_curve` value as written (tuple syntax
   included), `ssl_prefer_server_ciphers` (nginx's default is off) and
   `ssl_protocols`. That gave 669 configurations with 148 distinct settings.
   Only the aggregated settings are kept:
   [tools/field-study/nginx-ssl-ecdh-curve.json](../tools/field-study/nginx-ssl-ecdh-curve.json)
   has no repository or file names.
3. Each setting was built into the mutation-corpus server
   (`tests/mutants/server`). That is the server of `examples/good-migration`
   on OpenSSL 3.5, which applies the group list with
   `SSL_CTX_set1_groups_list`, as nginx does for `ssl_ecdh_curve`, plus the
   server preference and protocol versions. pqlitmus then ran its TLS server
   checks on it: `python3 tools/field_study.py tools/field-study/nginx-ssl-ecdh-curve.json`.

This run used the OpenSSL 3.5 and 3.0 peers, the four Go client profiles and
the OpenSSL 4.1 client. The rustls, Java and BoringSSL clients could not be
built where it ran. They can only add failures, not remove any. Full results:
[tools/field-study/results/nginx-ssl-ecdh-curve-2026-12-17.md](../tools/field-study/results/nginx-ssl-ecdh-curve-2026-12-17.md).

## Results

| Result | Configurations |
| --- | --- |
| pass | 446 (67%) |
| fail | 218 (33%) |
| OpenSSL 3.5 rejects the setting | 5 (1%) |

What the failures are:

- **No classical fallback: 112 configurations (17%).** 95 list
  `X25519MLKEM768` alone, the third most common value. Every client without
  post-quantum support fails the handshake, such as OpenSSL 3.0 or Go with
  `tlsmlkem=0`. A local test with a current browser or curl passes. This is
  the "works on my machine" failure the issue asked for.
- **No NIST curve: 94 more configurations fail only because no P-256 is
  left**, for example `X25519MLKEM768:X25519`, the fourth most common
  value. Clients in FIPS mode and many embedded TLS stacks offer only NIST
  curves, and they cannot connect. In total, 207 configurations (31%) lock
  out a client that has only P-256 and P-384.
- **The hybrid group is not what a hybrid-capable client gets: 24
  configurations (4%).** Seven use OpenSSL's tuple syntax the wrong way
  round, with a classical group in the first tuple (for example
  `prime256v1/X25519MLKEM768:X25519`), so the server picks the classical
  group even when both sides support the hybrid. The others are:
  - pure `MLKEM768`/`MLKEM1024` lists;
  - `DEFAULT:-X25519MLKEM768`;
  - a classical group first with server preference on;
  - seven configurations whose `ssl_protocols` leaves out TLS 1.3, where no
    TLS 1.2 handshake can use ML-KEM.
- **Hybrid not enforced (warning): 462 configurations (69%).** 575
  configurations use a flat list, and 455 of those let a hybrid-capable
  client that sends an X25519 key share first stay on X25519. OpenSSL's
  tuple syntax (`X25519MLKEM768/X25519:P-256`) would move it to the hybrid
  group. pqlitmus reports this as a warning, or as a failure with
  `strict: true`. Of the 94 configurations with tuples, 83 pass every check.
- **Rejected settings: 5 configurations** use oqs-provider group names
  (`p384_mlkem768`, `x25519_mlkem512`, frodo, bike) or `auto`, which OpenSSL
  3.5 does not accept without oqs-provider. nginx would not start.

## Caveats

- The settings come from files, not from running servers. A setting in
  documentation may never have been deployed. `ssl_prefer_server_ciphers`
  and `ssl_protocols` are read per file, so a file with several server
  blocks is approximated.
- nginx was modelled with OpenSSL 3.5. Distributions that build nginx
  against another OpenSSL can behave differently. For example, OpenSSL 3.0
  rejects `X25519MLKEM768` outright.
- 18 configurations target a CNSA 2.0-style policy (`SecP384r1MLKEM1024`
  or `MLKEM1024` first). pqlitmus's default interoperability check expects
  `X25519MLKEM768`. Such a team would set `require-group`, which changes
  that one verdict but not the fallback failures.
- The verdicts are pqlitmus's own. What each peer does is checked by the
  examples and the mutation corpus, not by this study.

## Rerun

```sh
python3 tools/field_study.py tools/field-study/nginx-ssl-ecdh-curve.json \
  --markdown-out results.md --json-out results.json
```
