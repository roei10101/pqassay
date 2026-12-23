# Quick start: check a TLS server's post-quantum migration

This takes about five minutes if your server already builds with Docker. The
example uses nginx; any TLS server works the same way.

## 1. Make sure the server image starts on its own

pqassay builds your image, starts it with no network access except the test
clients, and connects to one port. The image must:

- start the TLS server in the foreground when run with no arguments;
- listen on a fixed port inside the container;
- have a certificate inside the image (any self-signed one: the test clients
  do not verify it);
- run without root and without a writable root file system (only `/tmp` is
  writable).

See [`examples/nginx-good-migration`](../examples/nginx-good-migration) for a
complete nginx image that meets these points.

## 2. Add `pqassay.yml` next to the Dockerfile

```yaml
# yaml-language-server: $schema=https://raw.githubusercontent.com/roei10101/pqassay/main/schema/pqassay.schema.json
version: 0
server:
  dockerfile: Dockerfile
  context: .
  port: 8443
```

## 3. Try it locally

You need Docker and Python 3.10 or later:

```sh
git clone --depth 1 --branch v0.3.0 https://github.com/roei10101/pqassay /tmp/pqassay
python3 /tmp/pqassay/checks/pqassay.py --config pqassay.yml
```

Before the migration, interoperability and downgrade fail: your server does
not offer `X25519MLKEM768` yet.

## 4. Migrate

For nginx built with OpenSSL 3.5 or later:

```nginx
ssl_ecdh_curve "X25519MLKEM768 / X25519:P-256";
```

The `/` matters. It puts the hybrid group in a group of its own, so a client
that supports the hybrid group but sent only an X25519 key share is asked for
the hybrid one instead of getting X25519. With a flat list
(`X25519MLKEM768:X25519:P-256`) pqassay passes with a warning, and fails
with `strict: true` ([`examples/nginx-weak-flat-list`](../examples/nginx-weak-flat-list)).

Keep a classical group in the list: clients without post-quantum support
(OpenSSL 3.0, Java 21 and many embedded stacks) must still connect. pqassay
checks that with an OpenSSL 3.0 client and with classical-only Go, rustls and
Java clients.

Run step 3 again: every check should pass.

## 5. Gate pull requests

Add the workflow from the usage guide's
[secure mode](usage.md#recommended-secure-mode-pull_request_target)
section. On a public repository, first allow `pull_request_target` for
that workflow
([how](usage.md#public-repositories-allow-pull_request_target-first)).
From then on every pull request gets a comment that says whether the
migration still works, and why not if it does not.
