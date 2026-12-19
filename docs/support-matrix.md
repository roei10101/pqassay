# Language and server support matrix

pqassay does not need to know your language. It builds your Dockerfile,
runs the image and performs real TLS handshakes against it, so any stack
that runs in a Linux container works. What differs between stacks is
**whether they offer the hybrid `X25519MLKEM768` key exchange by default,
from which version, and which setting most often removes it**. That is
what this page records.

Every row below was checked by running the stack's official container
image against OpenSSL 3.5 and the rest of the peer matrix, and each has a
good example and at least one broken example in [`examples/`](../examples)
that the self-test runs on every change (see [examples.md](examples.md)).
Versions were checked in December 2026. "Hybrid from" is the first release
we saw offering `X25519MLKEM768` without any configuration; where we did
not test every release in between, the row says which ones we tested.

## Application servers and runtimes

| Stack | TLS done by | Hybrid by default from | What usually breaks it | Examples |
| --- | --- | --- | --- | --- |
| Go `net/http`, `crypto/tls` | Go's `crypto/tls` | Go 1.24 | a `CurvePreferences` list from older hardening guides; `GODEBUG=tlsmlkem=0`; a `go.mod` go line older than 1.24 (Go then defaults `tlsmlkem` to 0) | `go-net-http-*` |
| Python `ssl` (and servers on it: uvicorn, gunicorn, `http.server`) | the OpenSSL Python is linked against | OpenSSL 3.5 in the image: `python:3.13` (trixie) has 3.5.9, `python:3.13-*-bookworm` has 3.0.22 | `ctx.set_ecdh_curve(...)`; bookworm or older base images | `python-ssl-*` |
| Node.js `https`, `tls` | OpenSSL bundled with Node | Node 22.24 and 24 bundle OpenSSL 3.5.10 and offer it; Node 20 bundles 3.0.19 and does not | `ecdhCurve: "X25519:prime256v1:secp384r1"` | `node-https-*`, `node-tls-client-*` |
| Deno `Deno.serve` | rustls | Deno 2.4.2 (2.0.6 to 2.4.1 do not) | an old pinned Deno; there is no group setting. Deno's `node:https` ignores `ecdhCurve` | `deno-*` |
| Bun `Bun.serve`, `node:https` | BoringSSL | Bun 1.4.1 (1.1.45 to 1.4.0 do not) | `ecdhCurve` in Node.js code run on Bun (Bun honours it) | `bun-*` |
| .NET / ASP.NET Core Kestrel on Linux | the system OpenSSL | `aspnet:10.0-resolute` (Ubuntu 26.04, OpenSSL 3.5); the default `10.0` tag is Ubuntu 24.04 with OpenSSL 3.0 | the default image tag | `dotnet-kestrel-*` |
| Java `HttpsServer`, and any server on SunJSSE | the JDK (SunJSSE) | Java 25.0.5 (October 2026 update) and Java 27; not in 25.0.1 to 25.0.4 or Java 21.0.13 | `-Djdk.tls.namedGroups=...` from older hardening; Java 21 | `java-https-*` |
| Kotlin / Java on Spring Boot (embedded Tomcat) | SunJSSE by default; OpenSSL through `tomcat-coyote-ffm` on Java 22+ | as Java; with Tomcat's OpenSSL binding, any Java from 22 with OpenSSL 3.5 in the image | Java 21; Tomcat's OpenSSL binding needs unversioned `libssl.so`/`libcrypto.so` links in JRE images | `kotlin-spring-boot-*` |
| Rust with rustls | rustls with a crypto provider | rustls 0.23.49 with the default `aws-lc-rs` provider (tested version) | the `ring` provider, which has no ML-KEM; rustls only logs a deprecation warning | `rust-rustls-server-*`, `rust-rustls-client-*` |
| PHP (mod_php on Apache httpd, or behind nginx) | Apache `mod_ssl` or nginx, with the system OpenSSL | `php:8.5-apache` (trixie, OpenSSL 3.5.9); `-bookworm` has 3.0.22 | bookworm tags; `SSLOpenSSLConfCmd Curves ...` | `php-apache-*` |
| Ruby on Puma (Rails, Sinatra, Rack) | Puma's MiniSSL on the system OpenSSL | `ruby:4.0` (trixie, OpenSSL 3.5.10); bookworm images have 3.0 | bookworm images; Puma has no group setting | `ruby-puma-*` |
| Elixir and Erlang (Phoenix with Bandit or Cowboy, Plug, Ranch) | Erlang/OTP `ssl` | OTP 29 (ssl 11.7 and later). OTP 28.5 implements and enables it but ranks it last, so most clients still get `x25519` | OTP 28; a `supported_groups` list. Plug's `cipher_suite: :strong` only sets `eccs` and does not affect TLS 1.3 | `elixir-ssl-*` |
| gRPC on gRPC core (tested: Python `grpcio`) | BoringSSL bundled in the grpcio wheels | grpcio 1.83 (tested: 1.86.1; 1.82.0 does not). gRPC core sets `X25519MLKEM768:X25519:P-256:P-384:P-521` as one list, so a client whose first key share is X25519 gets X25519 (key-share warning) | grpcio 1.82 and older: gRPC core set a single ephemeral curve, P-256, so BoringSSL accepts only P-256, not even X25519. gRPC checks ALPN only after the handshake, so pqassay needs no gRPC-specific setting | `python-grpc-*` |
| Swift on SwiftNIO (Vapor, Hummingbird) | BoringSSL bundled in swift-nio-ssl | swift-nio-ssl 2.39.1 (tested version) with `curves` left unset | a `curves` list without `.x25519_MLKEM768` | `swift-nio-*` |
| C and C++ on OpenSSL (including Boost.Asio) | OpenSSL | OpenSSL 3.5 | `SSL_CTX_set1_groups_list` with a pre-PQC list; OpenSSL 3.0 base images | baseline and `broken-*` examples |

## Web servers and proxies

| Server | TLS done by | Hybrid by default from | What usually breaks it | Examples |
| --- | --- | --- | --- | --- |
| nginx | the system OpenSSL | nginx built with OpenSSL 3.5 (tested: Ubuntu 26.04 package) | `ssl_ecdh_curve X25519:prime256v1:secp384r1` | `nginx-*` |
| Apache httpd | `mod_ssl` on the system OpenSSL | httpd built with OpenSSL 3.5 (tested: 2.4.71 on Debian 13, OpenSSL 3.5.9) | `SSLOpenSSLConfCmd Curves ...` | `php-apache-*` |
| HAProxy | the OpenSSL it is built with | `haproxy:3.2-trixie` (OpenSSL 3.5.9) with no `curves` setting | `ssl-default-bind-curves X25519:prime256v1:secp384r1` | `haproxy-*` |
| Envoy | BoringSSL | Envoy 1.40; 1.34 to 1.39 default to `X25519` and `P-256` only | Envoy 1.39 or older; `ecdh_curves: [X25519, P-256]` | `envoy-*` |
| Caddy | Go `crypto/tls`, with Caddy's own default curves | Caddy 2.10; 2.9 overrides Go's defaults and cannot name the hybrid | `curves x25519 secp256r1 secp384r1` | `caddy-*` |
| Traefik | Go `crypto/tls` | Traefik 3.8 (tested), with Go's defaults | `curvePreferences: [CurveP256, X25519]`; following Traefik's own start-up warning to go post-quantum only, which locks out every client without it | `traefik-*` |

Many generated configurations carry the line
`X25519:prime256v1:secp384r1`: the Mozilla SSL Configuration Generator
recommended it until guidelines 5.8 (May 2026), which added
`X25519MLKEM768`. Regenerated configs use a flat list
(`X25519MLKEM768:X25519:prime256v1:secp384r1`), which works but gets a
key-share preference warning; deleting the line and keeping OpenSSL's
defaults avoids that.

## SSH

| Stack | Hybrid by default from | Examples |
| --- | --- | --- |
| OpenSSH | `mlkem768x25519-sha256` from OpenSSH 10.0 (9.x has only `sntrup761x25519`) | `ssh-*`, `ssh-client-*` |
| paramiko | paramiko 5.1 with cryptography 51 (with cryptography 47 it silently drops the hybrid) | `python-paramiko-client-*` |

## Known warnings on good migrations

Some stacks negotiate the hybrid with every client that offers it but
accept a client's first `X25519` key share instead of asking for the
hybrid with a HelloRetryRequest. pqassay reports this as a warning (a
failure with `strict: true`): SunJSSE (Java and Spring Boot on it),
Erlang/OTP `ssl`, and Deno. SunJSSE also answers an invalid hybrid key
share with a ServerHello, which the invalid-share check warns about. With
OpenSSL 3.5's default groups (nginx, Apache, HAProxy, Python, Node.js,
PHP, Ruby, .NET, and Tomcat on OpenSSL) neither warning appears.

## Not covered yet

- **C++ frameworks other than plain OpenSSL** and **Ktor/Netty with
  netty-tcnative**: not tested yet. pqassay checks them
  like any other image; there is just no example or verified version row.
- **Windows Server and IIS (SChannel)**: pqassay runs Linux containers
  only.
- **Managed load balancers and CDNs** (AWS ALB, Cloudflare, Azure Front
  Door): they are not built from your repository, so pqassay cannot run
  them. Test the service behind them, and scan the public endpoint with a
  live scanner.
