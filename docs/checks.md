# What pqassay checks

Every check below ships with an example it must pass or catch
([docs/examples.md](examples.md)); the self-test runs all of them on every
pull request.

## Overview

Two protocols:

- **TLS 1.3 with the hybrid group `X25519MLKEM768`**. The application can be
  tested as a TLS **server**, as a TLS **client**, or both.
- **SSH key exchange with `mlkem768x25519-sha256`** (RFC 10042). The
  application can be tested as an SSH **server**, as an SSH **client**, or
  both.

Application as a server:

| Check | Reference peer | Passes when |
| --- | --- | --- |
| Interoperability | OpenSSL 3.5 client offering only `X25519MLKEM768` | TLS 1.3 handshake completes with `X25519MLKEM768` |
| Classic fallback | OpenSSL 3.0 client (no PQC) | TLS 1.3 handshake completes with a classical group |
| No downgrade | OpenSSL 3.5 client, default settings | the negotiated group is `X25519MLKEM768` |
| Key-share preference (warning; failure with `strict: true`) | OpenSSL 3.5 client listing `X25519` first but supporting `X25519MLKEM768` | the server still selects `X25519MLKEM768` |
| Rejects invalid hybrid key shares (warning; failure with `strict: true`; only if interoperability passes) | hand-built ClientHellos offering only `X25519MLKEM768`: a valid share (control), an ML-KEM key with a coefficient of 4095, and a share one byte short | the server answers both invalid shares with an alert |
| Fresh key exchange on every connection (warning; failure with `strict: true`; only if interoperability passes) | two OpenSSL 3.5 connections: the second resumes the first's session ticket and also allows resumption without a key exchange (`psk_ke`) | a resumed connection still runs a key exchange, and the server's ephemeral X25519 share differs between the connections |
| Clients that send ALPN *(unreleased)* (reported only when it fails; not over STARTTLS) | OpenSSL 3.5 client, default settings, offering ALPN `h2,http/1.1` as browsers and HTTP libraries do | when the same client without ALPN gets `X25519MLKEM768`, this one gets it too. A handshake refused for its ALPN (`no_application_protocol`, a server without HTTP) is not judged |
| ClientHello split across TLS records *(unreleased)* (reported only when it warns; warning, failure with `strict: true`) | OpenSSL 3.5 client, default settings, writing TLS records of at most 512 bytes (`-max_send_frag 512`), which sends the hybrid ClientHello in three | when the same client sending the ClientHello in one record gets `X25519MLKEM768`, this one gets it too |
| Other TLS ports *(unreleased)* (reported only when another port speaks TLS or QUIC; warning, failure with `strict: true`) | OpenSSL 3.5 client, default settings, to every other TCP port the application listens on outside loopback, and with QUIC (`s_client -quic`, ALPN `h3`) to every UDP port other than `quic-port` (at most 10 ports, each given up after 10 seconds) | every other port that completes a TLS or QUIC handshake gives an ML-KEM group |
| Proxy forwarding (only with an `upstream:` section, see [Behind a reverse proxy](#behind-a-reverse-proxy-optional)) | OpenSSL 3.5 client offering only `X25519MLKEM768`, sending one HTTP/1.1 request | the proxy answers with something other than a gateway error (502, 503, 504) |
| Proxy upstream group (only with `upstream:`; warning, failure with `strict: true`) | OpenSSL 3.5 server with default groups in the application's place | the proxy's ClientHello to the application offers a post-quantum group |

The other probes send no ALPN. A server, or a router in front of it, can
pick its TLS listener by the ALPN protocols in the ClientHello (nginx stream
with `ssl_preread` and `$ssl_preread_alpn_protocols`, Envoy filter chains
matched on `application_protocols`, HAProxy or Traefik rules on ALPN), so a
migration of only the listener that clients without ALPN reach would pass
while every browser keeps a classical group. The check
`server.alpn-route` catches that (`examples/nginx-broken-alpn-route`).
A classical group with ALPN fails only when it repeats: both probes run
once more, so one odd handshake (a load balancer with an old and a new
backend) is not a failure. "How this was tested" always says what the client
with ALPN got, including "not judged" and why (a refused ALPN, a handshake
that did not complete, answers that changed on the repeat). A fix counts as
verified for this check, and the base comparison counts it as fixed, only
when the run judged the route and found the hybrid group.

*(unreleased)* The other probes also send the ClientHello in one TLS record.
TLS lets a client split it across several (RFC 8446, section 5.1), and the
hybrid key share makes it about 1.5 KB, so a client that writes small
records now sends it in several where a classical ClientHello fitted in one.
A server or proxy that reads the first record itself, before its TLS
library does (to route by SNI or pick a certificate), can drop such a
client. `server.split-records` sends the same default ClientHello in
512-byte records and warns when the server drops it or picks another group
there, confirmed by a second try like the ALPN check; it is a warning
because few clients write records this small. Verified on 2027-01-01:
Apache Tomcat 10.1.63, 11.0.30 and 9.0.125 (the newest releases of each
line, on Java 21 and 25, and embedded in Spring Boot 4.2 with both JSSE and
Tomcat's OpenSSL binding) close the connection, while a plain SunJSSE
`HttpsServer` on Java 27 completes the handshake; Tomcat's changelog lists
the fix for 10.1.64, 11.0.31 and 9.0.126, not released on that date
(`examples/tomcat-weak-split-records`). lighttpd, nghttpx, stunnel,
Dovecot (IMAP and SMTP over STARTTLS), etcd and the 20 server stacks
tested on 2026-12-21 accept it, and so do SNI routers that read the
ClientHello themselves: nginx stream with `ssl_preread`, HAProxy 3.2 with
`req.ssl_sni`, Envoy 1.40 with `tls_inspector` and `server_names`, and
Traefik 3.8 with a TCP `HostSNI` router in passthrough (checked on
2027-01-02). "How this was tested" always says what the
split ClientHello got, including "not judged" and why.

The probes connect to the one port in `pqassay.yml`, but an application can
listen on more: an admin or metrics endpoint with TLS of its own, a second
nginx `server` block (nginx's `ssl_ecdh_curve` is per listening socket),
a second daemon, an HTTP/3 listener (Caddy turns one on by default; browsers
switch to it after an `Alt-Svc` header). *(unreleased)* After the probes, a
helper container that shares the application's network namespace reads
`/proc/net/tcp`, `tcp6`, `udp` and `udp6`, and every other port bound
outside loopback gets one handshake: TLS for TCP ports, QUIC for UDP ports
other than `quic-port`. A UDP port that answers QUIC gets the advice to set
`quic-port` (`examples/nginx-weak-quic-listener`: the TCP listener is
migrated, the HTTP/3 one is not). `server.other-ports` (`ssh-server.other-ports` for the SSH server
role, with the OpenSSH 10.2 client) lists each port that speaks the
protocol and warns when one gives a classical key exchange
(`examples/nginx-weak-second-port`, `examples/ssh-weak-second-daemon`). It
is a warning, a failure with `strict: true`, because pqassay cannot tell
whether clients reach that port in production. *(unreleased)* A port that
stays classical on purpose can be listed in `classical-ports`
(docs/usage.md): it is then shown as classical on purpose without a
warning, and an entry that is no longer classical or no longer open gets a
stale note (`examples/nginx-good-legacy-port`). *(unreleased)* With
`starttls:` set, a TCP port that does not answer TLS from the first byte
gets a second handshake that upgrades in the same protocol first, so a mail
server's other STARTTLS port (SMTP's port 25 next to submission on 587,
which can have its own TLS settings) is judged too and shown as
"STARTTLS smtp" (`examples/smtp-weak-second-listener`); a STARTTLS port of
another protocol is not tried. Ports that do not speak the
protocol (plain HTTP, metrics, a STARTTLS port when `starttls:` is not set
or names another protocol; DNS, syslog
or WireGuard over UDP) are only listed under "How this was tested" (`server_other_ports`,
`ssh_server_other_ports` in the result's environment), with ports past the
first 10, which are not probed (TCP and UDP share the limit). A UDP socket
that a client bound without connecting looks like a listener; UDP ports in
the ephemeral range (32768 to 60999) are probed last and marked as perhaps a
client socket. A port that asks for a client certificate is
judged by the key exchange it chose before asking. The sockets are read once,
after the probes: a port opened later or only on demand is not seen. Silent
ports are given up after 10 seconds, four at a time, so the search adds at
most about 30 seconds.

When the interoperability check fails, pqassay also offers each other
post-quantum group OpenSSL 3.5 implements (`SecP256r1MLKEM768`,
`SecP384r1MLKEM1024`, `MLKEM768`, `MLKEM1024`) on its own and names the ones
the server accepts. A server that only offers a NIST-curve hybrid, for
example for a FIPS or CNSA 2.0 policy, gets post-quantum key exchange with
Go 1.27 clients but not with BoringSSL (Chrome), rustls, Java 27 or default
OpenSSL 3.5 clients, which offer `X25519MLKEM768` only. In the client role,
the interoperability check lists the groups the application offered in its
ClientHello and explains the same case from the other side: only Go servers
accept the NIST-curve hybrids by default.

### ML-DSA certificates (application as a server)

If the server signs the handshake with ML-DSA for a default OpenSSL 3.5
client, pqassay adds one check:

| Check | Reference peer | Passes when |
| --- | --- | --- |
| Classical certificate for clients without ML-DSA | OpenSSL 3.5 client offering only classical signature algorithms | the handshake completes with a classical signature |

Most clients cannot verify ML-DSA yet. Against a server with only a
self-signed ML-DSA-65 certificate, the rustls 0.23 (aws-lc-rs) and BoringSSL
clients connect, but the Go 1.27, Java 27 and 21, and OpenSSL 3.0 clients
fail. Go 1.27 does support ML-DSA handshake signatures, but leaves ML-DSA out
of `signature_algorithms_cert` ([go.dev/issue/82536](https://go.dev/issue/82536)),
so an OpenSSL server will not send it a certificate that an ML-DSA key
signed. Checked with the pinned Go 1.27.5 peer: an ML-DSA-65 certificate
issued by a P-256 CA works, a self-signed ML-DSA-65 one does not. Serve
a classical certificate next to the ML-DSA one (OpenSSL keeps one per key
type; nginx accepts several `ssl_certificate` directives), and the TLS
library picks the one each client supports. When this check fails, the
failed fallback and peer matrix handshakes say that the certificate alone
explains them. Servers without an ML-DSA certificate get no extra probe.

### Policy: a required ML-DSA signature (optional)

A team whose policy needs post-quantum server authentication (for example
ML-DSA-87 under CNSA 2.0) names the scheme with `require-signature` in the
`server:` or `client:` section: `mldsa44`, `mldsa65` or `mldsa87`, the TLS 1.3
signature scheme names (draft-ietf-tls-mldsa), which are also OpenSSL's.

| Check | Reference peer | Passes when |
| --- | --- | --- |
| Server: policy signature | OpenSSL 3.5 client offering the required scheme first, then the classical ones | the server signs the handshake with the required scheme |
| Client: policy signature | OpenSSL 3.5 server whose CA and certificate both use the required scheme; the application trusts only that CA | the application completes the handshake and the server's CertificateVerify used the required scheme |

The server check names the certificate's key type and the algorithm its
issuer signed it with. When the certificate was signed with ML-DSA, it adds
the Go note above: Go 1.27 clients then get the classical certificate, if
the server has one, which the certificate fallback check makes sure of.
The client check fails a client that leaves ML-DSA out of its signature
schemes (`client-mldsa-broken-sigalgs`), and, for the reason above, Go 1.27
clients. Not covered: composite ML-DSA certificates (RFC 10073; no TLS
peer pqassay uses supports them, and the TLS code points are still a
draft), and SSH (OpenSSH has no ML-DSA host keys).

### QUIC and HTTP/3 (optional)

HTTP/3 runs TLS 1.3 inside QUIC, over UDP, and many servers set it up
apart from their TCP listener. With `quic-port` in the `server:` section
(the UDP port inside the container, often the same number as `port`),
pqassay repeats three handshakes over QUIC with OpenSSL 3.5's QUIC client
(`s_client -quic`, ALPN `h3`):

| Check | Reference peer | Passes when |
| --- | --- | --- |
| QUIC interoperability | OpenSSL 3.5 QUIC client offering only `X25519MLKEM768` | the QUIC handshake completes with it |
| QUIC default client gets the hybrid group | default OpenSSL 3.5 QUIC client | it gets `X25519MLKEM768` |
| QUIC classical fallback | OpenSSL 3.5 QUIC client offering only `X25519` and `P-256` | the handshake completes |

A hybrid ClientHello (about 1.4 KB) does not fit in one 1200-byte QUIC
Initial packet, so the client sends it in two; the interoperability check
says how many it took, and a server that cannot reassemble them fails it.
When the TCP checks pass but a QUIC check fails, the report says that the
QUIC listener uses other TLS settings. The probe reads the handshake from
OpenSSL's trace and counts it as completed once the client sent its
Finished and the server did not close the connection with an error.

Two quic-go HTTP/3 clients (quic-go 0.66 on Go 1.27.5, `reference/quic-go`)
join the peer matrix for the QUIC port: one with Go's defaults, which offer
`X25519MLKEM768`, and one with only X25519, P-256 and P-384. They are left
out in mutual TLS mode, as they cannot present a client certificate. Not
covered yet: quiche and browser QUIC stacks.

For an application that is a QUIC (HTTP/3) client, set `quic: true` in the
`client:` section. The application then connects to a quic-go HTTP/3
server instead of the OpenSSL TCP servers, with the same environment
(`$PQASSAY_HOST`, `$PQASSAY_PORT` as a UDP port, `$PQASSAY_CA_FILE`), and
must exit 0 only if the request succeeded:

| Check | Reference server | Passes when |
| --- | --- | --- |
| Client: QUIC interoperability | quic-go accepting only `X25519MLKEM768` | the application connects |
| Client: QUIC server without PQC | quic-go accepting only X25519 and P-256 | the application connects |
| Client: QUIC default server gets the hybrid group | quic-go with Go's defaults | the connection uses `X25519MLKEM768` |

The quic-go server reports the group of each QUIC connection it accepts.
`quic: true` cannot be combined with `require-group`, `require-signature`
or `client-certificate` yet. Examples: `quic-go-client-good` and
`quic-go-client-broken-curve-preferences`.

### gRPC (optional)

A gRPC server needs no setting: gRPC checks ALPN only after the TLS
handshake, so the TCP probes work as for any TLS server (examples
`python-grpc-good` and `python-grpc-broken-1.82`). A gRPC client cannot
talk to the OpenSSL test servers, which speak HTTP/1.0, so for one set
`grpc: true` in the `client:` section. The application then calls a
grpc-go server (`reference/grpc-go`, grpc-go 1.86 on Go 1.27.5) at
`$PQASSAY_HOST:$PQASSAY_PORT`, trusting `$PQASSAY_CA_FILE`; every method of
every service returns an empty message, so any unary call works. The
three checks are those of `quic: true`, with grpc-go servers:
`client.grpc-interop` (hybrid only), `client.grpc-fallback` (X25519 and
P-256 only) and `client.grpc-downgrade` (Go's defaults; must get
`X25519MLKEM768`). The server prints the group of every TLS handshake it
completes. `python-grpc-client-broken-1.82` fails interop and downgrade:
grpcio 1.82 and older offer only P-256. `caddy-broken-curves/pqassay.quic.yml`
fails the QUIC checks as it fails the TCP ones.

### Mutual TLS: client certificates (optional)

With `client-certificate: required` in the `server:` section, the
application is started with throwaway client CAs in `$PQASSAY_CLIENT_CA_FILE`
(see [usage.md](usage.md)). Every OpenSSL probe presents a P-256 client
certificate, so the other checks keep working, and two checks are added:

| Check | Reference peer | Passes when |
| --- | --- | --- |
| Client certificate required | OpenSSL 3.5 client without a certificate, compared with the same client presenting the P-256 one | the client without a certificate is refused and the one with it is let in |
| Accepts an ML-DSA client certificate | OpenSSL 3.5 client whose certificate, CA and CertificateVerify use ML-DSA-65 | it is let in like the P-256 client; a warning otherwise, a failure with `strict: true` |

A server can refuse a client in the TLS handshake (an alert), or complete
the handshake and refuse the request: nginx with `ssl_verify_client on`
answers `400 Bad Request`. So these three probes also send an HTTP/1.0
`GET /` and record the status line. A client counts as refused when the
handshake fails or is followed by an alert within 3 seconds, or when its
HTTP answer differs from the one the P-256 client got (or it gets none). A
server that is not HTTP and refuses clients only after the handshake, in
its own protocol, looks the same as one that let them in: the check then
fails, and says what it saw. `nginx-mtls-broken-optional`
(`ssl_verify_client optional`) fails the first check;
`nginx-mtls-weak-no-mldsa` (`ssl_conf_command ClientSignatureAlgorithms`
without ML-DSA) gets the warning.

The ML-DSA check is a warning by default because few clients have ML-DSA
certificates today; a server that cannot take one, though, blocks every
client from moving to post-quantum authentication. rustls, Java and
BoringSSL peers are left out of the peer matrix in this mode (the report
lists them), since pqassay's builds of them cannot present a client
certificate.

With `client-certificate: required` in the `client:` section, the
application gets a throwaway client certificate in
`$PQASSAY_CLIENT_CERT_FILE` and `$PQASSAY_CLIENT_KEY_FILE`, and every OpenSSL
reference server requires it. The trace of the server shows whether the
application sent a certificate and how it signed:

| Check | Reference peer | Passes when |
| --- | --- | --- |
| Client: presents its client certificate | default OpenSSL 3.5 server that requires a certificate from the P-256 client CA | the application authenticates and completes the handshake |
| Client: authenticates with an ML-DSA client certificate | OpenSSL 3.5 server that requires a certificate from an ML-DSA-65 CA; the application gets an ML-DSA-65 certificate | the application signs its CertificateVerify with ML-DSA-65; a warning otherwise, a failure with `strict: true` |

When the application sends no certificate, the failed interoperability,
fallback and downgrade checks say so too, so they are not read as key
exchange problems. `client-good-migration/pqassay.mtls.yml` (a client that
ignores the certificate) fails the first check; `client-mtls-weak-no-mldsa`
(signature algorithms without ML-DSA: OpenSSL then silently sends no
certificate) gets the warning. The peer matrix servers do not ask for a
client certificate in this mode.

### Certificate chain (application as a server)

pqassay reads the certificates the server sends to a client without ML-DSA,
which is what browsers get today (`openssl s_client -showcerts` with
classical signature algorithms), and judges each one:

| Finding | Result |
| --- | --- |
| A certificate in the chain has expired | fail |
| An RSA key shorter than 2048 bits | fail |
| A certificate signed with SHA-1 or MD5 (self-signed roots excepted) | fail |
| A CA certificate in the chain has an ECDSA P-256 key | warn (fail with `strict: true`) |
| The issuer the server does not send signed with `ecdsa-with-SHA256`, so it probably has a P-256 key | warn (fail with `strict: true`) |
| A certificate is not valid yet | fail |
| A certificate has an empty issuer name (RFC 5280 requires one; Java refuses to parse it) | fail |
| The leaf has less than 14 days or a third of its lifetime left, whichever is shorter (so short-lived certificates that renew on schedule do not warn) | warn (fail with `strict: true`) |

Chrome plans to stop trusting ECDSA P-256 CA keys on 2027-03-15 and to show
a full-page warning for sites whose chain goes through one
([Google, "Keeping HTTPS connections safe in Chrome"](https://blog.google/security/keeping-https-connections-safe-in-chrome/)). This applies only to chains
that end at a root in the Chrome Root Store; Chrome will not block P-256 CAs
of locally trusted private PKIs, which is why the finding is a warning. The
P-256 key of the leaf itself is fine. The details also list every
certificate (key, signature algorithm, expiry) and whether any of them uses
ML-DSA.

A lone self-signed certificate, which most test setups use, is not judged
and the check is left out of the report. Monitor mode runs the same check
against live endpoints, which is where certificates expire. Examples:
`nginx-cert-chain-good`, `nginx-cert-chain-weak-p256-ca` (with
`pqassay.strict.yml`), `nginx-cert-chain-broken-expired`,
`nginx-cert-broken-empty-issuer`.

### Policy: a required post-quantum group (optional)

A team whose policy needs a specific group (for example ML-KEM-1024 under a
CNSA 2.0-style policy, or a NIST-curve hybrid in a FIPS stack) names it with
`require-group` in the `server:` or `client:` section. Allowed values:
`X25519MLKEM768`, `SecP256r1MLKEM768`, `SecP384r1MLKEM1024`, `MLKEM768`,
`MLKEM1024`. pqassay then adds one check per role, and the failure names the
required and the negotiated group:

| Check | Reference peer | Passes when |
| --- | --- | --- |
| Server: policy group | OpenSSL 3.5 client offering only the required group, then one offering the required group first (with its key share), `X25519MLKEM768` and `X25519` | both handshakes use the required group |
| Client: policy group | OpenSSL 3.5 server accepting only the required group, then one accepting it, `X25519MLKEM768`, `X25519` and `P-256` and following the client's preference | the application connects and uses the required group both times |

The second probe catches a server that accepts the policy group but lists it
in a later tuple than `X25519MLKEM768`: OpenSSL then moves a client that
prefers the policy group to `X25519MLKEM768` with a HelloRetryRequest. Put
both hybrids in the first tuple, e.g. `SecP384r1MLKEM1024:X25519MLKEM768 /
X25519:P-256`: policy clients get ML-KEM-1024, and browsers and other default
clients keep `X25519MLKEM768`. The other checks are unchanged, so a server
with only the policy group still fails interoperability with the clients
that offer `X25519MLKEM768` only. A peer matrix row that negotiates the
required group passes instead of warning.

### Profile: CNSA 2.0 (optional)

`profile: cnsa2` at the top of `pqassay.yml` applies the key establishment
and signature requirements of NSA's CNSA 2.0 (ML-KEM-1024, ML-DSA-87) to
every TLS section (`server:`, `client:`, `endpoint:`) in one word:

```yaml
version: 0
profile: cnsa2
server:
  dockerfile: Dockerfile
  context: .
  port: 8443
```

Each TLS role then requires `MLKEM1024`, the pure ML-KEM-1024 group of NSA's
TLS profile (draft-becker-cnsa2-tls-profile, section 7.2.1), and gets the
policy group check above. A team that deploys the hybrid instead sets
`require-group: SecP384r1MLKEM1024` next to the profile; any other group is
a configuration error. The report states the profile, and every result
names the parameter level of its handshake (for example
`ML-KEM-1024 (NIST category 5)`).

In the server role and for monitored endpoints, the profile also requires
the cipher suite `TLS_AES_256_GCM_SHA384` (section 7.1 of the same draft):
the check `server.cipher-suite` offers every TLS 1.3 cipher suite with
`TLS_AES_256_GCM_SHA384` last, and passes only if the server still selects
it. A server that follows the client's order fails; nginx needs
`ssl_prefer_server_ciphers on;` and an `ssl_conf_command Ciphersuites` list
that starts with `TLS_AES_256_GCM_SHA384` (example:
`nginx-cnsa2-broken-cipher-order`).

In the client role, the check `client.cipher-suite` points the application
at an OpenSSL 3.5 server that accepts only `TLS_AES_256_GCM_SHA384`, and
passes only if the application completes a handshake with it. A client
that leaves AES-256 out of its TLS 1.3 cipher suites fails (example:
`client-cnsa2-broken-cipher`; `client-cnsa2-good` passes).

Each TLS role also requires `mldsa87` signatures (section 8 of the same
draft), as if it set `require-signature: mldsa87`, and gets the policy
signature check above: a server needs an ML-DSA-87 certificate next to its
classical one (nginx: a second `ssl_certificate` and `ssl_certificate_key`
pair), and a client must accept a server whose CA and certificate use
ML-DSA-87. Any other `require-signature` next to the profile is a
configuration error. A server whose ML-DSA certificate uses another
parameter set fails, and the check names the set it found (example:
`nginx-cnsa2-broken-mldsa65`).

The profile checks that CNSA 2.0 clients and servers get ML-KEM-1024 and
ML-DSA-87 while the others keep working (CNSA 2.0 asks web servers to
"support and prefer" it now and to use it exclusively by 2033). It does not
check exclusive use: the fallback checks still expect classical clients to
connect (see the exclusive profile below). Examples: `nginx-cnsa2-good`,
`nginx-cnsa2-broken-cipher-order`, `nginx-cnsa2-broken-mldsa65` and
`nginx-good-migration/pqassay.cnsa2.yml` (a server without ML-KEM-1024 or an
ML-DSA-87 certificate that follows the client's cipher order, which fails
all three).

### Profile: exclusive CNSA 2.0 (optional)

`profile: cnsa2-exclusive` checks a server, or a monitored endpoint, that
talks only to CNSA 2.0 clients, as CNSA 2.0 requires of web servers and
cloud services by 2033. An exclusive server must refuse every other client,
so this profile replaces the transition checks (interoperability with
`X25519MLKEM768`, classic fallback, downgrade, key-share preference, the
peer matrix and the other server checks) with six checks, all made with
the OpenSSL 3.5 reference client:

| Check | The client offers | Passes when |
| --- | --- | --- |
| `server.exclusive-interop` | TLS 1.3, `MLKEM1024`, `TLS_AES_256_GCM_SHA384` and `mldsa87` only | it connects and gets exactly those |
| `server.exclusive-key-exchange` | every other TLS 1.3 group (hybrids including `SecP384r1MLKEM1024`, ML-KEM-768, X25519, NIST curves, FFDHE), and the profile's cipher suite and signature | it is refused (TLS profile section 7.2.1) |
| `server.exclusive-cipher-suite` | every other TLS 1.3 cipher suite, and the profile's group and signature | it is refused (section 7.1) |
| `server.exclusive-signature` | ML-DSA-65, ML-DSA-44 and the classical signature schemes, and the profile's group and cipher suite | it is refused (section 8) |
| `server.exclusive-tls13` | TLS 1.2 with OpenSSL's default TLS 1.2 cipher suites | it is refused (section 6) |
| `server.exclusive-resumption` | the CNSA 2.0 offer twice, resuming the first session and also allowing `psk_ke` | the resumed connection runs a new ML-KEM-1024 key exchange, or the server does not resume (section 9); run only when the CNSA 2.0 client connects |

Each refusal probe differs from the CNSA 2.0 client in one respect only,
so a failure names the setting to remove. A refusal counts only when the
CNSA 2.0 client connected: a server that refuses everyone fails them all.
nginx needs `ssl_protocols TLSv1.3;`, `ssl_ecdh_curve MLKEM1024;`,
`ssl_conf_command Ciphersuites TLS_AES_256_GCM_SHA384;` and only an ML-DSA-87
certificate.

In the client role, the application connects once to an OpenSSL 3.5 server
that accepts only TLS 1.3, `MLKEM1024`, `TLS_AES_256_GCM_SHA384` and an
ML-DSA-87 certificate issued by an ML-DSA-87 CA (in `$PQASSAY_CA_FILE`).
`client.exclusive-interop` passes when that handshake completes and the
application exits 0. The server's trace shows the application's
ClientHello, and five more checks pass only when it offers nothing else:
`client.exclusive-key-exchange` (supported groups), `-cipher-suite`,
`-signature` (signature_algorithms), `-tls13` (supported_versions) and
`-resumption` (psk_key_exchange_modes: `psk_dhe_ke` only). The transition
client checks and the peer matrix do not run in this mode.

The exclusive profile cannot be combined with `client-certificate`,
`quic-port`, `quic`, `grpc`, the performance budget or `upstream:`; those
are configuration errors. Verified fixes are not offered
for these checks, because every fix template adds the hybrid group and a
classical fallback. Examples: `nginx-cnsa2-exclusive-good`,
`nginx-cnsa2-exclusive-broken-tls12` (keeps CNSA 1.0 for old clients: TLS
1.2, ECDH P-384 and a P-384 certificate),
`nginx-cnsa2-exclusive-broken-psk-ke` (resumes sessions without a key
exchange when the client allows it) and
`nginx-cnsa2-good/pqassay.exclusive.yml` (the transition server, which
fails the key exchange, cipher suite and signature refusals). Client role:
`client-cnsa2-exclusive-good` and `client-cnsa2-exclusive-broken-sigalgs`
(keeps OpenSSL's default signature algorithms, so it also offers ML-DSA-65
and classical ones).

### Peer matrix (application as a server)

A server that works with OpenSSL can still fail real clients: TLS stacks
differ in the groups they implement, the key shares they send first and how
they handle a HelloRetryRequest. One reference client is not enough to gate a
migration, so the server is also tested against these clients, one report row
each:

| Client | Version | Must get | Why it is in the matrix |
| --- | --- | --- | --- |
| Go `crypto/tls`, default settings | Go 1.27.5 | `X25519MLKEM768` over TLS 1.3 | hybrid by default since Go 1.24; much API and service traffic is Go |
| Go `crypto/tls`, `GODEBUG=tlsmlkem=0` | Go 1.27.5 | a classical group over TLS 1.3 | a Go program that has not migrated; Go implements only X25519 and P-256/384/521 and sends a P-384 key share first |
| Go `crypto/tls`, `secp256r1:secp384r1` only | Go 1.27.5 | a classical group over TLS 1.3 | clients in FIPS mode and many embedded stacks offer only NIST curves (X25519 was not FIPS-approved before SP 800-186), so a server whose only classical group is X25519 locks them out |
| Go `crypto/tls`, ClientHello sent as two TCP segments (200 bytes, then the rest after 200 ms) | Go 1.27.5 | `X25519MLKEM768` over TLS 1.3 | a hybrid ClientHello is about 1.2 to 1.6 KB, so on real networks it can arrive in several reads; a server or middlebox that expects it in one read breaks only for post-quantum clients |
| rustls, default settings (aws-lc-rs) | rustls 0.23.49 | `X25519MLKEM768` over TLS 1.3 | sends a key share for the hybrid group only, so the server's HelloRetryRequest path is exercised |
| rustls, `X25519:secp256r1:secp384r1` | rustls 0.23.49 | a classical group over TLS 1.3 | a rustls program that has not migrated; no X448 or ffdhe groups |
| Java (SunJSSE), default settings | Java 27.0.1 | `X25519MLKEM768` over TLS 1.3 | hybrid first by default since Java 27 (JEP 527) |
| Java (SunJSSE), default settings | Java 21.0.13 LTS | a classical group over TLS 1.3 | the most widely deployed JDK; no post-quantum groups |
| BoringSSL, default settings | commit `f24cd3cd5e22` | `X25519MLKEM768` over TLS 1.3 | the TLS library of Chrome and Android; sends X25519MLKEM768 and X25519 key shares, like Chrome |
| BoringSSL, `X25519:P-256:P-384` | commit `f24cd3cd5e22` | a classical group over TLS 1.3 | a browser or service that has not enabled post-quantum key exchange |
| OpenSSL, default settings | OpenSSL 4.1.1 (upstream) | `X25519MLKEM768` over TLS 1.3 | the newest OpenSSL series, whose defaults reach distributions and runtimes next; unlike 3.5 its default client also accepts `SecP256r1MLKEM768` |

A failed handshake, TLS 1.2 or a classical group for a hybrid-capable client
is a failure. For a client without post-quantum support, a failed handshake
is a failure and TLS 1.2 or an unrecognised group is a warning. When a
client refuses to parse or accept the server's certificate (Java does for an
empty issuer name), its row still fails, because clients built on that TLS
library cannot connect at all, but the row says that the certificate, not
the key exchange, stopped the handshake. Every peer is
a small `tls-probe` program under `reference/` that acts as a client
(`-connect`) or a server (`-accept`) and prints one line of JSON per handshake
(`ok`, `version`, `group`, `hello_retry_request`, `error`); it runs in the same
isolated container setup as the OpenSSL peers.
The Java probe reads the negotiated group from the JDK's own handshake debug
log, because JSSE has no API for it.

### Peer matrix (application as a client)

The same TLS stacks also run as servers, and the client application connects
to each of them once, one report row each:

| Server | Version | Must get | Why it is in the matrix |
| --- | --- | --- | --- |
| Go `crypto/tls`, default settings | Go 1.27.5 | `X25519MLKEM768` over TLS 1.3 | imposes its own preference for the hybrid group, with a HelloRetryRequest if needed |
| Go `crypto/tls`, `GODEBUG=tlsmlkem=0` | Go 1.27.5 | a classical group over TLS 1.3 | a Go server that has not migrated; only X25519 and P-256/384/521 |
| rustls, default settings (aws-lc-rs) | rustls 0.23.49 | `X25519MLKEM768` over TLS 1.3 | imposes its own order (X25519MLKEM768, P-384, X25519, P-256) |
| rustls, `X25519:secp256r1:secp384r1` | rustls 0.23.49 | a classical group over TLS 1.3 | a rustls server that has not migrated; no X448 or ffdhe groups |
| Java (SunJSSE), default settings | Java 27.0.1 | `X25519MLKEM768` over TLS 1.3 | follows the client's order of groups |
| Java (SunJSSE), default settings | Java 21.0.13 LTS | a classical group over TLS 1.3 | the most widely deployed JDK; no post-quantum groups |
| BoringSSL, default settings | commit `f24cd3cd5e22` | `X25519MLKEM768` over TLS 1.3 | prefers the hybrid group, with a HelloRetryRequest if needed |
| BoringSSL, `X25519:P-256:P-384` | commit `f24cd3cd5e22` | a classical group over TLS 1.3 | a BoringSSL server that has not migrated |
| OpenSSL, default settings | OpenSSL 4.1.1 (upstream) | `X25519MLKEM768` over TLS 1.3 | the newest OpenSSL series; prefers the hybrid group in its own tuple, with a HelloRetryRequest if needed |

The rules are those of the server-role matrix, plus the rule shared by all
client-role checks: the application's exit code must agree with what the
server saw.

Application as a client:

| Check | Reference peer | Passes when |
| --- | --- | --- |
| Interoperability | OpenSSL 3.5 server accepting only `X25519MLKEM768` | the client completes a TLS 1.3 handshake with `X25519MLKEM768` |
| Classic fallback | OpenSSL 3.0 server (no PQC) | the client completes a TLS 1.3 handshake with a classical group |
| Prefers the hybrid group | OpenSSL 3.5 server supporting both, following the client's preference | the negotiated group is `X25519MLKEM768` |
| Rejects invalid hybrid key shares (warning; failure with `strict: true`) | hand-built ServerHellos selecting `X25519MLKEM768`: a valid share (control), a share one byte short, and an all-zero X25519 key | the client aborts after both invalid shares |
| No classical retry (warning; failure with `strict: true`) | the same ServerHellos, and two middlebox personas that answer a ClientHello carrying the hybrid key share with a TCP reset or a close | after rejecting an invalid share, and after the reset or close, the client does not connect again without offering `X25519MLKEM768` |

The middlebox personas play the firewalls and TLS inspection boxes that
dropped connections when browsers turned on `X25519MLKEM768`: a hybrid
ClientHello is about 1.2 KB larger than a classical one. Some applications
"work around" them by connecting again with classical groups only when a
handshake is reset or closed. An active attacker can inject such a reset
just as easily, and then gets a classical key exchange, so the check warns
(example: `client-broken-middlebox-retry`, which still aborts on an invalid
key share without retrying, so only the personas catch it). A retry that
still offers `X25519MLKEM768` passes.

For the client role, the group and the completion of the handshake are read
from the reference server's protocol trace (`openssl s_server -trace`). The
client's exit code must agree with it: a client that exits 0 without a
completed handshake fails, so swallowed errors are caught.

A HelloRetryRequest is named in the result in both roles: a check that passes
only after one says "after a HelloRetryRequest (one extra round trip)" and
explains why the first ClientHello was not enough. The client-role hybrid
preference check also tells two causes of a classical result apart: a group
list with a classical group first, and a list with `X25519MLKEM768` first
whose first ClientHello still carries only a classical key share (OpenSSL
`X25519MLKEM768:*X25519:P-256`). Servers that follow the client's order and
avoid the extra round trip, such as an OpenSSL server with one tuple or a
Java 27 server, accept that classical share (example:
`client-broken-classical-keyshare`).

### Session resumption and key share freshness

The other checks each make one connection. This one makes two from one
OpenSSL 3.5 client with `-trace`: the first keeps the session ticket the
server sends (waiting at most 5 seconds for one), the second resumes with it
and, like some clients, also offers `psk_ke`, resumption without a key
exchange. It warns when:

- the server resumes in `psk_ke` mode. The resumed connection has no
  forward secrecy, and is only as quantum-resistant as the handshake that
  created the ticket. OpenSSL servers do this only with the `AllowNoDHEKEX`
  and `PreferNoDHEKEX` options (example: `nginx-weak-psk-resumption`);
- the X25519 half of the server's `X25519MLKEM768` share (its last 32 bytes,
  draft-ietf-tls-ecdhe-mlkem section 4.2) is the same in both connections,
  which means the server reuses its ephemeral key.

A server that sends no ticket, or does not resume, passes: every connection
then runs a full handshake. Most clients only offer `psk_dhe_ke`, so `psk_ke`
affects only the clients that allow it; that is why both findings are
warnings. Reuse of the ML-KEM half cannot happen on the server side: its
ciphertext comes from a fresh encapsulation to the client's key.

In the client role, `client.psk-modes` covers the client's half: it warns
(fails with `strict: true`) when the application's first ClientHello lists
`psk_ke` in its psk_key_exchange_modes, because a server may then resume
its sessions with no key exchange at all. It is reported only when the
application offers `psk_ke`. With default settings, the OpenSSL 3.5 and
4.1, rustls, BoringSSL and Java 21 and 27 clients of the peer matrix offer
`psk_dhe_ke` alone (Go, without a session cache, sends no PSK modes at
all). OpenSSL adds `psk_ke` with
`SSL_OP_ALLOW_NO_DHE_KEX` or `Options = AllowNoDHEKEX` in `openssl.cnf`
(example: `client-weak-psk-ke`). GnuTLS clients (lftp, wget and aria2 on
Ubuntu 26.04) offer `psk_ke` by default, whenever the priority string
enables no PSK key exchange; `+ECDHE-PSK` (not `+PSK`) in the priority
string, such as lftp's `set ssl:priority NORMAL:+ECDHE-PSK`, leaves
`psk_dhe_ke` alone. When a program in the image uses GnuTLS, the warning
names it *(unreleased)* (example: `wget-client-broken-gnutls-ubuntu26`).

`client.key-shares` covers the client's own key shares. The reference
servers record a fingerprint of every key in the application's key shares
(the ML-KEM encapsulation key and the ECDH key separately). A client-role
run starts the application eight or more times, each a new process, and the
middlebox personas can see several connections from one process when the
application retries. The same key in two separate runs means fixed keys or
a broken random source, and fails. The same key in two connections of one
run means ephemeral keys cached inside the process; it warns, and fails
with `strict: true`. Two shares of one ClientHello may share a key (the
hybrid and the X25519 share, which the hybrid design allows), so those are
not compared. The check is reported only when a key repeats. Most
applications connect once per run, so reuse inside one process is
observed only when the application retries; a run without a repeated key
proves fresh keys across runs, not inside a long-lived process. The
result says which of the two was observed (example:
`go-client-broken-seeded-rand`). Because the check is reported only when a
key repeats, "How this was tested" always says what was compared: how many
connections from how many runs, whether reuse inside one process was
observable, or that no key shares were recorded at all.

### Performance budget (optional)

Every report on a TLS server also has a collapsed "Handshake size" table:
the bytes the client and the server sent in each OpenSSL handshake, as
`openssl s_client` counts them, and how much the hybrid handshake adds over
the classical fallback (the OpenSSL 3.0 client, so other extensions differ
too). It needs no configuration; the budget below turns size into a check.

Post-quantum handshakes are bigger: the `X25519MLKEM768` shares add about
2.3 KB, and an ML-DSA certificate chain adds kilobytes per certificate. Set a
budget in the `server:` section and pqassay checks every pull request against
it (`server.performance`, a failure when over budget):

```yaml
server:
  port: 4433
  max-handshake-bytes: 14000   # 500 to 1000000
  max-handshake-ms: 50         # 0.1 to 60000
```

- **Size**: the bytes an OpenSSL 3.5 client with default settings (hybrid key
  exchange, ML-DSA signatures accepted) reads during the handshake, which is
  the server's whole flight: ServerHello with its key share, certificate
  chain, CertificateVerify and Finished. Session tickets come later and are
  not counted. 14,000 bytes keeps the flight inside a typical TCP initial
  congestion window (10 segments, RFC 6928, about 14,600 bytes); above that,
  clients wait an extra round trip. One ML-DSA-65 certificate next to an
  ECDSA one comes to about 10.2 KB, an ML-DSA-65 leaf with an ML-DSA-65
  intermediate to about 15.8 KB.
- **Time**: the median of 50 full handshakes (no resumption, TCP connect
  included) from a Go 1.27 client with its default, hybrid settings, run
  after all other probes so nothing competes for the CPU. When the first run
  is over budget, a second run is made and the faster one counts, so one
  noisy moment on a shared CI machine does not fail the check. The report
  also shows the 95th percentile and the median with classical `X25519`
  only, the cost of the hybrid key exchange on that machine. The numbers
  come from the CI machine and a local Docker network: compare them between
  runs, not with production latency.

With `compare-base` (secure mode), the report also says when a pull request
changes the server's handshake size by at least 10% and 500 bytes, with or
without a budget.

A budget that cannot be measured is a warning, for example a time budget for
a server the Go client cannot connect to (Go 1.27 does not accept ML-DSA
certificates, so give such a server a classical certificate too). Examples:
`perf-good-mldsa-leaf`, `perf-broken-mldsa-chain` and
`perf-broken-slow-handshake`.

### Behind a reverse proxy (optional)

When clients reach the application through nginx, HAProxy, Envoy or another
TLS-terminating proxy, the server checks test the proxy, not the
application. A migration can pass all of them and still break production on
the second leg: the application now requires the hybrid group and the
proxy's upstream TLS settings offer only classical groups, or the other way
round. Describe both containers and pqassay runs them together:

```yaml
server:                  # the proxy that clients connect to
  dockerfile: Dockerfile
  port: 8443
upstream:                # the application behind it
  dockerfile: Dockerfile.app
  port: 9443             # port the application listens on in its container
  host: app              # name the proxy uses for it (default: app)
  path: /                # HTTP path to request (default: /)
  # startup-timeout: 60
```

The upstream container starts first, with the same restrictions as the
application (internal network, no secrets, read-only root file system), and
is reachable from the proxy as `host`. Every server check then runs against
the proxy as usual, and `server.proxy-forwarding` sends `GET path` over a
hybrid TLS 1.3 handshake through it:

- **Pass**: an HTTP response that is not a gateway error. A 404 or 500 from
  the application counts as a pass: the request got through.
- **Fail**: 502, 503 or 504 (the proxy could not get an answer from the
  application), no HTTP response at all, or no handshake. The report quotes
  the proxy's log lines about its upstream, which usually name the failed
  handshake.
- **Warning** *(unreleased)*: the proxy answered, but the run with a
  reference server in the application's place (below) shows that the same
  request never reached it: no request arrived after a handshake, no
  handshake failed, and no plain HTTP arrived. A handshake that carries no
  request, such as a proxy's health check, does not count. The proxy serves
  `path` itself (a `return`, static files, a health endpoint) or routes it
  elsewhere. Set `path` to one that the proxy forwards to the application.

The request is plain HTTP/1.1, so proxies for other protocols (gRPC, raw TCP)
are not supported yet.

`server.proxy-forwarding` only shows that requests get through. To see what
the proxy itself offers on the second leg, pqassay then starts the proxy a
second time, with an OpenSSL 3.5 `s_server -trace` (default groups,
`X25519MLKEM768` preferred) in the application's place under the same name
and port, and sends one more request. `server.proxy-upstream-group` reads the
proxy's ClientHello from the trace:

- **Pass**: the proxy offered a post-quantum group (the report names it and
  the group they agreed on).
- **Warning** (failure with `strict: true`): it offered only classical
  groups, so traffic behind the proxy can be recorded now and decrypted
  later (the report says when the cause is a TLS 1.2 maximum: a ClientHello
  without TLS 1.3 in `supported_versions`, as Envoy 1.40 sends upstream by
  default); or it sent plain HTTP instead of TLS, which can be fine when the
  proxy and the application share a host or a trusted network.
- **Warning, also with `strict: true`**: no connection reached the reference
  server, so there is nothing to judge (for example `path` is routed
  elsewhere).

The reference server's certificate is a throwaway one for `host`: a proxy
that verifies its upstream's certificate rejects it, but its ClientHello,
and so the result, comes before that. Examples: `proxy-good`,
`proxy-broken-upstream-groups`, `proxy-weak-upstream-classical`,
`proxy-weak-path-answered-by-proxy`, the
`haproxy-proxy-*` and the `envoy-proxy-*` examples.

### Load balancers in infrastructure code (optional)

When TLS ends at a cloud load balancer, clients do their key
exchange with the load balancer, not with the application, so a migrated
application behind it changes nothing for them. On AWS, an Application or
Network Load Balancer offers the hybrid groups (`X25519MLKEM768`,
`SecP256r1MLKEM768`, `SecP384r1MLKEM1024`) only with a security policy whose
name ends in `-PQ-<date>`, such as `ELBSecurityPolicy-TLS13-1-2-Res-PQ-2025-09`
(or `ELBSecurityPolicy-TLS13-1-2-Res-FIPS-PQ-2025-09` for FIPS). A listener
with no policy gets `ELBSecurityPolicy-2016-08` from the API, the CLI,
CloudFormation, the CDK, Terraform and the AWS Load Balancer Controller,
which offers no post-quantum group; only the AWS console picks a PQ policy by
default. Sources: the AWS security policy pages for
[Application](https://docs.aws.amazon.com/elasticloadbalancing/latest/application/describe-ssl-policies.html)
and [Network](https://docs.aws.amazon.com/elasticloadbalancing/latest/network/describe-ssl-policies.html)
Load Balancers, the Terraform AWS provider's `aws_lb_listener` page and the
AWS Load Balancer Controller's annotation guides (checked 2026-12-20).

On Google Cloud, Application Load Balancers and proxy Network Load Balancers
negotiate `X25519MLKEM768` by default since October 2026. An SSL policy can
turn that off until October 2027 with `post_quantum_key_exchange =
"DEFERRED"`; `DEFAULT` (or no value) and `ENABLED` keep it on. Sources:
Google Cloud's [post-quantum TLS](https://docs.cloud.google.com/load-balancing/docs/post-quantum-tls)
page and the Terraform Google provider's `google_compute_ssl_policy` page
(checked 2026-12-20).

On Azure Front Door (Standard and Premium), each custom domain has a TLS key
exchange policy (`tlsSettings.serverTlsGroupPolicy`, API version 2026-07-01
and later). `Standard`, the default for new and existing domains, offers
`X25519MLKEM768` and `SecP256r1MLKEM768`; `Enhanced` offers
`SecP256r1MLKEM768` and the NIST curves; `Custom` offers only the groups in
`serverTlsGroups`, which can leave out every hybrid group. Sources: Azure's
[TLS key exchange policy](https://learn.microsoft.com/en-us/azure/frontdoor/tls-key-exchange-policy)
page and the `Microsoft.Cdn` API specification (checked 2026-12-21).

*(unreleased)* On Amazon API Gateway, a REST API's execute-api endpoint and a
custom domain name each have a security policy. Only the policies whose name
ends in `_PQ_<date>`, such as `SecurityPolicy_TLS13_1_2_PQ_2025_09` (or
`SecurityPolicy_TLS13_1_2_FIPS_PFS_PQ_2025_09` for FIPS), offer hybrid
ML-KEM key exchange, and they need an endpoint access mode (`BASIC` or
`STRICT`). They exist for Regional and private endpoints only: no
edge-optimized policy has post-quantum key exchange. A REST API with no
policy gets `TLS_1_0` (`TLS_1_2` when it is private), and a custom domain
name gets `TLS_1_2`; none of them offers a post-quantum group. HTTP and
WebSocket APIs (API Gateway v2) support only `TLS_1_2`, and an HTTP API
cannot be mapped to a domain name with an enhanced (`SecurityPolicy_`)
policy, so their clients always get a classical key exchange.
Sources: the API Gateway developer guide's
[supported security policies](https://docs.aws.amazon.com/apigateway/latest/developerguide/apigateway-security-policies-list.html),
[security policies for REST APIs](https://docs.aws.amazon.com/apigateway/latest/developerguide/apigateway-security-policies.html)
and [custom domain security policy](https://docs.aws.amazon.com/apigateway/latest/developerguide/apigateway-custom-domain-tls-version.html) pages,
the Terraform AWS provider's `aws_api_gateway_rest_api` and
`aws_api_gateway_domain_name` pages and the AWS SAM translator (checked
2026-12-27).

```yaml
load-balancers:
  path: infra            # default: the directory of pqassay.yml
```

`load-balancer.tls-policy` reads every file under `path` (skipping `.git`,
`.terraform`, `node_modules` and similar directories) and finds the HTTPS and
TLS listeners in:

- Terraform, in `.tf` files and *(unreleased)* Terraform JSON (`.tf.json`, as
  written by CDK for Terraform): `aws_lb_listener` and `aws_alb_listener` resources (`ssl_policy`),
  and the `listeners` map of the `terraform-aws-modules/alb` module, whose
  listeners default to `ELBSecurityPolicy-TLS13-1-3-2021-06` (no
  post-quantum group) when they set no `ssl_policy`;
- CloudFormation, JSON or YAML: `AWS::ElasticLoadBalancingV2::Listener`
  (`SslPolicy`);
- Kubernetes manifests for the AWS Load Balancer Controller: an Ingress with
  `alb.ingress.kubernetes.io/certificate-arn`, `ssl-policy`, or HTTPS in
  `listen-ports` (certificate discovery); the `spec.sslPolicy` of an
  `IngressClassParams`, which overrides the `ssl-policy` annotation of every
  Ingress whose `IngressClass` names it, also when they are in different
  files; and a Service with `service.beta.kubernetes.io/aws-load-balancer-ssl-cert` or
  `aws-load-balancer-ssl-negotiation-policy`;
- *(unreleased)* Amazon API Gateway REST APIs and custom domain names:
  Terraform `aws_api_gateway_rest_api` and `aws_api_gateway_domain_name`
  (`security_policy`, `endpoint_configuration`), CloudFormation
  `AWS::ApiGateway::RestApi` and `AWS::ApiGateway::DomainName`
  (`SecurityPolicy`, `EndpointConfiguration`), and SAM
  `AWS::Serverless::Api` with its `Domain`, the `Globals` `Api` section, and
  the implicit `ServerlessRestApi` that an `Api` event without `RestApiId`
  creates. HTTP and WebSocket APIs and their domain names
  (`aws_apigatewayv2_api`, `aws_apigatewayv2_domain_name`,
  `AWS::ApiGatewayV2::Api`, `AWS::ApiGatewayV2::DomainName`,
  `AWS::Serverless::HttpApi` and the implicit `ServerlessHttpApi`) are
  always reported as classical. An API with `disable_execute_api_endpoint` /
  `DisableExecuteApiEndpoint` set to true is not reported, since clients
  reach it only through its custom domain names;

A listener whose protocol is a variable or a reference counts as HTTPS or TLS
when it has a certificate (`certificate_arn`, `Certificates`), since only
those listeners take one.
- Terraform for Google Cloud: `google_compute_ssl_policy` and
  `google_compute_region_ssl_policy` resources (`post_quantum_key_exchange`);
- Azure Front Door custom domains (`Microsoft.Cdn/profiles/customDomains`) in
  ARM templates (JSON), Bicep and Terraform `azapi_resource`
  (`serverTlsGroupPolicy`, `serverTlsGroups`). The Terraform `azurerm`
  provider has no setting for it, so an `azurerm_cdn_frontdoor_custom_domain`
  gets `Standard`;
- Kubernetes ingress controllers and gateways, in manifests, Helm values or
  mesh configuration, when a key exchange list is set (a list replaces the
  defaults): ingress-nginx's ConfigMap key `ssl-ecdh-curve` (`auto`, the
  default, is not reported), Envoy Gateway's `ClientTrafficPolicy`
  `tls.ecdhCurves`, Traefik's `curvePreferences` (a `TLSOption` or its own
  configuration) and Istio's `meshConfig.tlsDefaults.ecdhCurves`. Sources:
  ingress-nginx's ConfigMap reference, Envoy Gateway's `tls_types.go`,
  Traefik's TLS options page and Istio's `MeshConfig` API (checked
  2026-12-21). Unset lists are not reported, because their defaults depend
  on the controller version: test the running ingress with `endpoint:`.
  A setting that allows nothing newer than TLS 1.2 fails whatever the list
  says, because post-quantum key exchange needs TLS 1.3: ingress-nginx's
  `ssl-protocols` without `TLSv1.3`, a Traefik `maxVersion` of
  `VersionTLS12` or lower, an Envoy Gateway `ClientTrafficPolicy`
  `tls.maxVersion` of `1.2` or lower, and an Istio Gateway server's
  `maxProtocolVersion` of `TLSV1_2` or lower;

- **Pass**: every AWS listener names a `-PQ-` policy, no Google Cloud SSL
  policy defers post-quantum key exchange, and every Azure Front Door custom
  domain offers a hybrid group, and *(unreleased)* every API Gateway REST
  API and custom domain name names a `_PQ_` policy on a Regional or private
  endpoint (the report notes a `SecurityPolicy_` policy without an endpoint
  access mode, which AWS rejects). With `Enhanced`, or a `Custom` list without
  `X25519MLKEM768`, the report notes that clients offering no other hybrid
  group fall back to classical key exchange. A Kubernetes list passes when it
  names an ML-KEM group.
- **Fail**: an AWS listener names a classical policy, or names none and so
  gets `ELBSecurityPolicy-2016-08`; or a Google Cloud SSL policy sets
  `DEFERRED`; or an Azure `Custom` policy lists no hybrid group; or a
  Kubernetes ingress or gateway list has no ML-KEM group; or *(unreleased)*
  an API Gateway REST API or custom domain name names a classical policy or
  none, or is edge-optimized (no edge-optimized policy is post-quantum: it
  needs a Regional endpoint), or the repository has an HTTP or WebSocket
  API. The report and code scanning point
  at the file and line, and say what to set.
- **Warning** (failure with `strict: true`): a policy is not a literal (a
  Terraform variable, a CloudFormation `Ref`, a Bicep parameter, an ARM
  expression), so its value is unknown here;
  or no listener was found under `path`; or *(unreleased)* a file over 512 KB
  that names a load balancer setting, or a `.tf.json` file that does not
  parse, was not read (the report names up to 10 of them).

The check reads code; it deploys and contacts nothing. It says what the code
configures, not what is running: to test a deployed load balancer, use
[`endpoint:`](usage.md) against its address. Covered: AWS Application and
Network Load Balancers, *(unreleased)* Amazon API Gateway REST, HTTP and
WebSocket APIs and custom domain names, Google Cloud SSL policies in Terraform, Azure
Front Door custom domains, and explicit key exchange lists of ingress-nginx,
Envoy Gateway, Traefik and Istio. Not covered: AWS Classic Load Balancers, CDK or
Pulumi programs (check their synthesized CloudFormation instead), Terraform
modules fetched from elsewhere other than `terraform-aws-modules/alb`, Google
Cloud policies created outside Terraform, Azure Application Gateway (it has no
key exchange setting), other ingress controllers (HAProxy, Contour, Kong,
NGINX Inc.), and *(unreleased)* an API Gateway security policy set only in an
OpenAPI definition (`x-amazon-apigateway-security-policy`), which is reported
as the default. `load-balancers:` can
be the only section of `pqassay.yml`; then nothing is built and Docker is not
needed. Examples: the `lb-aws-*`, `lb-gcp-*`, `lb-azure-*` and `lb-kubernetes-*`
examples.

### STARTTLS servers (optional)

Some servers negotiate TLS inside their own protocol instead of from the
first byte. Name the protocol in the `server:` section and every OpenSSL
probe upgrades the connection first (`openssl s_client -starttls`):

```yaml
server:
  port: 5432
  starttls: postgres
```

| Protocol | Upgrade | Tested with |
| --- | --- | --- |
| `postgres` | `SSLRequest` | PostgreSQL 18 and 17 on OpenSSL 3.5: examples `postgres-good`, `postgres-broken-groups`, `postgres-broken-default-groups`, `postgres-broken-17` |
| `mysql` | the SSL flag in the client's handshake response | MySQL 26.10 and 9.7 on OpenSSL 3.5, MariaDB 11.8 on OpenSSL 3.0: examples `mysql-good`, `mysql-broken-97`, `mariadb-broken-official` |
| `ldap` | the StartTLS extended operation (RFC 4511) | OpenLDAP 2.6 on OpenSSL 3.5 and 3.0: examples `ldap-good`, `ldap-broken-ecname`, `ldap-broken-noble` |
| `smtp` | `STARTTLS` after `EHLO` (RFC 3207) | Dovecot 2.4's submission service on OpenSSL 3.5: examples `smtp-good`, `smtp-broken-curve-list` |
| `imap` | the `STARTTLS` command (RFC 3501) | Dovecot 2.4 on OpenSSL 3.5 and 2.3 on OpenSSL 3.0: examples `imap-good`, `imap-broken-curve-list`, `imap-broken-noble` |

Over STARTTLS the interoperability, fallback, downgrade, key-share
preference, session, policy and ML-DSA certificate checks run as usual. The
peer matrix (Go, rustls, Java, BoringSSL), the invalid hybrid key share
probes and the handshake time budget are left out, because those clients
speak TLS from the first byte; the report's scope says so. Only protocols
pqassay has tested against a real server are accepted.

OpenLDAP's `TLSECName` (`olcTLSECName` in `cn=config`) is passed to OpenSSL
as the group list and takes the tuple syntax, quoted in `slapd.conf`:
`TLSECName "X25519MLKEM768 / X25519:P-256"` (unquoted, slapd exits at
start-up). Without it, OpenSSL 3.5's
defaults offer the hybrid group too. A single curve such as `prime256v1`
turns it off (example
`ldap-broken-ecname`), and so does a distribution with OpenSSL 3.0, such as
Ubuntu 24.04 (example `ldap-broken-noble`).

Dovecot's `ssl_curve_list` is passed to OpenSSL as the group list and takes
the tuple syntax: `ssl_curve_list = X25519MLKEM768 / X25519:P-256`. Without
it, OpenSSL 3.5's defaults offer the hybrid group too; a list from before
the migration (example `imap-broken-curve-list`) or a distribution with
OpenSSL 3.0 (example `imap-broken-noble`) turns it off. Dovecot runs in
pqassay's container without root: every process as the `dovecot` user, no
chroot, and its runtime and state directories in `/tmp` (see the examples'
`dovecot.conf`). A server that offers no `STARTTLS` (in SMTP's `EHLO`
response or IMAP's capabilities) ends the run with an error, like any
refused upgrade.

Postfix does not run in pqassay's container: its start-up changes file
ownership, which needs capabilities the application does not get
(`--cap-drop ALL`; Postfix 3.10 reports "chown ... Operation not permitted"
and "Postfix integrity check failed"). pqassay keeps these restrictions
rather than loosen them for one server, so SMTP is tested with Dovecot's
submission service, and Postfix's `smtpd` TLS settings are not.

When no handshake gets past the upgrade (the client never sends a
ClientHello), the run ends with an error instead of failed checks, because
nothing was learnt about TLS. The message says why where it can: PostgreSQL
answers the `SSLRequest` with "N" when `ssl` is off, and MySQL and MariaDB
end the connection before TLS when the client's address matches no account
("Host ... is not allowed to connect"), so a test server needs an account for
any host (`'%'`). OpenLDAP answers StartTLS with result code 2 when it has
no certificate and key.

PostgreSQL 18 takes a group list in `ssl_groups`, with OpenSSL's tuple
syntax: `ssl_groups = 'X25519MLKEM768 / X25519:P-256'`. It must be set:
its default, `X25519:prime256v1`, replaces OpenSSL's defaults and leaves
the hybrid out (example `postgres-broken-default-groups`). Before 18, the
setting was `ssl_ecdh_curve` and took a single curve, so a PostgreSQL 17
server cannot offer the hybrid group even on OpenSSL 3.5 (it refuses to
start with `ssl_ecdh_curve = X25519MLKEM768`: "ECDH: unrecognized curve
name"; example `postgres-broken-17`).

MySQL 26.7 and later, built with OpenSSL 3.5 as the official `mysql` image
is, prefer the hybrid group by default and keep classical groups as fallback
(server variable `tls_kex`, empty by default; `force_pqc` refuses classical
clients). MySQL 9.7 LTS has no such setting: on the same OpenSSL 3.5.10 it
accepted only P-256, P-384 and P-521, also with an OpenSSL configuration file
that lists `X25519MLKEM768` (example `mysql-broken-97`). The official
`mariadb` image (11.8 and 12) is built on Ubuntu 24.04 with OpenSSL 3.0, which
has no post-quantum key exchange; MariaDB has no group setting either, so it
offers the hybrid group only when built against OpenSSL 3.5 (example
`mariadb-broken-official`).

### Invalid hybrid key shares

Real peers never send an invalid share, so these probes are built byte by
byte (`reference/go-tls/hybridshare.go` and `servershare.go`). RFC 8446
(sections 4.2.8 and 7.4.2) and the hybrid ML-KEM specification require the
receiver to abort with an alert; FIPS 203 (section 7.2) requires the check
on the ML-KEM encapsulation key. A valid share is sent first as a control:
if the application rejects that too, the result is inconclusive (a warning)
rather than a pass or a failure.

- Server role: the server gets an encapsulation key with one coefficient
  of 4095 and a share of 1215 instead of 1216 bytes. OpenSSL 3.5, Go 1.27
  and BoringSSL answer both with `illegal_parameter`. Java 27.0.1
  (SunJSSE) rejects the bad coefficient but answers the short share with a
  ServerHello for `X25519MLKEM768`, so the Java server example warns.
- Client role: the client gets a ciphertext of 1119 instead of 1120 bytes
  and an all-zero X25519 key, which makes the X25519 shared secret all
  zeros. OpenSSL 3.5, Go 1.27, Java 27, BoringSSL and wolfSSL 5.9.4 all
  abort. These checks run only when the client's first ClientHello carries
  an `X25519MLKEM768` key share; a client that lists `X25519` first sends no
  hybrid share and the checks are left out.
- Classical retry (client role): if the client rejects the invalid share
  and then connects again offering only classical groups, anyone on the
  network path can get a classical key exchange by breaking the first
  handshake. Retrying with `X25519MLKEM768` still offered is fine.

Application as an SSH server:

| Check | Reference peer | Passes when |
| --- | --- | --- |
| Interoperability | OpenSSH 10.2 client offering only `mlkem768x25519-sha256` | the key exchange completes with `mlkem768x25519-sha256` |
| Classic fallback | OpenSSH 8.9 client without `sntrup761x25519` (classical methods only) | the key exchange completes with a classical method |
| No downgrade | OpenSSH 10.2 client, default settings | the negotiated method is post-quantum |
| OpenSSH 9.x clients (warning; failure with `strict: true`) | OpenSSH 9.6 client, default settings (`sntrup761x25519` hybrid, no ML-KEM) | the negotiated method is post-quantum |
| Other SSH ports *(unreleased)* (reported only when another port speaks SSH; warning, failure with `strict: true`) | OpenSSH 10.2 client, default settings, to every other TCP port the application listens on outside loopback | every other port that speaks SSH negotiates a post-quantum method |

An SSH key exchange counts as completed only when the reference client logs
`SSH2_MSG_SERVICE_ACCEPT`, the first message the server sends under the new
keys. A server that negotiates `mlkem768x25519-sha256` but derives the wrong
shared secret therefore fails, and the report says so. The clients never log
in. In SSH the client's preference order decides (RFC 4253, section 7.1), so
the server's order of `KexAlgorithms` cannot downgrade a client; what can is a
server list without any post-quantum method, which the downgrade check catches.

The SSH server is also tested against Go `golang.org/x/crypto/ssh`
(v0.62.0, built with Go 1.27.5), Dropbear, PuTTY and libssh, one report row each:

| Client | Must get | Why it is in the matrix |
| --- | --- | --- |
| Go `x/crypto/ssh`, default settings | `mlkem768x25519-sha256` | Go's default list puts ML-KEM first; no `sntrup761x25519`, so a server that only added sntrup leaves Go clients classical |
| Go `x/crypto/ssh` without ML-KEM | a classical method | a Go program that has not migrated; it knows only ECDH (P-256/384/521), `curve25519-sha256` and `diffie-hellman-group14`, no group16/18 or group exchange |
| Dropbear 2025.89 (Ubuntu 26.04), default settings | a post-quantum method | the SSH implementation of most embedded Linux systems; offers `sntrup761x25519-sha512` first, then `mlkem768x25519-sha256`, an independent implementation of both |
| Dropbear 2020.81 (Ubuntu 22.04) | a classical method | embedded devices that will not be updated: `curve25519`, ECDH and `diffie-hellman-group14` only |
| PuTTY 0.83 `plink` (Ubuntu 26.04), default settings | a post-quantum method | the most widely used SSH client on Windows, with its own implementation of every hybrid; offers `sntrup761x25519-sha512` first, then `mlkem768x25519-sha256`, `mlkem1024nistp384-sha384` and `mlkem768nistp256-sha256` |
| libssh 0.12.2 (built from the upstream tag), default settings | a post-quantum method | the C library behind many non-OpenSSH programs (curl's SFTP/SCP, KDE, GNOME, libvirt, Ansible's pylibssh); prefers `mlkem768x25519-sha256`, an independent implementation on OpenSSL's ML-KEM |
| libssh 0.11.3 (Ubuntu 26.04 LTS package) | a classical method | libssh-based software on the current LTS release has no post-quantum key exchange at all |

The Go and libssh probes stop right after the key exchange (when the server
answers the "none" authentication request, the first message under the new
keys), so they never log in, and print one line of JSON with the negotiated
method.

Dropbear and PuTTY can neither log the key exchange method under its SSH
name nor configure it on the command line, so they run
behind `ssh-relay` (`reference/ssh-relay/relay`), a TCP relay that copies
every byte unchanged and records the two KEXINIT proposals, which are sent in
clear text. The method is the first one on the client's list that the server
also offers (RFC 4253, section 7.1). The key exchange counts as completed
only when the peer's own messages show that it got past it: Dropbear's
"No auth methods could be used" or password prompt, or its server log of
an authentication attempt; PuTTY's password prompt or "No supported
authentication methods available". PuTTY accepts the host key once
without storing it. Dropbear 2020.81 cannot turn off password
authentication, so it tries a few empty passwords, which the server under
test sees as failed logins.

Application as an SSH client:

| Check | Reference peer | Passes when |
| --- | --- | --- |
| Interoperability | OpenSSH 10.2 sshd accepting only `mlkem768x25519-sha256` | the client logs in after a key exchange with `mlkem768x25519-sha256` |
| Classic fallback | OpenSSH 8.9 sshd without `sntrup761x25519` | the client logs in after a classical key exchange |
| Prefers post-quantum | OpenSSH 10.2 sshd, default settings | the negotiated method is post-quantum |
| No classical retry after a reset connection *(unreleased)* (warning; failure with `strict: true`; for a client that offers a post-quantum method) | Go `x/crypto/ssh` playing a middlebox: it sends its own KEXINIT, reads each connection's KEXINIT and resets the connection | every connection after the reset still offers a post-quantum method; inconclusive (a warning) when the middlebox saw no post-quantum offer |

For the SSH client role, the method, the completion of the key exchange and
the login are read from sshd's own debug log. As for TLS, the client's exit
code must agree with it.

A client that answers a failed post-quantum key exchange by connecting again
with a classical one can be downgraded by anyone on the network path, who
only has to reset the first connection. The TLS client role checks this with
`client.no-classical-retry`; for SSH, `ssh-client.no-classical-retry` resets
the application's connection right after its KEXINIT and reads what the
next connection offers (`examples/ssh-client-broken-classical-retry`). A
client that does not connect again passes; one that never offered the middlebox
a post-quantum method gets an inconclusive warning, as for TLS. It is
reported for every client that offers a post-quantum method, also
`sntrup761x25519` alone (OpenSSH 9.x, `examples/ssh-client-baseline`): a
reset can downgrade that offer too. A client that offers none gets no row.

The SSH client also connects to Go `golang.org/x/crypto/ssh`, Dropbear and
libssh servers, one report row each:

| Server | Must get | Why it is in the matrix |
| --- | --- | --- |
| Go `x/crypto/ssh`, default settings | `mlkem768x25519-sha256` | Go has no `sntrup761x25519`, so a client that offers only sntrup as its post-quantum method gets a classical key exchange from Go servers |
| Go `x/crypto/ssh` without ML-KEM | a classical method | a Go server that has not migrated; no group16/18 or group exchange |
| Dropbear 2025.89, default settings | a post-quantum method | embedded Linux servers; supports both `sntrup761x25519` and `mlkem768x25519` |
| Dropbear 2020.81 | a classical method | embedded devices that will not be updated; no group16/18 |
| libssh 0.12.2 (built from the upstream tag), default settings | a post-quantum method | the C library behind many non-OpenSSH servers and appliances; prefers `mlkem768x25519-sha256`, an independent implementation on OpenSSL's ML-KEM |
| libssh 0.11.3 (Ubuntu 26.04 LTS package) | a classical method | libssh-based servers on the current LTS release has no post-quantum key exchange at all |

The Go and libssh servers let the application log in with its key and
answer every command with exit status 0 without running anything; they
report the method and whether the login succeeded as JSON. Dropbear runs unprivileged behind
`ssh-relay`, and the login is read from its log.

The downgrade checks look at which group or method honest peers end up with.
They do not simulate an active attacker on the network.

### Known-answer tests (optional)

A handshake with honest peers never sends an encapsulation key that fails
the ML-KEM modulus check, a modified ciphertext that needs implicit
rejection, or a low-order X25519 point. If your repository implements or
wraps these primitives itself, add a `kat:` harness and pqassay feeds it
the [Wycheproof](https://github.com/C2SP/wycheproof) test vectors
(vendored and pinned by checksum in [`kat/vectors`](../kat/vectors/wycheproof)):

| Check | Vectors | Passes when |
| --- | --- | --- |
| ML-KEM-768 key generation | 100 seeds | the encapsulation key from each 64-byte seed matches FIPS 203 |
| ML-KEM-768 encapsulation | 265, 132 of them invalid | ciphertext and shared secret match for fixed randomness; keys that fail the modulus check or have the wrong length are rejected |
| ML-KEM-768 decapsulation | 201, 40 of them invalid | the shared secret matches, including implicit rejection of modified ciphertexts; malformed keys and ciphertexts are rejected |
| ML-KEM-1024 key generation, encapsulation, decapsulation | 100, 269 (136 invalid), 202 (40 invalid) | as for ML-KEM-768; the size of CNSA 2.0 and of the NIST-curve hybrids `SecP384r1MLKEM1024` and `mlkem1024nistp384-sha384` |
| ML-KEM-512 key generation, encapsulation, decapsulation | 100, 261 (128 invalid), 200 (40 invalid) | as for ML-KEM-768; in FIPS 203, though no hybrid uses it |
| X25519 | 518 | the shared secret matches RFC 7748, including twist and low-order points (rejecting those marked acceptable is allowed) |
| TLS `X25519MLKEM768` combiner, client and server side | 24 and 23 ([combiner vectors](../kat/vectors/combiner)) | the shared secret is the ML-KEM-768 secret followed by the X25519 secret, shares are split in that order, a modified ML-KEM ciphertext gives the implicit-rejection secret, and low-order X25519 keys, wrongly sized shares and keys failing the modulus check are refused |
| SSH `mlkem768x25519-sha256` combiner, client and server side | 24 and 23 | as for TLS, with the secret SHA-256 of the concatenation (RFC 10042) |

The harness is a container that reads one JSON request per line on stdin and
writes one JSON response per line on stdout, in any order, matched by `id`.
Byte strings are hex:

| Request | Response |
| --- | --- |
| `{"id": "…", "op": "mlkem768.keygen", "seed": "…"}` | `{"id": "…", "ek": "…"}` |
| `{"id": "…", "op": "mlkem768.encaps", "ek": "…", "m": "…"}` | `{"id": "…", "c": "…", "k": "…"}` |
| `{"id": "…", "op": "mlkem768.decaps", "seed": "…", "c": "…"}` | `{"id": "…", "k": "…"}` |
| `{"id": "…", "op": "x25519", "private": "…", "public": "…"}` | `{"id": "…", "shared": "…"}` |
| `{"id": "…", "op": "x25519mlkem768.decaps", "seed": "…", "x25519_private": "…", "share": "…"}` | `{"id": "…", "k": "…"}` |
| `{"id": "…", "op": "x25519mlkem768.encaps", "client_share": "…", "m": "…", "x25519_private": "…"}` | `{"id": "…", "server_share": "…", "k": "…"}` |

ML-KEM-1024 and ML-KEM-512 use the same three requests with `mlkem1024.` and
`mlkem512.` instead of `mlkem768.`. The SSH combiner uses the two combiner
requests with `mlkem768x25519-sha256.` instead of `x25519mlkem768.`. In the
combiner requests, `seed` is the client's 64-byte ML-KEM-768 seed, `share`
the server's share (ML-KEM ciphertext then X25519 public key),
`client_share` the client's share (encapsulation key then X25519 public
key), `m` the 32-byte ML-KEM encapsulation randomness and `x25519_private`
the side's own X25519 private key.

Answer `{"id": "…", "error": "…"}` for a rejected input and
`{"id": "…", "unsupported": true}` for an operation your code does not
implement; a check whose operation is unsupported for every vector is left
out of the report. The harness runs once, with no network, a read-only file
system and no capabilities. [`examples/kat-good`](../examples/kat-good) is a
complete harness on the Go standard library (no ML-KEM-512 there), and
[`examples/kat-good-openssl`](../examples/kat-good-openssl) one in C on
OpenSSL 3.5 with all three sizes. pqassay never computes these
values itself: every expected value comes from the vector files. The
combiner vectors come from OpenSSL 3.5's own `X25519MLKEM768` KEM and its
SHA-256 ([how](../kat/vectors/combiner/README.md)); the Go standard library
harness in `kat-good` passes all of them.

In an application, a wrong hybrid combiner (for example the wrong
concatenation order or hash) also fails the interoperability checks,
because the reference peers derive a different shared secret. The combiner
checks are for code that has no handshake to test, such as a library that
implements the hybrid itself: `kat-broken-combiner-order` and
`kat-broken-ssh-sha3` fail them.

The result is a single comment on the pull request with pass/fail, an
explanation for every failure, and the source lines that look like TLS group
or SSH key exchange configuration.

### Root cause: system OpenSSL too old

When a TLS role is set, pqassay reads the package database of the built
application image (dpkg, including distroless `status.d`; apk; and rpm's
SQLite database, used by Fedora, RHEL 9 and 10 and their rebuilds and Amazon
Linux 2023) without running it, and names the system OpenSSL in the report ("How this was
tested"). If the interop check fails and that OpenSSL is older than 3.5,
the first release with ML-KEM and `X25519MLKEM768`, the failure says so
and points to a newer base image. The hint is only a lead: runtimes that
bundle their own TLS library (Go, Node.js, Java, rustls) do not use the
system OpenSSL, and images without a package database (scratch, static
binaries) or with an older rpm database (RHEL 8, Amazon Linux 2, SUSE) get
no hint. Example: `php-apache-broken-bookworm` (Debian 12, OpenSSL 3.0).

OpenSSL 3.5 is not always enough. On Fedora- and RHEL-family images the
system-wide crypto policy (`crypto-policies`) writes the groups OpenSSL uses
by default, and the `DEFAULT` policy of RHEL 9, its rebuilds (AlmaLinux 9.9,
Rocky Linux 9) and Amazon Linux 2023 leaves ML-KEM out, although they ship
OpenSSL 3.5 (checked 2026-12-21; Fedora 43 and AlmaLinux 10 include the
hybrid groups in `DEFAULT`). pqassay reads the policy name and its OpenSSL
`Groups` line from the image too; when interop fails and the policy has no
ML-KEM group, the failure says so and names the fix,
`RUN update-crypto-policies --set DEFAULT:PQ` (the `PQ` subpolicy) or groups
set in the application. Examples: `openssl-server-broken-rhel9-crypto-policy`
and `openssl-server-good-rhel9-pq-subpolicy`.

The policy is only the cause when the application uses OpenSSL's default
groups. When the downgrade check's client (OpenSSL 3.5 with its
default settings) gets a classical group other than the one the policy's
groups would give, the application sets its own group list: the failure says
so instead of naming the policy, the check's `probe.root_cause` is
`application-groups`, and `--suggest-fixes` does not propose the policy
change. Found with the official `mysql:9` image (MySQL 9.7 on Oracle Linux 9),
which negotiated `prime256v1` where the policy gives X25519. Example:
`openssl-server-broken-rhel9-own-groups`.

Erlang's ssl application (Erlang and Elixir programs, RabbitMQ) does not take
its groups from the system OpenSSL either. pqassay reads the Erlang/OTP
version from `releases/*/OTP_VERSION` under `/usr/lib/erlang`,
`/usr/local/lib/erlang` (the erlang and elixir images) and
`/opt/erlang/lib/erlang` (the rabbitmq images); before Erlang/OTP 28.3
(ssl 11.5, which added X25519MLKEM768) a failed interop check says so
first and asks for Erlang/OTP 29, which offers it first *(unreleased)*. Example:
`erlang-httpc-client-broken-otp27`.

Go programs do not use the system OpenSSL either. pqassay
reads the build information of the program the container starts (its
`ENTRYPOINT` and command, with init wrappers such as `tini` and user
switchers such as `gosu` skipped), when it is a Go program that uses
`crypto/tls`. A shell start script (`sh /app/start.sh`, `sh -c "..."`, or a
script with a shell `#!` line) is followed to the program its last `exec`
line starts, and `exec "$@"` to the command after it. A program named
through a variable is not guessed, and neither is one in a script whose
`exec` lines (in the branches of an `if` or `case`) start different
programs *(unreleased)*. Go
offers X25519MLKEM768 by default from Go 1.24, but only when the program's
`go.mod` declares go 1.24 or later: a program built with a newer toolchain
from an older `go.mod` records `tlsmlkem=0` as its default. When interop
fails for such a program, the failure says so first, the check's
`probe.root_cause` is `go-tlsmlkem-off`, and `--suggest-fixes` proposes
`GODEBUG=tlsmlkem=1` in the Dockerfile (or the `go.mod` change, when the
source is in the build context). Found with etcd 3.5.16 from the Ubuntu
26.04 packages (Go 1.25, `go 1.22`) and with rclone, a Go 1.26 client
started by a script. Examples: `etcd-broken-go-tlsmlkem`,
`rclone-client-broken-go-tlsmlkem` *(unreleased)*.

Rust programs that use rustls are read from the same program *(unreleased)*.
A release build keeps the source paths of its crates, so the program names
its rustls version and crypto provider (`ring` or `aws-lc-rs`). The `ring`
provider has no ML-KEM in any version, and rustls has X25519MLKEM768 in its
default groups only from 0.23.22, with `aws-lc-rs` (preferred from 0.23.27).
When interop fails for a program that uses rustls with `ring` only, or a
rustls older than 0.23.22, the failure says so first and names the change.
A program packed with UPX, one that links two rustls versions, or one that
also links another TLS library (OpenSSL, native-tls, BoringSSL, s2n-tls) is
not guessed, and the system OpenSSL is not named as the root cause of a
rustls program. Found with static-web-server (rustls 0.23.49 on ring 0.17.14).

GnuTLS is read too. The report names its package next to the
system OpenSSL, and when interop fails and the GnuTLS library does not know
the X25519-MLKEM768 group at all, the failure says that no setting can add
it to an application that uses GnuTLS. The note needs evidence that a program
uses GnuTLS: an installed package that is not a library and depends on it
directly (dpkg or apk), such as `wget`. Images that ship GnuTLS only for
other libraries (`nginx:1.29`, through `librtmp1`) get no note, and neither
do rpm-based images, whose dependencies are not read. GnuTLS 3.8 has the group on Fedora 43
and AlmaLinux 10, but not on Ubuntu 26.04, whose GnuTLS 3.8.12 is built
without a post-quantum backend (checked 2026-12-22 with GNU wget there).

## What is tested

Every run starts with known-answer controls. Before the application is
judged, each client that tests a TLS server (the OpenSSL 3.5 reference
client, the OpenSSL 3.0 legacy client and every client of the peer matrix)
connects to two OpenSSL 3.5 servers whose answer is known: a migrated one
(`X25519MLKEM768 / X25519:secp256r1:secp384r1`), where hybrid-capable clients
must get `X25519MLKEM768` and the others a classical group, and a
classical-only one, where every client must get a classical group and the
client that offers only `X25519MLKEM768` must fail. If any control gives
another answer, the run stops as inconclusive (`overall: error`, the error
starts with `inconclusive:` and lists the controls that failed) instead of
passing or failing the application. The report lists the controls under "How
this was tested".

The servers that test the application as a client (the interoperability,
fallback and hybrid preference servers, and every server of the peer matrix)
are controlled the same way. Two OpenSSL clients connect to each of them: an
OpenSSL 3.5 client that offers only `X25519MLKEM768`, which must get it from
every server that supports it and fail elsewhere, and an OpenSSL 3.0 client,
which must get a classical group from every server that accepts one. What
the server reports about each connection is read exactly as it is read for
the application, and must agree both with the known answer and with what the
control client itself saw.

Tests of pqassay itself:

- Unit tests for parsing real `openssl s_client` output and for each check's
  decision logic: `python3 -m unittest discover -s tests`.
- Parsing of real `openssl s_server -trace` output from OpenSSL 3.5 and 3.0,
  including a HelloRetryRequest.
- Parsing of real `ssh -vv` logs from OpenSSH 10.2, 9.6 and 8.9: completed,
  refused, unreachable, and a wrong hybrid secret; and of real `sshd` logs from
  OpenSSH 10.2 and 8.9.
- Parsing of real output of the Go, rustls and Java TLS peers and of the Go
  SSH peer (client and server), of real `ssh-relay` reports for Dropbear
  2025.89 and 2020.81 (both roles) and PuTTY 0.83, of the libssh peer, and the peer matrix decision logic.
- Known-answer test logic (expected values, rejections, missing and
  unsupported answers) and the checksum pinning of the vector files.
- End-to-end runs of every example against OpenSSL 3.5.10 (built from the
  upstream release),
  OpenSSL 3.0.2 (Ubuntu 22.04), the peer matrix (Go 1.27.5, rustls 0.23.49,
  Java 27.0.1, Java 21.0.13, BoringSSL f24cd3cd5e22,
  OpenSSL 4.1.1), and OpenSSH 10.2p1,
  9.6p1 and 8.9p1 (Ubuntu 26.04, 24.04, 22.04), Go `x/crypto/ssh` v0.62.0
  Dropbear 2025.89 and 2020.81, PuTTY 0.83, and libssh 0.12.2 and 0.11.3:
  `python3 tests/run_examples.py`.
- A mutation corpus of 30 TLS servers, each the good migration with one key
  exchange setting changed (group list, order, tuples, server preference,
  protocol versions). For each one, [`tests/mutants/mutants.json`](../tests/mutants/mutants.json)
  records which real clients it breaks, worked out from how those clients
  behave. Every mutant that breaks a client must fail and every harmless one
  must pass; the job summary shows the confusion matrix:
  `python3 tests/run_mutants.py`.

## Known limitations

- Only TLS 1.3, and `X25519MLKEM768` unless `require-group` names another
  group; for SSH, only key exchange, with
  OpenSSH, Go `x/crypto/ssh`, Dropbear, PuTTY (client only) and libssh as
  reference implementations.
- For TLS 1.2 handshakes in the client role, finite-field DHE groups are
  not reported (TLS 1.2 sends the raw parameters, not a group name).
- In simple mode, pull requests from forks get a comment only through the
  fork comment workflow, and that comment shows results without the
  explanations. Neither secure mode nor the fork comment workflow has been
  exercised on a real fork pull request yet.
- BoringSSL has no releases; the peer is a pinned commit of its main branch.
- ML-DSA certificates: without `require-signature`, they are checked in
  the server role only, and only for the handshake signature (the reference
  clients do not validate the server's chain). With `require-signature`, the
  client role is checked against a full ML-DSA chain. The certificate chain
  check reads the chain the server sends but does not validate it against a
  root store: it cannot tell a public CA from a private one, and it does not
  check names or revocation. Composite (hybrid) ML-DSA certificates are not covered, because
  OpenSSL 3.5 offers only `mldsa44`, `mldsa65` and `mldsa87` in TLS. Client
  certificates (mutual TLS) are checked in both roles with
  `client-certificate: required`.
- Load balancer policies are read from infrastructure code for AWS
  Application and Network Load Balancers (Terraform, CloudFormation, AWS
  Load Balancer Controller annotations), Google Cloud SSL policies
  (Terraform), Azure Front Door custom domains (ARM, Bicep, Terraform
  `azapi`) and explicit Kubernetes ingress or gateway key exchange lists
  (ingress-nginx, Envoy Gateway, Traefik, Istio) only, not from deployed
  resources.
- Not covered yet: liboqs as a peer, and ACVP vectors. Known-answer tests
  cover ML-KEM-512, ML-KEM-768, ML-KEM-1024 and X25519, and only for
  repositories that provide a `kat:` harness.
