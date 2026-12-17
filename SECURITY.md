# Security policy

pqassay runs untrusted code from pull requests, so security reports are
welcome and handled first.

## Reporting a vulnerability

Please report privately through GitHub: open the repository's **Security**
tab and choose **Report a vulnerability**. Do not open a public issue for a
vulnerability.

Useful reports say what an attacker controls (for example, the contents of
a pull request from a fork), what they gain (the token, a secret, a forged
pass, content in the comment) and how to reproduce it. You should get a
first answer within a few days.

## Supported versions

Only the latest release gets security fixes. During the 0.x beta that is
the newest v0.x release (the `v0` tag follows it). From v1.0.0 on, the
latest release of the current major version is supported.

## Scope

[docs/threat-model.md](docs/threat-model.md) describes what pqassay
protects and its known limits. Reports about those limits are still
welcome when you see a practical way to close them. Vulnerabilities in the
reference peers themselves (OpenSSL, OpenSSH, Go, rustls, Java, BoringSSL,
Dropbear) belong to their projects.
