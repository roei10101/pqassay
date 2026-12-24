"""STARTTLS and servers that do not speak TLS: the s_client arguments that
upgrade a PostgreSQL, MySQL, LDAP, SMTP or IMAP connection first, why an
upgrade was refused, and what a server sent instead of a TLS record (its
unprompted greeting, quoted safely).

Moved out of pqassay.py unchanged; pqassay.py re-exports every name.
"""

from __future__ import annotations

import re

import dockerops
from pq_config import STARTTLS_PROTOCOLS
from pq_constants import PROBE_TIMEOUT_S
from pq_errors import InfraError

__all__ = [
    "starttls_args",
    "STARTTLS_NOT_OFFERED",
    "HANDSHAKE_WRITTEN_RE",
    "TLS_CLIENT_HELLO_MIN_BYTES",
    "STARTTLS_MESSAGE_RE",
    "STARTTLS_REFUSAL_HINTS",
    "starttls_refusal",
    "NOT_TLS_RECORD_RE",
    "GREETING_SCRIPT",
    "GREETING_UNSAFE_RE",
    "GREETING_MAX_CHARS",
    "server_greeting",
    "quote_greeting",
    "http_reply",
    "not_tls_reply",
]


def starttls_args(protocol: str | None) -> list[str]:
    """s_client arguments that upgrade the connection to TLS first."""
    return ["-starttls", protocol] if protocol else []


# s_client's byte count when a handshake fails. It counts the protocol's
# upgrade request (PostgreSQL's SSLRequest is 8 bytes; the MySQL exchange is
# not counted), but never reaches TLS_CLIENT_HELLO_MIN_BYTES unless a
# ClientHello was sent: below it, the upgrade to TLS never happened.
# What s_client prints when an SMTP server's EHLO response or an IMAP
# server's capabilities do not offer STARTTLS. It then sends a ClientHello
# anyway, which the server reads as a protocol command, so the byte count
# alone does not show that the upgrade never happened.
STARTTLS_NOT_OFFERED = r"Didn't find STARTTLS in server response, trying anyway\.\.\."
HANDSHAKE_WRITTEN_RE = re.compile(r"^SSL handshake has read \d+ bytes and written (\d+) bytes",
                                  re.M)
TLS_CLIENT_HELLO_MIN_BYTES = 100
# What s_client prints when the MySQL greeting is not one it can upgrade (an
# error packet instead of a greeting, for example "Host ... is not allowed to
# connect", shows up as "Only MySQL protocol version 10 is supported."), or
# when an LDAP server refuses the StartTLS extended operation.
STARTTLS_MESSAGE_RE = re.compile(
    r"^(?:Only MySQL protocol version 10 is supported\.|MySQL packet too short\.|"
    r"MySQL server handshake packet is broken\.|MySQL server does not support SSL\.|"
    r"Cannot confirm server version\..*|STARTTLS failed, LDAP Result Code: \d+|"
    + STARTTLS_NOT_OFFERED + r")$", re.M)
STARTTLS_REFUSAL_HINTS = {
    "postgres": ("PostgreSQL answers the SSLRequest with \"N\" when ssl is off: check that "
                 "the server has ssl = on and a certificate and key"),
    "mysql": ("MySQL and MariaDB end the connection before TLS when the client's address "
              "matches no account (\"Host ... is not allowed to connect\"): give the "
              "test server an account for any host ('%'), as examples/mysql-good does, "
              "and check that it has a certificate and key"),
    "ldap": ("OpenLDAP answers the StartTLS request with result code 2 (protocolError) "
             "when it has no certificate and key: check TLSCertificateFile and "
             "TLSCertificateKeyFile (olcTLSCertificateFile and olcTLSCertificateKeyFile "
             "in cn=config)"),
    "smtp": ("the server's EHLO response did not offer STARTTLS, which servers leave out "
             "when TLS is off or has no certificate: for Dovecot's submission service, "
             "check ssl = yes, ssl_server_cert_file and ssl_server_key_file"),
    "imap": ("the server's capabilities did not include STARTTLS, which servers leave out "
             "when TLS is off or has no certificate: for Dovecot, check ssl = yes, "
             "ssl_server_cert_file and ssl_server_key_file"),
}


def starttls_refusal(protocol: str | None, probes: list["Probe"]) -> str | None:
    """Why no probe got as far as the TLS handshake, or None when at least one
    did: then the results are about TLS, not about the upgrade."""
    if not protocol or not probes:
        return None
    for p in probes:
        if p.handshake_ok:
            return None
        if re.search("^" + STARTTLS_NOT_OFFERED + "$", p.raw_tail, re.M):
            continue
        m = HANDSHAKE_WRITTEN_RE.search(p.raw_tail)
        if not m or int(m.group(1)) >= TLS_CLIENT_HELLO_MIN_BYTES:
            return None
    said = sorted({m.group(0) for p in probes for m in STARTTLS_MESSAGE_RE.finditer(p.raw_tail)})
    reason = f" (s_client: {' '.join(said)})" if said else ""
    return (f"the server did not upgrade the connection to TLS over {protocol} STARTTLS{reason}; "
            + STARTTLS_REFUSAL_HINTS[protocol])


# OpenSSL's error when the first bytes it read back are not a TLS record.
NOT_TLS_RECORD_RE = re.compile(r":wrong version number:")


# Reads what the server sends on its own after connecting, before the client
# says anything: a plaintext greeting (SSH, NATS, SMTP) when there is one.
GREETING_SCRIPT = ('exec 3<>"/dev/tcp/$0/$1" || exit 1; '
                   'timeout 3 head -c 256 <&3 | head -n 1')
# Characters of a greeting quoted in the report; anything else (it comes
# from the application under test) is replaced.
GREETING_UNSAFE_RE = re.compile(r"[^A-Za-z0-9 ._:/()+=,;@-]")
GREETING_MAX_CHARS = 80


def server_greeting(network: str, ref_image: str, host: str, port: int) -> str:
    """The first line the server sends without being spoken to, made safe to
    quote, or "" when it sends nothing (it waits for the client, as TLS and
    HTTP servers do) or cannot be reached."""
    try:
        proc = dockerops.docker_run_probe("--network", network, "--cap-drop", "ALL",
                                          "--security-opt", "no-new-privileges", "--read-only",
                                          "--entrypoint", "bash", ref_image, "-c", GREETING_SCRIPT,
                                          host, str(port), timeout=PROBE_TIMEOUT_S)
    except InfraError:
        return ""
    return quote_greeting(proc.stdout)


# For a server that sends nothing unprompted: a plain HTTP request, and the
# first line of the answer (whoami on port 80 answers "HTTP/1.1 200 OK").
HTTP_REQUEST_SCRIPT = ('exec 3<>"/dev/tcp/$0/$1" || exit 1; '
                       "printf 'HEAD / HTTP/1.0\\r\\n\\r\\n' >&3; "
                       'timeout 3 head -c 256 <&3 | head -n 1')


def http_reply(network: str, ref_image: str, host: str, port: int) -> str:
    """The first line of the server's answer to a plain HTTP request, made
    safe to quote, when it is an HTTP status line; else ""."""
    try:
        proc = dockerops.docker_run_probe("--network", network, "--cap-drop", "ALL",
                                          "--security-opt", "no-new-privileges", "--read-only",
                                          "--entrypoint", "bash", ref_image, "-c",
                                          HTTP_REQUEST_SCRIPT, host, str(port),
                                          timeout=PROBE_TIMEOUT_S)
    except InfraError:
        return ""
    line = quote_greeting(proc.stdout)
    return line if re.match(r"HTTP/\d", line) else ""


def quote_greeting(text: str) -> str:
    """The first line of what a server sent, safe to quote in the report."""
    lines = text.strip().splitlines()
    return GREETING_UNSAFE_RE.sub("?", lines[0].strip())[:GREETING_MAX_CHARS] if lines else ""


def not_tls_reply(port: int, probes: list["Probe"], greeting: str = "",
                  http: str = "") -> str | None:
    """Why no check can run when the server answers a ClientHello with data
    that is not TLS (a plaintext protocol on the port), or None when any
    probe got a handshake or failed some other way. Without this, every
    check fails and the report blames the server's group list. greeting is
    what the server sent unprompted (server_greeting): an SSH server is
    named as one, with the section that checks it. http is the server's
    answer to a plain HTTP request (http_reply), for a server that sent
    nothing unprompted."""
    if not probes or any(p.handshake_ok or not any(NOT_TLS_RECORD_RE.search(e)
                                                   for e in p.errors) for p in probes):
        return None
    if greeting.startswith("SSH-"):
        return (f"the server on port {port} is an SSH server, not a TLS server: it greeted "
                f"with \"{greeting}\", so no TLS check could run. Check it with an "
                "'ssh-server:' section (port, dockerfile and context as in 'server:') "
                "instead of 'server:', or point 'port:' at the port where it speaks TLS.")
    if http and not greeting:
        return (f"the server on port {port} serves plain HTTP, not TLS: it answered the TLS "
                f"ClientHello with data that is not TLS (OpenSSL: \"wrong version number\") "
                f"and a plain HTTP request with \"{http}\", so no check could run. Point "
                "'port:' at the port where it serves HTTPS, or turn TLS on in the server; if "
                "a command-line flag or an environment variable does that (a certificate "
                "and key option, for example), set it with 'command:' or 'env:' in the "
                "server: section.")
    said = (f" Before the client sent anything, it sent \"{greeting}\"." if greeting else "")
    return (f"the server on port {port} answered the TLS ClientHello with data that is not "
            f"TLS (OpenSSL: \"wrong version number\"), so no check could run.{said} The port is "
            "not a TLS port, or its protocol starts in plaintext. If it upgrades with "
            f"STARTTLS, set 'starttls:' in the server: section ({', '.join(STARTTLS_PROTOCOLS)}). "
            "Otherwise point 'port:' at a port that starts with TLS, or configure the "
            "server to start with TLS (NATS, which sends INFO first: 'handshake_first: "
            "true' in its tls block).")
