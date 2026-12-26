"""SSH key exchange checks for the application as an SSH server or client.

As a server, the application is started exactly like a TLS server (see
pq_server_role.py and pq_sandbox.py) and real OpenSSH clients connect to it
from reference images:

  * OpenSSH 10.2 (reference/openssh-10): mlkem768x25519-sha256 by default
  * OpenSSH 9.6 (reference/openssh-9.6): sntrup761x25519 by default, no ML-KEM
  * OpenSSH 8.9 (reference/openssh-8.9): classical key exchange

Every verdict comes from the reference client's own debug log, never from
the application. A key exchange only counts as completed when the client
received SSH2_MSG_SERVICE_ACCEPT: that is the first message the server sends
under the new keys, so it proves that both sides derived the same keys from
the negotiated algorithm. The clients never authenticate; the server is
expected to refuse the login afterwards, which does not matter here.

As a client, the application connects to a reference sshd (OpenSSH 10.2 or
8.9) and must log in with a key pqassay provides. The verdict comes from
sshd's debug log: the key exchange counts as completed once sshd receives
the first user authentication request, which is encrypted with the new keys.
The application's exit code must agree with what sshd saw.
"""

from __future__ import annotations

import json
import os
import re
import tempfile
import time
import uuid
from dataclasses import asdict, dataclass, field
from datetime import datetime, timezone
from pathlib import Path

import dockerops
import pq_ports
from dockerops import DockerTimeout
from pq_client_role import APP_START_TIMEOUT_S
from pq_config import RoleConfig
from pq_constants import APP_TIMED_OUT, PROBE_TIMEOUT_S, READY_TIMEOUT_S
from pq_errors import InfraError
from pq_probes import Probe
from pq_result import CheckResult
from pq_sandbox import _hardened_run_args, startup_hints, wait_until_ready
from pq_text import _clean_line

MLKEM_KEX = "mlkem768x25519-sha256"
NTRU_KEX = {"sntrup761x25519-sha512", "sntrup761x25519-sha512@openssh.com"}
# Peer name -> (directory under reference/, description used in reports).
SSH_PEERS = {
    "go-ssh": "Go x/crypto/ssh",
    "openssh-10": "OpenSSH 10.2",
    "openssh-9.6": "OpenSSH 9.6 (sntrup761, no ML-KEM)",
    "openssh-8.9": "OpenSSH 8.9 (no PQC)",
}
# Removes the only post-quantum algorithm OpenSSH 8.9 knows. What remains is
# its classical default list, i.e. a client that has not migrated.
LEGACY_CLASSICAL_ONLY = ["-o", "KexAlgorithms=-sntrup761x25519-sha512@openssh.com"]
# Names of KEXINIT pseudo-algorithms that only signal extensions.
# Signalling names in KEXINIT lists that are not key exchange methods
# (kexguess2 is Dropbear's).
PSEUDO_KEX_RE = re.compile(
    r"^(ext-info-[cs]|kex-strict-[cs]-v00@openssh\.com|kexguess2@matt\.ucc\.asn\.au)$")
# Options shared by every probe: no configuration files, no user interaction,
# no authentication attempts, no host key database.
CLIENT_OPTIONS = [
    "-vv", "-F", "none",
    "-o", "BatchMode=yes",
    "-o", "StrictHostKeyChecking=no",
    "-o", "UserKnownHostsFile=/dev/null",
    "-o", "GlobalKnownHostsFile=/dev/null",
    "-o", "PubkeyAuthentication=no",
    "-o", "PasswordAuthentication=no",
    "-o", "KbdInteractiveAuthentication=no",
    "-o", "GSSAPIAuthentication=no",
    "-o", "HostbasedAuthentication=no",
    "-o", "ConnectTimeout=10",
]
ERROR_RE = re.compile(
    r"Unable to negotiate|no matching|incorrect signature|Corrupted MAC|"
    r"message authentication code incorrect|ssh_dispatch_run_fatal|Bad packet length|"
    r"kex_exchange_identification|Connection (closed|reset|refused|timed out)|"
    r"Could not resolve|invalid format|error in libcrypto|"
    r"ssh_packet_read|Received disconnect", re.I)


def is_pq_kex(kex: str | None) -> bool:
    """True for the hybrid post-quantum key exchange methods in use today."""
    return bool(kex) and ("mlkem" in kex or "sntrup" in kex)


@dataclass
class SshProbe(Probe):
    """One SSH key exchange between a reference OpenSSH client and the app.

    Uses the TLS Probe fields so that reports treat both alike: `group` is
    the negotiated key exchange method and `protocol` is "SSH-2.0".
    """

    role: str = "ssh-server"
    # Key exchange methods the server offered in its KEXINIT, in its order.
    server_kex: list[str] = field(default_factory=list)
    server_software: str | None = None
    # NEWKEYS seen but nothing received under the new keys.
    keys_unconfirmed: bool = False
    # OpenSSH 10.1+ prints a warning to users when the key exchange is not
    # post-quantum; recorded so reports can say what users see.
    client_pq_warning: bool = False
    # Client role: methods the application offered, and whether it logged in.
    client_kex: list[str] = field(default_factory=list)
    authenticated: bool = False
    # Client role: the software version the application's client sent
    # ("OpenSSH_9.6p1 Ubuntu-3ubuntu13.20"), as the reference server logged it.
    client_software: str | None = None

    def __post_init__(self) -> None:
        tool = "sshd" if self.role == "ssh-client" else "ssh"
        args = " ".join(self.peer_args) if self.peer_args else "(default key exchange list)"
        self.peer_desc = f"{SSH_PEERS.get(self.peer, self.peer)} `{tool} {args}`"


def parse_ssh_client_log(output: str, probe: SshProbe) -> None:
    """Fill an SshProbe from `ssh -vv` output (OpenSSH 8.9 to 10.x formats)."""
    m = re.search(r"remote software version (.+)$", output, re.M)
    if m:
        probe.server_software = m.group(1).strip()
    m = re.search(r"^debug1: kex: algorithm: (\S+)", output, re.M)
    if m and not m.group(1).startswith("(no"):
        probe.group = m.group(1)
    # The server's KEXINIT proposal follows "peer server KEXINIT proposal";
    # when negotiation fails, "Their offer:" carries the same list.
    m = re.search(r"peer server KEXINIT proposal\s*\ndebug2: KEX algorithms: (\S+)", output)
    if not m:
        m = re.search(r"no matching key exchange method found\. Their offer: (\S+)", output)
    if m:
        probe.server_kex = [k for k in m.group(1).split(",") if not PSEUDO_KEX_RE.match(k)]
    newkeys = "SSH2_MSG_NEWKEYS received" in output
    if "SSH2_MSG_SERVICE_ACCEPT received" in output and probe.group:
        probe.handshake_ok = True
        probe.protocol = "SSH-2.0"
    elif newkeys:
        probe.keys_unconfirmed = True
        probe.errors.append("SSH2_MSG_NEWKEYS was exchanged, but no message encrypted with "
                            "the new keys was received from the server")
    probe.client_pq_warning = "not using a post-quantum key exchange" in output
    for line in output.splitlines():
        if ERROR_RE.search(line) and not line.startswith("debug"):
            probe.errors.append(line.strip())
    probe.raw_tail = "\n".join(
        line for line in output.strip().splitlines()[-40:]
        if not line.startswith(("debug1: identity file", "debug1: no pubkey",
                                "debug1: no identity pubkey"))
    )


def run_ssh_probe(network: str, image: str, peer: str, host: str, port: int,
                  peer_args: list[str]) -> SshProbe:
    probe = SshProbe(peer=peer, peer_args=peer_args)
    proc = dockerops.docker_run_probe(
        "--network", network, "--cap-drop", "ALL",
        "--security-opt", "no-new-privileges", image,
        *CLIENT_OPTIONS, "-p", str(port), *peer_args, f"pqassay@{host}", "true",
        timeout=PROBE_TIMEOUT_S, stdin="",
    )
    parse_ssh_client_log(proc.stdout + "\n" + proc.stderr, probe)
    return probe


# --------------------------------------------------------------------------
# Checks
# --------------------------------------------------------------------------

def _failed_kex_details(p: SshProbe, what: str) -> str:
    if p.group and any("incorrect signature" in e for e in p.errors):
        details = (f"{what} Both sides agreed on {p.group} and the server answered, but its "
                   "signature over the exchange hash did not verify. Unless the server's host "
                   "key signing is itself broken, the server computed a different shared "
                   f"secret or exchange hash than OpenSSH: its implementation of {p.group} is "
                   "incompatible.")
        if p.group == MLKEM_KEX:
            details += (" RFC 10042 requires the ML-KEM-768 and X25519 shared secrets to be "
                        "concatenated in that order and hashed with SHA-256, and the result "
                        "to be encoded as an SSH string. Check those steps in the server's "
                        "SSH library.")
        return details
    if p.keys_unconfirmed:
        return (f"{what} The algorithm {p.group} was agreed and both sides switched to the new "
                "keys, but the client never received a message it could decrypt with them. "
                "The two sides derived different keys: the server's implementation of "
                f"{p.group} does not match OpenSSH's.")
    if p.server_kex:
        return what
    return f"{what} The client did not get as far as the server's algorithm list."


# The first OpenSSH release with mlkem768x25519-sha256 (OpenSSH 9.9 release
# notes, 2024-09; the default from 10.0). Ubuntu 24.04's 9.6 has none.
FIRST_MLKEM_OPENSSH = (9, 9)
OPENSSH_VERSION_RE = re.compile(r"^OpenSSH_(\d+)\.(\d+)")
# OpenSSH 9.9 also added the plain name of sntrup761x25519-sha512@openssh.com
# (kex.h of V_9_9_P1 defines both). A server whose list has it is 9.9 or
# later whatever its version string says (servers can alter that string).
OPENSSH_9_9_KEX_NAME = "sntrup761x25519-sha512"


# Erlang/OTP's ssh application sends "Erlang/<its version>". ssh 5.5
# (Erlang/OTP 28.4, OTP-19824) added mlkem768x25519-sha256; Ubuntu 26.04
# has ssh 5.2.11 (OTP 27). ssh 6.0 (OTP 29) lists it first by default, and
# no version implements sntrup761x25519-sha512. Checked 2026-12-24 in the
# OTP 28.4 README and the ssh 6.0.6 "Configuring algorithms" guide.
ERLANG_SSH_RE = re.compile(r"^Erlang/(\d[\d.]*)$")
FIRST_MLKEM_ERLANG_SSH = (5, 5)


def _erlang_ssh_advice(version: str, side: str) -> str:
    """Advice for Erlang/OTP's ssh application as the server or client
    (side) that lacks the hybrid."""
    if _version(version) < FIRST_MLKEM_ERLANG_SSH:
        return (f"The {side} is Erlang/OTP's ssh application {version}, and ssh added "
                f"{MLKEM_KEX} in 5.5 (Erlang/OTP 28.4): no option adds it to this version. "
                "Upgrade Erlang/OTP.")
    return (f"The {side} is Erlang/OTP's ssh application {version}, which implements "
            f"{MLKEM_KEX}: put it first with the option "
            f"{{modify_algorithms, [{{prepend, [{{kex, ['{MLKEM_KEX}']}}]}}]}}, and if "
            "preferred_algorithms sets the kex list, add it there.")


def _missing_mlkem_advice(software: str | None, server_kex: list[str] | None = None) -> str:
    """What to do when the server's list lacks the hybrid: a setting when
    the software has it, an upgrade when its version predates it."""
    shown = _clean_line(software or "")[:80]
    m = OPENSSH_VERSION_RE.match(shown)
    old = bool(m) and (int(m.group(1)), int(m.group(2))) < FIRST_MLKEM_OPENSSH
    newer_list = OPENSSH_9_9_KEX_NAME in (server_kex or [])
    if old and not newer_list:
        return (f"{MLKEM_KEX} is not in the server's list, and the server reports {shown}: "
                f"OpenSSH added {MLKEM_KEX} in 9.9, so no setting adds it to this version. "
                "Upgrade OpenSSH (Ubuntu 26.04 and Debian 13 ship versions that offer it "
                "by default).")
    erlang = ERLANG_SSH_RE.match(shown)
    if erlang:
        return (f"{MLKEM_KEX} is not in the server's list. "
                + _erlang_ssh_advice(erlang.group(1), "server"))
    advice = (f"{MLKEM_KEX} is not in the server's list. Add it first in the server's "
              "KexAlgorithms (or the equivalent setting of your SSH library); where the "
              "system crypto policy sets that list (RHEL 9.8, for example), "
              "'update-crypto-policies --set DEFAULT:PQ' adds it. Older names such as "
              "sntrup761x25519-sha512 are different algorithms and do not interoperate "
              "with it.")
    if old:
        advice += (f" The server reports {shown}, but its list has {OPENSSH_9_9_KEX_NAME}, "
                   "a name OpenSSH added in 9.9 together with "
                   f"{MLKEM_KEX}: the version string was probably changed, and the method "
                   "was left out by configuration.")
    elif shown and not m:
        advice += (f" The server reports {shown}: if it has no such setting, or its version "
                   f"predates {MLKEM_KEX}, upgrade it to one that implements it.")
    return advice


def _version(text: str) -> tuple[int, ...]:
    return tuple(int(part) for part in re.findall(r"\d+", text)[:3])


def _go_client_advice(version: str) -> str:
    return (f"The client is built on Go's golang.org/x/crypto/ssh, which offers {MLKEM_KEX} "
            "first by default from v0.38.0 (with Go 1.24 or later). Upgrade "
            "golang.org/x/crypto in go.mod; if the program sets Config.KeyExchanges, put "
            f"{MLKEM_KEX} first there.")


def _sshnet_client_advice(version: str) -> str:
    if _version(version) < (2025,):
        return (f"The client is SSH.NET {version}, and SSH.NET added {MLKEM_KEX} in 2025.0.0: "
                "upgrade the SSH.NET package.")
    return (f"The client is SSH.NET {version}, which implements {MLKEM_KEX}: if the program "
            "changes ConnectionInfo.KeyExchangeAlgorithms, keep it there, first.")


def _russh_client_advice(version: str) -> str:
    if _version(version) < (0, 54, 6):
        return (f"The client is russh {version}, and russh added {MLKEM_KEX} in 0.54.6 and "
                "0.55: upgrade russh.")
    return (f"The client is russh {version}, which has {MLKEM_KEX} behind its default "
            "feature kex-mlkem: with default-features = false in Cargo.toml, add "
            "\"kex-mlkem\" to its features.")


def _paramiko_client_advice(version: str) -> str:
    if _version(version) < (5, 1):
        return (f"The client is paramiko {version}, and paramiko added {MLKEM_KEX} in 5.1.0: "
                "upgrade paramiko, together with pyca/cryptography 48 or later.")
    return (f"The client is paramiko {version}, which offers {MLKEM_KEX} only when the "
            "installed pyca/cryptography implements ML-KEM (48 and later) and silently "
            "leaves it out otherwise: upgrade cryptography.")


# SSH client libraries by the software version they send, with advice that
# names their own setting or the release that added the hybrid (verified
# with the examples go-ssh-client-*, dotnet-ssh-client-*, rust-russh-client-*
# and python-paramiko-client-*, and the paramiko 5.0.1/5.1.0 sources).
SSH_CLIENT_LIBRARIES = (
    (re.compile(r"^Go$"), _go_client_advice),
    (re.compile(r"^Renci\.SshNet\.SshClient\.(\d[\d.]*)$"), _sshnet_client_advice),
    (re.compile(r"^russh_(\d[\d.]*)$"), _russh_client_advice),
    (re.compile(r"^paramiko_(\d[\d.]*)$"), _paramiko_client_advice),
    (ERLANG_SSH_RE, lambda version: _erlang_ssh_advice(version, "client")),
)


def _missing_mlkem_client_advice(software: str | None, client_kex: list[str]) -> str:
    """What to do when the client does not offer the hybrid: an upgrade
    when its OpenSSH predates it, otherwise a setting (the client-side
    counterpart of _missing_mlkem_advice)."""
    shown = _clean_line(software or "")[:80]
    m = OPENSSH_VERSION_RE.match(shown)
    old = bool(m) and (int(m.group(1)), int(m.group(2))) < FIRST_MLKEM_OPENSSH
    if old and OPENSSH_9_9_KEX_NAME not in client_kex:
        return (f"The client does not offer {MLKEM_KEX}, and it reports {shown}: OpenSSH "
                f"added {MLKEM_KEX} in 9.9, so no setting adds it to this version. Upgrade "
                "the OpenSSH client (Ubuntu 26.04 and Debian 13 ship versions that offer it "
                "by default).")
    for pattern, library_advice in SSH_CLIENT_LIBRARIES:
        lm = pattern.match(shown)
        if lm:
            return (f"The client does not offer {MLKEM_KEX}. "
                    + library_advice(lm.group(1) if lm.groups() else ""))
    advice = (f"The client does not offer {MLKEM_KEX}. Add it first to the client's key "
              "exchange list (KexAlgorithms, or the equivalent setting of your SSH library).")
    if old:
        advice += (f" The client reports {shown}, but its list has {OPENSSH_9_9_KEX_NAME}, "
                   f"a name OpenSSH added in 9.9 together with {MLKEM_KEX}: the version "
                   "string was probably changed, and the method was left out by "
                   "configuration.")
    elif shown and not m:
        advice += (f" The client reports {shown}: if its library has no such setting, or "
                   f"its version predates {MLKEM_KEX}, upgrade it to one that implements it.")
    return advice


def check_ssh_interop(p: SshProbe) -> CheckResult:
    title = f"SSH server: interoperability with OpenSSH 10 ({MLKEM_KEX} only)"
    if not p.handshake_ok:
        status = "fail"
        summary = f"Key exchange failed when the client offered only {MLKEM_KEX}."
        details = _failed_kex_details(
            p, f"An OpenSSH 10.2 client that offers only {MLKEM_KEX} (RFC 10042) could not "
               "complete a key exchange with the application.")
        if p.server_kex and MLKEM_KEX not in p.server_kex:
            details += " " + _missing_mlkem_advice(p.server_software, p.server_kex)
    else:
        status, summary, details = "pass", f"Key exchange completed with {MLKEM_KEX}.", ""
    return CheckResult("ssh-server.interop", title, status, summary, details, asdict(p))


def check_ssh_fallback(p: SshProbe) -> CheckResult:
    title = "SSH server: classic fallback for a client without PQC (OpenSSH 8.9)"
    if not p.handshake_ok:
        status = "fail"
        summary = "A client without post-quantum key exchange cannot connect."
        details = _failed_kex_details(
            p, "An OpenSSH 8.9 client limited to classical key exchange could not complete a "
               "key exchange. Clients and automation that have not migrated are locked out.")
        details += (" Keep a classical method such as curve25519-sha256 after the "
                    "post-quantum ones in KexAlgorithms.")
    elif is_pq_kex(p.group):
        status = "fail"
        summary = f"A client without PQC reported {p.group}."
        details = ("This should be impossible because the client did not offer it; please "
                   "report it as a pqassay bug.")
    else:
        status, summary, details = "pass", f"Connected with {p.group}.", ""
    return CheckResult("ssh-server.fallback", title, status, summary, details, asdict(p))


def check_ssh_downgrade(p: SshProbe) -> CheckResult:
    title = "SSH server: a default OpenSSH 10 client gets post-quantum key exchange"
    if not p.handshake_ok:
        status = "fail"
        summary = "Key exchange failed for a default OpenSSH 10.2 client."
        details = _failed_kex_details(
            p, "An OpenSSH 10.2 client with its default settings could not connect at all.")
    elif not is_pq_kex(p.group):
        status = "fail"
        summary = f"Negotiated {p.group} although the client supports {MLKEM_KEX}."
        warning = (" OpenSSH 10.1 and later print \"WARNING: connection is not using a "
                   "post-quantum key exchange algorithm\" to users of this server."
                   if p.client_pq_warning else "")
        details = ("In SSH the client's preference decides (RFC 4253, section 7.1), and "
                   f"OpenSSH 10 lists {MLKEM_KEX} first, so a classical result means the "
                   "server does not offer any post-quantum method. A KexAlgorithms line from "
                   "an older hardening guide is the usual cause." + warning)
    elif p.group != MLKEM_KEX:
        status = "pass"
        summary = f"Negotiated {p.group} (post-quantum, but not {MLKEM_KEX})."
        details = ""
    else:
        status, summary, details = "pass", f"Negotiated {MLKEM_KEX}.", ""
    return CheckResult("ssh-server.downgrade", title, status, summary, details, asdict(p))


# SSH servers built on Go's golang.org/x/crypto/ssh, by their banner: "Go"
# is the library's default (soft-serve, for one), "SFTPGo_<version>" is
# SFTPGo (stock x/crypto/ssh, checked in 2.8.0). The library has no
# sntrup761x25519-sha512 (checked up to v0.62.0, 2026-12-15), so no
# server setting can offer it.
GO_SSH_SOFTWARE_RE = re.compile(r"^(?:Go\b|SFTPGo_)")


def _ntru_advice(software: str | None) -> str:
    """How to keep OpenSSH 9.0 to 9.8 clients post-quantum, for the server's
    SSH implementation (its version banner)."""
    if software and GO_SSH_SOFTWARE_RE.match(software):
        return (f"The server ({software}) is built on Go's golang.org/x/crypto/ssh, which does "
                "not implement sntrup761x25519-sha512, so no server setting fixes this: these "
                "clients get post-quantum protection by upgrading to OpenSSH 9.9 or later "
                "(Ubuntu 26.04 LTS and Debian 13 ship it).")
    if software and ERLANG_SSH_RE.match(software):
        return (f"The server ({software}) is Erlang/OTP's ssh application, which does not "
                "implement sntrup761x25519-sha512, so no server setting fixes this: these "
                "clients get post-quantum protection by upgrading to OpenSSH 9.9 or later "
                "(Ubuntu 26.04 LTS and Debian 13 ship it).")
    return (f"Add sntrup761x25519-sha512 after {MLKEM_KEX} in KexAlgorithms to keep them "
            "protected.")


def check_ssh_ntru_clients(p: SshProbe, strict: bool = False) -> CheckResult:
    title = "SSH server: OpenSSH 9.x clients (sntrup761, no ML-KEM) stay post-quantum"
    if not p.handshake_ok:
        status = "fail"
        summary = "An OpenSSH 9.6 client cannot connect."
        details = _failed_kex_details(
            p, "An OpenSSH 9.6 client (Ubuntu 24.04 LTS) with default settings could not "
               "complete a key exchange.")
        details += (" OpenSSH 9.x has no ML-KEM, so it needs sntrup761x25519-sha512 or a "
                    "classical method on the server.")
    elif is_pq_kex(p.group):
        status, summary, details = "pass", f"Negotiated {p.group}.", ""
    else:
        status = "fail" if strict else "warn"
        summary = f"OpenSSH 9.6 fell back to {p.group}."
        if strict:
            severity = ("This repository sets 'strict: true' in pqassay.yml, so this is "
                        "reported as a failure.")
        else:
            severity = ("Dropping sntrup761 can be deliberate (it is not a NIST algorithm), so "
                        "this is a warning. Set 'strict: true' in pqassay.yml to treat it as "
                        "a failure.")
        details = ("OpenSSH 9.0 to 9.8 support only the sntrup761x25519 hybrid. The server "
                   "does not offer it, so these clients, which include the default client of "
                   "Ubuntu 24.04 LTS, connect without post-quantum protection and are not "
                   "warned. " + _ntru_advice(p.server_software) + " " + severity)
    return CheckResult("ssh-server.ntru-clients", title, status, summary, details,
                       asdict(p))


# --------------------------------------------------------------------------
# Peer matrix: SSH implementations other than OpenSSH
# --------------------------------------------------------------------------

@dataclass(frozen=True)
class SshPeerProfile:
    """One peer of the SSH peer matrix: a client when the application is an
    SSH server, a server when it is an SSH client.

    expects is what a correctly migrated application must give this peer:
    "pq" (it supports a post-quantum method, so it must get one) or
    "classical" (it has not migrated, so it must still connect). kind is
    how the peer reports: "go" (ssh-probe JSON) or "relay" (ssh-relay JSON,
    for implementations that cannot log the key exchange).
    """

    id: str
    image: str                  # key in pqassay.REFERENCE_IMAGES
    label: str
    expects: str                # "pq" or "classical"
    why: str
    args: tuple[str, ...] = ()
    kind: str = "go"


DROPBEAR_2025_WHY = (
    "Dropbear is the SSH implementation of most embedded Linux systems (OpenWrt, routers, "
    "IoT devices). 2025.89 offers sntrup761x25519-sha512 first, then mlkem768x25519-sha256: "
    "an independent implementation of both hybrids. Its key exchange list is fixed at "
    "build time.")
DROPBEAR_2020_WHY = (
    "Dropbear 2020.81 (Ubuntu 22.04) stands for the many embedded devices that will not be "
    "updated: curve25519, ECDH (P-256/384/521) and diffie-hellman-group14 only, fixed at "
    "build time.")

PUTTY_WHY = (
    "PuTTY is the most widely used SSH client on Windows, with its own implementation of "
    "every hybrid: 0.83 offers sntrup761x25519-sha512 first, then mlkem768x25519-sha256, "
    "mlkem1024nistp384-sha384 and mlkem768nistp256-sha256. Its key exchange list is set in "
    "saved sessions, so most users run the default.")

LIBSSH_012_WHY = (
    "libssh is the C library behind many SSH programs that are not OpenSSH (curl's SFTP "
    "and SCP, KDE, GNOME, libvirt, Ansible's pylibssh, many appliances). 0.12.2 prefers "
    "mlkem768x25519-sha256 and also has sntrup761x25519 and the NIST ML-KEM hybrids, an "
    "independent implementation on top of OpenSSL's ML-KEM.")
LIBSSH_011_WHY = (
    "libssh 0.11.3 is what Ubuntu 26.04 LTS ships, so libssh-based software on current "
    "distributions has no post-quantum key exchange at all: curve25519, ECDH, "
    "diffie-hellman-group14/16/18 and group exchange only.")

SSH_SERVER_PEER_PROFILES = [
    SshPeerProfile(
        id="go-default", image="go-ssh", expects="pq",
        label="Go x/crypto/ssh client, default settings",
        why="x/crypto/ssh offers mlkem768x25519-sha256 first but has no sntrup761, so a "
            "server that offers only sntrup761 gives it a classical key exchange, unlike "
            "OpenSSH. It is also an independent implementation of the hybrid."),
    SshPeerProfile(
        id="go-classical", image="go-ssh", expects="classical",
        label="Go x/crypto/ssh client without PQC",
        args=("-kex", "ecdh-sha2-nistp384,ecdh-sha2-nistp521,curve25519-sha256,"
                      "ecdh-sha2-nistp256,diffie-hellman-group14-sha256,"
                      "diffie-hellman-group14-sha1"),
        why="A Go program that has not migrated: the x/crypto/ssh default list without "
            "ML-KEM, as in versions before Go 1.24. It has no diffie-hellman-group16/18 "
            "and no group exchange by default, unlike OpenSSH."),
    SshPeerProfile(
        id="dropbear-2025", image="dropbear-2025", expects="pq", kind="relay",
        label="Dropbear 2025.89 client, default settings",
        why=DROPBEAR_2025_WHY),
    SshPeerProfile(
        id="dropbear-2020", image="dropbear-2020", expects="classical", kind="relay",
        label="Dropbear 2020.81 client (no PQC)",
        why=DROPBEAR_2020_WHY),
    SshPeerProfile(
        id="putty-0.83", image="putty-0.83", expects="pq", kind="relay",
        label="PuTTY 0.83 plink, default settings",
        why=PUTTY_WHY),
    SshPeerProfile(
        id="libssh-0.12", image="libssh-0.12", expects="pq",
        label="libssh 0.12.2 client, default settings",
        why=LIBSSH_012_WHY),
    SshPeerProfile(
        id="libssh-0.11", image="libssh-0.11", expects="classical",
        label="libssh 0.11.3 client (Ubuntu 26.04, no PQC)",
        why=LIBSSH_011_WHY),
]


def run_ssh_peer_probe(network: str, image: str, profile: SshPeerProfile, host: str,
                       port: int) -> SshProbe:
    """One key exchange from an ssh-probe peer (JSON output) to the application."""
    probe = SshProbe(peer=profile.id, peer_args=list(profile.args))
    settings = " ".join(profile.args) or "default settings"
    probe.peer_desc = f"{profile.label} (`{settings}`)"
    if profile.kind == "relay":
        args = ["client", host, str(port)]
    else:
        args = [*profile.args, "-port", str(port), host]
    proc = dockerops.docker_run_probe(
        "--network", network, "--cap-drop", "ALL",
        "--security-opt", "no-new-privileges", "--read-only", image, *args,
        timeout=PROBE_TIMEOUT_S)
    if profile.kind == "relay":
        fill_relay_client_probe(probe, proc.stdout, proc.stderr)
    else:
        fill_ssh_peer_probe(probe, proc.stdout, proc.stderr)
    return probe


def negotiate_kex(client_kex: list[str], server_kex: list[str]) -> str | None:
    """The method both sides pick (RFC 4253, section 7.1): the first method on
    the client's list that the server also supports."""
    server = set(server_kex)
    return next((k for k in client_kex if k in server and not PSEUDO_KEX_RE.match(k)), None)


def relay_software(version: str) -> str:
    """'SSH-2.0-dropbear_2025.89' -> 'dropbear_2025.89'."""
    return version.split("-", 2)[2] if version.count("-") >= 2 else version


def relay_peer_name(version: str) -> str:
    """'SSH-2.0-dropbear_2025.89' -> 'Dropbear 2025.89',
    'SSH-2.0-PuTTY_Release_0.83' -> 'PuTTY 0.83'."""
    return (relay_software(version).replace("dropbear_", "Dropbear ")
            .replace("PuTTY_Release_", "PuTTY "))


def _load_relay_report(stdout: str, stderr: str, probe: SshProbe) -> dict | None:
    line = next((x for x in reversed(stdout.strip().splitlines()) if x.startswith("{")), "")
    try:
        return json.loads(line)
    except ValueError:
        probe.errors.append("the peer printed no result: " + (stderr or stdout).strip()[-500:])
        return None


# dbclient's final message ("Connection to ... exited: <reason>") once it
# decrypted a message from the server under the new keys: the reasons that
# can only come from the user authentication phase or later.
# plink's equivalents: the password prompt, or the list of methods the
# server offers when it takes no password.
# A server that lets anyone log in (soft-serve, for one) gets that far too:
# plink then says "Access granted".
DBCLIENT_AFTER_KEX_RE = re.compile(
    r"exited: (No auth methods could be used|Disconnect received|Exited normally)|"
    r"'s password:|No supported authentication methods available|Server refused our key|"
    r"^Access granted$", re.M)
DBCLIENT_EXIT_RE = re.compile(r"(?:exited|FATAL ERROR): (.+)$", re.M)


def dbclient_ran_command(data: dict) -> bool:
    """Whether dbclient ended because the server ran its command, which only
    happens after the key exchange and a login (a server that lets anyone
    in). dbclient then exits with the command's status and prints nothing of
    its own, while every way it can fail ends with its "exited: <reason>"
    line. Without this, a failing remote command ("true" does not exist on
    every server) was taken for a failed key exchange."""
    return (str(data.get("client_version", "")).startswith("SSH-2.0-dropbear")
            and not data.get("error")
            and not DBCLIENT_EXIT_RE.search(data.get("command_output") or ""))


def fill_relay_client_probe(probe: SshProbe, stdout: str, stderr: str = "") -> None:
    """Fill a probe from a Dropbear client run through ssh-relay (server role)."""
    data = _load_relay_report(stdout, stderr, probe)
    if data is None:
        return
    client_kex = [k for k in data.get("client_kex") or [] if not PSEUDO_KEX_RE.match(k)]
    probe.server_kex = [k for k in data.get("server_kex") or [] if not PSEUDO_KEX_RE.match(k)]
    probe.server_software = relay_software(data.get("server_version") or "") or None
    probe.peer_version = relay_peer_name(data.get("client_version") or "")
    output = data.get("command_output") or ""
    probe.raw_tail = output
    probe.group = negotiate_kex(client_kex, probe.server_kex)
    if (data.get("client_newkeys") and data.get("server_newkeys")
            and (data.get("command_exit") == 0 or DBCLIENT_AFTER_KEX_RE.search(output)
                 or dbclient_ran_command(data))):
        probe.handshake_ok = True
        probe.protocol = "SSH-2.0"
    else:
        reasons = DBCLIENT_EXIT_RE.findall(output)
        probe.errors.append(reasons[-1].strip() if reasons
                            else (data.get("error") or "the key exchange did not complete"))


def fill_ssh_peer_probe(probe: SshProbe, stdout: str, stderr: str = "") -> None:
    line = next((x for x in reversed(stdout.strip().splitlines()) if x.startswith("{")), "")
    try:
        data = json.loads(line)
    except ValueError:
        probe.errors.append("the peer printed no result: " + (stderr or stdout).strip()[-500:])
        return
    probe.peer_version = str(data.get("peer", ""))
    if data.get("ok"):
        probe.handshake_ok = True
        probe.protocol = "SSH-2.0"
    probe.group = data.get("kex") or None
    if data.get("error"):
        probe.errors.append(str(data["error"])[:1000])
        m = re.search(r"peer offered: \[([^\]]*)\]", str(data["error"]))
        if m:
            probe.server_kex = [k for k in re.findall(r'"([^"]+)"', m.group(1))
                                if not PSEUDO_KEX_RE.match(k)]
        # libssh: "no match for method kex algos: server [a,b], client [c]"
        m = re.search(r"kex algos: server \[([^\]]*)\]", str(data["error"]))
        if m:
            probe.server_kex = [k for k in m.group(1).split(",")
                                if k and not PSEUDO_KEX_RE.match(k)]


# How each client reports a server signature over the exchange hash that does
# not verify: Go, Dropbear, PuTTY, libssh.
BAD_SIGNATURE_RE = re.compile(
    r"signature did not verify|Bad hostkey signature|"
    r"Signature from server's host key is invalid|Failed to verify server hostkey signature")


def check_ssh_peer(profile: SshPeerProfile, p: SshProbe) -> CheckResult:
    title = f"SSH server, peer matrix: {profile.label}"
    if profile.expects == "pq":
        if not p.handshake_ok:
            status = "fail"
            summary = "Key exchange failed."
            details = (f"This client supports {MLKEM_KEX} and classical methods, yet it could "
                       "not complete a key exchange with the application. ")
            if any(BAD_SIGNATURE_RE.search(e) for e in p.errors):
                details += ("The server's signature over the exchange hash did not verify: "
                            "the server derives a different shared secret than this "
                            "implementation. ")
        elif not is_pq_kex(p.group):
            status = "fail"
            summary = f"Fell back to {p.group}."
            details = ("This client supports a post-quantum key exchange, but the "
                       "application gave it a classical one. ")
        else:
            status, summary, details = "pass", f"Negotiated {p.group}.", ""
    else:
        if not p.handshake_ok:
            status = "fail"
            summary = "A client without post-quantum key exchange cannot connect."
            details = ("This client has not migrated and offers only classical methods. "
                       "Keep classical methods available after the post-quantum ones. ")
        elif is_pq_kex(p.group):
            status = "fail"
            summary = f"Reported {p.group}, which it did not offer."
            details = "This should be impossible; please report it as a pqassay bug. "
        else:
            status, summary, details = "pass", f"Connected with {p.group}.", ""
    if details:
        details += f"Why this client is tested: {profile.why}"
    return CheckResult(f"ssh-server.peer.{profile.id}", title, status, summary,
                       details.strip(), asdict(p))


# --------------------------------------------------------------------------
# Orchestration
# --------------------------------------------------------------------------

def run_ssh_server_role(role: RoleConfig, peer_images: dict[str, str], app_image: str,
                        strict: bool, environment: dict | None = None
                        ) -> tuple[list[CheckResult], str]:
    """Start the application and run all SSH server checks against it.

    peer_images maps each key of SSH_PEERS to a local image tag.
    """
    run_id = uuid.uuid4().hex[:12]
    network = f"pqassay-{run_id}"
    app = f"pqassay-ssh-app-{run_id}"
    host = "app-under-test"
    modern, ntru, legacy = (peer_images[k] for k in ("openssh-10", "openssh-9.6", "openssh-8.9"))
    # --internal: no route to the outside world, as for the TLS checks.
    dockerops.docker("network", "create", "--internal", network)
    try:
        dockerops.docker("run", "--detach", "--name", app, "--network", network,
                         "--network-alias", host, *_hardened_run_args(role), app_image,
                         timeout=120)
        started = time.monotonic()
        wait_until_ready(network, modern, app, host, role.port, role.startup_timeout,
                         section="ssh-server", answer="ssh")
        dockerops.log(f"ssh-server role: application ready after {time.monotonic() - started:.1f}s")
        started = time.monotonic()
        # What the server logs from here on is about the probes' connections.
        ready_at = datetime.now(timezone.utc).isoformat()
        interop = run_ssh_probe(network, modern, "openssh-10", host, role.port,
                                ["-o", f"KexAlgorithms={MLKEM_KEX}"])
        fallback = run_ssh_probe(network, legacy, "openssh-8.9", host, role.port,
                                 LEGACY_CLASSICAL_ONLY)
        downgrade = run_ssh_probe(network, modern, "openssh-10", host, role.port, [])
        ntru_class = run_ssh_probe(network, ntru, "openssh-9.6", host, role.port, [])
        peers = [(prof, run_ssh_peer_probe(network, peer_images[prof.image], prof, host,
                                           role.port))
                 for prof in SSH_SERVER_PEER_PROFILES]
        other_ports = other_ssh_ports(network, modern, app, host, role.port, strict,
                                      environment, role.classical_ports)
        app_logs = dockerops.docker("logs", "--tail", "50", app, check=False)
        probe_logs = dockerops.docker("logs", "--since", ready_at, "--tail", "200", app,
                                      check=False)
        dockerops.log(f"ssh-server role: probes finished in {time.monotonic() - started:.1f}s")
    finally:
        dockerops.docker("rm", "--force", app, check=False)
        dockerops.docker("network", "rm", network, check=False)
    app_output = (app_logs.stdout + app_logs.stderr).strip()
    stopped = restriction_stopped_connections(
        [interop, fallback, downgrade, ntru_class, *(probe for _, probe in peers)],
        (probe_logs.stdout + probe_logs.stderr).strip())
    if stopped:
        raise InfraError(stopped)
    checks = [check_ssh_interop(interop), check_ssh_fallback(fallback),
              check_ssh_downgrade(downgrade), check_ssh_ntru_clients(ntru_class, strict)]
    checks += [check_ssh_peer(prof, probe) for prof, probe in peers]
    return checks + other_ports, app_output


def other_ssh_ports(network: str, image: str, app: str, host: str, port: int,
                    strict: bool, environment: dict | None = None,
                    classical_ports: tuple[str, ...] = ()) -> list[CheckResult]:
    """ssh-server.other-ports, when the application listens on another port
    that speaks SSH (pq_ports.py): a second daemon, or a Git server's own
    SSH listener next to OpenSSH."""
    ports, probes = pq_ports.probe_other_ports(app, image, port, lambda p: (
        run_ssh_probe(network, image, "openssh-10", host, p, [])))
    summary = pq_ports.other_ports_summary(ports, probes)
    dockerops.log("ssh-server role: other listening ports: " + summary)
    if environment is not None:
        environment["ssh_server_other_ports"] = summary
    check = pq_ports.check_other_ports("ssh-server", port, ports or [], probes, strict,
                                       classical_ports if ports is not None else ())
    return [check] if check else []


# Server log lines quoted when the restrictions stopped every connection.
STOPPED_LOG_LINES = 10


def restriction_stopped_connections(probes: list[SshProbe], app_output: str) -> str | None:
    """Why no SSH check can run when the server started but dropped every
    client before its key exchange offer, and what it logged during the
    probes (app_output) names one of the container restrictions (OpenSSH started as root fails its privilege
    separation chroot for each connection), or None. Without this, every
    check failed as if the server could not do key exchange at all."""
    if not probes or any(p.handshake_ok or p.server_kex for p in probes):
        return None
    hints = startup_hints(app_output, "", False, "ssh-server", fallback=False)
    if not hints:
        return None
    lines = app_output.splitlines()[-STOPPED_LOG_LINES:]
    return ("the SSH server started but dropped every client before the key exchange, and "
            "its log shows that one of pqassay's container restrictions stopped it, so no "
            "check could run. The server logged:\n" + "\n".join(lines)
            + "".join(f"\n\nHint: {hint}" for hint in hints))


# --------------------------------------------------------------------------
# Application as an SSH client
# --------------------------------------------------------------------------

SSH_SERVER_HOST = "pqassay-ssh-server"
# Client role: the reference server's error when the application never
# opened a connection to it (so nothing about its offer is known).
NO_CONNECTION = "the server never received a connection from the application"
SSH_SERVER_PORT = 2222
SSH_SERVER_USER = "pqassay"  # created in the reference images (uid 10001)
CONNECTION_RE = re.compile(r"^Connection from \S+ port \d+")
REMOTE_SOFTWARE_RE = re.compile(r"^debug1: Remote protocol version [\d.]+, "
                                r"remote software version (.+)$")
SERVER_ERROR_RE = re.compile(
    r"Unable to negotiate|no matching|incorrect signature|Corrupted MAC|"
    r"message authentication code incorrect|Bad packet length|ssh_dispatch_run_fatal|"
    r"kex_exchange_identification|banner exchange|Connection (closed|reset)|"
    r"Disconnecting|Authentication refused|Invalid user|error:", re.I)


def parse_sshd_log(log: str) -> list[dict]:
    """Split a `sshd -D -e -o LogLevel=DEBUG2` log into connections.

    Returns one dict per incoming connection, in order: {"kex": agreed
    method or None, "client_kex": the client's KEXINIT list, "kex_done":
    True once a message under the new keys (a user authentication request)
    arrived, "authenticated": True after "Accepted publickey"}. Works with
    the log formats of OpenSSH 8.9 and 10.x.
    """
    connections: list[dict] = []
    expect_client_kex = False
    for line in log.splitlines():
        line = re.sub(r" \[preauth\]$", "", line.rstrip())
        if CONNECTION_RE.match(line):
            connections.append({"kex": None, "client_kex": [], "kex_done": False,
                                "authenticated": False, "software": None})
            continue
        if not connections:
            continue
        conn = connections[-1]
        if line.startswith("debug2: peer client KEXINIT proposal"):
            expect_client_kex = True
            continue
        m = re.match(r"debug2: KEX algorithms: (\S+)", line)
        if m and expect_client_kex:
            conn["client_kex"] = [k for k in m.group(1).split(",")
                                  if not PSEUDO_KEX_RE.match(k)]
            expect_client_kex = False
            continue
        m = re.match(r"debug1: kex: algorithm: (\S+)", line)
        if m and not m.group(1).startswith("(no"):
            conn["kex"] = m.group(1)
            continue
        m = REMOTE_SOFTWARE_RE.match(line)
        if m:
            conn["software"] = m.group(1).strip()
        elif line.startswith("debug1: userauth-request for user"):
            conn["kex_done"] = True
        elif line.startswith("Accepted publickey for"):
            conn["authenticated"] = True
    return connections


def fill_ssh_client_probe(probe: SshProbe, log: str, app_exit: int, app_output: str) -> None:
    probe.app_exit = app_exit
    probe.app_output = "\n".join(app_output.strip().splitlines()[-25:])
    connections = parse_sshd_log(log)
    if connections:
        probe.client_kex = connections[0]["client_kex"]
        probe.client_software = connections[0]["software"]
    done = [c for c in connections if c["kex_done"]]
    if done:
        first = done[0]
        probe.handshake_ok = True
        probe.protocol = "SSH-2.0"
        probe.group = first["kex"]
        probe.authenticated = any(c["authenticated"] for c in done)
        probe.other_groups = [c["kex"] or "unknown" for c in done[1:]]
    elif connections:
        probe.group = next((c["kex"] for c in connections if c["kex"]), None)
        probe.errors.append(f"the server received {len(connections)} connection(s) but no "
                            "key exchange completed")
    else:
        probe.errors.append(NO_CONNECTION)
    for line in log.splitlines():
        if SERVER_ERROR_RE.search(line) and not line.startswith("debug"):
            probe.errors.append(line.strip())
    probe.raw_tail = "\n".join(log.strip().splitlines()[-40:])


def _ssh_client_outcome(p: SshProbe) -> tuple[str, str, str] | None:
    """Failures shared by all SSH client checks, or None if the result is usable."""
    if p.handshake_ok and p.authenticated and p.app_exit not in (0, None):
        return ("fail", f"The login succeeded, but the application exited with code {p.app_exit}.",
                "The reference server saw a completed key exchange and a successful login, yet "
                "the application reported failure. pqassay requires exit code 0 after a "
                "successful connection.")
    if p.app_exit == 0 and not (p.handshake_ok and p.authenticated):
        what = ("the key exchange completed but the login was refused" if p.handshake_ok
                else "no key exchange completed")
        return ("fail", f"The application exited 0, but {what}.",
                f"According to the reference server's log, {what}, so the application's "
                "success cannot be true. pqassay does not trust an exit code alone: the "
                "application must exit non-zero when it cannot connect.")
    if not p.handshake_ok and NO_CONNECTION in p.errors:
        ended = (f"was stopped after {PROBE_TIMEOUT_S}s" if p.app_exit == APP_TIMED_OUT
                 else f"exited with code {p.app_exit}")
        return ("fail", "The application did not connect to the reference SSH server.",
                f"The application {ended}, and the reference server ({p.peer_desc}) received "
                "no connection from it, so this check could not see which key exchange "
                "methods it offers. It must connect to $PQASSAY_HOST:$PQASSAY_PORT "
                f"({SSH_SERVER_HOST}:{SSH_SERVER_PORT}) once and log in as "
                "${PQASSAY_SSH_USER} with the key in ${PQASSAY_SSH_KEY}. Its output is below.")
    if p.handshake_ok and not p.authenticated:
        return ("fail", "The key exchange completed, but the application did not log in.",
                f"The application must log in as ${{PQASSAY_SSH_USER}} with the key in "
                "${PQASSAY_SSH_KEY}. Check the user name, the key path and that the client "
                "offers the key.")
    return None


def check_ssh_client_interop(p: SshProbe) -> CheckResult:
    title = f"SSH client: interoperability with an OpenSSH 10 server ({MLKEM_KEX} only)"
    common = _ssh_client_outcome(p)
    if common:
        status, summary, details = common
    elif not p.handshake_ok:
        status = "fail"
        summary = f"Could not connect to a server that accepts only {MLKEM_KEX}."
        details = (f"An OpenSSH 10.2 server that accepts only {MLKEM_KEX} (RFC 10042) could not "
                   "complete a key exchange with the application.")
        if p.client_kex and MLKEM_KEX not in p.client_kex:
            details += " " + _missing_mlkem_client_advice(p.client_software, p.client_kex)
        elif p.group == MLKEM_KEX:
            details += (f" Both sides agreed on {MLKEM_KEX}, so the client's implementation "
                        "of it does not match OpenSSH's: RFC 10042 hashes the ML-KEM-768 and "
                        "X25519 shared secrets, concatenated in that order, with SHA-256.")
    elif p.group != MLKEM_KEX:
        status, summary = "fail", f"Negotiated {p.group or 'an unknown method'}."
        details = f"The server accepts only {MLKEM_KEX}; please report this as a pqassay bug."
    else:
        status, summary, details = "pass", f"Connected with {MLKEM_KEX}.", ""
    return CheckResult("ssh-client.interop", title, status, summary, details, asdict(p))


def check_ssh_client_fallback(p: SshProbe) -> CheckResult:
    title = "SSH client: classic fallback against a server without PQC (OpenSSH 8.9)"
    common = _ssh_client_outcome(p)
    if common:
        status, summary, details = common
    elif not p.handshake_ok:
        status = "fail"
        summary = "Cannot connect to a server without post-quantum key exchange."
        details = ("The application could not complete a key exchange with an OpenSSH 8.9 "
                   "server limited to classical methods. Servers that have not migrated are "
                   "unreachable. Keep a classical method such as curve25519-sha256 after the "
                   "post-quantum ones in the client's list.")
    elif is_pq_kex(p.group):
        status, summary = "fail", f"Negotiated {p.group} with a server that does not offer it."
        details = "This should be impossible; please report it as a pqassay bug."
    else:
        status, summary, details = "pass", f"Connected with {p.group}.", ""
    return CheckResult("ssh-client.fallback", title, status, summary, details, asdict(p))


def check_ssh_client_downgrade(p: SshProbe) -> CheckResult:
    title = "SSH client: prefers post-quantum key exchange when the server supports it"
    common = _ssh_client_outcome(p)
    if common:
        status, summary, details = common
    elif not p.handshake_ok:
        status = "fail"
        summary = "Could not connect to a default OpenSSH 10.2 server."
        details = ("Unexpected: this server supports ML-KEM, sntrup761 and classical methods.")
    elif not is_pq_kex(p.group) or any(not is_pq_kex(g) for g in p.other_groups):
        groups = ", ".join([p.group or "unknown", *p.other_groups])
        status = "fail"
        summary = f"Negotiated {groups} although both sides support {MLKEM_KEX}."
        details = ("In SSH the client's order decides (RFC 4253, section 7.1). The server "
                   "offers ML-KEM, sntrup761 and classical methods, and the application ended "
                   "up with a classical one, so its list puts a classical method before the "
                   f"post-quantum ones (or it retried with one). List {MLKEM_KEX} first.")
    else:
        status, summary, details = "pass", f"Negotiated {p.group}.", ""
    return CheckResult("ssh-client.downgrade", title, status, summary, details, asdict(p))


def wait_for_sshd(name: str, marker: str = "Server listening on") -> None:
    """Wait until the server logs that it listens, without connecting to it."""
    deadline = time.monotonic() + READY_TIMEOUT_S
    while time.monotonic() < deadline:
        logs = dockerops.docker("logs", name, check=False)
        if marker in logs.stdout + logs.stderr:
            return
        state = dockerops.docker("inspect", "--format", "{{.State.Running}}", name, check=False)
        if state.stdout.strip() != "true":
            raise InfraError("the reference SSH server exited during start-up:\n"
                             + (logs.stdout + logs.stderr).strip()[-2000:])
        time.sleep(0.2)
    raise InfraError("the reference SSH server did not start within "
                     f"{READY_TIMEOUT_S} seconds")


def make_ssh_keys(image: str, server_dir: Path, app_dir: Path,
                  host: str | None = None) -> None:
    """Create a throwaway host key and client key, plus authorized_keys and
    known_hosts. known_hosts names SSH_SERVER_HOST, and host too when the
    ssh-client section's server-name sets another name."""
    owner = f"{os.getuid()}:{os.getgid()}"
    for directory, name in ((server_dir, "ssh_host_ed25519_key"), (app_dir, "id_ed25519")):
        # ssh-keygen refuses to run under a uid without a passwd entry (such
        # as the runner's uid inside the image), so it runs as the image's
        # root and hands the files to the caller afterwards. The private key
        # is made readable for the containers' own users: OpenSSH only
        # rejects readable private keys owned by the user that loads them,
        # which these are not.
        dockerops.docker("run", "--rm", "--network", "none", "--volume", f"{directory}:/out",
                         "--entrypoint", "sh", image, "-c",
                         f'ssh-keygen -q -t ed25519 -N "" -C pqassay -f "/out/{name}" '
                         f'&& chown {owner} "/out/{name}" "/out/{name}.pub" '
                         f'&& chmod 0644 "/out/{name}"',
                         timeout=60)
    (server_dir / "authorized_keys").write_bytes((app_dir / "id_ed25519.pub").read_bytes())
    host_key = (server_dir / "ssh_host_ed25519_key.pub").read_text().split()
    names = ",".join(f"[{name}]:{SSH_SERVER_PORT}"
                     for name in (SSH_SERVER_HOST, *([host] if host else [])))
    (app_dir / "known_hosts").write_text(f"{names} {host_key[0]} {host_key[1]}\n")


def ssh_server_aliases(host: str | None = None) -> list[str]:
    """docker run arguments that name an ssh-client reference server on its
    network: SSH_SERVER_HOST, and host (the ssh-client server-name)."""
    names = [SSH_SERVER_HOST, *([host] if host else [])]
    return [arg for name in names for arg in ("--network-alias", name)]


def run_ssh_client_probe(image: str, peer: str, server_args: list[str],
                         app_image: str, server_dir: Path, app_dir: Path,
                         host: str | None = None) -> SshProbe:
    """Start a reference sshd, let the application connect once, read sshd's log.

    Every probe gets its own network. When probes shared one, the server name
    occasionally still resolved to the previous probe's removed container and
    the application hung until the probe timed out.
    """
    probe = SshProbe(peer=peer, peer_args=server_args, role="ssh-client")
    run_id = uuid.uuid4().hex[:12]
    name, network = f"pqassay-sshd-{run_id}", f"pqassay-{run_id}"
    # --internal: no route to the outside world, as for the other roles.
    dockerops.docker("network", "create", "--internal", network)
    try:
        _run_ssh_client_probe(network, name, image, server_args, app_image, server_dir,
                              app_dir, probe, host)
    finally:
        dockerops.docker("rm", "--force", name, check=False)
        dockerops.docker("network", "rm", network, check=False)
    return probe


def _run_ssh_client_probe(network: str, name: str, image: str, server_args: list[str],
                          app_image: str, server_dir: Path, app_dir: Path,
                          probe: SshProbe, host: str | None = None) -> None:
    dockerops.docker("run", "--detach", "--name", name, "--network", network,
                     *ssh_server_aliases(host), "--user", "10001:10001",
                     "--cap-drop", "ALL", "--security-opt", "no-new-privileges",
                     "--read-only", "--tmpfs", "/tmp", "--volume", f"{server_dir}:/pqassay:ro",
                     "--entrypoint", "/usr/sbin/sshd", image,
                     "-D", "-e", "-p", str(SSH_SERVER_PORT),
                     "-h", "/pqassay/ssh_host_ed25519_key",
                     "-o", "PidFile=none", "-o", "UsePAM=no", "-o", "StrictModes=no",
                     "-o", "AuthorizedKeysFile=/pqassay/authorized_keys",
                     "-o", "PasswordAuthentication=no", "-o", "KbdInteractiveAuthentication=no",
                     "-o", "LogLevel=DEBUG2", *server_args,
                     timeout=60)
    wait_for_sshd(name)
    app_exit, app_output = run_ssh_client_app(network, f"{name}-app", app_image, app_dir, host)
    logs = dockerops.docker("logs", name, check=False)
    fill_ssh_client_probe(probe, logs.stdout + logs.stderr, app_exit, app_output)


def run_ssh_client_app(network: str, app: str, app_image: str,
                       app_dir: Path, host: str | None = None) -> tuple[int, str]:
    """Run the application once against the reference server; (exit code, output).

    As in the TLS client role (core.run_client_app), the container is
    created and started first and PROBE_TIMEOUT_S counts from the moment it
    runs: creating it and attaching it to the probe's network is docker's
    work, which takes many seconds on a busy machine (while images build,
    for one). The container is always removed afterwards, also when the
    application outlives its timeout.
    """
    dockerops.docker("create", "--name", app, "--network", network, *_hardened_run_args(),
                     "--env", f"PQASSAY_HOST={host or SSH_SERVER_HOST}",
                     "--env", f"PQASSAY_PORT={SSH_SERVER_PORT}",
                     "--env", f"PQASSAY_SSH_USER={SSH_SERVER_USER}",
                     "--env", "PQASSAY_SSH_KEY=/pqassay/id_ed25519",
                     "--env", "PQASSAY_KNOWN_HOSTS=/pqassay/known_hosts",
                     "--volume", f"{app_dir}:/pqassay:ro", app_image,
                     timeout=APP_START_TIMEOUT_S)
    try:
        started = time.monotonic()
        start = dockerops.docker("start", app, timeout=APP_START_TIMEOUT_S, check=False)
        start_s = time.monotonic() - started
        if start.returncode != 0:
            # For example an entrypoint that does not exist: the
            # application's problem, reported like a failed run.
            return start.returncode, (start.stdout + start.stderr).strip()
        try:
            waited = dockerops.docker("wait", app, timeout=PROBE_TIMEOUT_S)
            exit_code = int(waited.stdout.strip())
        except DockerTimeout:
            exit_code = APP_TIMED_OUT
        logs = dockerops.docker("logs", app, check=False)
        output = logs.stdout + logs.stderr
        if exit_code == APP_TIMED_OUT:
            output = (output.rstrip() + "\n[pqassay] the application did not exit within "
                      f"{PROBE_TIMEOUT_S}s (its container took {start_s:.1f}s to "
                      "start)").strip()
        return exit_code, output
    finally:
        dockerops.docker("rm", "--force", app, timeout=30, check=False)


# The SSH client peer matrix: reference servers other than OpenSSH.

SSH_CLIENT_PEER_PROFILES = [
    SshPeerProfile(
        id="go-default", image="go-ssh", expects="pq",
        label="Go x/crypto/ssh server, default settings",
        why="x/crypto/ssh accepts mlkem768x25519-sha256 but has no sntrup761, so a client "
            "that offers only sntrup761 as its post-quantum method gets a classical key "
            "exchange from Go servers, unlike from OpenSSH. It is also an independent "
            "implementation of the hybrid."),
    SshPeerProfile(
        id="go-classical", image="go-ssh", expects="classical",
        label="Go x/crypto/ssh server without PQC",
        args=SSH_SERVER_PEER_PROFILES[1].args,
        why="A Go server that has not migrated: the x/crypto/ssh default list without "
            "ML-KEM, as in versions before Go 1.24. It has no diffie-hellman-group16/18 "
            "and no group exchange by default, unlike OpenSSH."),
    SshPeerProfile(
        id="dropbear-2025", image="dropbear-2025", expects="pq", kind="relay",
        label="Dropbear 2025.89 server, default settings", why=DROPBEAR_2025_WHY),
    SshPeerProfile(
        id="dropbear-2020", image="dropbear-2020", expects="classical", kind="relay",
        label="Dropbear 2020.81 server (no PQC)", why=DROPBEAR_2020_WHY),
    SshPeerProfile(
        id="libssh-0.12", image="libssh-0.12", expects="pq",
        label="libssh 0.12.2 server, default settings",
        why=LIBSSH_012_WHY),
    SshPeerProfile(
        id="libssh-0.11", image="libssh-0.11", expects="classical",
        label="libssh 0.11.3 server (Ubuntu 26.04, no PQC)",
        why=LIBSSH_011_WHY),
]
GO_SERVER_READY = "ssh-probe: listening on port"
RELAY_READY = "ssh-relay: listening on"


def run_ssh_client_peer_probe(image: str, profile: SshPeerProfile, app_image: str,
                              server_dir: Path, app_dir: Path,
                              host: str | None = None) -> SshProbe:
    """Let the application connect once to an ssh-probe server (JSON output)."""
    probe = SshProbe(peer=profile.id, peer_args=list(profile.args), role="ssh-client")
    settings = " ".join(profile.args) or "default settings"
    probe.peer_desc = f"{profile.label} (`{settings}`)"
    run_id = uuid.uuid4().hex[:12]
    name, network = f"pqassay-sshd-{run_id}", f"pqassay-{run_id}"
    if profile.kind == "relay":
        # Dropbear listens on 2222 behind ssh-relay; it needs a writable /tmp
        # for its home directory and the converted host key.
        args, ready = ["--tmpfs", "/tmp", image, "server"], RELAY_READY
    else:
        args = [image, *profile.args, "-serve", "-port", str(SSH_SERVER_PORT),
                "-hostkey", "/pqassay/ssh_host_ed25519_key",
                "-authorized", "/pqassay/authorized_keys",
                "-user", SSH_SERVER_USER, "-timeout", f"{PROBE_TIMEOUT_S}s"]
        ready = GO_SERVER_READY
    dockerops.docker("network", "create", "--internal", network)
    try:
        dockerops.docker("run", "--detach", "--name", name, "--network", network,
                         *ssh_server_aliases(host), "--user", "10001:10001",
                         "--cap-drop", "ALL", "--security-opt", "no-new-privileges",
                         "--read-only", "--volume", f"{server_dir}:/pqassay:ro", *args,
                         timeout=60)
        wait_for_sshd(name, ready)
        app_exit, app_output = run_ssh_client_app(network, f"{name}-app", app_image, app_dir,
                                                  host)
        # The server prints its result once the connection ends; if the
        # application never connected, it would wait for its own timeout.
        try:
            dockerops.docker("wait", name, timeout=15)
        except InfraError:
            pass
        logs = dockerops.docker("logs", name, check=False)
    finally:
        dockerops.docker("rm", "--force", name, check=False)
        dockerops.docker("network", "rm", network, check=False)
    if profile.kind == "relay":
        fill_relay_server_probe(probe, logs.stdout, logs.stderr, app_exit, app_output)
    else:
        fill_ssh_client_peer_probe(probe, logs.stdout, logs.stderr, app_exit, app_output)
    return probe


# Dropbear server log lines that only follow a completed key exchange: user
# authentication requests arrive under the new keys.
DROPBEAR_AUTH_RE = re.compile(
    r"auth succeeded for|auth attempt|Login attempt|Bad password attempt|Max auth tries")
DROPBEAR_LOGIN_RE = re.compile(rf"Pubkey auth succeeded for '{SSH_SERVER_USER}'")


def fill_relay_server_probe(probe: SshProbe, stdout: str, stderr: str, app_exit: int,
                            app_output: str) -> None:
    """Fill a probe from a Dropbear server run behind ssh-relay (client role)."""
    probe.app_exit = app_exit
    probe.app_output = "\n".join(app_output.strip().splitlines()[-25:])
    data = _load_relay_report(stdout, "", probe) if stdout.strip() else None
    if data is None:
        probe.errors[:] = [NO_CONNECTION]
        return
    probe.client_kex = [k for k in data.get("client_kex") or [] if not PSEUDO_KEX_RE.match(k)]
    server_kex = [k for k in data.get("server_kex") or [] if not PSEUDO_KEX_RE.match(k)]
    probe.peer_version = relay_peer_name(data.get("server_version") or "")
    log = data.get("command_output") or ""
    probe.raw_tail = log
    if not data.get("client_version"):
        probe.errors.append(NO_CONNECTION)
        return
    probe.group = negotiate_kex(probe.client_kex, server_kex)
    if data.get("client_newkeys") and data.get("server_newkeys") and DROPBEAR_AUTH_RE.search(log):
        probe.handshake_ok = True
        probe.protocol = "SSH-2.0"
        probe.authenticated = bool(DROPBEAR_LOGIN_RE.search(log))
    else:
        probe.errors.append("no key exchange completed")
        if probe.group is None and probe.client_kex and server_kex:
            probe.errors.append("no common key exchange method")
    for line in log.splitlines():
        if re.search(r"Exit before auth|Integrity error|No matching algo|Bad ", line):
            probe.errors.append(line.strip())


def fill_ssh_client_peer_probe(probe: SshProbe, stdout: str, stderr: str, app_exit: int,
                               app_output: str) -> None:
    probe.app_exit = app_exit
    probe.app_output = "\n".join(app_output.strip().splitlines()[-25:])
    probe.raw_tail = "\n".join((stdout + stderr).strip().splitlines()[-40:])
    line = next((x for x in reversed(stdout.strip().splitlines()) if x.startswith("{")), "")
    try:
        data = json.loads(line)
    except ValueError:
        probe.errors.append(NO_CONNECTION)
        return
    probe.peer_version = str(data.get("peer", ""))
    probe.group = data.get("kex") or None
    if data.get("ok"):
        probe.handshake_ok = True
        probe.protocol = "SSH-2.0"
    probe.authenticated = bool(data.get("authenticated"))
    if data.get("error"):
        probe.errors.append(str(data["error"])[:1000])
        m = re.search(r"peer offered: \[([^\]]*)\]", str(data["error"]))
        if m:
            probe.client_kex = [k for k in re.findall(r'"([^"]+)"', m.group(1))
                                if not PSEUDO_KEX_RE.match(k)]
        # libssh: "no match for method kex algos: client [a,b], server [c]"
        m = re.search(r"kex algos: client \[([^\]]*)\]", str(data["error"]))
        if m:
            probe.client_kex = [k for k in m.group(1).split(",")
                                if k and not PSEUDO_KEX_RE.match(k)]


def check_ssh_client_peer(profile: SshPeerProfile, p: SshProbe) -> CheckResult:
    title = f"SSH client, peer matrix: {profile.label}"
    common = _ssh_client_outcome(p)
    if common:
        status, summary, details = common
    elif profile.expects == "pq":
        if not p.handshake_ok:
            status = "fail"
            summary = "Could not connect."
            details = (f"This server supports {MLKEM_KEX} and classical methods, yet the "
                       "application could not complete a key exchange with it. ")
            if any("signature" in e or "MAC" in e for e in p.errors + [p.app_output or ""]):
                details += ("The keys did not match: the application derives a different "
                            "shared secret than this implementation. ")
        elif not is_pq_kex(p.group):
            status = "fail"
            summary = f"Fell back to {p.group}."
            details = ("This server supports a post-quantum key exchange, but the "
                       "application's offer led to a classical one. ")
            details += ("Either the client offers no post-quantum method this server "
                        "supports, or it lists a classical method before it: in SSH the "
                        "client's order decides. ")
        else:
            status, summary, details = "pass", f"Logged in after {p.group}.", ""
    else:
        if not p.handshake_ok:
            status = "fail"
            summary = "Cannot connect to a server without post-quantum key exchange."
            details = ("This server has not migrated and accepts only classical methods. "
                       "Keep classical methods in the client's list after the post-quantum "
                       "ones. ")
        elif is_pq_kex(p.group):
            status = "fail"
            summary = f"Reported {p.group}, which the server did not offer."
            details = "This should be impossible; please report it as a pqassay bug. "
        else:
            status, summary, details = "pass", f"Logged in after {p.group}.", ""
    if details and status == "fail":
        details += f" Why this server is tested: {profile.why}"
    return CheckResult(f"ssh-client.peer.{profile.id}", title, status, summary,
                       " ".join(details.split()), asdict(p))


# The image whose -cut mode plays a middlebox that resets connections.
SSH_CUT_IMAGE = "go-ssh"


def run_ssh_client_cut_probe(image: str, app_image: str, app_dir: Path,
                             host: str | None = None) -> tuple[SshProbe, list[list[str]]]:
    """Let the application connect to a server that resets every connection
    after the client's KEXINIT (go-ssh -cut). Returns the probe and the key
    exchange methods of every connection, in order: a client that tries
    again after the reset shows up as a second list. With host (the section's
    server-name) the middlebox also answers to that name and the application
    connects to it, as in the other probes."""
    probe = SshProbe(peer="cut", peer_args=["-cut"], role="ssh-client")
    probe.peer_desc = ("Go x/crypto/ssh playing a middlebox that resets every connection "
                       "after the client's KEXINIT")
    run_id = uuid.uuid4().hex[:12]
    name, network = f"pqassay-sshd-{run_id}", f"pqassay-{run_id}"
    dockerops.docker("network", "create", "--internal", network)
    try:
        dockerops.docker("run", "--detach", "--name", name, "--network", network,
                         *ssh_server_aliases(host), "--user", "10001:10001",
                         "--cap-drop", "ALL", "--security-opt", "no-new-privileges",
                         "--read-only", image, "-cut", "-port", str(SSH_SERVER_PORT),
                         # Longer than the application may run: it stops only when removed.
                         "-timeout", f"{PROBE_TIMEOUT_S + APP_START_TIMEOUT_S}s",
                         timeout=60)
        wait_for_sshd(name, GO_SERVER_READY)
        app_exit, app_output = run_ssh_client_app(network, f"{name}-app", app_image, app_dir,
                                                  host)
        logs = dockerops.docker("logs", name, check=False)
    finally:
        dockerops.docker("rm", "--force", name, check=False)
        dockerops.docker("network", "rm", network, check=False)
    probe.app_exit = app_exit
    probe.app_output = "\n".join(app_output.strip().splitlines()[-25:])
    probe.raw_tail = "\n".join((logs.stdout + logs.stderr).strip().splitlines()[-40:])
    connections = []
    for line in logs.stdout.splitlines():
        try:
            data = json.loads(line) if line.startswith("{") else None
        except ValueError:
            data = None
        if not isinstance(data, dict):
            continue
        probe.peer_version = str(data.get("peer", ""))
        if data.get("error") or not data.get("client_kex"):
            # No KEXINIT on this connection (a port check, a client that gave
            # up first): it offered nothing, classical or not.
            probe.errors.append(f"a connection sent no KEXINIT: {str(data.get('error'))[:200]}")
            continue
        if data.get("client_version"):
            probe.client_software = str(data["client_version"]).removeprefix("SSH-2.0-")[:200]
        connections.append([str(k) for k in data.get("client_kex") or []
                            if not PSEUDO_KEX_RE.match(str(k))])
    if connections:
        probe.client_kex = connections[0]
    return probe, connections


def check_ssh_client_classical_retry(probe: SshProbe, connections: list[list[str]],
                                     control: SshProbe, strict: bool = False
                                     ) -> CheckResult | None:
    """After a connection that offered a post-quantum key exchange is reset,
    the client must not connect again without one: anyone on the network
    path could then force a classical key exchange. Like
    client.no-classical-retry for TLS: reported whenever the client offered
    a post-quantum method to the interop server (control), sntrup761x25519
    too (an OpenSSH 9.x client fails ssh-client.interop, but its sntrup
    offer can still be downgraded by a reset), and None otherwise: then
    there is no post-quantum key exchange to break. connections are the key
    exchange methods of each connection that sent a KEXINIT, in order. When
    the middlebox saw no post-quantum offer at all, the retry was not
    tested, which is said as an inconclusive warning (a failure in strict
    mode), as for TLS."""
    title = "SSH client: No classical retry after a reset connection"
    if not any(is_pq_kex(k) for k in control.client_kex):
        return None
    if not connections or not any(is_pq_kex(k) for k in connections[0]):
        status = "fail" if strict else "warn"
        seen = ("the application did not connect to it" if not connections else
                "its first connection there offered only: " + ", ".join(connections[0]))
        summary = ("Inconclusive: whether the application retries without a post-quantum key "
                   f"exchange after a reset connection is unknown ({seen}).")
        details = ("The middlebox test resets the connection after the client's KEXINIT. The "
                   "application offered a post-quantum key exchange to the other test servers, "
                   f"but not to this one ({seen}), so its behaviour after a reset was not "
                   "tested. If this repeats, please report it as a pqassay issue.")
        probe.errors.append("middlebox test not exercised: " + seen)
        return CheckResult("ssh-client.no-classical-retry", title, status, summary, details,
                           asdict(probe))
    retried = [(n, kex) for n, kex in enumerate(connections[1:], start=2)
               if not any(is_pq_kex(k) for k in kex)]
    if not retried:
        again = len(connections) - 1
        return CheckResult(
            "ssh-client.no-classical-retry", title, "pass",
            "The application did not connect again without a post-quantum key exchange after "
            "a middlebox reset its connection"
            + (f" (it connected {again} more time(s), still offering one)." if again else "."),
            "", asdict(probe))
    n, kex = retried[0]
    status = "fail" if strict else "warn"
    summary = ("The application connected again without offering a post-quantum key exchange "
               "after a middlebox reset its connection.")
    offered = ", ".join(kex) if kex else "no method"
    details = (f"pqassay reset the application's connection right after its KEXINIT, which "
               f"offered {', '.join(k for k in connections[0] if is_pq_kex(k))}, as a "
               f"middlebox or an attacker could. Connection {n} then offered only: {offered}. "
               "A client that falls back to classical key exchange when a post-quantum one "
               "fails can be downgraded by anyone on the network path: breaking the first "
               "connection, simply by injecting a TCP reset, is enough to get a key exchange "
               "that a future quantum computer can break. Report the failure instead of "
               f"retrying, or retry with {MLKEM_KEX} still offered. "
               + ("This repository sets 'strict: true', so it is a failure." if strict else
                  "It is a warning; set 'strict: true' in pqassay.yml to fail on it."))
    probe.errors.append(f"connection {n} offered no post-quantum method after a reset")
    return CheckResult("ssh-client.no-classical-retry", title, status, summary, details,
                       asdict(probe))


def run_ssh_client_role(peer_images: dict[str, str], app_image: str,
                        server_name: str | None = None, strict: bool = False
                        ) -> list[CheckResult]:
    """The ssh-client checks. With server_name (the section's server-name)
    the reference servers, the middlebox included, also answer to that name
    and $PQASSAY_HOST is it, so a client that picks its settings by host
    name (an ssh_config Host block) uses the ones it has for that name."""
    modern, legacy = peer_images["openssh-10"], peer_images["openssh-8.9"]
    host = server_name
    with tempfile.TemporaryDirectory(prefix="pqassay-ssh-") as tmp:
        server_dir, app_dir = Path(tmp) / "server", Path(tmp) / "app"
        server_dir.mkdir()
        app_dir.mkdir()
        make_ssh_keys(modern, server_dir, app_dir, host)
        started = time.monotonic()
        interop = run_ssh_client_probe(modern, "openssh-10",
                                       ["-o", f"KexAlgorithms={MLKEM_KEX}"],
                                       app_image, server_dir, app_dir, host)
        fallback = run_ssh_client_probe(legacy, "openssh-8.9", LEGACY_CLASSICAL_ONLY,
                                        app_image, server_dir, app_dir, host)
        downgrade = run_ssh_client_probe(modern, "openssh-10", [], app_image,
                                         server_dir, app_dir, host)
        peers = [(prof, run_ssh_client_peer_probe(peer_images[prof.image], prof, app_image,
                                                  server_dir, app_dir, host))
                 for prof in SSH_CLIENT_PEER_PROFILES]
        cut = run_ssh_client_cut_probe(peer_images[SSH_CUT_IMAGE], app_image, app_dir, host)
        dockerops.log(f"ssh-client role: probes finished in {time.monotonic() - started:.1f}s")
    checks = [check_ssh_client_interop(interop), check_ssh_client_fallback(fallback),
              check_ssh_client_downgrade(downgrade)]
    retry = check_ssh_client_classical_retry(*cut, interop, strict)
    if retry is not None:
        checks.append(retry)
    return checks + [check_ssh_client_peer(prof, probe) for prof, probe in peers]


def openssh_version(image: str) -> str:
    proc = dockerops.docker("run", "--rm", "--network", "none", image, "-V",
                            timeout=60, check=False)
    return (proc.stderr or proc.stdout).strip()
