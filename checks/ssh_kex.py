"""SSH key exchange checks: the application under test as an SSH server.

The application is started exactly like a TLS server (see pqlitmus.py) and
real OpenSSH clients connect to it from reference images:

  * OpenSSH 10.2 (reference/openssh-10): mlkem768x25519-sha256 by default
  * OpenSSH 9.6 (reference/openssh-9.6): sntrup761x25519 by default, no ML-KEM
  * OpenSSH 8.9 (reference/openssh-8.9): classical key exchange

Every verdict comes from the reference client's own debug log, never from
the application. A key exchange only counts as completed when the client
received SSH2_MSG_SERVICE_ACCEPT: that is the first message the server sends
under the new keys, so it proves that both sides derived the same keys from
the negotiated algorithm. The clients never authenticate; the server is
expected to refuse the login afterwards, which does not matter here.
"""

from __future__ import annotations

import re
import time
import uuid
from dataclasses import asdict, dataclass, field

import pqlitmus as core

MLKEM_KEX = "mlkem768x25519-sha256"
NTRU_KEX = {"sntrup761x25519-sha512", "sntrup761x25519-sha512@openssh.com"}
# Peer name -> (directory under reference/, description used in reports).
SSH_PEERS = {
    "openssh-10": "OpenSSH 10.2",
    "openssh-9.6": "OpenSSH 9.6 (sntrup761, no ML-KEM)",
    "openssh-8.9": "OpenSSH 8.9 (no PQC)",
}
# Removes the only post-quantum algorithm OpenSSH 8.9 knows. What remains is
# its classical default list, i.e. a client that has not migrated.
LEGACY_CLASSICAL_ONLY = ["-o", "KexAlgorithms=-sntrup761x25519-sha512@openssh.com"]
# Names of KEXINIT pseudo-algorithms that only signal extensions.
PSEUDO_KEX_RE = re.compile(r"^(ext-info-[cs]|kex-strict-[cs]-v00@openssh\.com)$")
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
class SshProbe(core.Probe):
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

    def __post_init__(self) -> None:
        args = " ".join(self.peer_args) if self.peer_args else "(default key exchange list)"
        self.peer_desc = f"{SSH_PEERS.get(self.peer, self.peer)} `ssh {args}`"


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
    proc = core.docker(
        "run", "--rm", "--network", network, "--cap-drop", "ALL",
        "--security-opt", "no-new-privileges", image,
        *CLIENT_OPTIONS, "-p", str(port), *peer_args, f"pqlitmus@{host}", "true",
        timeout=core.PROBE_TIMEOUT_S, check=False, stdin="",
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


def check_ssh_interop(p: SshProbe) -> core.CheckResult:
    title = f"SSH server: interoperability with OpenSSH 10 ({MLKEM_KEX} only)"
    if not p.handshake_ok:
        status = "fail"
        summary = f"Key exchange failed when the client offered only {MLKEM_KEX}."
        details = _failed_kex_details(
            p, f"An OpenSSH 10.2 client that offers only {MLKEM_KEX} (RFC 10042) could not "
               "complete a key exchange with the application.")
        if p.server_kex and MLKEM_KEX not in p.server_kex:
            details += (f" {MLKEM_KEX} is not in the server's list. Add it first in the "
                        "server's KexAlgorithms (or the equivalent setting of your SSH "
                        "library). Older names such as sntrup761x25519-sha512 are different "
                        "algorithms and do not interoperate with it.")
    else:
        status, summary, details = "pass", f"Key exchange completed with {MLKEM_KEX}.", ""
    return core.CheckResult("ssh-server.interop", title, status, summary, details, asdict(p))


def check_ssh_fallback(p: SshProbe) -> core.CheckResult:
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
                   "report it as a pqlitmus bug.")
    else:
        status, summary, details = "pass", f"Connected with {p.group}.", ""
    return core.CheckResult("ssh-server.fallback", title, status, summary, details, asdict(p))


def check_ssh_downgrade(p: SshProbe) -> core.CheckResult:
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
    return core.CheckResult("ssh-server.downgrade", title, status, summary, details, asdict(p))


def check_ssh_ntru_clients(p: SshProbe, strict: bool = False) -> core.CheckResult:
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
            severity = ("This repository sets 'strict: true' in pqlitmus.yml, so this is "
                        "reported as a failure.")
        else:
            severity = ("Dropping sntrup761 can be deliberate (it is not a NIST algorithm), so "
                        "this is a warning. Set 'strict: true' in pqlitmus.yml to treat it as "
                        "a failure.")
        details = ("OpenSSH 9.0 to 9.8 support only the sntrup761x25519 hybrid. The server "
                   "does not offer it, so these clients, which include the default client of "
                   "Ubuntu 24.04 LTS, connect without post-quantum protection and are not "
                   "warned. Add sntrup761x25519-sha512 after "
                   f"{MLKEM_KEX} in KexAlgorithms to keep them protected. " + severity)
    return core.CheckResult("ssh-server.ntru-clients", title, status, summary, details,
                            asdict(p))


# --------------------------------------------------------------------------
# Orchestration
# --------------------------------------------------------------------------

def run_ssh_server_role(role: core.RoleConfig, peer_images: dict[str, str], app_image: str,
                        strict: bool) -> tuple[list[core.CheckResult], str]:
    """Start the application and run all SSH server checks against it.

    peer_images maps each key of SSH_PEERS to a local image tag.
    """
    run_id = uuid.uuid4().hex[:12]
    network = f"pqlitmus-{run_id}"
    app = f"pqlitmus-ssh-app-{run_id}"
    host = "app-under-test"
    modern, ntru, legacy = (peer_images[k] for k in ("openssh-10", "openssh-9.6", "openssh-8.9"))
    # --internal: no route to the outside world, as for the TLS checks.
    core.docker("network", "create", "--internal", network)
    try:
        core.docker("run", "--detach", "--name", app, "--network", network,
                    "--network-alias", host, *core._hardened_run_args(), app_image,
                    timeout=120)
        started = time.monotonic()
        core.wait_until_ready(network, modern, app, host, role.port)
        core.log(f"ssh-server role: application ready after {time.monotonic() - started:.1f}s")
        started = time.monotonic()
        interop = run_ssh_probe(network, modern, "openssh-10", host, role.port,
                                ["-o", f"KexAlgorithms={MLKEM_KEX}"])
        fallback = run_ssh_probe(network, legacy, "openssh-8.9", host, role.port,
                                 LEGACY_CLASSICAL_ONLY)
        downgrade = run_ssh_probe(network, modern, "openssh-10", host, role.port, [])
        ntru_class = run_ssh_probe(network, ntru, "openssh-9.6", host, role.port, [])
        app_logs = core.docker("logs", "--tail", "50", app, check=False)
        core.log(f"ssh-server role: probes finished in {time.monotonic() - started:.1f}s")
    finally:
        core.docker("rm", "--force", app, check=False)
        core.docker("network", "rm", network, check=False)
    checks = [check_ssh_interop(interop), check_ssh_fallback(fallback),
              check_ssh_downgrade(downgrade), check_ssh_ntru_clients(ntru_class, strict)]
    return checks, (app_logs.stdout + app_logs.stderr).strip()


def openssh_version(image: str) -> str:
    proc = core.docker("run", "--rm", "--network", "none", image, "-V", timeout=60, check=False)
    return (proc.stderr or proc.stdout).strip()
