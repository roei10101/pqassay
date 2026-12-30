"""Other ports: the TLS or SSH listeners of the application that pqassay.yml
does not name.

The probes connect to the one port in pqassay.yml. An application can
listen on more: an admin API or a metrics endpoint with TLS of its own, a
second server block in nginx, a second SSH daemon. Each listener can have
its own key exchange settings (nginx's ssl_ecdh_curve is per listening
socket, for example), so a migration of the named port alone passed while
clients of the other port still got a classical key exchange.

After the probes, a helper container that shares the application's network
namespace reads /proc/net/tcp, tcp6, udp and udp6, the kernel's own list of
the sockets in that namespace. A UDP port is probed with QUIC (HTTP/3),
which many servers turn on next to their TCP listener (Caddy does by
default) and which pqassay tests only with quic-port. Ports bound only to a loopback address are
left out: no client outside the container reaches them. Each other port
gets one handshake from the reference client with its default offer
(X25519MLKEM768 first), given up after TLS_PORT_TIMEOUT_S: a port that does not speak the role's protocol
(plain HTTP, a database) proves nothing and is only listed. The check is
reported only when at least one other port speaks the protocol.

A server role with starttls: upgrades inside its protocol, and a mail
server often has another port that does the same: SMTP's port 25 next to
submission on 587, which Postfix serves with its own TLS settings
(smtpd_tls_* in master.cf for each service). With starttls set, a TCP port
that does not answer TLS from the first byte gets a second handshake that
upgrades in the role's protocol first, so such a port is judged too.
"""

from __future__ import annotations

import re
from concurrent.futures import ThreadPoolExecutor
from dataclasses import asdict
from typing import Callable

import dockerops
import pq_probes
import pq_starttls
from pq_probes import Probe
from pq_result import CheckResult, _is_pq

__all__ = [
    "MAX_OTHER_PORTS",
    "parse_proc_net_tcp",
    "listening_sockets",
    "probe_other_ports",
    "run_tls_port_probe",
    "check_other_ports",
    "other_ports_summary",
]

# More listeners than this are listed, not probed.
MAX_OTHER_PORTS = 10
LISTEN_STATE = "0A"
# A UDP socket that receives from anyone: bound, not connected (TCP_CLOSE).
UNBOUND_UDP_STATE = "07"
# An address in /proc/net/tcp is the hexadecimal IPv4 address in host byte
# order (little endian on every runner): 0100007F is 127.0.0.1. In
# /proc/net/tcp6 it is four such words: ::1 and ::ffff:127.x.y.z.
LOOPBACK_V4_RE = re.compile(r"^[0-9A-F]{6}7F$")
LOOPBACK_V6 = "00000000000000000000000001000000"
MAPPED_LOOPBACK_V6_RE = re.compile(r"^0000000000000000FFFF0000[0-9A-F]{6}7F$")
PROC_LINE_RE = re.compile(r"^\s*\d+:\s+([0-9A-F]+):([0-9A-F]{4})\s+([0-9A-F]+:[0-9A-F]{4})\s+"
                          r"([0-9A-F]{2})\s")


def _loopback(address: str) -> bool:
    return bool(LOOPBACK_V4_RE.match(address) or address == LOOPBACK_V6
                or MAPPED_LOOPBACK_V6_RE.match(address))


def parse_proc_net_tcp(text: str, state: str = LISTEN_STATE) -> list[int]:
    """The ports of the sockets in state in /proc/net/tcp or tcp6 text
    (LISTEN), or /proc/net/udp or udp6 text (UNBOUND_UDP_STATE), bound to an
    address other than loopback and connected to no peer, sorted."""
    ports = set()
    for line in text.upper().splitlines():
        m = PROC_LINE_RE.match(line)
        if m and m.group(4) == state and not _loopback(m.group(1)) \
                and m.group(3).endswith(":0000"):
            ports.add(int(m.group(2), 16))
    return sorted(ports)


def listening_sockets(app: str, image: str) -> tuple[list[int], list[int]] | None:
    """(the TCP ports the application container listens on, the UDP ports
    it receives on), other than on loopback, or None when they could not be
    read. image is any reference image with sh and cat; it joins the
    container's network namespace only."""
    # Like the other helper containers: no capabilities, nobody's user, a
    # read-only root. It only reads; the application gains nothing from it.
    proc = dockerops.docker_run_probe(
        "--network", f"container:{app}", "--cap-drop", "ALL",
        "--security-opt", "no-new-privileges", "--user", "65534:65534", "--read-only",
        "--entrypoint", "sh", image, "-c",
        # tcp6 and udp6 are missing when the kernel has no IPv6.
        'for f in tcp tcp6 udp udp6; do echo "== $f"; cat /proc/net/$f 2>/dev/null; done',
        timeout=30)
    if "local_address" not in proc.stdout:
        dockerops.log("other ports: could not read the application's listening sockets")
        return None
    sections = {"tcp": "", "udp": ""}
    kind = "tcp"
    for line in proc.stdout.splitlines(keepends=True):
        if line.startswith("== "):
            kind = line[3:6]
            continue
        sections[kind] += line
    return (parse_proc_net_tcp(sections["tcp"]),
            parse_proc_net_tcp(sections["udp"], UNBOUND_UDP_STATE))


# A port that does not speak TLS can wait for more bytes forever (a server
# that expects its own protocol's first message), and s_client waits with it.
TLS_PORT_TIMEOUT_S = 10


def run_tls_port_probe(network: str, image: str, host: str, port: int,
                       starttls: str | None = None) -> Probe:
    """The reference client's default handshake with host:port, given up
    after TLS_PORT_TIMEOUT_S, for ports that may not speak TLS at all. With
    starttls (the server role's protocol), a port that does not answer TLS
    from the first byte gets a second handshake that upgrades in that
    protocol first; its peer_args then say so ("-starttls", protocol)."""
    probe = _tls_port_handshake(network, image, host, port, [])
    if not starttls or _speaks(probe):
        return probe
    # SMTP, IMAP and MySQL servers greet first: a port that greets with
    # something else (an SSH banner, another protocol's greeting) is not
    # upgraded, so it does not wait out a second handshake. A port with no
    # greeting within the 3 s read is still upgraded: a server may greet
    # late on purpose (sendmail's greet_pause, an Exim connect ACL delay),
    # and skipping it would list a classical STARTTLS port as "not TLS".
    expected = STARTTLS_GREETINGS.get(starttls)
    if expected is not None:
        greeting = pq_starttls.server_greeting(network, image, host, port)
        if greeting and not expected.match(greeting):
            return probe
    upgraded = _tls_port_handshake(network, image, host, port, ["-starttls", starttls])
    return upgraded if _speaks(upgraded) else probe


def _tls_port_handshake(network: str, image: str, host: str, port: int,
                        extra: list[str]) -> Probe:
    probe = Probe(peer="reference", peer_args=list(extra))
    # stdin is /dev/null (no -i), as in pq_probes.run_probe.
    proc = dockerops.docker_run_probe(
        "--network", network, "--cap-drop", "ALL",
        "--security-opt", "no-new-privileges", "--entrypoint", "timeout", image,
        str(TLS_PORT_TIMEOUT_S), "openssl", "s_client", "-connect", f"{host}:{port}",
        "-servername", host, *extra, timeout=TLS_PORT_TIMEOUT_S + 30)
    pq_probes.parse_s_client(proc.stdout + "\n" + proc.stderr, probe)
    return probe


def _starttls_label(probe: Probe) -> str:
    """"STARTTLS smtp" for a probe that upgraded first, else ""."""
    args = list(getattr(probe, "peer_args", None) or [])
    return f"STARTTLS {args[args.index('-starttls') + 1]}" if "-starttls" in args[:-1] else ""


def _upgrade(label: str, probe: Probe) -> str:
    """" (QUIC)" for a UDP port, " (STARTTLS smtp)" for a port reached
    through an upgrade, else ""."""
    if label.endswith("/udp"):
        return " (QUIC)"
    starttls = _starttls_label(probe)
    return f" ({starttls})" if starttls else ""


# The start of the greeting of the STARTTLS protocols whose servers speak
# first, as pq_starttls.server_greeting returns it: quoted, with every
# character it cannot quote replaced by "?" (IMAP's "* OK [CAPABILITY ..."
# becomes "? OK ?CAPABILITY ...", a MySQL greeting packet any non-empty
# line). PostgreSQL and LDAP servers wait for the client: their ports are
# upgraded without this test.
STARTTLS_GREETINGS = {"smtp": re.compile(r"220[ -]"), "imap": re.compile(r"\? (?:OK|PREAUTH)"),
                      "mysql": re.compile(r".")}


# Linux's default ip_local_port_range. A UDP socket that a client bound
# without connecting it (sendto) looks like a listener in /proc/net/udp, and
# gets a port from this range: such ports are probed last.
EPHEMERAL_PORTS = range(32768, 61000)


def _ephemeral_udp(label: str) -> bool:
    number, _, proto = label.partition("/")
    return proto == "udp" and int(number) in EPHEMERAL_PORTS


def probe_other_ports(app: str, image: str, port: int, probe: Callable[[int], Probe],
                      quic_probe: Callable[[int], Probe] | None = None,
                      quic_port: int | None = None
                      ) -> tuple[list[str] | None, dict[str, Probe]]:
    """(every other port the application listens on, as "9443" or, with
    quic_probe, "8443/udp", or None when the sockets could not be read; the
    probe of each of the first MAX_OTHER_PORTS). TCP ports other than port
    get probe(p); UDP ports other than quic_port get quic_probe(p). TCP and
    UDP share the limit: TCP first, UDP ports in the ephemeral range last.
    image reads the sockets."""
    sockets = listening_sockets(app, image)
    if sockets is None:
        return None, {}
    tcp, udp = sockets
    todo = [(str(p), probe, p) for p in tcp if p != port]
    if quic_probe is not None:
        todo += sorted(((f"{p}/udp", quic_probe, p) for p in udp if p != quic_port),
                       key=lambda t: t[2] in EPHEMERAL_PORTS)
    with ThreadPoolExecutor(max_workers=4) as pool:
        probes = dict(zip((label for label, _, _ in todo[:MAX_OTHER_PORTS]),
                          pool.map(lambda t: t[1](t[2]), todo[:MAX_OTHER_PORTS])))
    return [label for label, _, _ in todo], probes


def _speaks(probe: Probe) -> bool:
    """Whether the port answered in the role's protocol: a completed
    handshake, or (SSH) a key exchange offer."""
    return probe.handshake_ok or bool(getattr(probe, "server_kex", None))


def _protocol(label: str, probe: Probe) -> str:
    return "QUIC" if label.endswith("/udp") else "SSH" if hasattr(probe, "server_kex") else "TLS"


def _client_certificate(probe: Probe) -> str:
    return (", asks for a client certificate"
            if getattr(probe, "client_certificate_requested", False) else "")


def other_ports_summary(ports: list[str] | None, probes: dict[str, Probe]) -> str:
    """One line for the log and the environment: each other port and what it
    gave, and the limits of the search, so that a report says what was not
    seen."""
    if ports is None:
        return ("not judged: the application's listening sockets could not be read, so "
                "its other ports were not probed")
    parts = []
    for p in ports:
        probe = probes.get(p)
        if probe is None:
            parts.append(f"{p} (not probed: more than {MAX_OTHER_PORTS} ports"
                         + ("; an ephemeral port, perhaps a client socket" if _ephemeral_udp(p)
                            else "") + ")")
        elif probe.handshake_ok:
            parts.append(f"{p} ({probe.group or 'unknown group'}{_client_certificate(probe)}"
                         + (f", {_starttls_label(probe)}" if _starttls_label(probe) else "")
                         + ")")
        elif _speaks(probe):
            parts.append(f"{p} (no common key exchange)")
        else:
            parts.append(f"{p} (not {_protocol(p, probe)}"
                         + ("; an ephemeral port, perhaps a client socket" if _ephemeral_udp(p)
                            else "") + ")")
    return ((", ".join(parts) or "none") + "; listening sockets read once, after the probes: "
            "a port opened later or only on demand is not seen")


def _port_key(label: str) -> tuple[int, str]:
    number, _, proto = label.partition("/")
    return int(number), proto


def check_other_ports(section: str, port: int, ports: list[str], probes: dict[str, Probe],
                      strict: bool, intended: tuple[str, ...] = ()) -> CheckResult | None:
    """section.other-ports: every other port that speaks the role's protocol
    (TLS, QUIC for "N/udp" ports, or SSH) gives the reference client
    (post-quantum method first) a post-quantum key exchange. None when no
    other port speaks it and none is listed in intended. A warning, or a
    failure with strict: true, since pqassay cannot tell whether clients
    reach the port in production.

    intended is the section's classical-ports list from the configuration
    (trusted in secure mode): those ports are shown as classical on purpose
    and do not warn. An entry that is no longer classical, no longer open or
    no longer speaks the protocol gets a stale note, so that the list does
    not keep an exception nobody needs. Pass intended only when the sockets
    could be read: unread sockets say nothing about the entries."""
    ssh = section == "ssh-server"
    what = "SSH" if ssh else "TLS"
    method = "key exchange method" if ssh else "group"
    speaking = {p: probe for p, probe in probes.items() if _speaks(probe)}
    unprobed = [p for p in ports if p not in probes]
    stale = {p: ("it gives a post-quantum key exchange now"
                 if _is_pq(speaking[p].group) and speaking[p].handshake_ok else "")
             if p in speaking else
             (f"it does not answer {'QUIC' if p.endswith('/udp') else what}" if p in probes
              else "" if p in unprobed else "the application does not listen on it")
             for p in intended}
    stale = {p: why for p, why in stale.items() if why}
    if not speaking and not stale:
        return None
    on_purpose = {p for p in intended if p not in stale and p in speaking}
    classical = {p: probe for p, probe in speaking.items()
                 if not _is_pq(probe.group) and p not in on_purpose}
    title = f"{'SSH server' if ssh else 'Server'}: Other {what} ports"
    lines = []
    for p in sorted(speaking, key=_port_key):
        probe = speaking[p]
        quic = _upgrade(p, probe)
        purpose = " (classical on purpose: classical-ports in pqassay.yml)" if p in on_purpose \
            else ""
        if probe.handshake_ok:
            got = probe.group or f"an unknown {method}"
            # A port that asks for a client certificate still chose its key
            # exchange before it asked: the group is what its clients get.
            lines.append(f"- port {p}{quic}: {got}" + ("" if _is_pq(probe.group) else
                                                       purpose or
                                                       f" (no post-quantum {method})")
                         + ("; it asks for a client certificate"
                            if getattr(probe, "client_certificate_requested", False) else ""))
        else:
            lines.append(f"- port {p}{quic}: no {method} in common with the client{purpose}")
    if unprobed:
        lines.append(f"- not probed (more than {MAX_OTHER_PORTS} ports): " + ", ".join(unprobed))
    quic_ports = [p for p in sorted(speaking, key=_port_key)
                  if p.endswith("/udp") and p not in on_purpose]
    if quic_ports:
        lines.append(f"Port {quic_ports[0]} answers QUIC (HTTP/3), which browsers switch to "
                     f"after an Alt-Svc header: set 'quic-port: {_port_key(quic_ports[0])[0]}' "
                     "in the server: section to run the QUIC checks and the quic-go peers "
                     "on it.")
    if stale:
        lines.append(f"Stale classical-ports entries in the {section}: section of "
                     "pqassay.yml (remove them, so that the exception does not cover a "
                     "port that comes back later): "
                     + "; ".join(f"{p}: {why}" for p, why in
                                 sorted(stale.items(), key=lambda kv: _port_key(kv[0]))) + ".")
    shown = classical or speaking
    probe_data = asdict(speaking[sorted(shown, key=_port_key)[0]]) if shown else {}
    if on_purpose:
        # Read by the compliance report: a pass that keeps a classical port
        # on purpose is not evidence that only acceptable algorithms are used.
        probe_data["classical_on_purpose"] = sorted(on_purpose, key=_port_key)
    if not classical:
        if on_purpose:
            many = len(on_purpose) > 1
            summary = (f"Port{'s' if many else ''} "
                       + ", ".join(sorted(on_purpose, key=_port_key))
                       + f" keep{'' if many else 's'} a classical key exchange on purpose "
                       "(classical-ports in pqassay.yml); "
                       + (f"every other {what} port of the application gives a post-quantum "
                          "one." if len(speaking) > len(on_purpose) else
                          f"the application has no other {what} port."))
        elif speaking:
            summary = (f"Every other {what} port of the application gives a post-quantum "
                       "key exchange too.")
        else:
            summary = f"The application has no other {what} port."
        if stale:
            summary += " Some classical-ports entries are stale (see details)."
        return CheckResult(f"{section}.other-ports", title, "pass", summary,
                           "\n".join(lines), probe_data)
    client = ("The reference OpenSSH 10 client, offering mlkem768x25519-sha256 first,"
              if ssh else "The reference client (OpenSSL 3.5), offering X25519MLKEM768 first,")
    names = ", ".join(sorted(classical, key=_port_key))
    one = len(classical) == 1
    return CheckResult(
        f"{section}.other-ports", title, "fail" if strict else "warn",
        f"The application also listens on port {names}, which gives a classical key "
        f"exchange; the checks above tested port {port}.",
        f"{client} connected to every other port the application listens on (outside "
        "loopback):\n" + "\n".join(lines) + "\n"
        f"Each listener can have its own {what} settings (a second server block, an admin "
        "or metrics endpoint, an HTTP/3 listener, a second daemon), so settings for port "
        f"{port} alone do not reach {'it' if one else 'them'}. Give "
        f"{'it' if one else 'them'} the same key exchange settings as port {port}. pqassay "
        f"cannot tell whether clients reach {'it' if one else 'them'} in production, so this "
        "is a warning (a failure with strict: true). If the port must stay classical on "
        "purpose (clients that cannot be upgraded), list it in 'classical-ports' in the "
        f"{section}: section; the check then shows it without a warning.", probe_data)
