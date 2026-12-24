"""Other ports: the TLS or SSH listeners of the application that pqassay.yml
does not name.

The probes connect to the one port in pqassay.yml. An application can
listen on more: an admin API or a metrics endpoint with TLS of its own, a
second server block in nginx, a second SSH daemon. Each listener can have
its own key exchange settings (nginx's ssl_ecdh_curve is per listening
socket, for example), so a migration of the named port alone passed while
clients of the other port still got a classical key exchange.

After the probes, a helper container that shares the application's network
namespace reads /proc/net/tcp and /proc/net/tcp6, the kernel's own list of
the sockets in that namespace. Ports bound only to a loopback address are
left out: no client outside the container reaches them. Each other port
gets one handshake from the reference client with its default offer
(X25519MLKEM768 first), given up after TLS_PORT_TIMEOUT_S: a port that does not speak the role's protocol
(plain HTTP, a database) proves nothing and is only listed. The check is
reported only when at least one other port speaks the protocol.
"""

from __future__ import annotations

import re
from concurrent.futures import ThreadPoolExecutor
from dataclasses import asdict
from typing import Callable

import dockerops
import pq_probes
from pq_probes import Probe
from pq_result import CheckResult, _is_pq

__all__ = [
    "MAX_OTHER_PORTS",
    "parse_proc_net_tcp",
    "listening_ports",
    "probe_other_ports",
    "run_tls_port_probe",
    "check_other_ports",
    "other_ports_summary",
]

# More listeners than this are listed, not probed.
MAX_OTHER_PORTS = 10
LISTEN_STATE = "0A"
# An address in /proc/net/tcp is the hexadecimal IPv4 address in host byte
# order (little endian on every runner): 0100007F is 127.0.0.1. In
# /proc/net/tcp6 it is four such words: ::1 and ::ffff:127.x.y.z.
LOOPBACK_V4_RE = re.compile(r"^[0-9A-F]{6}7F$")
LOOPBACK_V6 = "00000000000000000000000001000000"
MAPPED_LOOPBACK_V6_RE = re.compile(r"^0000000000000000FFFF0000[0-9A-F]{6}7F$")
PROC_LINE_RE = re.compile(r"^\s*\d+:\s+([0-9A-F]+):([0-9A-F]{4})\s+[0-9A-F]+:[0-9A-F]{4}\s+"
                          r"([0-9A-F]{2})\s")


def _loopback(address: str) -> bool:
    return bool(LOOPBACK_V4_RE.match(address) or address == LOOPBACK_V6
                or MAPPED_LOOPBACK_V6_RE.match(address))


def parse_proc_net_tcp(text: str) -> list[int]:
    """The ports of the listening sockets in /proc/net/tcp or /proc/net/tcp6
    text that are bound to an address other than loopback, sorted."""
    ports = set()
    for line in text.upper().splitlines():
        m = PROC_LINE_RE.match(line)
        if m and m.group(3) == LISTEN_STATE and not _loopback(m.group(1)):
            ports.add(int(m.group(2), 16))
    return sorted(ports)


def listening_ports(app: str, image: str) -> list[int] | None:
    """The TCP ports the application container listens on, other than on
    loopback, or None when they could not be read. image is any reference
    image with `cat`; it joins the container's network namespace only."""
    # Like the other helper containers: no capabilities, nobody's user, a
    # read-only root. It only reads; the application gains nothing from it.
    proc = dockerops.docker_run_probe(
        "--network", f"container:{app}", "--cap-drop", "ALL",
        "--security-opt", "no-new-privileges", "--user", "65534:65534", "--read-only",
        "--entrypoint", "cat", image, "/proc/net/tcp", "/proc/net/tcp6", timeout=30)
    # tcp6 is missing when the kernel has no IPv6, so cat can fail with
    # tcp read: the output is what counts.
    if "local_address" not in proc.stdout:
        dockerops.log("other ports: could not read the application's listening sockets")
        return None
    return parse_proc_net_tcp(proc.stdout)


# A port that does not speak TLS can wait for more bytes forever (a server
# that expects its own protocol's first message), and s_client waits with it.
TLS_PORT_TIMEOUT_S = 10


def run_tls_port_probe(network: str, image: str, host: str, port: int) -> Probe:
    """The reference client's default handshake with host:port, given up
    after TLS_PORT_TIMEOUT_S, for ports that may not speak TLS at all."""
    probe = Probe(peer="reference", peer_args=[])
    proc = dockerops.docker_run_probe(
        "-i", "--network", network, "--cap-drop", "ALL",
        "--security-opt", "no-new-privileges", "--entrypoint", "timeout", image,
        str(TLS_PORT_TIMEOUT_S), "openssl", "s_client", "-connect", f"{host}:{port}",
        "-servername", host, timeout=TLS_PORT_TIMEOUT_S + 30, stdin="")
    pq_probes.parse_s_client(proc.stdout + "\n" + proc.stderr, probe)
    return probe


def _probe_all(ports: list[int], probe) -> dict[int, Probe]:
    with ThreadPoolExecutor(max_workers=4) as pool:
        return dict(zip(ports, pool.map(probe, ports)))


def probe_other_ports(app: str, image: str, port: int, probe: Callable[[int], Probe]
                      ) -> tuple[list[int] | None, dict[int, Probe]]:
    """(every port the application listens on other than port, or None when
    the sockets could not be read; probe(p) for each of the first
    MAX_OTHER_PORTS of them). image reads the sockets."""
    found = listening_ports(app, image)
    if found is None:
        return None, {}
    ports = [p for p in found if p != port]
    return ports, _probe_all(ports[:MAX_OTHER_PORTS], probe)


def _speaks(probe: Probe) -> bool:
    """Whether the port answered in the role's protocol: a completed
    handshake, or (SSH) a key exchange offer."""
    return probe.handshake_ok or bool(getattr(probe, "server_kex", None))


def _client_certificate(probe: Probe) -> str:
    return (", asks for a client certificate"
            if getattr(probe, "client_certificate_requested", False) else "")


def other_ports_summary(ports: list[int] | None, probes: dict[int, Probe]) -> str:
    """One line for the environment: each other port and what it gave, and
    the limits of the search, so that a report says what was not seen."""
    if ports is None:
        return ("not judged: the application's listening sockets could not be read, so "
                "its other ports were not probed")
    parts = []
    for p in ports:
        probe = probes.get(p)
        if probe is None:
            parts.append(f"{p} (not probed: more than {MAX_OTHER_PORTS} ports)")
        elif probe.handshake_ok:
            parts.append(f"{p} ({probe.group or 'unknown group'}{_client_certificate(probe)})")
        elif _speaks(probe):
            parts.append(f"{p} (no common key exchange)")
        else:
            parts.append(f"{p} (not {'SSH' if hasattr(probe, 'server_kex') else 'TLS'})")
    return ((", ".join(parts) or "none") + "; listening sockets read once, after the probes: "
            "a port opened later or only on demand is not seen")


def check_other_ports(section: str, port: int, ports: list[int], probes: dict[int, Probe],
                      strict: bool) -> CheckResult | None:
    """section.other-ports: every other port that speaks the role's protocol
    gives the reference client (post-quantum method first) a post-quantum
    key exchange. None when no other port speaks it. A warning, or a failure
    with strict: true, since pqassay cannot tell whether clients reach the
    port in production."""
    ssh = section == "ssh-server"
    what = "SSH" if ssh else "TLS"
    method = "key exchange method" if ssh else "group"
    speaking = {p: probe for p, probe in probes.items() if _speaks(probe)}
    if not speaking:
        return None
    classical = {p: probe for p, probe in speaking.items() if not _is_pq(probe.group)}
    title = f"{'SSH server' if ssh else 'Server'}: Other {what} ports"
    lines = []
    for p, probe in sorted(speaking.items()):
        if probe.handshake_ok:
            got = probe.group or f"an unknown {method}"
            # A port that asks for a client certificate still chose its key
            # exchange before it asked: the group is what its clients get.
            lines.append(f"- port {p}: {got}" + ("" if _is_pq(probe.group) else
                                                 f" (no post-quantum {method})")
                         + ("; it asks for a client certificate"
                            if getattr(probe, "client_certificate_requested", False) else ""))
        else:
            lines.append(f"- port {p}: no {method} in common with the client")
    unprobed = [p for p in ports if p not in probes]
    if unprobed:
        lines.append(f"- not probed (more than {MAX_OTHER_PORTS} ports): "
                     + ", ".join(map(str, unprobed)))
    worst = min(classical) if classical else min(speaking)
    probe_data = asdict(speaking[worst])
    if not classical:
        return CheckResult(f"{section}.other-ports", title, "pass",
                           f"Every other {what} port of the application gives a post-quantum "
                           "key exchange too.", "\n".join(lines), probe_data)
    client = ("The reference OpenSSH 10 client, offering mlkem768x25519-sha256 first,"
              if ssh else "The reference client (OpenSSL 3.5), offering X25519MLKEM768 first,")
    names = ", ".join(map(str, sorted(classical)))
    return CheckResult(
        f"{section}.other-ports", title, "fail" if strict else "warn",
        f"The application also listens on port {names}, which gives a classical key "
        f"exchange; the checks above tested port {port}.",
        f"{client} connected to every other port the application listens on (outside "
        "loopback):\n" + "\n".join(lines) + "\n"
        f"Each listener can have its own {what} settings (a second server block, an admin "
        f"or metrics endpoint, a second daemon), so migrating port {port} left "
        f"{'these' if len(classical) > 1 else 'this one'} classical. Give "
        f"{'it' if len(classical) == 1 else 'them'} the same key exchange settings as port "
        f"{port}. pqassay cannot tell whether clients reach "
        f"{'it' if len(classical) == 1 else 'them'} in production, so this is a warning (a "
        "failure with strict: true).", probe_data)
