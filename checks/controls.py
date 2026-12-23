"""Known-answer controls for the TLS server-role peers.

Before pqassay judges an application, every client it is about to use
(the OpenSSL 3.5 reference client, the OpenSSL 3.0 legacy client and each
client of the peer matrix) connects to two reference servers whose answer
is known:

* a correctly migrated server (X25519MLKEM768 in its own tuple, then the
  classical groups): hybrid-capable clients must get X25519MLKEM768 and the
  others a classical group;
* a server that was never migrated (classical groups only): every client
  must end up with a classical group, and the reference client that offers
  only X25519MLKEM768 must fail.

If any client gives another answer, the run stops as inconclusive instead
of passing or failing the application: a peer that misreports its group,
cannot connect at all, or would let a broken server pass on this runner
cannot be trusted to judge the application.

The servers that test the application as a client (client role) get the
same treatment in run_client_controls: two OpenSSL clients with a known
answer connect to every one of them, an OpenSSL 3.5 client that offers only
X25519MLKEM768 and an OpenSSL 3.0 client without post-quantum groups. What
each server reports about the handshake, read exactly as it is read for the
application, must agree with the known answer and with what the control
client itself saw.
"""

from __future__ import annotations

import tempfile
import time
import uuid
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass
from pathlib import Path

import dockerops
import pq_probes
import pq_refserver
from pq_client_role import CLIENT_ROLE_OPENSSL_SERVERS, fill_client_peer_probe
from pq_constants import (CLIENT_PEER_PROFILES, HYBRID_GROUP, SERVER_HOST, SERVER_PEER_PROFILES,
                          SERVER_PORT, PeerProfile)
from pq_errors import InfraError
from pq_probes import Probe, fill_client_probe
from pq_refserver import start_openssl_trace_server, start_peer_server
from pq_result import _is_pq

# The two control servers: s_server -groups for each.
CONTROL_SERVERS = {
    "migrated": f"{HYBRID_GROUP} / X25519:secp256r1:secp384r1",
    "classical": "X25519:secp256r1:secp384r1",
}
CONTROL_PORT = 4433
# openssl s_server serves one connection at a time, so each control server
# runs as LANES instances and every instance has a single client at a time:
# clients that share a server queue behind each other and, on a loaded
# runner, time out before it answers (Go's i/o timeout after 10 s).
LANES = 2


class ControlError(InfraError):
    """A known-answer control gave the wrong answer; the run is inconclusive."""

    kind = "inconclusive"


@dataclass
class Control:
    client: str      # what the client is, for the report
    server: str      # key of CONTROL_SERVERS
    expected: str    # "hybrid", "classical" or "no handshake"
    probe: Probe
    # Client role: set when the server's report and the control client's own
    # view of the same handshake differ; such a control never passes.
    disagreement: str = ""

    @property
    def answer(self) -> str:
        if self.disagreement:
            return self.disagreement
        if not self.probe.handshake_ok:
            return "no handshake"
        if self.probe.group == HYBRID_GROUP:
            return "hybrid"
        if _is_pq(self.probe.group):
            return f"another post-quantum group ({self.probe.group})"
        return "classical" if self.probe.group else "unknown group"

    @property
    def ok(self) -> bool:
        return self.answer == self.expected


def expected_answers(profiles: list[PeerProfile]) -> list[tuple[str, str, list, str]]:
    """(client label, control server, how to run the client, expected answer)
    for every control handshake. The client is ("openssl", image key, args)
    or ("peer", profile)."""
    plan = []
    for server in CONTROL_SERVERS:
        migrated = server == "migrated"
        plan += [
            ("OpenSSL 3.5 client offering only X25519MLKEM768", server,
             ["openssl", "reference", ["-groups", HYBRID_GROUP]],
             "hybrid" if migrated else "no handshake"),
            ("OpenSSL 3.5 client, default groups", server,
             ["openssl", "reference", []], "hybrid" if migrated else "classical"),
            ("OpenSSL 3.0 client (no PQC)", server, ["openssl", "legacy", []], "classical"),
        ]
        plan += [(prof.label, server, ["peer", prof],
                  prof.expects if migrated else "classical") for prof in profiles]
    return plan


def lanes(plan: list, count: int = LANES) -> dict[tuple[str, int], list]:
    """Split the plan into (control server, instance) lanes. Each lane runs
    its handshakes one after another against its own server instance."""
    out: dict[tuple[str, int], list] = {}
    seen: dict[str, int] = {}
    for item in plan:
        server = item[1]
        index = seen.get(server, 0)
        seen[server] = index + 1
        out.setdefault((server, index % count), []).append(item)
    return out


def evaluate(controls: list[Control], judges: str = "clients") -> None:
    """Raise ControlError naming every control that gave the wrong answer.
    judges says what was controlled: the "clients" of the server role or
    the "servers" of the client role."""
    wrong = [c for c in controls if not c.ok]
    if not wrong:
        return
    where = (lambda c: f"against the {c.server} control server") if judges == "clients" \
        else (lambda c: f"against the {c.server}")
    lines = [f"- {c.client}, {where(c)}: expected {c.expected}, "
             f"got {c.answer}" + (f" ({'; '.join(c.probe.errors[:2])})"
                                  if c.probe.errors and not c.probe.handshake_ok else "")
             for c in wrong]
    raise ControlError(
        f"{len(wrong)} of {len(controls)} known-answer control handshakes gave the wrong "
        f"answer, so the {judges} pqassay uses cannot be trusted on this machine and the "
        "application was not judged (inconclusive):\n" + "\n".join(lines) + "\n"
        "Rerun the job; if it persists, please report it with this output.")


def summary(controls: list[Control]) -> str:
    return (f"{len(controls)} of {len(controls)} control handshakes gave the known answer "
            "(a migrated and a classical-only OpenSSL 3.5 server)")


def run_controls(ref_image: str, legacy_image: str,
                 profiles: list[PeerProfile] | None = None) -> str:
    """Run every control handshake; return the summary for the report, or
    raise ControlError."""
    profiles = SERVER_PEER_PROFILES if profiles is None else profiles
    started = time.monotonic()
    run_id = uuid.uuid4().hex[:12]
    network = f"pqassay-controls-{run_id}"
    names = {(server, i): f"pqassay-control-{server}-{i}-{run_id}"
             for server in CONTROL_SERVERS for i in range(LANES)}
    images = {"reference": ref_image, "legacy": legacy_image}
    with tempfile.TemporaryDirectory(prefix="pqassay-controls-") as tmp:
        server_dir, ca_dir = Path(tmp) / "server", Path(tmp) / "ca"
        server_dir.mkdir()
        ca_dir.mkdir()
        pq_refserver.make_server_certificate(ref_image, server_dir, ca_dir)
        dockerops.docker("network", "create", "--internal", network)
        try:
            for (server, i), name in names.items():
                dockerops.docker("run", "--detach", "--name", name, "--network", network,
                                 "--network-alias", f"control-{server}-{i}", "--cap-drop", "ALL",
                                 "--security-opt", "no-new-privileges",
                                 "--volume", f"{server_dir}:/pqassay:ro",
                                 # Unbuffered, so that ACCEPT reaches the logs at once.
                                 "--entrypoint", "stdbuf", ref_image, "-o0", "-e0", "openssl",
                                 "s_server", "-accept", str(CONTROL_PORT), "-www",
                                 "-cert", "/pqassay/cert.pem", "-key", "/pqassay/key.pem",
                                 "-groups", CONTROL_SERVERS[server], timeout=60)
            for name in names.values():
                pq_refserver.wait_for_listening_server(name)

            def run_lane(lane):
                (server, i), items = lane
                host = f"control-{server}-{i}"
                done = []
                for label, _, how, expected in items:
                    if how[0] == "openssl":
                        probe = pq_probes.run_probe(network, images[how[1]], how[1], host,
                                                    CONTROL_PORT, how[2])
                    else:
                        probe = pq_probes.run_peer_probe(network, how[1], host, CONTROL_PORT)
                    done.append(Control(label, server, expected, probe))
                return done

            plan = lanes(expected_answers(profiles))
            with ThreadPoolExecutor(max_workers=len(plan)) as pool:
                controls = [c for lane in pool.map(run_lane, plan.items()) for c in lane]
        finally:
            for name in names.values():
                dockerops.docker("rm", "--force", name, check=False)
            dockerops.docker("network", "rm", network, check=False)
    dockerops.log(f"known-answer controls finished in {time.monotonic() - started:.1f}s")
    evaluate(controls)
    return summary(controls)


# --------------------------------------------------------------------------
# Client role: control the servers that judge the application
# --------------------------------------------------------------------------

# The two control clients: (label, image key, s_client arguments).
CONTROL_CLIENTS = [
    ("OpenSSL 3.5 client offering only X25519MLKEM768", "reference",
     ["-groups", HYBRID_GROUP]),
    ("OpenSSL 3.0 client (no PQC)", "legacy", []),
]


@dataclass
class ClientRoleServer:
    """One server of the client role, as the controls start it."""
    label: str
    hybrid: bool      # accepts X25519MLKEM768
    classical: bool   # accepts a classical group
    openssl: tuple[str, list[str]] | None = None  # (image key, s_server arguments)
    profile: PeerProfile | None = None


def client_role_servers(profiles: list[PeerProfile]) -> list[ClientRoleServer]:
    """The servers run_client_role starts, with what each one accepts."""
    # What the interop, fallback and hybrid preference servers accept, in
    # the order of q.CLIENT_ROLE_OPENSSL_SERVERS.
    kinds = [("interoperability server (OpenSSL 3.5, X25519MLKEM768 only)", True, False),
             ("fallback server (OpenSSL 3.0)", False, True),
             ("hybrid preference server (OpenSSL 3.5, one tuple)", True, True)]
    servers = [ClientRoleServer(label, hybrid, classical, openssl=(image, list(args)))
               for (label, hybrid, classical), (image, args)
               in zip(kinds, CLIENT_ROLE_OPENSSL_SERVERS, strict=True)]
    servers += [ClientRoleServer(prof.label, prof.expects == "hybrid", True, profile=prof)
                for prof in profiles]
    return servers


def expected_client_answer(server: ClientRoleServer, client_image: str) -> str:
    if client_image == "reference":  # offers only the hybrid group
        return "hybrid" if server.hybrid else "no handshake"
    return "classical" if server.classical else "no handshake"


def _category(probe: Probe) -> str:
    return Control("", "", "", probe).answer


def _new_part(text: str, before: str) -> str:
    """The part of a container's log written after `before` was read."""
    return text[len(before):] if text.startswith(before) else text


def _server_view(server: ClientRoleServer, stdout: str, stderr: str) -> Probe:
    """Read one control connection from the server's log, the same way the
    application's connection is read."""
    probe = Probe(peer=server.profile.id if server.profile else server.openssl[0],
                  peer_args=[], role="client")
    if server.profile:
        fill_client_peer_probe(probe, stdout + stderr, 0, "")
    else:
        fill_client_probe(probe, stdout + stderr, 0, "")
    # The fill functions speak of the application; here it is a control client.
    probe.errors = [e.replace("the application", "the control client") for e in probe.errors]
    return probe


def judge_client_control(server: ClientRoleServer, client_label: str, client_image: str,
                         seen_by_server: Probe, seen_by_client: Probe) -> Control:
    """A Control whose answer is the server's report, or a disagreement
    between the server's report and the control client's own view."""
    control = Control(client_label, server.label,
                      expected_client_answer(server, client_image), seen_by_server)
    server_says, client_says = _category(seen_by_server), _category(seen_by_client)
    if server_says != client_says:
        control.disagreement = (f"a disagreement: the server reported {server_says}, "
                                f"the client saw {client_says}")
    return control


def _control_one_server(server: ClientRoleServer, images: dict[str, str],
                        server_dir: Path) -> list[Control]:
    """Start one client-role server on its own network, let each control
    client connect once, and judge each connection."""
    run_id = uuid.uuid4().hex[:12]
    network, name = f"pqassay-{run_id}", f"pqassay-control-{run_id}"
    dockerops.docker("network", "create", "--internal", network)
    try:
        if server.profile:
            start_peer_server(network, name, server.profile, server_dir)
        else:
            image_key, args = server.openssl
            start_openssl_trace_server(network, name, images[image_key], args, server_dir)
        controls = []
        before = dockerops.docker("logs", name, check=False)
        for label, image_key, args in CONTROL_CLIENTS:
            seen_by_client = pq_probes.run_probe(network, images[image_key], image_key,
                                                 SERVER_HOST, SERVER_PORT, args)
            after = dockerops.docker("logs", name, check=False)
            seen_by_server = _server_view(server, _new_part(after.stdout, before.stdout),
                                          _new_part(after.stderr, before.stderr))
            controls.append(judge_client_control(server, label, image_key,
                                                 seen_by_server, seen_by_client))
            before = after
        return controls
    finally:
        dockerops.docker("rm", "--force", name, check=False)
        dockerops.docker("network", "rm", network, check=False)


def client_summary(controls: list[Control], servers: int) -> str:
    return (f"{len(controls)} of {len(controls)} control handshakes gave the known answer "
            f"({len(CONTROL_CLIENTS)} OpenSSL clients against each of the {servers} servers "
            "that test the application)")


def run_client_controls(ref_image: str, legacy_image: str,
                        profiles: list[PeerProfile] | None = None) -> str:
    """Control every server of the client role; return the summary for the
    report, or raise ControlError."""
    profiles = CLIENT_PEER_PROFILES if profiles is None else profiles
    started = time.monotonic()
    servers = client_role_servers(profiles)
    images = {"reference": ref_image, "legacy": legacy_image}
    with tempfile.TemporaryDirectory(prefix="pqassay-controls-") as tmp:
        server_dir, ca_dir = Path(tmp) / "server", Path(tmp) / "ca"
        server_dir.mkdir()
        ca_dir.mkdir()
        pq_refserver.make_server_certificate(ref_image, server_dir, ca_dir)
        with ThreadPoolExecutor(max_workers=4) as pool:
            controls = [c for done in pool.map(
                lambda srv: _control_one_server(srv, images, server_dir), servers)
                for c in done]
    dockerops.log("client-role known-answer controls finished in "
                  f"{time.monotonic() - started:.1f}s")
    evaluate(controls, judges="servers")
    return client_summary(controls, len(servers))
