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

Scope: the clients that test the application as a server (server role and
monitor mode). The servers that test the application as a client are not
controlled yet.
"""

from __future__ import annotations

import tempfile
import time
import uuid
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass
from pathlib import Path

import pqassay as q

# The two control servers: s_server -groups for each.
CONTROL_SERVERS = {
    "migrated": f"{q.HYBRID_GROUP} / X25519:secp256r1:secp384r1",
    "classical": "X25519:secp256r1:secp384r1",
}
CONTROL_PORT = 4433
# openssl s_server serves one connection at a time, so each control server
# runs as LANES instances and every instance has a single client at a time:
# clients that share a server queue behind each other and, on a loaded
# runner, time out before it answers (Go's i/o timeout after 10 s).
LANES = 2


class ControlError(q.InfraError):
    """A known-answer control gave the wrong answer; the run is inconclusive."""

    kind = "inconclusive"


@dataclass
class Control:
    client: str      # what the client is, for the report
    server: str      # key of CONTROL_SERVERS
    expected: str    # "hybrid", "classical" or "no handshake"
    probe: q.Probe

    @property
    def answer(self) -> str:
        if not self.probe.handshake_ok:
            return "no handshake"
        if self.probe.group == q.HYBRID_GROUP:
            return "hybrid"
        if q._is_pq(self.probe.group):
            return f"another post-quantum group ({self.probe.group})"
        return "classical" if self.probe.group else "unknown group"

    @property
    def ok(self) -> bool:
        return self.answer == self.expected


def expected_answers(profiles: list[q.PeerProfile]) -> list[tuple[str, str, list, str]]:
    """(client label, control server, how to run the client, expected answer)
    for every control handshake. The client is ("openssl", image key, args)
    or ("peer", profile)."""
    plan = []
    for server in CONTROL_SERVERS:
        migrated = server == "migrated"
        plan += [
            ("OpenSSL 3.5 client offering only X25519MLKEM768", server,
             ["openssl", "reference", ["-groups", q.HYBRID_GROUP]],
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


def evaluate(controls: list[Control]) -> None:
    """Raise ControlError naming every control that gave the wrong answer."""
    wrong = [c for c in controls if not c.ok]
    if not wrong:
        return
    lines = [f"- {c.client}, against the {c.server} control server: expected {c.expected}, "
             f"got {c.answer}" + (f" ({'; '.join(c.probe.errors[:2])})"
                                  if c.probe.errors and not c.probe.handshake_ok else "")
             for c in wrong]
    raise ControlError(
        f"{len(wrong)} of {len(controls)} known-answer control handshakes gave the wrong "
        "answer, so the clients pqassay uses cannot be trusted on this machine and the "
        "application was not judged (inconclusive):\n" + "\n".join(lines) + "\n"
        "Rerun the job; if it persists, please report it with this output.")


def summary(controls: list[Control]) -> str:
    return (f"{len(controls)} of {len(controls)} control handshakes gave the known answer "
            "(a migrated and a classical-only OpenSSL 3.5 server)")


def run_controls(ref_image: str, legacy_image: str,
                 profiles: list[q.PeerProfile] | None = None) -> str:
    """Run every control handshake; return the summary for the report, or
    raise ControlError."""
    profiles = q.SERVER_PEER_PROFILES if profiles is None else profiles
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
        q.make_server_certificate(ref_image, server_dir, ca_dir)
        q.docker("network", "create", "--internal", network)
        try:
            for (server, i), name in names.items():
                q.docker("run", "--detach", "--name", name, "--network", network,
                         "--network-alias", f"control-{server}-{i}", "--cap-drop", "ALL",
                         "--security-opt", "no-new-privileges",
                         "--volume", f"{server_dir}:/pqassay:ro",
                         # Unbuffered, so that ACCEPT reaches the logs at once.
                         "--entrypoint", "stdbuf", ref_image, "-o0", "-e0", "openssl",
                         "s_server", "-accept", str(CONTROL_PORT), "-www",
                         "-cert", "/pqassay/cert.pem", "-key", "/pqassay/key.pem",
                         "-groups", CONTROL_SERVERS[server], timeout=60)
            for name in names.values():
                q.wait_for_listening_server(name)

            def run_lane(lane):
                (server, i), items = lane
                host = f"control-{server}-{i}"
                done = []
                for label, _, how, expected in items:
                    if how[0] == "openssl":
                        probe = q.run_probe(network, images[how[1]], how[1], host,
                                            CONTROL_PORT, how[2])
                    else:
                        probe = q.run_peer_probe(network, how[1], host, CONTROL_PORT)
                    done.append(Control(label, server, expected, probe))
                return done

            plan = lanes(expected_answers(profiles))
            with ThreadPoolExecutor(max_workers=len(plan)) as pool:
                controls = [c for lane in pool.map(run_lane, plan.items()) for c in lane]
        finally:
            for name in names.values():
                q.docker("rm", "--force", name, check=False)
            q.docker("network", "rm", network, check=False)
    q.log(f"known-answer controls finished in {time.monotonic() - started:.1f}s")
    evaluate(controls)
    return summary(controls)
