"""Client roles against a Go reference server: the application as an
HTTP/3 client of a quic-go server or a gRPC client of a grpc-go server,
one probe per group offer, judged like the other client-role checks.

Moved out of pqassay.py unchanged. pqassay.py re-exports every name.
"""

from __future__ import annotations

import json
import tempfile
import time
import uuid
from concurrent.futures import ThreadPoolExecutor
from dataclasses import asdict
from pathlib import Path

import dockerops
import pq_refserver
from pq_client_checks import _client_outcome
from pq_client_role import run_client_app
from pq_constants import HYBRID_GROUP, SERVER_HOST, SERVER_PORT
from pq_probes import Probe, parse_probe_json, peer_image_tag
from pq_result import CheckResult, _is_hybrid

__all__ = [
    "GO_SERVER_PROBES",
    "GO_SERVER_KINDS",
    "GO_SERVER_HINTS",
    "run_go_server_client_probe",
    "check_go_server_client",
    "run_go_server_client_role",
]


# Client roles against a Go reference server (pqassay.yml client
# "quic: true" or "grpc: true"): the application connects to a quic-go
# HTTP/3 server or a grpc-go server, one per probe, with these -groups
# (None: Go's defaults, which offer X25519MLKEM768 first and keep the
# classical groups).
GO_SERVER_PROBES = (("interop", HYBRID_GROUP),
                    ("fallback", "X25519:secp256r1"),
                    ("downgrade", None))
# kind -> (reference image, server description, transport in titles)
GO_SERVER_KINDS = {"quic": ("quic-go", "quic-go HTTP/3 server", "QUIC (HTTP/3)"),
                   "grpc": ("grpc-go", "grpc-go server", "gRPC")}
GO_SERVER_HINTS = {
    "quic": "With quic-go, leave tls.Config.CurvePreferences unset (Go 1.24 or later) or put "
            "tls.X25519MLKEM768 in it.",
    "grpc": "grpcio (gRPC core) offers it by default from 1.83 (1.82 and older offer only "
            "P-256); grpc-go follows Go's crypto/tls defaults (since Go 1.24).",
}


def run_go_server_client_probe(kind: str, app_image: str, groups: str | None,
                               server_dir: Path, ca_dir: Path) -> Probe:
    """Start a Go reference server of kind, let the application connect once
    and read the server's JSON line for the first completed handshake."""
    image, server_desc, _ = GO_SERVER_KINDS[kind]
    args = ["-groups", groups] if groups else []
    probe = Probe(peer=f"{image}-server", peer_args=args, role="client")
    probe.peer_desc = server_desc + (f" accepting only {groups.replace(':', ', ')}"
                                     if groups else ", default settings")
    run_id = uuid.uuid4().hex[:12]
    network, name = f"pqassay-{run_id}", f"pqassay-server-{run_id}"
    dockerops.docker("network", "create", "--internal", network)
    try:
        dockerops.docker("run", "--detach", "--name", name, "--network", network,
                         "--network-alias", SERVER_HOST, "--cap-drop", "ALL",
                         "--security-opt", "no-new-privileges", "--read-only",
                         "--volume", f"{server_dir}:/pqassay:ro", peer_image_tag(image),
                         "-accept", str(SERVER_PORT), "-cert", "/pqassay/cert.pem",
                         "-key", "/pqassay/key.pem", *args, timeout=60)
        pq_refserver.wait_for_listening_server(name)
        app_exit, app_output = run_client_app(network, app_image, ca_dir)
        logs = dockerops.docker("logs", name, check=False)
    finally:
        dockerops.docker("rm", "--force", name, check=False)
        dockerops.docker("network", "rm", network, check=False)
    probe.app_exit = app_exit
    probe.app_output = "\n".join(app_output.strip().splitlines()[-25:])
    results = []
    for line in logs.stdout.splitlines():
        if line.startswith("{"):
            try:
                results.append(json.loads(line))
            except json.JSONDecodeError:
                pass
    completed = [r for r in results if isinstance(r, dict) and r.get("ok") is True]
    probe.raw_tail = "\n".join(logs.stdout.strip().splitlines()[:5]
                               + logs.stderr.strip().splitlines()[-10:])
    if completed:
        parse_probe_json(json.dumps(completed[0]), probe)
        probe.other_groups = [r.get("group") or "unknown" for r in completed[1:]]
    else:
        failed = [str(r.get("error")) for r in results if isinstance(r, dict) and r.get("error")]
        probe.errors.append(f"the server saw no completed handshake from the application"
                            + (f" ({failed[0]})" if failed else ""))
    return probe


def check_go_server_client(kind: str, check: str, p: Probe) -> CheckResult:
    """Judge one client-role probe against a Go reference server."""
    _, _, transport = GO_SERVER_KINDS[kind]
    titles = {"interop": f"Client: {transport} interoperability ({HYBRID_GROUP} only)",
              "fallback": f"Client: {transport} server without PQC",
              "downgrade": f"Client: {transport} default server gets the hybrid group"}
    common = _client_outcome(p)
    if common:
        status, summary, details = common
    elif not p.handshake_ok:
        status = "fail"
        summary = f"Could not connect to a {p.peer_desc}."
        details = {
            "interop": f"The application does not offer {HYBRID_GROUP} over {transport}. "
                       + GO_SERVER_HINTS[kind],
            "fallback": f"The application offers no classical group over {transport}, so it "
                        "cannot reach servers that have not migrated.",
            "downgrade": f"The application could not connect to a default {p.peer_desc[:-len(', default settings')]}.",
        }[check] + (f" {p.errors[0][0].upper()}{p.errors[0][1:]}." if p.errors else "")
    elif check == "fallback":
        status, summary, details = ("pass", f"Connected over {transport} with {p.group}"
                                    + (" after a HelloRetryRequest." if p.hello_retry_request
                                       else "."), "")
    elif _is_hybrid(p.group):
        status = "pass"
        summary = f"{transport} handshake completed with {HYBRID_GROUP}."
        details = ""
    else:
        status = "fail"
        summary = f"Negotiated {p.group or 'an unknown group'} over {transport}, not {HYBRID_GROUP}."
        details = (f"A default Go server, which supports the hybrid group, got a classical "
                   f"group: the application does not offer the hybrid group over {transport}. "
                   + GO_SERVER_HINTS[kind])
    return CheckResult(f"client.{kind}-{check}", titles[check], status, summary, details,
                       asdict(p))


def run_go_server_client_role(kind: str, app_image: str, ref_image: str) -> list[CheckResult]:
    """The application as a QUIC (HTTP/3) or gRPC client: it connects once per
    probe to a Go reference server ($PQASSAY_HOST, $PQASSAY_PORT, UDP for
    QUIC) whose certificate the throwaway CA in $PQASSAY_CA_FILE issued."""
    with tempfile.TemporaryDirectory(prefix="pqassay-") as tmp:
        server_dir, ca_dir = Path(tmp) / "server", Path(tmp) / "ca"
        server_dir.mkdir()
        ca_dir.mkdir()
        pq_refserver.make_server_certificate(ref_image, server_dir, ca_dir)
        started = time.monotonic()
        with ThreadPoolExecutor(max_workers=len(GO_SERVER_PROBES)) as pool:
            probes = list(pool.map(
                lambda c: run_go_server_client_probe(kind, app_image, c[1], server_dir, ca_dir),
                GO_SERVER_PROBES))
        dockerops.log(f"client role: {kind} probes finished in {time.monotonic() - started:.1f}s")
    return [check_go_server_client(kind, check, p)
            for (check, _), p in zip(GO_SERVER_PROBES, probes)]
