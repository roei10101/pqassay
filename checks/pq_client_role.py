"""The client role: run the application's client (run_client_app) against
OpenSSL 3.5 and 3.0 s_server, the peer matrix servers and the hand-built
server that answers with invalid hybrid shares or as a middlebox, and turn
what the reference servers saw into checks.

Moved out of pqassay.py unchanged. pqassay.py re-exports every name.
"""

from __future__ import annotations

import json
import tempfile
import time
import uuid
from concurrent.futures import ThreadPoolExecutor
from dataclasses import replace
from pathlib import Path

import dockerops
import pq_services
import pq_refserver
from dockerops import DockerTimeout
from pq_client_checks import (_blame_missing_client_certificate, check_client_certificate,
                              check_client_cipher_suite, check_client_downgrade,
                              check_client_fallback, check_client_interop,
                              check_client_key_shares, check_client_mldsa_auth,
                              check_client_policy_group, check_client_policy_signature,
                              check_client_psk_modes, key_share_coverage)
from pq_constants import (APP_TIMED_OUT, CLIENT_PEER_PROFILES, HYBRID_GROUP, PROBE_TIMEOUT_S,
                          SERVER_HOST, SERVER_PORT, PeerProfile)
from pq_matrix import check_peer
from pq_probes import Probe, fill_client_probe, parse_probe_json, peer_image_tag
from pq_refserver import (make_client_certificates, mtls_server_args, reference_aliases,
                          start_openssl_trace_server, start_peer_server)
from pq_result import CheckResult
from pq_sandbox import _hardened_run_args
from pq_shares import (CLIENT_MIDDLEBOX_MODES, CLIENT_SHARE_MODES, check_client_classical_retry,
                       check_client_hybrid_share_validation)

__all__ = [
    "APP_START_TIMEOUT_S",
    "run_client_app",
    "_client_identity_env",
    "run_client_probe",
    "_run_client_probe_on",
    "fill_client_peer_probe",
    "run_client_peer_probe",
    "run_client_share_probe",
    "CLIENT_ROLE_OPENSSL_SERVERS",
    "run_client_role",
]


# Creating and starting an application container (docker's own work, not
# the application's).
APP_START_TIMEOUT_S = 120


def run_client_app(network: str, app_image: str, ca_dir: Path,
                   host: str = SERVER_HOST) -> tuple[int, str]:
    """Run the application once against the reference server; (exit code, output).

    The container is created and started first, and PROBE_TIMEOUT_S counts
    from the moment it runs: on a busy machine docker itself can take many
    seconds to create a container and attach it to the probe's network, and
    that time is not the application's. The container is always removed
    afterwards, also when the application outlives its timeout (stopping a
    docker CLI does not stop its container).
    """
    with pq_services.reachable_from(network):
        return _run_client_app_on(network, app_image, ca_dir, host)


def _run_client_app_on(network: str, app_image: str, ca_dir: Path,
                       host: str = SERVER_HOST) -> tuple[int, str]:
    name = f"pqassay-app-{uuid.uuid4().hex[:12]}"
    dockerops.docker("create", "--name", name, "--network", network, *_hardened_run_args(),
                     "--env", f"PQASSAY_HOST={host}",
                     "--env", f"PQASSAY_PORT={SERVER_PORT}",
                     "--env", "PQASSAY_CA_FILE=/pqassay/ca.pem",
                     *_client_identity_env(ca_dir),
                     "--volume", f"{ca_dir}:/pqassay:ro", app_image, timeout=APP_START_TIMEOUT_S)
    try:
        started = time.monotonic()
        start = dockerops.docker("start", name, timeout=APP_START_TIMEOUT_S, check=False)
        start_s = time.monotonic() - started
        if start.returncode != 0:
            # For example an entrypoint that does not exist: the
            # application's problem, reported like a failed run.
            return start.returncode, (start.stdout + start.stderr).strip()
        try:
            waited = dockerops.docker("wait", name, timeout=PROBE_TIMEOUT_S)
            exit_code = int(waited.stdout.strip())
        except DockerTimeout:
            exit_code = APP_TIMED_OUT
        logs = dockerops.docker("logs", name, check=False)
        output = logs.stdout + logs.stderr
        if exit_code == APP_TIMED_OUT:
            output = (output.rstrip() + "\n[pqassay] the application did not exit within "
                      f"{PROBE_TIMEOUT_S}s (its container took {start_s:.1f}s to start)").strip()
        return exit_code, output
    finally:
        dockerops.docker("rm", "--force", name, timeout=30, check=False)


def _client_identity_env(ca_dir: Path) -> list[str]:
    """mTLS (client role): point the application at its client certificate,
    if ca_dir holds one."""
    if not (ca_dir / "client-cert.pem").exists():
        return []
    return ["--env", "PQASSAY_CLIENT_CERT_FILE=/pqassay/client-cert.pem",
            "--env", "PQASSAY_CLIENT_KEY_FILE=/pqassay/client-key.pem"]


def run_client_probe(peer_image: str, peer: str, server_args: list[str],
                     app_image: str, server_dir: Path, ca_dir: Path,
                     host: str = SERVER_HOST) -> Probe:
    """Start a reference server, let the application connect once, read the trace.

    Every probe gets its own network. The reference server always has the
    same alias, and on a shared network Docker's DNS can briefly still
    resolve it to the previous probe's removed container, which makes the
    application hang or talk to nothing.
    """
    probe = Probe(peer=peer, peer_args=server_args, role="client")
    run_id = uuid.uuid4().hex[:12]
    network, name = f"pqassay-{run_id}", f"pqassay-server-{run_id}"
    dockerops.docker("network", "create", "--internal", network)
    try:
        return _run_client_probe_on(network, name, probe, peer_image, server_args,
                                    app_image, server_dir, ca_dir, host)
    finally:
        dockerops.docker("rm", "--force", name, check=False)
        dockerops.docker("network", "rm", network, check=False)


def _run_client_probe_on(network: str, name: str, probe: Probe, peer_image: str,
                         server_args: list[str], app_image: str, server_dir: Path,
                         ca_dir: Path, host: str = SERVER_HOST) -> Probe:
    start_openssl_trace_server(network, name, peer_image, server_args, server_dir, host)
    app_exit, app_output = run_client_app(network, app_image, ca_dir, host)
    trace = dockerops.docker("logs", name, check=False)
    fill_client_probe(probe, trace.stdout + trace.stderr, app_exit, app_output)
    return probe


def fill_client_peer_probe(probe: Probe, server_output: str, app_exit: int,
                           app_output: str) -> None:
    """Fill a client-role Probe from a tls-probe server's output (one JSON
    line per connection the application made)."""
    probe.app_exit = app_exit
    probe.app_output = "\n".join(app_output.strip().splitlines()[-25:])
    results = []
    for line in server_output.splitlines():
        if line.startswith("{"):
            one = Probe(peer=probe.peer, peer_args=[], role="client")
            parse_probe_json(line, one)
            results.append(one)
    completed = [r for r in results if r.handshake_ok]
    if completed:
        first = completed[0]
        probe.handshake_ok = True
        probe.protocol, probe.group, probe.cipher = first.protocol, first.group, first.cipher
        probe.hello_retry_request = first.hello_retry_request
        probe.peer_version = first.peer_version
        probe.other_groups = [r.group or "unknown" for r in completed[1:]]
    elif results:
        probe.peer_version = results[0].peer_version
        probe.errors.append(f"the server saw {len(results)} connection(s) from the application "
                            "but no handshake completed")
        for r in results:
            probe.errors += r.errors
    else:
        probe.errors.append("the server never received a connection from the application")
    probe.raw_tail = "\n".join(server_output.strip().splitlines()[-25:])


def run_client_peer_probe(profile: PeerProfile, app_image: str,
                          server_dir: Path, ca_dir: Path, host: str = SERVER_HOST) -> Probe:
    """Start a peer matrix server, let the application connect once, read its report.

    Like run_client_probe, every probe gets its own network.
    """
    probe = Probe(peer=profile.id, peer_args=list(profile.args), role="client")
    settings = " ".join([*profile.env, *profile.args]) or "default settings"
    probe.peer_desc = f"{profile.label} (`{settings}`)"
    run_id = uuid.uuid4().hex[:12]
    network, name = f"pqassay-{run_id}", f"pqassay-server-{run_id}"
    dockerops.docker("network", "create", "--internal", network)
    try:
        start_peer_server(network, name, profile, server_dir, host)
        app_exit, app_output = run_client_app(network, app_image, ca_dir, host)
        output = dockerops.docker("logs", name, check=False)
        fill_client_peer_probe(probe, output.stdout + output.stderr, app_exit, app_output)
    finally:
        dockerops.docker("rm", "--force", name, check=False)
        dockerops.docker("network", "rm", network, check=False)
    return probe


def run_client_share_probe(mode: str, app_image: str, ca_dir: Path,
                           host: str = SERVER_HOST) -> tuple[str, dict, int, str]:
    """Start the hand-built ServerHello server (reference/go-tls/servershare.go)
    for one share mode, let the application run once, and return (mode, the
    server's answer for the first connection with "retries" listing the
    answers for any later ones, app exit, output)."""
    run_id = uuid.uuid4().hex[:12]
    network, name = f"pqassay-{run_id}", f"pqassay-server-{run_id}"
    dockerops.docker("network", "create", "--internal", network)
    try:
        dockerops.docker("run", "--detach", "--name", name, "--network", network,
                         *reference_aliases(host), "--cap-drop", "ALL",
                         "--security-opt", "no-new-privileges", "--read-only",
                         peer_image_tag("go-tls"), "-accept", str(SERVER_PORT),
                         "-hybrid-share", mode, timeout=60)
        pq_refserver.wait_for_listening_server(name)
        # The handshake never reaches the certificate, but the application
        # gets the same CA file as in every other probe.
        app_exit, app_output = run_client_app(network, app_image, ca_dir, host)
        output = dockerops.docker("logs", name, check=False)
    finally:
        dockerops.docker("rm", "--force", name, check=False)
        dockerops.docker("network", "rm", network, check=False)
    connections = []
    for line in output.stdout.splitlines():
        if line.startswith("{"):
            try:
                one = json.loads(line)
            except json.JSONDecodeError:
                one = None
            connections.append(one if isinstance(one, dict) else {})
    # The first connection answers the share; later ones are the
    # application's retries, which check_client_classical_retry judges.
    data = dict(connections[0]) if connections else {}
    data["retries"] = [c.get("response", "") for c in connections[1:]]
    data["retry_key_shares"] = [c.get("key_shares") or [] for c in connections[1:]]
    return mode, data, app_exit, (output.stdout + output.stderr).strip()


# (image key, s_server arguments) of the OpenSSL servers of the client role,
# in the order interop, fallback, hybrid preference. The known-answer
# controls (checks/controls.py) start the same servers.
CLIENT_ROLE_OPENSSL_SERVERS = [
    ("reference", ["-groups", HYBRID_GROUP]),
    ("legacy", []),
    # A single tuple with client preference: the client's own order decides.
    ("reference", ["-groups", f"{HYBRID_GROUP}:X25519:P-256"]),
]


def run_client_role(ref_image: str, legacy_image: str, app_image: str,
                    require_group: str | None = None, strict: bool = False,
                    require_group_source: str = "require-group",
                    require_signature: str | None = None,
                    client_certificate: bool = False,
                    require_signature_source: str = "require-signature",
                    require_cipher_suite: str | None = None,
                    environment: dict | None = None,
                    server_name: str | None = None
                    ) -> list[CheckResult]:
    # The name the application connects to ($PQASSAY_HOST): the client
    # section's server-name, so that a client that picks its settings by
    # that name uses the ones it has for it.
    host = server_name or SERVER_HOST
    with tempfile.TemporaryDirectory(prefix="pqassay-") as tmp:
        server_dir, ca_dir = Path(tmp) / "server", Path(tmp) / "ca"
        server_dir.mkdir()
        ca_dir.mkdir()
        pq_refserver.make_server_certificate(ref_image, server_dir, ca_dir, host=host)
        # mTLS: every OpenSSL server requires a client certificate from the
        # P-256 client CA, and the application gets one. A further probe
        # gives it an ML-DSA-65 certificate instead.
        verify: list[str] = []
        mldsa_dir = None
        if client_certificate:
            client_dir = Path(tmp) / "client"
            client_dir.mkdir()
            make_client_certificates(ref_image, client_dir, server_dir)
            mldsa_dir = Path(tmp) / "ca-mldsa"
            mldsa_dir.mkdir()
            for identity, app_dir in (("classical", ca_dir), ("mldsa", mldsa_dir)):
                for name in ("cert", "key"):
                    target = app_dir / f"client-{name}.pem"
                    target.write_bytes((client_dir / identity / f"{name}.pem").read_bytes())
                    target.chmod(0o644)  # read by the application's own user
            (mldsa_dir / "ca.pem").write_bytes((ca_dir / "ca.pem").read_bytes())
            verify = mtls_server_args("classical")
        # (image, peer, s_server arguments) of each OpenSSL probe.
        images = {"reference": ref_image, "legacy": legacy_image}
        openssl_probes = [(images[peer], peer, [*args, *verify])
                          for peer, args in CLIENT_ROLE_OPENSSL_SERVERS]
        if require_group:
            # The second server accepts both hybrid groups in one tuple and
            # follows the client's preference, so the client's choice shows.
            both = (f"{HYBRID_GROUP}:{require_group}:X25519:P-256"
                    if require_group != HYBRID_GROUP else f"{HYBRID_GROUP}:X25519:P-256")
            openssl_probes += [(ref_image, "reference", ["-groups", require_group, *verify]),
                               (ref_image, "reference", ["-groups", both, *verify])]
        # Every probe has its own network and reference server, so they are
        # independent and run a few at a time.
        started = time.monotonic()
        with ThreadPoolExecutor(max_workers=4) as pool:
            probes = list(pool.map(
                lambda p: run_client_probe(p[0], p[1], p[2], app_image, server_dir, ca_dir,
                                           host),
                openssl_probes))
        interop, fallback, downgrade = probes[:3]
        policy = tuple(probes[3:5]) if require_group else None
        mldsa_auth = None
        if mldsa_dir is not None:
            mldsa_auth = run_client_probe(ref_image, "reference", mtls_server_args("mldsa"),
                                          app_image, server_dir, mldsa_dir, host)
            mldsa_auth.peer_desc = ("OpenSSL 3.5 `s_server` that requires a client certificate "
                                    "from an ML-DSA-65 CA; the application gets an ML-DSA-65 "
                                    "certificate")
        dockerops.log(f"client role: OpenSSL probes finished in {time.monotonic() - started:.1f}s")
        started = time.monotonic()
        with ThreadPoolExecutor(max_workers=4) as pool:
            peer_probes = list(pool.map(
                lambda prof: run_client_peer_probe(prof, app_image, server_dir, ca_dir, host),
                CLIENT_PEER_PROFILES))
        dockerops.log(f"client role: peer matrix finished in {time.monotonic() - started:.1f}s")
        started = time.monotonic()
        share_modes = CLIENT_SHARE_MODES + CLIENT_MIDDLEBOX_MODES
        with ThreadPoolExecutor(max_workers=len(share_modes)) as pool:
            share_runs = list(pool.map(
                lambda m: run_client_share_probe(m, app_image, ca_dir, host), share_modes))
        dockerops.log("client role: hybrid share and middlebox probes finished in "
                      f"{time.monotonic() - started:.1f}s")
        signature_probe = None
        if require_signature:
            # Its own CA, of the required ML-DSA parameter set: the
            # application trusts only that CA in this probe.
            ml_server, ml_ca = Path(tmp) / "mldsa-server", Path(tmp) / "mldsa-ca"
            ml_server.mkdir()
            ml_ca.mkdir()
            pq_refserver.make_server_certificate(ref_image, ml_server, ml_ca, host=host,
                                                 key=(require_signature,))
            signature_probe = run_client_probe(ref_image, "reference", [], app_image,
                                               ml_server, ml_ca, host)
            signature_probe.peer_desc = (f"OpenSSL 3.5 `s_server` with a {require_signature} "
                                         f"certificate issued by a {require_signature} CA")
        cipher_probe = None
        if require_cipher_suite:
            # A server that accepts only the required cipher suite, with
            # OpenSSL's default groups, so that only the cipher suite decides.
            cipher_probe = run_client_probe(ref_image, "reference",
                                            ["-ciphersuites", require_cipher_suite, *verify],
                                            app_image, server_dir, ca_dir, host)
            cipher_probe.peer_desc = ("OpenSSL 3.5 `s_server` that accepts only the TLS 1.3 "
                                      f"cipher suite {require_cipher_suite}")
    share_probe = Probe(peer="go-hybrid-share", role="client",
                        peer_args=["-hybrid-share",
                                   "|".join(CLIENT_SHARE_MODES + CLIENT_MIDDLEBOX_MODES)])
    share_probe.peer_desc = ("hand-built TLS 1.3 ServerHello selecting "
                             f"{HYBRID_GROUP}, and a middlebox persona that resets or closes "
                             "the connection on a hybrid ClientHello (Go, "
                             "reference/go-tls/servershare.go)")
    share_probe.raw_tail = "\n".join(out for *_, out in share_runs)[-4000:]
    share_answers = {mode: data for mode, data, _, _ in share_runs}
    share_probe.peer_version = share_answers.get("valid", {}).get("peer", "")
    checks = [check_client_interop(interop), check_client_fallback(fallback),
              check_client_downgrade(downgrade)]
    if mldsa_auth is not None:
        checks += [check_client_certificate(downgrade),
                   check_client_mldsa_auth(mldsa_auth, downgrade, strict)]
    key_runs = [(p.peer_desc or p.peer, p.client_shares)
                for p in (*probes, mldsa_auth, signature_probe, cipher_probe)
                if p is not None and p.client_shares]
    key_runs += [(f"go-hybrid-share {mode}",
                  [k for k in [data.get("key_shares") or [], *data.get("retry_key_shares", [])]
                   if k])
                 for mode, data in share_answers.items()]
    key_check = check_client_key_shares([r for r in key_runs if r[1]], strict)
    if environment is not None:
        environment["client_key_shares"] = key_share_coverage(key_runs)
    if key_check is not None:
        checks.append(key_check)
    psk_check = check_client_psk_modes(downgrade, strict)
    if psk_check is not None:
        checks.append(psk_check)
    for judge in (check_client_hybrid_share_validation, check_client_classical_retry):
        share_check = judge(replace(share_probe, errors=[]), share_answers, strict)
        if share_check is not None:
            checks.append(share_check)
    if policy is not None:
        checks.append(check_client_policy_group(require_group, *policy,
                                                source=require_group_source))
    if signature_probe is not None:
        checks.append(check_client_policy_signature(require_signature, signature_probe,
                                                    source=require_signature_source))
    if cipher_probe is not None:
        checks.append(check_client_cipher_suite(require_cipher_suite, cipher_probe))
    checks += [check_peer(prof, probe, require_group)
               for prof, probe in zip(CLIENT_PEER_PROFILES, peer_probes)]
    if mldsa_auth is not None and downgrade.client_auth == "no certificate":
        _blame_missing_client_certificate(checks)
    return checks
