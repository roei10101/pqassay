"""The server role: start the application on an internal network (behind
its reverse proxy, with throwaway client certificates in mTLS mode), run
every server-role probe against it (probe_tls_server, also used for a
live endpoint), and turn the probes into checks.

Moved out of pqassay.py unchanged. pqassay.py re-exports every name.
"""

from __future__ import annotations

import re
import tempfile
import time
import uuid
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

import cnsa_exclusive
import dockerops
import pq_alpn
import pq_split_records
import pq_chain
import pq_ports
import pq_probes
import pq_session
import pq_shares
import pq_services
import pq_starttls
from pq_alpn import judge_alpn_route
from pq_chain import chain_needs_check, check_certificate_chain
from pq_config import (EndpointConfig, RoleConfig, UpstreamConfig, command_kept_out,
                       network_aliases, server_env_args)
from pq_constants import (CLASSICAL_SIGALGS, HYBRID_GROUP, OTHER_HYBRID_GROUPS, PURE_MLKEM_GROUPS,
                          SERVER_PEER_PROFILES, PeerProfile)
from pq_errors import InfraError
from pq_matrix import check_peer
from pq_perf import check_performance, measure_handshake_time
from pq_probes import MTLS_PEER_IMAGES, QUIC_PEER_PROFILES
from pq_proxy import (check_proxy_forwarding, check_proxy_upstream_group,
                      forwarding_answered_by_proxy, run_forwarding_probe,
                      run_proxy_upstream_probe, upstream_log_lines)
from pq_refserver import make_client_certificates
from pq_result import CheckResult, _is_hybrid, _is_mldsa, policy_offer
from pq_sandbox import (NOT_PERMITTED_RE, READ_ONLY_RE, _hardened_run_args, startup_hints,
                        wait_until_ready)
from pq_server_checks import (_blame_mldsa_only_certificate, check_cert_fallback,
                              check_cipher_suite, check_client_certificate_required,
                              check_downgrade, check_fallback, check_interop,
                              check_keyshare_preference, check_mldsa_client_auth,
                              check_policy_group, check_policy_signature, check_quic_downgrade,
                              check_quic_fallback, check_quic_interop, cipher_offer)
from pq_shares import check_hybrid_share_validation
from pq_starttls import http_reply, not_tls_reply, starttls_args, starttls_refusal
from pq_text import _clean_line

__all__ = [
    "restriction_error",
    "accepted_pq_groups",
    "run_server_role",
    "other_tls_ports",
    "probe_tls_server",
    "UNREACHABLE_RE",
    "run_endpoint",
    "server_peer_profiles",
]


def restriction_error(port: int, greeting: str) -> str | None:
    """The error for a server that sent, instead of a TLS handshake, an
    error naming one of pqassay's restrictions, or None. vsftpd under the
    default restrictions answers "500 OOPS: setgroups" (Ubuntu 26.04,
    checked 2026-12-24): that is not a plaintext protocol, and the advice
    for one (STARTTLS, another port) would not help."""
    # Only an operating system error, which no protocol greeting contains on
    # purpose: "Permission denied" alone can be a plaintext service refusing
    # the client, and the plaintext advice is right for that.
    if not greeting or not (NOT_PERMITTED_RE.search(greeting) or READ_ONLY_RE.search(greeting)):
        return None
    hints = startup_hints(greeting, "", False, fallback=False)
    if not hints:
        return None
    return (f"the server on port {port} sent an error instead of a TLS handshake: "
            f"\"{greeting}\", so no check could run.\n\nHint: " + "\n\nHint: ".join(hints))


def accepted_pq_groups(network: str, ref_image: str, host: str, port: int,
                       starttls: str | None = None) -> list[str]:
    """The other post-quantum groups the server accepts, each offered alone."""
    groups = (*OTHER_HYBRID_GROUPS, *PURE_MLKEM_GROUPS)
    with ThreadPoolExecutor(max_workers=len(groups)) as pool:
        probes = list(pool.map(
            lambda g: pq_probes.run_probe(network, ref_image, "reference", host, port,
                                          [*starttls_args(starttls), "-groups", g]),
            groups))
    return [g for g, probe in zip(groups, probes)
            if probe.handshake_ok and probe.protocol == "TLSv1.3" and probe.group == g]


def run_server_role(role: RoleConfig, ref_image: str, legacy_image: str,
                    app_image: str, strict: bool, upstream: UpstreamConfig | None = None,
                    upstream_image: str | None = None,
                    environment: dict | None = None) -> tuple[list[CheckResult], str]:
    run_id = uuid.uuid4().hex[:12]
    network = f"pqassay-{run_id}"
    app = f"pqassay-app-{run_id}"
    behind = f"pqassay-upstream-{run_id}"
    # The name clients use when pqassay.yml sets one: every probe sends it as
    # the server name, so a server that picks its settings by name answers
    # with the settings its real clients get.
    host = role.host
    # --internal: no route to the outside world. The app can only talk to the
    # reference peers on this network (and, behind a proxy, to its upstream).
    mtls_tmp = tempfile.TemporaryDirectory(prefix="pqassay-mtls-") \
        if role.client_certificate else None
    profiles = server_peer_profiles(role)
    app_args: list[str] = []
    if mtls_tmp is not None:
        client_dir, app_dir = Path(mtls_tmp.name) / "client", Path(mtls_tmp.name) / "app"
        client_dir.mkdir()
        app_dir.mkdir()
        make_client_certificates(ref_image, client_dir, app_dir)
        pq_probes.MTLS_CLIENT_DIR = client_dir
        app_args = ["--volume", f"{app_dir}:/pqassay:ro",
                    "--env", "PQASSAY_CLIENT_CA_FILE=/pqassay/client-ca.pem"]
        # Only these peers can present a client certificate; the others
        # would only show that the server asks for one.
        profiles = [prof for prof in profiles if prof.image in MTLS_PEER_IMAGES]
    # The server's env file exists only while its container may start.
    with server_env_args(role) as env_args:
        dockerops.docker("network", "create", "--internal", network)
        try:
            # Services are disconnected before the network is removed.
            with pq_services.reachable_from(network):
                if upstream is not None:
                    # The application behind the proxy starts first, so that the
                    # proxy can resolve and reach it when it starts.
                    dockerops.docker("run", "--detach", "--name", behind, "--network", network,
                                     "--network-alias", upstream.host, *_hardened_run_args(),
                                     upstream_image, timeout=120)
                    started = time.monotonic()
                    wait_until_ready(network, ref_image, behind, upstream.host,
                                     upstream.role.port, upstream.role.startup_timeout,
                                     section="upstream", services=pq_services.ready_services(),
                                     answer=upstream.role.starttls or "tls")
                    dockerops.log("server role: upstream ready after "
                                  f"{time.monotonic() - started:.1f}s")
                with command_kept_out(role):
                    dockerops.docker("run", "--detach", "--name", app, "--network", network,
                                     *network_aliases(role), *_hardened_run_args(role), *app_args,
                                     *env_args, app_image, *role.command, timeout=120)
                started = time.monotonic()
                wait_until_ready(network, ref_image, app, host, role.port, role.startup_timeout,
                                 services=pq_services.ready_services(),
                                 answer=role.starttls or "tls")
                dockerops.log("server role: application ready after "
                              f"{time.monotonic() - started:.1f}s")
                checks = probe_tls_server(network, host, role.port, role, ref_image, legacy_image,
                                          strict, profiles=profiles, mtls=mtls_tmp is not None)
                checks += other_tls_ports(network, ref_image, app, host, role.port, strict,
                                          role.quic_port, environment, role.classical_ports,
                                          role.starttls)
                if upstream is not None:
                    forwarding = run_forwarding_probe(network, ref_image, host, role.port,
                                                      upstream.path)
                app_logs = dockerops.docker("logs", "--tail", "50", app, check=False)
                log_text = (app_logs.stdout + app_logs.stderr).strip()
                if upstream is not None:
                    checks.append(check_proxy_forwarding(*forwarding, upstream,
                                                         upstream_log_lines(log_text)))
                    behind_logs = dockerops.docker("logs", "--tail", "30", behind, check=False)
                    log_text = "\n".join(filter(None, [
                        log_text, "--- upstream ---",
                        (behind_logs.stdout + behind_logs.stderr).strip()]))
        finally:
            dockerops.docker("rm", "--force", app, *([behind] if upstream is not None else []),
                             check=False)
            dockerops.docker("network", "rm", network, check=False)
            pq_probes.MTLS_CLIENT_DIR = None
            if mtls_tmp is not None:
                mtls_tmp.cleanup()
    if upstream is not None:
        trace = run_proxy_upstream_probe(role, upstream, ref_image, app_image)
        checks = [forwarding_answered_by_proxy(c, trace, upstream)
                  if c.id == "server.proxy-forwarding" else c for c in checks]
        checks.append(check_proxy_upstream_group(trace, upstream, strict))
    return checks, log_text


def other_tls_ports(network: str, ref_image: str, app: str, host: str, port: int,
                    strict: bool, quic_port: int | None = None,
                    environment: dict | None = None,
                    classical_ports: tuple[str, ...] = (),
                    starttls: str | None = None) -> list[CheckResult]:
    """server.other-ports, when the application listens on another TCP port
    that speaks TLS (or, with starttls, upgrades to it in the role's
    protocol), or a UDP port other than quic_port that speaks QUIC
    (pq_ports.py). environment["server_other_ports"] says what every other
    port gave, or that they could not be read."""
    ports, probes = pq_ports.probe_other_ports(
        app, ref_image, port,
        lambda p: pq_ports.run_tls_port_probe(network, ref_image, host, p, starttls),
        quic_probe=lambda p: pq_probes.run_quic_probe(network, ref_image, host, p, []),
        quic_port=quic_port)
    summary = pq_ports.other_ports_summary(ports, probes)
    dockerops.log("server role: other listening ports: " + summary)
    if environment is not None:
        environment["server_other_ports"] = summary
    check = pq_ports.check_other_ports("server", port, ports or [], probes, strict,
                                       classical_ports if ports is not None else ())
    return [check] if check else []


def probe_tls_server(network: str, host: str, port: int, role: RoleConfig,
                     ref_image: str, legacy_image: str, strict: bool,
                     invalid_shares: bool = True,
                     profiles: list[PeerProfile] | None = None,
                     mtls: bool = False) -> list[CheckResult]:
    """Every TLS server check against host:port, reachable on network: the
    application in its container, or a live endpoint (monitor mode, where
    invalid_shares is False so that no malformed ClientHello is sent).
    profiles narrows the peer matrix; mtls adds the client certificate
    probes (the server requires client certificates).

    With role.starttls, every OpenSSL probe first upgrades the connection
    (s_client -starttls). The Go, rustls, Java and BoringSSL peers and the
    hand-built ClientHellos speak TLS from the first byte, so they are left
    out and the report's scope says so."""
    if role.exclusive:
        return cnsa_exclusive.probe(network, host, port, role, ref_image)
    profiles = server_peer_profiles(role) if profiles is None else profiles
    starttls = role.starttls
    tls = starttls_args(starttls)
    started = time.monotonic()
    interop = pq_probes.run_probe(network, ref_image, "reference", host, port,
                                  [*tls, "-groups", HYBRID_GROUP])
    fallback = pq_probes.run_probe(network, legacy_image, "legacy", host, port, tls)
    downgrade = pq_probes.run_probe(network, ref_image, "reference", host, port, tls)
    keyshare = pq_probes.run_probe(network, ref_image, "reference", host, port,
                                   [*tls, "-groups", f"X25519:{HYBRID_GROUP}"])
    first = [interop, fallback, downgrade, keyshare]
    refusal = starttls_refusal(starttls, first)
    if refusal is None and not starttls and not_tls_reply(port, first):
        # Only now, to name the protocol: what the server sends unprompted.
        greeting = pq_starttls.server_greeting(network, ref_image, host, port)
        # Nothing unprompted: maybe a plain HTTP server, which answers a request.
        http = "" if greeting else http_reply(network, ref_image, host, port)
        refusal = not_tls_reply(port, first, greeting, http)
        # vsftpd under the default restrictions sends "500 OOPS: setgroups"
        # instead of a TLS handshake: an error that names a restriction,
        # not a plaintext protocol.
        if refusal:
            refusal = restriction_error(port, greeting) or refusal
    if refusal:
        raise InfraError(refusal)
    if not interop.handshake_ok:
        interop.accepted_pq_groups = accepted_pq_groups(network, ref_image, host, port,
                                                        starttls)
    policy = None
    if role.require_group:
        policy = (pq_probes.run_probe(network, ref_image, "reference", host, port,
                                      [*tls, "-groups", role.require_group]),
                  pq_probes.run_probe(network, ref_image, "reference", host, port,
                                      [*tls, "-groups", policy_offer(role.require_group)]))
    # A client that follows the signature policy: the required ML-DSA scheme
    # first, then the classical ones it can also verify.
    signature_policy = None
    if role.require_signature:
        signature_policy = pq_probes.run_probe(
            network, ref_image, "reference", host, port,
            [*tls, "-sigalgs", f"{role.require_signature}:{CLASSICAL_SIGALGS}"])
    # A client that offers the required cipher suite last: the server must
    # still select it (server preference). It offers the policy group first
    # and the usual groups after it, so that a missing group (the policy
    # group check) does not hide how the server picks cipher suites.
    cipher = None
    if role.require_cipher_suite:
        groups = policy_offer(role.require_group) if role.require_group else None
        cipher = pq_probes.run_probe(network, ref_image, "reference", host, port,
                                     [*tls, *(["-groups", groups] if groups else []),
                                      "-ciphersuites", cipher_offer(role.require_cipher_suite)])
    # Only servers that sign with ML-DSA need a classical certificate too.
    cert_fallback = None
    if _is_mldsa(downgrade.signature):
        cert_fallback = pq_probes.run_probe(network, ref_image, "reference", host, port,
                                            [*tls, "-sigalgs", CLASSICAL_SIGALGS])
    mtls_probes = None
    if mtls:
        # The same reference client without a certificate, and with an
        # ML-DSA-65 one (signs CertificateVerify with mldsa65).
        mtls_probes = tuple(pq_probes.run_probe(network, ref_image, "reference", host, port, [],
                                                identity=identity, http_request=True)
                            for identity in (None, "classical", "mldsa"))
    quic = None
    if role.quic_port:
        # Over QUIC: hybrid only, the default offer, and classical only.
        quic = [pq_probes.run_quic_probe(network, ref_image, host, role.quic_port, args)
                for args in (["-groups", HYBRID_GROUP], [], ["-groups", "X25519:P-256"])]
        # quic-go cannot present a client certificate: none in mTLS mode.
        quic_profiles = [] if mtls else QUIC_PEER_PROFILES
        quic_peers = [pq_probes.run_peer_probe(network, prof, host, role.quic_port)
                      for prof in quic_profiles]
    chain = pq_chain.run_chain_probe(network, ref_image, host, port, starttls)
    # The peers and the probes above send no ALPN; browsers and HTTP
    # libraries do, and a router can send them elsewhere.
    alpn = None if starttls else pq_alpn.run_alpn_probe(network, ref_image, host, port)
    # The probes above send the ClientHello in one TLS record.
    split = pq_split_records.run_split_probe(network, ref_image, host, port, tls)
    dockerops.log(f"server role: OpenSSL probes finished in {time.monotonic() - started:.1f}s")
    # Invalid hybrid shares only mean something for a server that accepts
    # the hybrid group at all.
    share_check = (pq_shares.run_hybrid_share_probes(network, host, port)
                   if interop.handshake_ok and invalid_shares and not starttls else None)
    session = (pq_session.run_session_probe(network, ref_image, host, port, starttls)
               if interop.handshake_ok else None)
    started = time.monotonic()
    # The peers are independent of each other: run them concurrently.
    with ThreadPoolExecutor(max_workers=4) as pool:
        peer_probes = list(pool.map(
            lambda prof: pq_probes.run_peer_probe(network, prof, host, port), profiles))
    if profiles:
        dockerops.log(f"server role: peer matrix finished in {time.monotonic() - started:.1f}s")
    # Timed after everything else, so no other probe competes for the CPU.
    timing = (None, None)
    if role.max_handshake_ms is not None:
        started = time.monotonic()
        timing = measure_handshake_time(network, host, port, role.max_handshake_ms)
        dockerops.log("server role: handshake timing finished in "
                      f"{time.monotonic() - started:.1f}s")
    has_hybrid = interop.handshake_ok
    checks = [check_interop(interop, mtls=mtls, fallback=fallback), check_fallback(fallback),
              check_downgrade(downgrade, has_hybrid),
              check_keyshare_preference(keyshare, strict, has_hybrid)]
    if quic is not None:
        checks += [check_quic_interop(quic[0], interop.handshake_ok),
                   check_quic_downgrade(quic[1], _is_hybrid(downgrade.group)),
                   check_quic_fallback(quic[2])]
        checks += [check_peer(prof, probe, role.require_group)
                   for prof, probe in zip(quic_profiles, quic_peers)]
    if alpn is not None:
        # Always appended; run_checks keeps it only when it fails and records
        # the outcome in the environment (pq_alpn.split_alpn_route).
        checks.append(judge_alpn_route(alpn, downgrade, lambda: (
            pq_alpn.run_alpn_probe(network, ref_image, host, port),
            pq_probes.run_probe(network, ref_image, "reference", host, port, tls))))
    # Kept only when it warns or fails, like the ALPN check
    # (pq_result.split_reported).
    checks.append(pq_split_records.judge_split_records(split, downgrade, strict, lambda: (
        pq_split_records.run_split_probe(network, ref_image, host, port, tls),
        pq_probes.run_probe(network, ref_image, "reference", host, port, tls))))
    if share_check is not None:
        checks.append(check_hybrid_share_validation(*share_check, strict))
    if session is not None:
        checks.append(pq_session.check_session_keys(*session, strict))
    if policy is not None:
        checks.append(check_policy_group(role.require_group, *policy,
                                         source=role.require_group_source))
    if signature_policy is not None:
        checks.append(check_policy_signature(role.require_signature, signature_policy,
                                             source=role.require_signature_source,
                                             default_signature=downgrade.signature))
    if cipher is not None:
        checks.append(check_cipher_suite(role.require_cipher_suite, cipher))
    if cert_fallback is not None:
        checks.append(check_cert_fallback(cert_fallback, downgrade.signature))
    if mtls_probes is not None:
        skipped = [prof.id for prof in SERVER_PEER_PROFILES if prof not in profiles]
        checks.append(check_client_certificate_required(mtls_probes[0], mtls_probes[1],
                                                        skipped))
        checks.append(check_mldsa_client_auth(mtls_probes[2], mtls_probes[1], strict))
    if chain_needs_check(chain.chain):
        checks.append(check_certificate_chain(chain, strict))
    if role.max_handshake_bytes is not None or role.max_handshake_ms is not None:
        checks.append(check_performance(downgrade, role.max_handshake_bytes,
                                        role.max_handshake_ms, *timing))
    checks += [check_peer(prof, probe, role.require_group)
               for prof, probe in zip(profiles, peer_probes)]
    if cert_fallback is not None and not cert_fallback.handshake_ok:
        _blame_mldsa_only_certificate(checks)
    return checks


# s_client output when the endpoint itself cannot be reached, as opposed to
# a TLS failure.
UNREACHABLE_RE = re.compile(r"connect:errno|BIO_lookup|Name or service not known|"
                            r"Temporary failure in name resolution|Connection refused|"
                            r"Connection timed out|No route to host|Network is unreachable")


def run_endpoint(endpoint: EndpointConfig, ref_image: str, legacy_image: str,
                 strict: bool) -> list[CheckResult]:
    """The TLS server checks against a live endpoint (monitor mode).

    The probes run on a Docker network with outside access, since the
    endpoint is on the internet; nothing from a pull request runs in this
    mode. No malformed ClientHello is sent, so the run does not look like an
    attack to the endpoint's firewall.
    """
    network = f"pqassay-endpoint-{uuid.uuid4().hex[:12]}"
    dockerops.docker("network", "create", network)
    try:
        first = pq_probes.run_probe(network, ref_image, "reference",
                                    endpoint.host, endpoint.port, [])
        if not first.handshake_ok:
            text = "\n".join([first.raw_tail, *first.errors])
            m = UNREACHABLE_RE.search(text)
            if m:
                line = next((ln for ln in text.splitlines() if m.group(0) in ln), m.group(0))
                raise InfraError(f"cannot reach {endpoint.address}: {_clean_line(line)}")
        return probe_tls_server(network, endpoint.host, endpoint.port, endpoint, ref_image,
                                legacy_image, strict, invalid_shares=False)
    finally:
        dockerops.docker("network", "rm", network, check=False)


def server_peer_profiles(role: RoleConfig | EndpointConfig | None) -> list[PeerProfile]:
    """The peer matrix clients that check a TLS server: none over STARTTLS,
    since they speak TLS from the first byte. probe_tls_server, the controls
    and the image list all use this, so they always agree."""
    if role is None or role.starttls:
        return []
    return SERVER_PEER_PROFILES
