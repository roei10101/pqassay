"""The reverse proxy in front of the application (pqassay.yml upstream:):
one HTTP request through the proxy over a hybrid handshake must get a
response, the proxy's log lines about the upstream connection are quoted
when it does not, and the proxy's own upstream ClientHello must offer a
post-quantum group (seen by an OpenSSL 3.5 s_server in the application's
place).

Moved out of pqassay.py unchanged; pqassay.py re-exports every name.
"""

from __future__ import annotations

import re
import tempfile
import uuid
from dataclasses import asdict
from pathlib import Path

import dockerops
import pq_refserver
import pq_services
from pq_config import (RoleConfig, UpstreamConfig, command_kept_out, network_aliases,
                       server_env_args)
from pq_constants import HYBRID_GROUP, PROBE_TIMEOUT_S
from pq_probes import Probe, _mtls_identity_args, parse_s_client, parse_server_trace
from pq_result import CheckResult, _is_pq, _join
from pq_sandbox import _hardened_run_args, wait_until_ready

__all__ = [
    "run_proxy_upstream_probe",
    "check_proxy_upstream_group",
    "GATEWAY_ERRORS",
    "PROXY_STATUS_RE",
    "run_forwarding_probe",
    "http_status_line",
    "UPSTREAM_LOG_RE",
    "HAPROXY_LEVEL_PREFIX_RE",
    "upstream_log_lines",
    "_clip_line",
    "check_proxy_forwarding",
    "reached_upstream",
    "forwarding_answered_by_proxy",
]


def run_proxy_upstream_probe(role: RoleConfig, upstream: UpstreamConfig, ref_image: str,
                             proxy_image: str) -> str:
    """The proxy again, this time with OpenSSL 3.5 `s_server -trace` in the
    application's place, under the same name and port. One request through
    the proxy makes it connect upstream; returns the reference server's trace,
    which shows what the proxy offered (or that it did not speak TLS)."""
    run_id = uuid.uuid4().hex[:12]
    # A network of its own: Docker's DNS could otherwise still resolve the
    # upstream name to the application's removed container for a moment.
    network = f"pqassay-{run_id}"
    proxy, reference = f"pqassay-app-{run_id}", f"pqassay-upstream-{run_id}"
    with tempfile.TemporaryDirectory(prefix="pqassay-") as tmp:
        server_dir, ca_dir = Path(tmp) / "server", Path(tmp) / "ca"
        server_dir.mkdir()
        ca_dir.mkdir()
        pq_refserver.make_server_certificate(ref_image, server_dir, ca_dir, host=upstream.host)
        dockerops.docker("network", "create", "--internal", network)
        try:
            with pq_services.reachable_from(network):
                dockerops.docker("run", "--detach", "--name", reference, "--network", network,
                                 "--network-alias", upstream.host, "--cap-drop", "ALL",
                                 "--security-opt", "no-new-privileges",
                                 "--volume", f"{server_dir}:/pqassay:ro",
                                 # Unbuffered, so the whole trace reaches the logs.
                                 "--entrypoint", "stdbuf", ref_image, "-o0", "-e0", "openssl",
                                 "s_server", "-accept", str(upstream.role.port), "-www", "-trace",
                                 "-cert", "/pqassay/cert.pem", "-key", "/pqassay/key.pem",
                                 timeout=60)
                pq_refserver.wait_for_listening_server(reference)
                # The proxy gets its pqassay.yml env again (the docker CLI reads
                # the file when the container is created).
                with server_env_args(role) as env_args, command_kept_out(role):
                    dockerops.docker("run", "--detach", "--name", proxy, "--network", network,
                                     *network_aliases(role), *_hardened_run_args(role),
                                     *env_args, proxy_image, *role.command, timeout=120)
                wait_until_ready(network, ref_image, proxy, role.host, role.port,
                                 role.startup_timeout, services=pq_services.ready_services(),
                                 answer=role.starttls or "tls")
                # Only what the forwarding request causes: the readiness
                # ClientHello can reach the upstream too (a proxy that opens
                # its upstream connection at once), and the check reads the
                # first handshake of the trace.
                before = dockerops.docker("logs", reference, check=False)
                run_forwarding_probe(network, ref_image, role.host, role.port,
                                     upstream.path)
                logs = dockerops.docker("logs", reference, check=False)
                return (logs.stdout[len(before.stdout):]
                        + logs.stderr[len(before.stderr):])
        finally:
            dockerops.docker("rm", "--force", proxy, reference, check=False)
            dockerops.docker("network", "rm", network, check=False)


def check_proxy_upstream_group(trace: str, upstream: UpstreamConfig,
                               strict: bool = False) -> CheckResult:
    title = "Server: Proxy uses a post-quantum group towards the application"
    target = f"{upstream.host}:{upstream.role.port}"
    handshakes = parse_server_trace(trace)
    offered = handshakes[0]["offered"] if handshakes else []
    negotiated = handshakes[0]["group"] if handshakes else None
    first = handshakes[0] if handshakes else {}
    # On this leg the proxy is the TLS client, so the probe is a client one.
    p = Probe(peer="reference", peer_args=[], role="client",
              handshake_ok=bool(first.get("completed")), group=negotiated,
              protocol=("TLSv1.3" if first.get("tls13") else first.get("version")),
              offered_groups=offered,
              peer_desc="OpenSSL 3.5 `s_server -trace` in place of the application",
              raw_tail="\n".join(trace.strip().splitlines()[-25:]))
    p.errors = [line.strip() for line in trace.splitlines() if ":error:" in line]
    probe = asdict(p)
    weak = "fail" if strict else "warn"
    severity = ("This repository sets 'strict: true' in pqassay.yml, so this is a failure."
                if strict else "Requests still work, so this is a warning; set 'strict: true' "
                "in pqassay.yml to treat it as a failure.")
    how = (f"pqassay started the proxy again with an OpenSSL 3.5 server in place of the "
           f"application ({target}, default groups, {HYBRID_GROUP} preferred) and sent one "
           "request through it.")
    if any(_is_pq(g) for g in offered):
        got = f"; they agreed on {negotiated}" if negotiated else ""
        return CheckResult(
            "server.proxy-upstream-group", title, "pass",
            f"The proxy offered {_join([g for g in offered if _is_pq(g)])} to the "
            f"application{got}.", how, probe)
    if offered and not first.get("client_tls13"):
        return CheckResult(
            "server.proxy-upstream-group", title, weak,
            f"The proxy offered at most TLS 1.2 to the application ({_join(offered)}), so "
            "the connection behind it has no post-quantum key exchange.",
            how + " Its ClientHello had no supported_versions extension listing TLS 1.3, "
            f"and {HYBRID_GROUP} exists only in TLS 1.3. Traffic between the proxy and the "
            "application can be recorded now and decrypted later, even though clients "
            "reach the proxy with the hybrid group. Raise the maximum TLS version of the "
            "proxy's upstream connections (Envoy: tls_maximum_protocol_version: TLSv1_3 in "
            "the cluster's UpstreamTlsContext, whose default for upstream connections is "
            "TLSv1_2 in Envoy 1.40; nginx: proxy_ssl_protocols TLSv1.3). " + severity, probe)
    if offered:
        return CheckResult(
            "server.proxy-upstream-group", title, weak,
            f"The proxy offered only classical groups to the application "
            f"({_join(offered)}), so the connection behind it has no post-quantum key "
            "exchange.",
            how + " Its ClientHello listed no post-quantum group: traffic between the "
            "proxy and the application can be recorded now and decrypted later, even "
            "though clients reach the proxy with the hybrid group. Look at the proxy's "
            "upstream TLS settings (nginx proxy_ssl_conf_command Groups, HAProxy curves "
            "on the server line, Envoy upstream ecdh_curves) and at the TLS library it "
            "uses. " + severity, probe)
    if re.search(r":http request:", trace):
        return CheckResult(
            "server.proxy-upstream-group", title, weak,
            "The proxy sends requests to the application as plain HTTP, without TLS.",
            how + " The server received an HTTP request instead of a TLS ClientHello. "
            "That is common when the proxy and the application share a host or a "
            "trusted network; otherwise the connection behind the proxy has no "
            "protection at all, post-quantum or classical. " + severity, probe)
    return CheckResult(
        "server.proxy-upstream-group", title, "warn",
        "The proxy did not open a connection to the application during the probe, so "
        "its upstream groups are unknown.",
        how + " The reference server received no ClientHello. The proxy may answer this "
        f"path ({upstream.path}) itself or route it elsewhere (set 'path:' in the "
        "upstream: section to a path it forwards to the application), or reach the "
        "application under another name than 'upstream.host'.", probe)


def _received_application_data(trace: str) -> bool:
    """Whether s_server -trace shows a record it received that carries
    application data: in TLS 1.3 its inner content type, in TLS 1.2 (no
    inner type) its content type. A TLS 1.3 client's Finished also comes
    as an ApplicationData record, with Handshake as its inner type."""
    blocks = re.split(r"^(?=(?:Received|Sent) TLS Record)", trace, flags=re.M)
    for block in blocks:
        if not block.startswith("Received TLS Record"):
            continue
        outer = re.search(r"^\s*Content Type = \w+ \((\d+)\)", block, re.M)
        inner = re.search(r"^\s*Inner Content Type = \w+ \((\d+)\)", block, re.M)
        if (inner.group(1) if inner else outer.group(1) if outer else None) == "23":
            return True
    return False


def reached_upstream(trace: str) -> bool:
    """Whether the request went to the reference server that stood in the
    application's place: it arrived as application data after a handshake,
    a TLS handshake was tried and failed (the proxy could not forward it),
    or it arrived as plain HTTP, which s_server reports as ':http request:'.
    A completed handshake that carried no data is not enough (a health check
    such as HAProxy's check-ssl connects that way), and neither is a
    connection that sent nothing."""
    if ":http request:" in trace:
        return True
    handshakes = parse_server_trace(trace)
    if any(not h.get("completed") for h in handshakes):
        return True
    return bool(handshakes) and _received_application_data(trace)


def forwarding_answered_by_proxy(forwarding: CheckResult, trace: str,
                                 upstream: UpstreamConfig) -> CheckResult:
    """server.proxy-forwarding passes on any answer that is not a gateway
    error, and the application's container cannot tell whether the request
    reached it. The upstream probe can: when the same request through the
    proxy left the reference server untouched, the proxy answered it itself
    (a location with 'return', static files, a health endpoint), so the pass
    proved nothing about the second leg."""
    if forwarding.status != "pass" or reached_upstream(trace):
        return forwarding
    target = f"{upstream.host}:{upstream.role.port}"
    status = forwarding.probe.get("http_status") if forwarding.probe else None
    return CheckResult(
        forwarding.id, forwarding.title, "warn",
        f"GET {upstream.path} through the proxy got \"{status}\", but the proxy answered "
        f"it without connecting to the application at {target}.",
        "When pqassay put an OpenSSL 3.5 server in the application's place, the same "
        "request was answered again and no connection reached that server: the proxy "
        f"serves {upstream.path} itself or routes it elsewhere. So this check could not "
        "show that requests reach the application. Set 'path:' in the upstream: section "
        "to a path that the proxy forwards to the application (for nginx, one under a "
        "location with proxy_pass), and server.proxy-forwarding and "
        "server.proxy-upstream-group then test the second leg.", forwarding.probe)


# What a reverse proxy answers when it cannot get a response from upstream.
GATEWAY_ERRORS = {502: "Bad Gateway", 503: "Service Unavailable", 504: "Gateway Timeout"}


# Forwarding probe: stdout alone, so the status line starts a line of its
# own; anchored, so text such as a certificate subject never counts.
# Group 1 is the status code.
PROXY_STATUS_RE = re.compile(r"^HTTP/1\.[01] (\d{3})[^\r\n]*", re.M)


def run_forwarding_probe(network: str, ref_image: str, host: str, port: int,
                         path: str) -> tuple[Probe, str | None]:
    """One HTTP request through the proxy over a hybrid handshake; returns
    the probe and the response's status line (None without a response)."""
    probe = Probe(peer="reference", peer_args=["-groups", HYBRID_GROUP])
    request = f"GET {path} HTTP/1.1\r\nHost: {host}\r\nConnection: close\r\n\r\n"
    # In mTLS mode the proxy asks for a client certificate: present the
    # classical one, as a real client of the migrated proxy would.
    volume, cert_args = _mtls_identity_args("classical")
    proc = dockerops.docker_run_probe(
        "-i", "--network", network, "--cap-drop", "ALL",
        "--security-opt", "no-new-privileges", *volume, ref_image,
        "s_client", "-connect", f"{host}:{port}", "-servername", host,
        "-groups", HYBRID_GROUP, "-ign_eof", *cert_args,
        timeout=PROBE_TIMEOUT_S, stdin=request,
    )
    parse_s_client(proc.stdout + "\n" + proc.stderr, probe)
    # stdout alone: stderr lines can interleave with the response.
    return probe, http_status_line(proc.stdout)


def http_status_line(s_client_stdout: str) -> str | None:
    """The first HTTP status line in s_client's output, without line end."""
    m = PROXY_STATUS_RE.search(s_client_stdout)
    return m.group(0).strip() if m else None


# Proxy log lines about the connection to the application, never about the
# clients' side (pqassay's own probes, including invalid key shares, make
# the proxy log failed client handshakes too: HAProxy "https/1: SSL
# handshake failure", nginx "while SSL handshaking" without "upstream").
UPSTREAM_LOG_RE = re.compile(
    # nginx: "... while SSL handshaking to upstream, client: ..."
    r"\bupstream\b"
    # HAProxy health checks: "Server app/app is DOWN, reason: Layer6 invalid
    # response, info: \"SSL handshake failure\"" and what follows from it.
    r"|\bServer \S+/\S+ is DOWN\b|\bbackend '?[^'\s]+'? has no server available"
    # HAProxy httplog: "https~ app/app 0/0/-1/-1/3010 503 217 - - SC-- ...",
    # a gateway error with the backend/server that was tried.
    r"|\s\S+/\S+ (?:[-+]?\d+/){4}[-+]?\d+ 50[234] ")
# HAProxy prints its alerts and warnings twice: with this prefix on stderr
# and without it in the log.
HAPROXY_LEVEL_PREFIX_RE = re.compile(r"^\[(?:NOTICE|WARNING|ALERT)\]\s+\(\d+\) : ")


def upstream_log_lines(log_text: str, limit: int = 3) -> list[str]:
    """The proxy's last log lines about the connection to the application
    (UPSTREAM_LOG_RE), each once."""
    lines: list[str] = []
    for line in log_text.splitlines():
        line = HAPROXY_LEVEL_PREFIX_RE.sub("", line.strip())
        if UPSTREAM_LOG_RE.search(line) and line not in lines:
            lines.append(line)
    return [_clip_line(line) for line in lines[-limit:]]


def _clip_line(line: str, limit: int = 400) -> str:
    return line if len(line) <= limit else line[:limit] + " ..."


def check_proxy_forwarding(p: Probe, status_line: str | None, upstream: UpstreamConfig,
                           proxy_log: list[str] | None = None) -> CheckResult:
    title = "Server: Requests reach the application behind the proxy"
    target = f"{upstream.host}:{upstream.role.port}"
    if not p.handshake_ok:
        return CheckResult(
            "server.proxy-forwarding", title, "fail",
            "The proxy did not complete a hybrid handshake, so no request could be sent "
            "through it.",
            "See server.interop for the handshake. Fix that first; this check then "
            f"sends GET {upstream.path} through the proxy to {target}.", asdict(p))
    probe = {**asdict(p), "http_status": status_line}
    if status_line is None:
        return CheckResult(
            "server.proxy-forwarding", title, "fail",
            f"The handshake with the proxy succeeded, but GET {upstream.path} got no HTTP "
            "response.",
            "The proxy closed the connection without an HTTP/1.1 answer. The check "
            "speaks HTTP/1.1 over TLS; a proxy that forwards another protocol is not "
            "supported yet.", probe)
    code = int(PROXY_STATUS_RE.match(status_line).group(1))
    if code in GATEWAY_ERRORS:
        return CheckResult(
            "server.proxy-forwarding", title, "fail",
            f"The proxy completed a hybrid handshake but answered GET {upstream.path} with "
            f"\"{status_line}\": it could not get a response from the application at "
            f"{target}.",
            "Every TLS check above only reaches the proxy. A post-quantum migration often "
            "breaks the second leg instead: the application now requires the hybrid group "
            "and the proxy's upstream TLS settings (for example nginx "
            "proxy_ssl_conf_command Groups, HAProxy curves on the server line, Envoy's "
            "upstream tls_maximum_protocol_version, TLSv1_2 by default in Envoy 1.40) offer "
            "only classical groups, or the other way round. server.proxy-upstream-group "
            "shows what the proxy offers the application."
            + ("\n\nThe proxy logged:\n" + "\n".join(proxy_log) if proxy_log else ""),
            probe)
    return CheckResult(
        "server.proxy-forwarding", title, "pass",
        f"GET {upstream.path} through the proxy got \"{status_line}\" from {target}.",
        "The proxy forwarded the request and returned the application's answer.", probe)
