"""Server role: clients that send ALPN, as every browser and HTTP library
does, must get the same key exchange as the probes, which send none.

A server, or a router in front of it, can pick its TLS listener by the
ALPN protocols in the ClientHello: nginx stream with ssl_preread and
$ssl_preread_alpn_protocols, Envoy filter chains matched on
application_protocols, HAProxy or Traefik rules on ALPN. A migration of
only the listener that clients without ALPN reach would otherwise pass.

The check is reported only when it fails. Every run records what the ALPN
probe found under environment["server_alpn"] (ALPN_SAME when it got the
hybrid group like the probes without ALPN, "not judged: ..." otherwise), so
that a report says when the route was not judged, and a fix verification
counts the check's absence as a pass only when the route was judged.
"""

from __future__ import annotations

from dataclasses import asdict
from typing import Callable

import pq_probes
from pq_constants import HYBRID_GROUP
from pq_probes import Probe
from pq_result import ALPN_SAME, HTTP_ALPN, CheckResult, _is_hybrid

__all__ = [
    "ALPN_CHECK_ID",
    "run_alpn_probe",
    "check_alpn_route",
    "judge_alpn_route",
    "split_alpn_route",
]

# One of pq_result.REPORTED_ONLY_ON_FAILURE. HTTP_ALPN (what browsers, curl,
# Go net/http and most HTTP libraries offer) and ALPN_SAME are in pq_result.
ALPN_CHECK_ID = "server.alpn-route"


def run_alpn_probe(network: str, ref_image: str, host: str, port: int) -> Probe:
    """The reference client with its default groups (X25519MLKEM768 first)
    and the ALPN list of an HTTP client."""
    return pq_probes.run_probe(network, ref_image, "reference", host, port,
                               ["-alpn", HTTP_ALPN])


def _refused_alpn(alpn: Probe) -> bool:
    return any("no application protocol" in e.replace("_", " ") for e in alpn.errors)


def check_alpn_route(alpn: Probe, downgrade: Probe) -> CheckResult:
    """The result of one ALPN probe against the same client without ALPN
    (the downgrade probe): status "fail" when the client with ALPN completed
    a handshake with a group other than the hybrid one while the client
    without ALPN got the hybrid group, "pass" when both got it, and "skip"
    (summary: why) when the route cannot be judged. A handshake that does
    not complete with ALPN proves nothing about the key exchange: a server
    that speaks no HTTP may refuse h2 and http/1.1 with a
    no_application_protocol alert (RFC 7301, section 3.2)."""
    if not _is_hybrid(downgrade.group):
        return _skip("the client without ALPN did not get the hybrid group either")
    if not alpn.handshake_ok:
        return _skip("the server refused ALPN h2,http/1.1 (no_application_protocol), so it "
                     "serves no HTTP over this port" if _refused_alpn(alpn) else
                     "the handshake with ALPN did not complete")
    if _is_hybrid(alpn.group):
        return CheckResult(ALPN_CHECK_ID, "Server: Clients that send ALPN get the hybrid group",
                           "pass", ALPN_SAME, "", asdict(alpn))
    group = alpn.group or "an unknown group"
    return CheckResult(
        ALPN_CHECK_ID,
        "Server: Clients that send ALPN get the hybrid group",
        "fail",
        f"With ALPN {HTTP_ALPN} the connection used {group}; without ALPN it used "
        f"{HYBRID_GROUP}.",
        "Browsers and HTTP libraries (curl, Go net/http, Java HttpClient, Python httpx) send "
        f"ALPN. The reference client (OpenSSL 3.5, default groups) offering ALPN {HTTP_ALPN} "
        f"negotiated {group} twice, while the same client without ALPN, as the other checks "
        f"connect, negotiated {HYBRID_GROUP} each time. So the server, or a router in front "
        "of it, sends clients that ask for HTTP to a TLS listener that was not migrated, for "
        "example nginx stream with ssl_preread choosing an upstream by "
        "$ssl_preread_alpn_protocols, an Envoy filter chain matched on application_protocols, "
        f"or a HAProxy or Traefik rule on ALPN. Give that listener the same groups, with "
        f"{HYBRID_GROUP} first.",
        asdict(alpn))


def _skip(why: str) -> CheckResult:
    return CheckResult(ALPN_CHECK_ID, "Server: Clients that send ALPN get the hybrid group",
                       "skip", f"not judged: {why}", "", {})


def judge_alpn_route(first: Probe, downgrade: Probe,
                     again: Callable[[], tuple[Probe, Probe]]) -> CheckResult:
    """check_alpn_route, with a failure confirmed: again() runs the ALPN
    probe and the probe without ALPN once more, and the check fails only if
    both answers repeat. One odd handshake (a load balancer with an old and
    a new backend, a restart) is not judged instead."""
    result = check_alpn_route(first, downgrade)
    if result.status != "fail":
        return result
    alpn2, plain2 = again()
    second = check_alpn_route(alpn2, plain2)
    if second.status == "fail":
        return result
    return _skip("the client with ALPN got a classical group once, then "
                 + ("the hybrid group" if second.status == "pass" else "no comparable answer")
                 + " when the probes were repeated")


def split_alpn_route(checks: list[CheckResult]) -> tuple[list[CheckResult], str | None]:
    """(checks without a passing or unjudged server.alpn-route, what the
    ALPN probe found for environment["server_alpn"], or None without one)."""
    found = next((c for c in checks if c.id == ALPN_CHECK_ID), None)
    if found is None:
        return checks, None
    if found.status == "fail":
        return checks, found.summary
    return [c for c in checks if c is not found], found.summary
