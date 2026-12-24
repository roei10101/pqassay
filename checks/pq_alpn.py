"""Server role: clients that send ALPN, as every browser and HTTP library
does, must get the same key exchange as the probes, which send none.

A server, or a router in front of it, can pick its TLS listener by the
ALPN protocols in the ClientHello: nginx stream with ssl_preread and
$ssl_preread_alpn_protocols, Envoy filter chains matched on
application_protocols, HAProxy or Traefik rules on ALPN. A migration of
only the listener that clients without ALPN reach would otherwise pass.
"""

from __future__ import annotations

from dataclasses import asdict

import pq_probes
from pq_constants import HYBRID_GROUP
from pq_probes import Probe
from pq_result import CheckResult, _is_hybrid

__all__ = [
    "HTTP_ALPN",
    "REPORTED_ONLY_ON_FAILURE",
    "run_alpn_probe",
    "check_alpn_route",
]

# What browsers, curl, Go net/http and most HTTP libraries offer.
HTTP_ALPN = "h2,http/1.1"
# Checks that appear in a result only when they fail: once a change fixes
# one, it is absent from the next run, which is how it passes.
REPORTED_ONLY_ON_FAILURE = frozenset({"server.alpn-route"})


def run_alpn_probe(network: str, ref_image: str, host: str, port: int) -> Probe:
    """The reference client with its default groups (X25519MLKEM768 first)
    and the ALPN list of an HTTP client."""
    return pq_probes.run_probe(network, ref_image, "reference", host, port,
                               ["-alpn", HTTP_ALPN])


def check_alpn_route(alpn: Probe, downgrade: Probe) -> CheckResult | None:
    """A failure when the client with ALPN completed a handshake with a group
    other than the hybrid one, while the same client without ALPN (the
    downgrade probe) got the hybrid group; otherwise None, so the check is
    reported only when the two differ.

    A handshake that does not complete with ALPN proves nothing about the
    key exchange (a server that speaks no HTTP may refuse h2 and
    http/1.1 with a no_application_protocol alert, RFC 7301, section 3.2),
    so it is not judged."""
    if not (_is_hybrid(downgrade.group) and alpn.handshake_ok) or _is_hybrid(alpn.group):
        return None
    group = alpn.group or "an unknown group"
    return CheckResult(
        "server.alpn-route",
        "Server: Clients that send ALPN get the hybrid group",
        "fail",
        f"With ALPN {HTTP_ALPN} the connection used {group}; without ALPN it used "
        f"{HYBRID_GROUP}.",
        "Browsers and HTTP libraries (curl, Go net/http, Java HttpClient, Python httpx) send "
        f"ALPN. The reference client (OpenSSL 3.5, default groups) offering ALPN {HTTP_ALPN} "
        f"negotiated {group}, while the same client without ALPN, as the other checks "
        f"connect, negotiated {HYBRID_GROUP}. So the server, or a router in front of it, "
        "sends clients that ask for HTTP to a TLS listener that was not migrated, for example "
        "nginx stream with ssl_preread choosing an upstream by $ssl_preread_alpn_protocols, "
        "an Envoy filter chain matched on application_protocols, or a HAProxy or Traefik "
        f"rule on ALPN. Give that listener the same groups, with {HYBRID_GROUP} first.",
        asdict(alpn))
