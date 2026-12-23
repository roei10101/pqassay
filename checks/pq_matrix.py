"""The peer matrix verdict: one handshake between the application and a
Go, rustls, Java, BoringSSL or OpenSSL peer, judged against what that
peer's profile expects, in either role. Client-role rows apply the rules
every client-role check shares first.

Moved out of pqassay.py unchanged; pqassay.py re-exports every name.
"""

from __future__ import annotations

import re
from dataclasses import asdict

from pq_client_checks import _client_outcome
from pq_constants import CLASSICAL_GROUPS, HYBRID_GROUP, PeerProfile
from pq_probes import Probe
from pq_result import CheckResult, _is_hybrid, _is_pq

__all__ = [
    "check_peer",
    "CERT_REJECTED_RE",
    "_rejected_certificate",
]


def check_peer(profile: PeerProfile, p: Probe, policy_group: str | None = None) -> CheckResult:
    """Judge one peer matrix handshake against what the profile expects.

    p.role is the application's role; for "client", the rules shared by all
    client-role checks (exit code must agree with the handshake) come first.
    policy_group is the role's require-group: getting it is what the policy
    wants, so it is not reported as "post-quantum, but not X25519MLKEM768".
    """
    role = p.role
    title = f"{role.capitalize()}: against a {profile.label}" if role == "client" \
        else f"Server: {profile.label}"
    peer_kind = "server" if role == "client" else "client"
    retry = " after a HelloRetryRequest" if p.hello_retry_request else ""
    common = _client_outcome(p) if role == "client" else None
    rejected = _rejected_certificate(p) if role == "server" else None
    if common:
        status, summary, details = common
    elif rejected:
        status = "fail"
        summary = "The client rejected the server's certificate, before the key exchange mattered."
        details = (f"This client stopped the handshake at the application's certificate "
                   f"({rejected}), so this row says nothing about post-quantum support: "
                   "clients built on the same TLS library cannot connect to this server at "
                   "all, whatever the key exchange. Common causes are an empty issuer name "
                   "(RFC 5280, section 4.1.2.4, requires one; Java refuses it), a malformed "
                   "extension, or a key or signature type this client does not implement. The "
                   "certificate chain check shows the certificate the server sends.")
    elif profile.expects == "hybrid":
        if not p.handshake_ok:
            status, summary = "fail", "Handshake failed."
            details = (f"This {peer_kind} supports {HYBRID_GROUP} by default, but could not "
                       f"complete a TLS handshake with the application. {profile.why} An "
                       f"application that works with the OpenSSL peers can still fail with this "
                       f"{peer_kind}, for example if it mishandles a HelloRetryRequest or the "
                       "key shares this peer sends or asks for.")
        elif p.protocol != "TLSv1.3":
            status, summary = "fail", f"Connected with {p.protocol}, not TLS 1.3."
            details = "Hybrid ML-KEM key exchange is only defined for TLS 1.3."
        elif policy_group and p.group == policy_group and p.group != HYBRID_GROUP:
            status = "pass"
            summary = f"TLS 1.3 with {p.group}{retry}, the group the policy requires."
            details = ""
        elif _is_pq(p.group) and not _is_hybrid(p.group):
            status = "warn"
            summary = f"Negotiated {p.group}{retry}: post-quantum, but not {HYBRID_GROUP}."
            details = (f"This connection is protected by {p.group}, which this {peer_kind} "
                       f"also supports. Most other {peer_kind}s offer only {HYBRID_GROUP}; "
                       "see the other rows of the peer matrix.")
        elif not _is_hybrid(p.group):
            status = "fail"
            summary = f"Negotiated {p.group or 'an unknown group'}{retry}, not {HYBRID_GROUP}."
            details = (f"This {peer_kind} supports {HYBRID_GROUP} by default, yet the "
                       "connection used a classical group. Either the application does not "
                       "offer the hybrid group, or it prefers a classical group"
                       + (", or its first ClientHello carried a key share only for a classical "
                          "group, which this server accepts rather than asking for a hybrid "
                          "share with a HelloRetryRequest (see the downgrade check). "
                          if role == "client" else ". ")
                       + profile.why)
        elif p.hello_retry_request:
            status = "pass"
            summary = f"TLS 1.3 with {HYBRID_GROUP}{retry} (one extra round trip)."
            details = (
                f"{HYBRID_GROUP} was reached only after a HelloRetryRequest: one extra network "
                "round trip on every new connection (RFC 8446, section 4.1.4). "
                + ("This client sent no key share for a group in the application's first "
                   f"group tuple. If that tuple holds {HYBRID_GROUP} and the client sent only "
                   "a classical key share, the extra round trip is the price of post-quantum "
                   "protection for it (see the key-share preference check). Otherwise put "
                   f"{HYBRID_GROUP} in the first tuple, e.g. the OpenSSL group list "
                   f"\"{HYBRID_GROUP} / X25519:P-256\"."
                   if role == "server" else
                   "The application's first ClientHello carried no key share that this server "
                   f"accepts first. Send a key share for {HYBRID_GROUP} in the first "
                   "ClientHello (OpenSSL sends one for the first group of the list, unless the "
                   "list marks other groups with '*')."))
        else:
            status, summary, details = "pass", f"TLS 1.3 with {HYBRID_GROUP}{retry}.", ""
    else:
        if not p.handshake_ok:
            status = "fail"
            summary = f"Cannot connect with a {peer_kind} without post-quantum support."
            details = (f"{profile.why} It could not complete a handshake with the application, "
                       f"so {peer_kind}s like it are unreachable. This can happen even when the "
                       "OpenSSL 3.0 fallback check passes: OpenSSL implements more classical "
                       "groups (X448, ffdhe*) than most other TLS stacks. Keep X25519 and "
                       f"P-256 available after {HYBRID_GROUP}, e.g. the OpenSSL group list "
                       f"\"{HYBRID_GROUP}{' / ' if role == 'server' else ':'}X25519:P-256\".")
        elif _is_pq(p.group):
            status = "fail"
            summary = f"Reported a post-quantum group ({p.group})."
            details = (f"This {peer_kind} is configured without post-quantum groups, so this "
                       "should be impossible; please report it as a pqassay bug.")
        elif p.protocol != "TLSv1.3":
            status = "warn"
            summary = f"Connected, but with {p.protocol}."
            details = ("The fallback works, but not over TLS 1.3. pqassay only judges TLS 1.3, "
                       "so this result is reported without being judged.")
        elif p.group not in CLASSICAL_GROUPS:
            status = "warn"
            summary = f"Connected with an unrecognised group ({p.group})."
            details = "The handshake succeeded, but pqassay does not recognise the reported group."
        else:
            status, summary, details = "pass", f"Connected over TLS 1.3 with {p.group}{retry}.", ""
    return CheckResult(f"{role}.peer.{profile.id}", title, status, summary, details, asdict(p))


# Errors with which a peer matrix client reports that it could not parse or
# accept the server's certificate, as Java (SunJSSE), Go (crypto/tls) and
# rustls word them. The handshake stops there, so the key exchange is not
# what failed.
CERT_REJECTED_RE = re.compile(
    r"Failed to parse server certificates|failed to parse certificate from server"
    r"|invalid peer certificate", re.I)


def _rejected_certificate(p: Probe) -> str | None:
    """The peer's error, shortened, when it rejected the server's certificate."""
    if p.handshake_ok:
        return None
    for error in p.errors:
        if CERT_REJECTED_RE.search(error):
            return error.strip()[:200]
    return None
