"""CheckResult, the outcome of one check, and the small judgements every
check module shares: whether a group is the hybrid or any ML-KEM group,
how to list names in a sentence, the NIST parameter level of a completed
handshake, and the notes and offers that the server-role and client-role
checks both use (other post-quantum groups, the policy group offer, what
the reference peers do with ML-DSA).

Moved out of pqassay.py unchanged; pqassay.py re-exports every name.
"""

from __future__ import annotations

import re
from dataclasses import dataclass

from pq_constants import HYBRID_GROUP, OTHER_HYBRID_GROUPS, PURE_MLKEM_GROUPS

__all__ = [
    "CheckResult",
    "HTTP_ALPN",
    "ALPN_SAME",
    "SPLIT_RECORD_SIZE",
    "SPLIT_SAME",
    "REPORTED_ONLY_ON_FAILURE",
    "JUDGED_ENVIRONMENT",
    "alpn_route_judged",
    "judged_absent",
    "split_reported",
    "_is_hybrid",
    "_is_pq",
    "_join",
    "MLKEM_CATEGORIES",
    "MLDSA_CATEGORIES",
    "MLKEM_NAME_RE",
    "MLDSA_NAME_RE",
    "parameter_level",
    "_other_pq_groups_note",
    "policy_offer",
    "_is_mldsa",
    "MLDSA_PEER_SUPPORT",
    "GO_MLDSA_CHAIN_NOTE",
]


@dataclass
class CheckResult:
    id: str              # "<role>.<check>", e.g. "server.interop"
    title: str
    status: str          # pass | fail | warn
    summary: str
    details: str
    probe: dict


def _is_hybrid(group: str | None) -> bool:
    return group == HYBRID_GROUP


def _is_pq(group: str | None) -> bool:
    return bool(group) and "MLKEM" in group.upper()


def _join(items: list[str]) -> str:
    return items[0] if len(items) == 1 else ", ".join(items[:-1]) + " and " + items[-1]


# NIST security categories (FIPS 203 section 8, FIPS 204 section 4) of the
# post-quantum parameter sets, for the parameter level in every result.
MLKEM_CATEGORIES = {"512": 1, "768": 3, "1024": 5}
MLDSA_CATEGORIES = {"44": 2, "65": 3, "87": 5}
MLKEM_NAME_RE = re.compile(r"mlkem(512|768|1024)", re.IGNORECASE)
MLDSA_NAME_RE = re.compile(r"ml-?dsa-?(44|65|87)", re.IGNORECASE)


def parameter_level(probe: dict) -> str | None:
    """The post-quantum parameter sets a completed handshake used, e.g.
    "ML-KEM-768 (NIST category 3), ML-DSA-65 (NIST category 3)", or
    "classical key exchange (X25519)". None when there was no handshake."""
    if probe.get("role") == "kat" or not probe.get("handshake_ok"):
        return None
    group = probe.get("group")
    if not group:
        return None
    parts = []
    kem = MLKEM_NAME_RE.search(group)
    if kem:
        parts.append(f"ML-KEM-{kem.group(1)} (NIST category {MLKEM_CATEGORIES[kem.group(1)]})")
    elif "sntrup761" in group:
        parts.append("sntrup761 (not a NIST parameter set)")
    else:
        parts.append(f"classical key exchange ({group})")
    dsa = MLDSA_NAME_RE.search(probe.get("signature") or "")
    if dsa:
        parts.append(f"ML-DSA-{dsa.group(1)} (NIST category {MLDSA_CATEGORIES[dsa.group(1)]})")
    return ", ".join(parts)


def _other_pq_groups_note(groups: list[str], role: str = "server") -> str:
    """Explain the other post-quantum groups the application supports instead
    of HYBRID_GROUP: those a server accepted, or those a client offered."""
    hybrid = [g for g in groups if g in OTHER_HYBRID_GROUPS]
    pure = [g for g in groups if g in PURE_MLKEM_GROUPS]
    if role == "server":
        it, verb, peers, peer_verb, sep = "The server", "accepts", "clients", "offer", " / "
    else:
        it, verb, peers, peer_verb, sep = "The client", "offers", "servers", "accept", ":"
    if not groups:
        tried = ", ".join((*OTHER_HYBRID_GROUPS, *PURE_MLKEM_GROUPS))
        return (f"It does not {verb[:-1]} any other post-quantum group OpenSSL 3.5 implements "
                f"({tried}) either.")
    notes = []
    if hybrid:
        # Verified with OpenSSL 3.5.5, Go 1.27.5, rustls 0.23.49, Java 27.0.1
        # and BoringSSL 7ed38a89a1a4 in both roles, each with default settings.
        notes.append(
            f"{it} does {verb[:-1]} {_join(hybrid)}: a standard hybrid group that pairs "
            "ML-KEM with a NIST curve instead of X25519. Of the reference "
            f"{peers}, only Go {peer_verb}s it by default; BoringSSL (Chrome's TLS library), "
            f"rustls, Java 27 and a default OpenSSL 3.5 {peers[:-1]} {peer_verb} "
            f"{HYBRID_GROUP} only, so they fall back to a classical group or fail (see the "
            "peer matrix rows). If a policy needs the NIST-curve group (CNSA 2.0, for "
            f"example, requires ML-KEM-1024), keep it and add {HYBRID_GROUP} before it, "
            f"e.g. \"{HYBRID_GROUP}:{hybrid[0]}{sep}X25519:P-256\".")
    if pure:
        notes.append(
            f"{it} {verb} {_join(pure)}: pure ML-KEM without a classical component. "
            f"None of the reference {peers} {peer_verb}s pure ML-KEM by default. "
            f"Offer {HYBRID_GROUP} as well (first, unless a policy requires pure ML-KEM).")
    return " ".join(notes)


def policy_offer(required: str) -> str:
    """Group list of a client that follows the policy but stays compatible:
    the required group first (with the only key share), then the usual ones."""
    groups = [required] + [g for g in (HYBRID_GROUP, "X25519") if g != required]
    return ":".join(groups)


def _is_mldsa(signature: str | None) -> bool:
    return bool(signature) and signature.lower().startswith("mldsa")


# Verified with pinned peers against an OpenSSL 3.5.5 server that has only a
# self-signed ML-DSA-65 certificate (handshake signature, not chain validation).
MLDSA_PEER_SUPPORT = ("rustls 0.23 (aws-lc-rs) and BoringSSL clients accept ML-DSA "
                      "handshake signatures; Go 1.27, Java 27 and 21, and OpenSSL 3.0 "
                      "clients do not")
# Go 1.27 offers ML-DSA in signature_algorithms but leaves it out of
# signature_algorithms_cert (https://go.dev/issue/82536), so an OpenSSL server
# does not send it a certificate that an ML-DSA key signed. Verified with the
# pinned Go 1.27.5 peer: an ML-DSA-65 server certificate signed by a P-256 CA
# works, a self-signed ML-DSA-65 one does not.
GO_MLDSA_CHAIN_NOTE = ("Go 1.27 clients accept an ML-DSA handshake signature only when the "
                       "certificate itself was signed with a classical algorithm: they do "
                       "not list ML-DSA in signature_algorithms_cert (go.dev/issue/82536), so "
                       "an OpenSSL server will not send them a certificate signed with ML-DSA")


# server.alpn-route (pq_alpn.py) and server.split-records
# (pq_split_records.py) appear in a result only when they fail; the
# environment says what their probe got (JUDGED_ENVIRONMENT: the key, and
# the value that means the check was judged and passed). These are here for
# the readers of results (fix verification, the base comparison).
HTTP_ALPN = "h2,http/1.1"
ALPN_SAME = f"{HYBRID_GROUP} with ALPN {HTTP_ALPN}, as without ALPN"
# 512-byte records carry a hybrid ClientHello (about 1.5 KB) in three.
SPLIT_RECORD_SIZE = 512
SPLIT_SAME = f"{HYBRID_GROUP} with the ClientHello in {SPLIT_RECORD_SIZE}-byte records, as in one"
JUDGED_ENVIRONMENT = {
    "server.alpn-route": ("server_alpn", ALPN_SAME),
    "server.split-records": ("server_split_records", SPLIT_SAME),
}
REPORTED_ONLY_ON_FAILURE = frozenset(JUDGED_ENVIRONMENT)


def judged_absent(result: dict, check_id: str) -> bool:
    """Whether a result judged a check that is reported only when it fails
    and found it passing, so that its absence is a pass rather than a check
    that was not judged."""
    key, passed = JUDGED_ENVIRONMENT[check_id]
    return result.get("environment", {}).get(key) == passed


def alpn_route_judged(result: dict) -> bool:
    """Whether a result's ALPN probe got the hybrid group, so that a missing
    server.alpn-route is a pass rather than a route that was not judged."""
    return judged_absent(result, "server.alpn-route")


def split_reported(checks: list, check_id: str) -> tuple[list, str | None]:
    """(checks without a passing or unjudged check_id, what its probe found
    for the environment, or None without one). A failing or warning check
    stays in the list."""
    found = next((c for c in checks if c.id == check_id), None)
    if found is None:
        return checks, None
    if found.status in ("fail", "warn"):
        return checks, found.summary
    return [c for c in checks if c is not found], found.summary
