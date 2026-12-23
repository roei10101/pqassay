"""CheckResult, the outcome of one check, and the small judgements every
check module shares: whether a group is the hybrid or any ML-KEM group,
how to list names in a sentence, and the NIST parameter level of a
completed handshake.

Moved out of pqassay.py unchanged; pqassay.py re-exports every name.
"""

from __future__ import annotations

import re
from dataclasses import dataclass

from pq_constants import HYBRID_GROUP

__all__ = [
    "CheckResult",
    "_is_hybrid",
    "_is_pq",
    "_join",
    "MLKEM_CATEGORIES",
    "MLDSA_CATEGORIES",
    "MLKEM_NAME_RE",
    "MLDSA_NAME_RE",
    "parameter_level",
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
