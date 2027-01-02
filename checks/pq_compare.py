"""Base-branch comparison: what changed between the result of the pull
request's base and its head (checks that started or stopped failing, the
negotiated group, the handshake size), for the report's comparison table.

Moved out of pqassay.py unchanged; pqassay.py re-exports every name.
"""

from __future__ import annotations

from pq_result import REPORTED_ONLY_ON_FAILURE, judged_absent

__all__ = [
    "FAILING",
    "WARNING_CHANGES",
    "compare_results",
    "_handshake_size_change",
    "is_post_quantum_name",
    "_group_change",
]


FAILING = {"fail"}


# (base status, head status) of a check that stayed non-failing but changed.
WARNING_CHANGES = {("pass", "warn"): "new-warning", ("warn", "pass"): "warning-cleared"}


def compare_results(head: dict, base: dict) -> dict:
    """Classify each head check against the same check on the base branch.

    change is one of: "new-failure" (failing now, not failing on the base),
    "fixed" (failing on the base, not failing now), "still-failing",
    "unchanged" (not failing on either side), or "new-check" (no such
    check on the base, e.g. a role that the base configuration lacks).
    An "unchanged" check that went from pass to warn, or back, also gets
    warning_change "new-warning" or "warning-cleared": its result did change.
    """
    if base.get("overall") == "error":
        return {"base_overall": "error", "error": base.get("error", "unknown error"),
                "changes": {}, "counts": {}}
    base_status = {c["id"]: c["status"] for c in base.get("checks", [])}
    base_probe = {c["id"]: c.get("probe") for c in base.get("checks", [])}
    changes: dict[str, dict] = {}
    counts: dict[str, int] = {}
    for check in head.get("checks", []):
        before = base_status.get(check["id"])
        if before is None and check["id"] in REPORTED_ONLY_ON_FAILURE and \
                judged_absent(base, check["id"]):
            # Reported only when it fails: its absence from a base run that
            # judged the route is its pass there.
            before = "pass"
        now_failing = check["status"] in FAILING
        if before is None:
            change = "new-check"
        elif now_failing and before not in FAILING:
            change = "new-failure"
        elif not now_failing and before in FAILING:
            change = "fixed"
        elif now_failing:
            change = "still-failing"
        else:
            change = "unchanged"
        entry = {"base": before, "change": change}
        warning_change = WARNING_CHANGES.get((before, check["status"]))
        if warning_change:
            entry["warning_change"] = warning_change
            counts[warning_change] = counts.get(warning_change, 0) + 1
        group_change = _group_change(base_probe.get(check["id"]), check.get("probe"))
        if group_change:
            entry.update(group_change)
            kind = group_change["group_change"]
            counts[kind] = counts.get(kind, 0) + 1
        changes[check["id"]] = entry
        counts[change] = counts.get(change, 0) + 1
    head_ids = {c["id"] for c in head.get("checks", [])}
    for cid, before in base_status.items():
        if (cid not in REPORTED_ONLY_ON_FAILURE or cid in head_ids
                or not judged_absent(head, cid)):
            continue
        # Absent now and judged now, so passing now.
        if before in FAILING:
            changes[cid] = {"base": before, "change": "fixed"}
            counts["fixed"] = counts.get("fixed", 0) + 1
        elif before == "warn":
            changes[cid] = {"base": before, "change": "unchanged",
                            "warning_change": WARNING_CHANGES[("warn", "pass")]}
            counts["unchanged"] = counts.get("unchanged", 0) + 1
            counts["warning-cleared"] = counts.get("warning-cleared", 0) + 1
    comparison = {"base_overall": base.get("overall"), "changes": changes, "counts": counts}
    size = _handshake_size_change(base_probe.get("server.downgrade"),
                                  next((c.get("probe") for c in head.get("checks", [])
                                        if c["id"] == "server.downgrade"), None))
    if size:
        comparison["handshake_bytes"] = size
    return comparison


def _handshake_size_change(before: dict | None, now: dict | None) -> dict | None:
    """The server's handshake size (OpenSSL 3.5 default client) on the base
    branch and now, when it changed by at least 10% and 500 bytes."""
    b = (before or {}).get("handshake_bytes_read")
    n = (now or {}).get("handshake_bytes_read")
    if not isinstance(b, int) or not isinstance(n, int):
        return None
    if abs(n - b) < max(500, b // 10):
        return None
    return {"base": b, "now": n}


def is_post_quantum_name(name: str | None) -> bool:
    """True for a TLS group or SSH key exchange method with ML-KEM or NTRU Prime."""
    return bool(name) and any(k in name.lower() for k in ("mlkem", "sntrup"))


def _group_change(before: dict | None, now: dict | None) -> dict | None:
    """How the negotiated group (or SSH method) of one peer changed, if it did.

    Only handshakes that completed on both sides count: a handshake that
    stopped working is already a status change. "now-classical" is the
    regression a reviewer must see even where every check still passes;
    "now-post-quantum" is what a migration is for.
    """
    if not before or not now or not before.get("handshake_ok") or not now.get("handshake_ok"):
        return None
    was, is_ = before.get("group"), now.get("group")
    if not was or not is_ or was == is_:
        return None
    if is_post_quantum_name(was) and not is_post_quantum_name(is_):
        kind = "now-classical"
    elif is_post_quantum_name(is_) and not is_post_quantum_name(was):
        kind = "now-post-quantum"
    else:
        kind = "group-changed"
    return {"group_change": kind, "base_group": was, "head_group": is_}
