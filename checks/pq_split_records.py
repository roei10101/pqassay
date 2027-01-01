"""Server role: a ClientHello split across several TLS records.

TLS lets a client fragment any handshake message across records (RFC 8446,
section 5.1), and the hybrid key share makes a ClientHello about 1.5 KB, so
a client that writes small records (a small send buffer, a record size
limit of its own, tools that fragment on purpose) now sends it in several.
The other probes send the ClientHello in one record. Servers that read the
first record before the TLS library does, to route by SNI or pick a
certificate, can drop such clients: Apache Tomcat 10.1.63, 11.0.30 and
9.0.125 close the connection, and Tomcat's changelog lists the fix for
10.1.64, 11.0.31 and 9.0.126 (not released on 2027-01-01).

The probe is the reference client with its default groups and
`-max_send_frag 512`, which sends the hybrid ClientHello as three records.
The check is reported only when it fails. Every run records what the probe
found under environment["server_split_records"] (SPLIT_SAME when it got the
hybrid group like the client with one record, "not judged: ..."
otherwise), so a report says when it was not judged and a fix verification
counts the check's absence as a pass only when it was judged.
"""

from __future__ import annotations

from dataclasses import asdict
from typing import Callable

import pq_probes
from pq_constants import HYBRID_GROUP
from pq_probes import Probe
from pq_result import SPLIT_RECORD_SIZE, SPLIT_SAME, CheckResult, _is_hybrid

__all__ = [
    "SPLIT_CHECK_ID",
    "run_split_probe",
    "check_split_records",
    "judge_split_records",
]

# One of pq_result.REPORTED_ONLY_ON_FAILURE.
SPLIT_CHECK_ID = "server.split-records"
TITLE = "Server: A ClientHello split across TLS records is accepted"


def run_split_probe(network: str, ref_image: str, host: str, port: int,
                    tls: list[str]) -> Probe:
    """The reference client with its default groups (X25519MLKEM768 first),
    writing records of at most SPLIT_RECORD_SIZE bytes. tls holds the
    STARTTLS arguments, if any."""
    return pq_probes.run_probe(network, ref_image, "reference", host, port,
                               [*tls, "-max_send_frag", str(SPLIT_RECORD_SIZE)])


def check_split_records(split: Probe, downgrade: Probe, strict: bool) -> CheckResult:
    """The result of one split probe against the same client writing the
    ClientHello in one record (the downgrade probe): "pass" when both got
    the hybrid group, "warn" ("fail" with strict) when the one-record client
    got it and the split one did not complete a handshake or got another
    group, and "skip" (summary: why) when it cannot be judged."""
    if not downgrade.handshake_ok:
        return _skip("the client with one record did not complete a handshake either")
    if not _is_hybrid(downgrade.group):
        return _skip("the client with one record did not get the hybrid group either")
    if split.handshake_ok and _is_hybrid(split.group):
        return CheckResult(SPLIT_CHECK_ID, TITLE, "pass", SPLIT_SAME, "", asdict(split))
    got = (f"negotiated {split.group or 'an unknown group'}" if split.handshake_ok
           else "did not complete a handshake")
    saw = f" The client saw: {split.errors[0]}" if split.errors else ""
    return CheckResult(
        SPLIT_CHECK_ID, TITLE, "fail" if strict else "warn",
        f"A ClientHello sent in {SPLIT_RECORD_SIZE}-byte TLS records {got}; "
        f"in one record it got {HYBRID_GROUP}.",
        "TLS lets a client split the ClientHello across several records (RFC 8446, "
        "section 5.1). With the hybrid key share a ClientHello is about 1.5 KB, so a client "
        "that writes small records now sends it in several. The reference client (OpenSSL "
        f"3.5, default groups) with -max_send_frag {SPLIT_RECORD_SIZE} sent it in three "
        f"records and {got}, twice, while the same client sending one record negotiated "
        f"{HYBRID_GROUP}. A server or proxy that reads the first record itself before the "
        "TLS library does (to route by SNI or pick a certificate) usually causes this: "
        "Apache Tomcat up to 10.1.63, 11.0.30 and 9.0.125 closes these connections; "
        "Tomcat's changelog lists the fix for 10.1.64, 11.0.31 and 9.0.126."
        + ("" if strict else " It is a warning because few clients write records this small; "
           "strict: true makes it a failure.")
        + saw,
        asdict(split))


def _skip(why: str) -> CheckResult:
    return CheckResult(SPLIT_CHECK_ID, TITLE, "skip", f"not judged: {why}", "", {})


def judge_split_records(first: Probe, downgrade: Probe, strict: bool,
                        again: Callable[[], tuple[Probe, Probe]]) -> CheckResult:
    """check_split_records, with a finding confirmed: again() runs the split
    probe and the one-record probe once more, and the finding stands only if
    both answers repeat, so one odd handshake is not judged instead."""
    result = check_split_records(first, downgrade, strict)
    if result.status in ("pass", "skip"):
        return result
    split2, plain2 = again()
    second = check_split_records(split2, plain2, strict)
    if second.status not in ("pass", "skip"):
        return result
    return _skip("the split ClientHello failed once, then "
                 + ("got the hybrid group" if second.status == "pass" else
                    "no comparable answer came")
                 + " when the probes were repeated")
