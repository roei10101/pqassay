"""Client-role TLS checks: the application connects to reference servers.
_client_outcome holds the rules every client-role check shares (the exit
code must agree with the handshake), then: interoperability, classic
fallback and no downgrade; the policy group, cipher suite and signature;
mTLS client certificates; TLS 1.3 resumption modes; and a new key for
every key share.

Moved out of pqassay.py unchanged; pqassay.py re-exports every name.
"""

from __future__ import annotations

from dataclasses import asdict, replace

from pq_constants import (APP_TIMED_OUT, CLASSICAL_GROUPS, HYBRID_GROUP, OTHER_HYBRID_GROUPS,
                          PROBE_TIMEOUT_S, PURE_MLKEM_GROUPS, SERVER_HOST, SERVER_PORT)
from pq_probes import Probe
from pq_result import (GO_MLDSA_CHAIN_NOTE, CheckResult, _is_hybrid, _is_mldsa,
                       _other_pq_groups_note, policy_offer)

__all__ = [
    "check_client_cipher_suite",
    "check_client_policy_group",
    "check_client_policy_signature",
    "MISSING_CLIENT_CERT_NOTE",
    "check_client_certificate",
    "check_client_mldsa_auth",
    "_blame_missing_client_certificate",
    "_client_outcome",
    "HRR_CLIENT_NOTE",
    "_hrr_client_suffix",
    "check_client_interop",
    "check_client_fallback",
    "check_client_psk_modes",
    "check_client_key_shares",
    "key_share_coverage",
    "check_client_downgrade",
]


def check_client_cipher_suite(required: str, p: Probe) -> CheckResult:
    """Client role: the application connects to a server that accepts only
    the required cipher suite (CNSA 2.0 TLS profile, section 7.1)."""
    title = f"Client: Connects with {required}"
    common = _client_outcome(p)
    if common:
        status, summary, details = common
    elif not p.handshake_ok:
        status = "fail"
        summary = f"Could not connect to a server that accepts only {required}."
        details = (f"The profile requires {required} (NSA's CNSA 2.0 TLS profile, "
                   "draft-becker-cnsa2-tls-profile, section 7.1). An OpenSSL 3.5 server that "
                   f"accepts only that TLS 1.3 cipher suite, with its default groups, could "
                   f"not complete a handshake with the application. Offer {required} "
                   f"(OpenSSL: SSL_CTX_set_ciphersuites with {required} in the list; it is in "
                   "OpenSSL's default list).")
    else:
        status = "pass"
        summary = f"Connected to a server that accepts only {required}."
        details = ""
    return CheckResult("client.cipher-suite", title, status, summary, details, asdict(p))


def check_client_policy_group(required: str, only: Probe, preferred: Probe,
                              source: str = "require-group") -> CheckResult:
    """The client must offer the group the policy requires and use it whenever
    the server leaves the choice to the client."""
    title = f"Client: Policy group {required}"
    probe = only
    offered = f" The application offered: {', '.join(only.offered_groups)}." \
        if only.offered_groups else ""
    common = _client_outcome(only)
    if common:
        status, summary, details = common
    elif not only.handshake_ok:
        status = "fail"
        summary = (f"The policy requires {required}, but the client could not connect to a "
                   "server that accepts only it.")
        details = (f"pqassay.yml requires {required} ({source}). An OpenSSL 3.5 server "
                   f"that accepts only {required} could not complete a handshake with the "
                   f"application, so the client does not offer it.{offered} Add {required} to "
                   f"the client's group list, first: \"{policy_offer(required)}:P-256\".")
    elif only.protocol != "TLSv1.3" or only.group != required:
        status = "fail"
        summary = f"Connected with {only.protocol}, group {only.group or 'unknown'}."
        details = f"The server accepts only {required} over TLS 1.3."
    else:
        probe = preferred
        common = _client_outcome(preferred)
        groups = [preferred.group or "unknown", *preferred.other_groups]
        if common:
            status, summary, details = common
        elif not preferred.handshake_ok:
            status = "fail"
            summary = f"Could not connect to a server that accepts {required} and {HYBRID_GROUP}."
            details = "Unexpected: the client connects when the server accepts only the policy group."
        elif any(g != required for g in groups):
            status = "fail"
            summary = (f"The policy requires {required}, but the client chose "
                       f"{', '.join(groups)} when the server let it pick.")
            details = (f"The server accepted {required}, {HYBRID_GROUP}, X25519 and P-256 in one "
                       "tuple and followed the client's preference. The client supports "
                       f"{required} (it connects to a server that accepts only that group), yet "
                       "it preferred another group, so the policy group is used only when the "
                       f"server insists. List {required} first and send its key share: "
                       f"\"{policy_offer(required)}:P-256\".")
            if preferred.offered_groups:
                details += f" The application offered: {', '.join(preferred.offered_groups)}."
        else:
            status, summary, details = "pass", f"Offers {required} and prefers it.", ""
    return CheckResult("client.policy-group", title, status, summary, details, asdict(probe))


def check_client_policy_signature(required: str, p: Probe,
                                  source: str = "require-signature") -> CheckResult:
    """Client role: the application must complete a handshake with a server
    whose CA and certificate both use the required ML-DSA parameter set."""
    title = f"Client: Policy signature {required}"
    common = _client_outcome(p)
    if common:
        status, summary, details = common
    elif not p.handshake_ok:
        status = "fail"
        summary = (f"The policy requires {required}, but the client could not connect to a "
                   f"server whose certificate chain uses {required}.")
        details = (f"pqassay.yml requires {required} ({source}). An OpenSSL 3.5 server "
                   f"with a {required} certificate, issued by a {required} CA that the "
                   "application was told to trust ($PQASSAY_CA_FILE), could not complete a "
                   "handshake with it. The client must offer "
                   f"{required} in signature_algorithms and in signature_algorithms_cert (if it "
                   "sends that extension), and its certificate verifier must support ML-DSA. "
                   "OpenSSL 3.5 and later, BoringSSL and rustls 0.23.44 or later (aws-lc-rs) do "
                   "this by default. " + GO_MLDSA_CHAIN_NOTE + ".")
    elif p.signature != required:
        status = "fail"
        summary = f"Connected, but the server's signature was {p.signature or 'not seen'}."
        details = f"The reference server has only a {required} certificate; please report this."
    else:
        status = "pass"
        summary = f"Verifies a {required} certificate chain and handshake signature."
        details = ""
    return CheckResult("client.policy-signature", title, status, summary, details, asdict(p))


MISSING_CLIENT_CERT_NOTE = ("The application sent no client certificate, and every OpenSSL "
                            "reference server requires one in this repository's mTLS mode "
                            "(see the client certificate check).")


def check_client_certificate(p: Probe) -> CheckResult:
    """Client role, mTLS: the application presents the client certificate
    from $PQASSAY_CLIENT_CERT_FILE to a default OpenSSL 3.5 server that
    requires one (p is the downgrade probe)."""
    title = "Client: Presents its client certificate (mTLS)"
    common = _client_outcome(p)
    if p.client_auth == "no certificate":
        status = "fail"
        summary = "The application sent no client certificate."
        details = ("pqassay.yml says client-certificate: required, and the OpenSSL 3.5 "
                   "server asked for a certificate, but the application answered with an "
                   "empty Certificate message. Load the certificate and key from "
                   "$PQASSAY_CLIENT_CERT_FILE and $PQASSAY_CLIENT_KEY_FILE (OpenSSL: "
                   "SSL_CTX_use_certificate_chain_file and SSL_CTX_use_PrivateKey_file; Go: "
                   "tls.Config.Certificates).")
        if common and p.app_exit == 0:
            details += (" It also exited 0: in TLS 1.3 the client's handshake ends before the "
                        "server checks the certificate, so check for errors on the first read, "
                        "not only on connect.")
    elif common:
        status, summary, details = common
    elif not p.handshake_ok:
        status = "fail"
        summary = "Could not connect to a server that requires a client certificate."
        details = ("A default OpenSSL 3.5 server that requires a certificate from the CA of "
                   "$PQASSAY_CLIENT_CERT_FILE could not complete a handshake with the "
                   "application" + (f" (the server saw: {p.client_auth})" if p.client_auth
                                    else "") + ".")
    else:
        status = "pass"
        summary = ("Presents its client certificate" +
                   (f" and signs with {p.client_auth}." if p.client_auth else "."))
        details = ""
    return CheckResult("client.client-certificate", title, status, summary, details, asdict(p))


def check_client_mldsa_auth(p: Probe, baseline: Probe, strict: bool = False) -> CheckResult:
    """Client role, mTLS: given an ML-DSA-65 certificate, the application
    should authenticate with it. Warning by default, as on the server side."""
    title = "Client: Authenticates with an ML-DSA client certificate (mTLS)"
    bad = "fail" if strict else "warn"
    severity = (" This repository sets 'strict: true' in pqassay.yml, so this is a failure."
                if strict else " Warning only: few servers ask for ML-DSA client certificates "
                "today. Set 'strict: true' in pqassay.yml to treat it as a failure.")
    common = _client_outcome(p)
    if common and common[0] == "fail" and p.handshake_ok:
        status, summary, details = common
    elif p.handshake_ok and _is_mldsa(p.client_auth):
        status, summary, details = "pass", f"Authenticates with {p.client_auth}.", ""
    elif not baseline.handshake_ok:
        status = bad
        summary = "Not judged: the application could not authenticate with the P-256 certificate either."
        details = "See the client certificate check." + severity
    else:
        status = bad
        summary = "Could not authenticate with an ML-DSA-65 client certificate."
        seen = f" The server saw: {p.client_auth}." if p.client_auth else ""
        details = ("With an ML-DSA-65 certificate and key in $PQASSAY_CLIENT_CERT_FILE and "
                   "$PQASSAY_CLIENT_KEY_FILE, the application could not complete a handshake "
                   "with an OpenSSL 3.5 server that trusts their ML-DSA-65 CA and offers ML-DSA "
                   "in its CertificateRequest, while it could with a P-256 certificate." + seen +
                   " The client's TLS library must load ML-DSA keys (OpenSSL 3.5 or later) "
                   "and must not leave ML-DSA out of its signature algorithms "
                   "(SSL_CTX_set1_sigalgs_list, or a SignatureAlgorithms setting)." + severity)
    return CheckResult("client.mldsa-client-auth", title, status, summary, details, asdict(p))


def _blame_missing_client_certificate(checks: list[CheckResult]) -> None:
    """Point failed client-role handshakes at the missing client certificate,
    so they are not read as key exchange problems."""
    for check in checks:
        if (check.status == "fail" and check.id in ("client.interop", "client.fallback",
                                                    "client.downgrade", "client.policy-group")):
            check.details = f"{check.details} {MISSING_CLIENT_CERT_NOTE}".strip()


def _client_outcome(p: Probe) -> tuple[str, str, str] | None:
    """Failures shared by all client-role checks, or None if the handshake is usable."""
    if p.handshake_ok and p.app_exit not in (0, None):
        return ("fail", f"The handshake completed, but the application exited with code {p.app_exit}.",
                "The reference server saw a completed handshake, yet the application reported "
                "failure. pqassay requires the client to exit 0 after a successful connection.")
    if not p.handshake_ok and p.app_exit == 0:
        return ("fail", "The application exited 0, but no TLS handshake completed.",
                "The reference server never received the client's Finished message, so the "
                "application's success cannot be confirmed. pqassay does not trust an exit code "
                "alone.")
    if p.client_hellos == 0:
        if p.app_exit == APP_TIMED_OUT:
            ended = f"was stopped after {PROBE_TIMEOUT_S}s"
        else:
            ended = f"exited with code {p.app_exit}"
        return ("fail", "The application did not start a TLS handshake with the reference server.",
                f"The application {ended}, and the reference server ({p.peer_desc}) received no "
                "ClientHello from it, so this check could not see which groups it offers. "
                f"It must connect to $PQASSAY_HOST:$PQASSAY_PORT ({SERVER_HOST}:{SERVER_PORT}) "
                "once. Its output is below.")
    return None


# A HelloRetryRequest costs every such connection one extra round trip
# before any application data (RFC 8446, section 4.1.4).
HRR_CLIENT_NOTE = (
    "The application reached {group} only after a HelloRetryRequest: its first ClientHello "
    "carried no {group} key share, so the server had to ask for one, which costs one extra "
    "network round trip on every new connection to a post-quantum server (RFC 8446, "
    "section 4.1.4). Send a key share for {group} in the first ClientHello. OpenSSL sends "
    "one for the first group of the list, unless the list marks other groups with '*': "
    "use \"{group}:X25519:P-256\".")


def _hrr_client_suffix(p: Probe) -> tuple[str, str]:
    """(summary suffix, details) naming a HelloRetryRequest that the
    application, as a client, needed to reach the hybrid group."""
    if not p.hello_retry_request:
        return "", ""
    return (", after a HelloRetryRequest (one extra round trip)",
            HRR_CLIENT_NOTE.format(group=HYBRID_GROUP))


def check_client_interop(p: Probe) -> CheckResult:
    title = "Client: interoperability with an OpenSSL 3.5 server (hybrid only)"
    common = _client_outcome(p)
    if common:
        status, summary, details = common
    elif not p.handshake_ok:
        status = "fail"
        summary = f"Could not connect to a server that accepts only {HYBRID_GROUP}."
        details = (f"An OpenSSL 3.5 server that accepts only {HYBRID_GROUP} could not complete "
                   "a handshake with the application. The client does not offer the standard "
                   f"hybrid group {HYBRID_GROUP} (codepoint 0x11EC). Check its group list and "
                   f"the exact spelling '{HYBRID_GROUP}' (pure 'MLKEM768' or draft Kyber groups "
                   "are different groups).")
        if p.offered_groups:
            details += f" The application offered: {', '.join(p.offered_groups)}."
            other = [g for g in p.offered_groups
                     if g in (*OTHER_HYBRID_GROUPS, *PURE_MLKEM_GROUPS)]
            if other:
                details += " " + _other_pq_groups_note(other, "client")
    elif p.protocol != "TLSv1.3" or not _is_hybrid(p.group):
        status = "fail"
        summary = f"Connected with {p.protocol}, group {p.group or 'unknown'}."
        details = f"The server accepts only {HYBRID_GROUP} over TLS 1.3."
    else:
        suffix, details = _hrr_client_suffix(p)
        status, summary = "pass", f"TLS 1.3 handshake completed with {HYBRID_GROUP}{suffix}."
    return CheckResult("client.interop", title, status, summary, details, asdict(p))


def check_client_fallback(p: Probe) -> CheckResult:
    title = "Client: classic fallback against a server without PQC (OpenSSL 3.0)"
    common = _client_outcome(p)
    if common:
        status, summary, details = common
    elif not p.handshake_ok:
        status = "fail"
        summary = "Cannot connect to a server without post-quantum support."
        details = ("The application could not complete a handshake with an OpenSSL 3.0 server, "
                   "which supports only classical key exchange. Servers that have not migrated "
                   f"are unreachable. Keep classical groups after {HYBRID_GROUP} in the client's "
                   f"list, e.g. \"{HYBRID_GROUP}:X25519:P-256\".")
    elif p.protocol != "TLSv1.3":
        with_group = f" ({p.group})" if p.group else ""
        status, summary = "warn", f"Connected, but with {p.protocol}{with_group}."
        details = "The fallback works, but not over TLS 1.3, which is all pqassay judges."
    elif p.group not in CLASSICAL_GROUPS:
        status, summary = "warn", f"Connected with an unrecognised group ({p.group})."
        details = "The handshake succeeded, but pqassay does not recognise the reported group."
    else:
        status, summary, details = "pass", f"Connected over TLS 1.3 with {p.group}.", ""
    return CheckResult("client.fallback", title, status, summary, details, asdict(p))


# Where a client's psk_ke offer comes from, by TLS library. GnuTLS: its
# client offers psk_ke and psk_dhe_ke for resumption whenever the priority
# string enables no PSK key exchange, which is the default (3.8.12,
# lib/ext/psk_ke_modes.c); lftp with ssl:priority NORMAL:+ECDHE-PSK offered
# psk_dhe_ke alone and still connected (Ubuntu 26.04, 2026-12-24).
PSK_KE_LIBRARY_ADVICE = (
    "In OpenSSL the psk_ke offer comes from SSL_OP_ALLOW_NO_DHE_KEX, set in code or by "
    "'Options = AllowNoDHEKEX' in openssl.cnf; remove it. GnuTLS offers psk_ke by "
    "default, whenever its priority string enables no PSK key exchange: add +ECDHE-PSK, "
    "and not +PSK, to the priority string (NORMAL:+ECDHE-PSK; in lftp, "
    "'set ssl:priority NORMAL:+ECDHE-PSK'), so that it offers psk_dhe_ke alone.")


def check_client_psk_modes(p: Probe, strict: bool = False) -> CheckResult | None:
    """The client must not offer TLS 1.3 session resumption without a key
    exchange (psk_ke). Reported only when it does: almost every client
    offers psk_dhe_ke alone, and one without TLS 1.3 or tickets offers
    nothing to judge."""
    if not p.psk_modes or "psk_ke" not in p.psk_modes:
        return None
    title = "Client: Resumes sessions only with a fresh key exchange"
    status = "fail" if strict else "warn"
    summary = ("The application offers to resume TLS 1.3 sessions without a key exchange "
               f"(psk_key_exchange_modes: {', '.join(p.psk_modes)}).")
    details = (
        "With psk_ke (RFC 8446, section 4.2.9), a server may resume the session with no new "
        f"key exchange at all: neither {HYBRID_GROUP} nor any classical group. The resumed "
        "connection's keys then come only from the session that issued the ticket. It is "
        "only as quantum-resistant as that first handshake, and it has no forward secrecy: "
        "whoever later learns the resumption secret or the server's ticket key can decrypt "
        "it. Servers that prefer psk_ke exist (OpenSSL: PreferNoDHEKEX). Offer psk_dhe_ke "
        f"only. {PSK_KE_LIBRARY_ADVICE} "
        + ("This repository sets 'strict: true', so it is a failure." if strict else
           "It is a warning; set 'strict: true' in pqassay.yml to fail on it."))
    probe = replace(p, errors=["the first ClientHello offered psk_ke"])
    return CheckResult("client.psk-modes", title, status, summary, details, asdict(probe))


def check_client_key_shares(runs: list[tuple[str, list[list[str]]]],
                            strict: bool = False) -> CheckResult | None:
    """The application must use a new key for every key share.

    runs holds one entry per run of the application (a fresh process):
    (the reference server it met, the key fingerprints of each connection
    the server saw, see share_fingerprints). The same key in two runs means
    a fixed key or a broken random source: a failure. The same key in two
    connections of one run is reuse inside the process: a warning (a
    failure with strict). Keys repeated inside one connection (an X25519
    key shared by the hybrid and the X25519 share, which the hybrid design
    allows) do not count. None when no key was seen twice: most
    applications connect once per run, so reuse inside a process can only
    show when they retry, and a pass would claim more than was observed."""
    seen: dict[str, list[tuple[int, int]]] = {}
    for r, (_, conns) in enumerate(runs):
        for c, keys in enumerate(conns):
            for key in set(keys):
                seen.setdefault(key, []).append((r, c))
    across = sorted(k for k, where in seen.items() if len({r for r, _ in where}) > 1)
    within = sorted(k for k, where in seen.items()
                    if k not in across and len(where) > 1)
    if not across and not within:
        return None
    title = "Client: New key for every key share"
    hellos = sum(len(conns) for _, conns in runs)
    observed = (f"pqassay saw {hellos} connections from {len(runs)} separate runs of the "
                "application.")
    parts, advice = [], []
    if across:
        names = sorted({k.split(" ")[0] for k in across})
        runs_with = [runs[r][0] for r in sorted({r for k in across for r, _ in seen[k]})]
        noun = "keys" if len(names) > 1 else "key"
        parts.append(f"sent the same {' and '.join(names)} {noun} in separate runs of the "
                     "application")
        advice.append(
            f"The same {' and '.join(names)} key appeared in the ClientHellos of separate "
            f"runs of the application, each a new process ({', '.join(runs_with)}). Its key "
            "shares are therefore fixed or come from a broken random source, not from a "
            "fresh ephemeral key: anyone who learns that key can compute that part of the "
            "shared secret of every connection. An ephemeral key pair must be used for only "
            "one key establishment (NIST SP 800-227, section 4.2). Check the random source "
            "of the TLS "
            "library: a fixed or seeded tls.Config.Rand (Go honours one only with "
            "GODEBUG=cryptocustomrand=1), a custom RNG, or a device or image that starts "
            "without entropy.")
    if within:
        names = sorted({k.split(" ")[0] for k in within})
        parts.append(f"reused the same {' and '.join(names)} key in two connections of one "
                     "run")
        advice.append(
            f"Inside one run, two connections carried the same {' and '.join(names)} key: "
            "the application or its TLS library caches ephemeral keys between connections. "
            "That weakens forward secrecy and makes the connections linkable; generate a new "
            "key share for every handshake.")
    status = "fail" if across or strict else "warn"
    summary = "The application " + " and ".join(parts) + "."
    severity = ("" if across else
                " This repository sets 'strict: true', so it is a failure." if strict else
                " It is a warning; set 'strict: true' in pqassay.yml to fail on it.")
    details = " ".join(advice) + " " + observed + severity
    probe = Probe(peer="key-shares", peer_args=[], role="client",
                  errors=[f"repeated key: {k}" for k in across + within][:6])
    probe.peer_desc = "every reference server of this run that recorded the key shares"
    return CheckResult("client.key-shares", title, status, summary, details, asdict(probe))


def key_share_coverage(runs: list[tuple[str, list[list[str]]]]) -> str:
    """What the key share comparison could observe in this run, for "How
    this was tested": client.key-shares is reported only when a key repeats,
    so without this line a reader could not tell a clean comparison from
    one that saw no key shares at all."""
    runs = [r for r in runs if r[1]]
    if not runs:
        return ("not compared: no reference server recorded the application's key shares, "
                "so key reuse was not checked")
    hellos = sum(len(conns) for _, conns in runs)
    retried = sum(len(conns) > 1 for _, conns in runs)
    inside = (f"reuse inside one process was observable in {retried} of them, where the "
              "application connected more than once" if retried else
              "the application connected once per run, so reuse inside one long-lived "
              "process was not observable")
    return (f"{hellos} connections from {len(runs)} separate runs compared for repeated keys; "
            f"{inside}")


def check_client_downgrade(p: Probe) -> CheckResult:
    title = "Client: prefers the hybrid group when the server supports both"
    common = _client_outcome(p)
    if common:
        status, summary, details = common
    elif not p.handshake_ok:
        status = "fail"
        summary = "Could not connect to a server that supports both hybrid and classical groups."
        details = "Unexpected: this server accepts X25519MLKEM768, X25519 and P-256."
    elif not _is_hybrid(p.group) and p.offered_groups and HYBRID_GROUP not in p.offered_groups:
        status = "fail"
        summary = f"Negotiated {p.group or 'unknown'}: the client does not offer {HYBRID_GROUP}."
        details = (f"The server prefers {HYBRID_GROUP}, but the application offered only "
                   f"{', '.join(p.offered_groups)} (see the interoperability check), so the "
                   "connection used a classical group.")
    elif not _is_hybrid(p.group) or any(not _is_hybrid(g) for g in p.other_groups):
        groups = ", ".join([p.group or "unknown", *p.other_groups])
        status = "fail"
        summary = f"Negotiated {groups} although both sides support {HYBRID_GROUP}."
        if (p.offered_groups and p.offered_groups[0] == HYBRID_GROUP
                and not p.hello_retry_request and not p.other_groups):
            # The group list is in the right order and the server picked a
            # classical group without a HelloRetryRequest, so it chose a group
            # the client had already sent a key share for.
            details = ("The server was configured to follow the client's preference. The "
                       f"application lists {HYBRID_GROUP} first, but its first ClientHello "
                       "carried a key share only for a classical group, so the server accepted "
                       "that share instead of asking for a hybrid one with a HelloRetryRequest. "
                       f"Send a key share for {HYBRID_GROUP} in the first ClientHello "
                       "(in OpenSSL group syntax, do not mark only a classical group with '*').")
        else:
            details = ("The server was configured to follow the client's preference, and the "
                       f"client ended up with a classical group although it supports "
                       f"{HYBRID_GROUP}. The client lists a classical group before the hybrid one "
                       f"(or retried with a classical group). List {HYBRID_GROUP} first.")
    else:
        suffix, details = _hrr_client_suffix(p)
        status, summary = "pass", f"Negotiated {HYBRID_GROUP}{suffix}."
    return CheckResult("client.downgrade", title, status, summary, details, asdict(p))
