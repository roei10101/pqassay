"""Exclusive CNSA 2.0 server checks (pqassay.yml "profile: cnsa2-exclusive").

A server in exclusive CNSA 2.0 mode talks only to CNSA 2.0 clients: TLS 1.3
(section 6 of NSA's TLS profile, draft-becker-cnsa2-tls-profile), ML-KEM-1024
and no other key establishment (section 7.2.1), TLS_AES_256_GCM_SHA384
(section 7.1) and ML-DSA-87 signatures (section 8). The CNSA 2.0 FAQ asks web
servers and cloud services to use CNSA 2.0 exclusively by 2033.

The transition checks (classic fallback, the peer matrix) expect clients
without post-quantum support to connect, which an exclusive server must
refuse. So this mode replaces them: one OpenSSL 3.5 client that follows the
profile must connect with exactly those parameters, and for each requirement
a client that differs from it in that one respect, and offers everything
else, must be refused.
"""

from __future__ import annotations

from dataclasses import asdict

import pqassay as q

GROUP = "MLKEM1024"
CIPHER = "TLS_AES_256_GCM_SHA384"
SIGNATURE = "mldsa87"

# Every TLS 1.3 group OpenSSL 3.5 implements, except ML-KEM-1024.
OTHER_GROUPS = ":".join((
    "X25519MLKEM768", "SecP256r1MLKEM768", "SecP384r1MLKEM1024", "MLKEM768", "MLKEM512",
    "X25519", "X448", "P-256", "P-384", "P-521",
    "ffdhe2048", "ffdhe3072", "ffdhe4096", "ffdhe6144", "ffdhe8192"))
# Every TLS 1.3 cipher suite, except TLS_AES_256_GCM_SHA384.
OTHER_CIPHERS = ":".join((
    "TLS_AES_128_GCM_SHA256", "TLS_CHACHA20_POLY1305_SHA256",
    "TLS_AES_128_CCM_SHA256", "TLS_AES_128_CCM_8_SHA256"))
# Every signature scheme, except ML-DSA-87.
OTHER_SIGALGS = f"mldsa65:mldsa44:{q.CLASSICAL_SIGALGS}"

PROFILE_ARGS = ["-groups", GROUP, "-ciphersuites", CIPHER, "-sigalgs", SIGNATURE]
# (check id, title, requirement, the probe's s_client arguments, what the
# client offered instead, the section of the TLS profile).
REFUSALS = [
    ("server.exclusive-key-exchange", "Server: Refuses key exchange other than ML-KEM-1024",
     "no key establishment other than ML-KEM-1024",
     ["-groups", OTHER_GROUPS, "-ciphersuites", CIPHER, "-sigalgs", SIGNATURE],
     "every other TLS 1.3 group (hybrids, ML-KEM-768, X25519, NIST curves, FFDHE) and no "
     "ML-KEM-1024", "7.2.1"),
    ("server.exclusive-cipher-suite", f"Server: Refuses cipher suites other than {CIPHER}",
     f"no cipher suite other than {CIPHER}",
     ["-groups", GROUP, "-ciphersuites", OTHER_CIPHERS, "-sigalgs", SIGNATURE],
     f"every other TLS 1.3 cipher suite and not {CIPHER}", "7.1"),
    ("server.exclusive-signature", "Server: Refuses signatures other than ML-DSA-87",
     "no handshake signature other than ML-DSA-87",
     ["-groups", GROUP, "-ciphersuites", CIPHER, "-sigalgs", OTHER_SIGALGS],
     "ML-DSA-65, ML-DSA-44 and the classical signature schemes, and not ML-DSA-87", "8"),
    ("server.exclusive-tls13", "Server: Refuses TLS 1.2 and earlier",
     "TLS 1.3 only", ["-tls1_2"],
     "TLS 1.2 with OpenSSL's default TLS 1.2 cipher suites", "6"),
]


def probe(network: str, host: str, port: int, role, ref_image: str) -> list[q.CheckResult]:
    """Every exclusive-mode check of a TLS server (the application in its
    container, or a live endpoint)."""
    tls = q.starttls_args(role.starttls)
    cnsa = q.run_probe(network, ref_image, "reference", host, port, [*tls, *PROFILE_ARGS])
    refusals = [q.run_probe(network, ref_image, "reference", host, port, [*tls, *args])
                for _, _, _, args, _, _ in REFUSALS]
    refusal = q.starttls_refusal(role.starttls, [cnsa, *refusals])
    if refusal:
        raise q.InfraError(refusal)
    checks = [check_interop(cnsa)]
    checks += [check_refusal(spec, p, cnsa) for spec, p in zip(REFUSALS, refusals)]
    if cnsa.handshake_ok:
        session, conns = q.run_session_probe(network, ref_image, host, port, role.starttls,
                                             tuple(PROFILE_ARGS))
        checks.append(check_resumption(session, conns))
    return checks


def check_interop(p: q.Probe) -> q.CheckResult:
    """A client that follows the profile connects and gets exactly its
    parameters."""
    title = "Server: CNSA 2.0 client connects (exclusive mode)"
    offered = f"{GROUP}, {CIPHER} and {SIGNATURE} only"
    if not p.handshake_ok:
        return q.CheckResult(
            "server.exclusive-interop", title, "fail",
            f"An OpenSSL 3.5 client offering {offered} could not connect.",
            "In exclusive CNSA 2.0 mode the server must accept a client that offers exactly "
            f"the profile: TLS 1.3, {GROUP}, {CIPHER} and an {SIGNATURE} handshake signature "
            "(NSA's CNSA 2.0 TLS profile, draft-becker-cnsa2-tls-profile, sections 6 to 8). "
            "nginx: `ssl_protocols TLSv1.3;`, `ssl_ecdh_curve MLKEM1024;`, "
            f"`ssl_conf_command Ciphersuites {CIPHER};` and an ML-DSA-87 certificate."
            + (f" Errors: {'; '.join(p.errors[:3])}" if p.errors else ""), asdict(p))
    got = {"group": p.group, "cipher suite": p.cipher, "signature": p.signature}
    want = {"group": GROUP, "cipher suite": CIPHER, "signature": SIGNATURE}
    wrong = [f"{key} {got[key] or 'unknown'}" for key in want if got[key] != want[key]]
    if wrong:
        return q.CheckResult(
            "server.exclusive-interop", title, "fail",
            f"Connected, but negotiated {', '.join(wrong)}.",
            f"The client offered {offered}, so a CNSA 2.0 server can negotiate nothing else.",
            asdict(p))
    return q.CheckResult(
        "server.exclusive-interop", title, "pass",
        f"Connected with TLS 1.3, {GROUP}, {CIPHER} and an {SIGNATURE} signature.", "",
        asdict(p))


def check_refusal(spec: tuple, p: q.Probe, cnsa: q.Probe) -> q.CheckResult:
    """A client that differs from the profile in one respect is refused."""
    check_id, title, requirement, _, offered, section = spec
    source = ("NSA's CNSA 2.0 TLS profile (draft-becker-cnsa2-tls-profile, section "
              f"{section}) requires {requirement} in exclusive mode")
    if p.handshake_ok:
        got = ", ".join(f"{key} {value}" for key, value in (
            ("protocol", p.protocol), ("group", p.group), ("cipher suite", p.cipher),
            ("signature", p.signature)) if value)
        return q.CheckResult(
            check_id, title, "fail",
            f"Accepted a client that offered {offered}" + (f": {got}." if got else "."),
            f"{source}. Remove everything else from the server's configuration; "
            "profile: cnsa2 is the transition profile for servers that keep serving other "
            "clients.", asdict(p))
    if not cnsa.handshake_ok:
        # Every client was refused: the refusal says nothing about this
        # requirement (see the interop check).
        return q.CheckResult(
            check_id, title, "fail",
            "Refused, but so was the CNSA 2.0 client; see the CNSA 2.0 client check.",
            f"{source}. A server that refuses every client meets this requirement only "
            "vacuously.", asdict(p))
    return q.CheckResult(
        check_id, title, "pass",
        f"Refused a client that offered {offered}.", "", asdict(p))


def check_resumption(p: q.Probe, conns: list[dict]) -> q.CheckResult:
    """A resumed session runs a new ML-KEM-1024 key exchange (psk_dhe_ke),
    even for a client that also offers psk_ke (TLS profile section 9)."""
    title = "Server: Resumed sessions run a new key exchange (no psk_ke)"
    first, second = (conns + [{}, {}])[:2]
    source = ("NSA's CNSA 2.0 TLS profile (draft-becker-cnsa2-tls-profile, section 9) "
              "forbids psk_ke: every resumption needs a new key exchange")
    if not first.get("completed") or not second.get("completed"):
        return q.CheckResult(
            "server.exclusive-resumption", title, "warn",
            "Inconclusive: one of two consecutive CNSA 2.0 connections did not complete.",
            "The server accepted a single CNSA 2.0 handshake, but not two in a row with "
            "session resumption, so resumption cannot be judged.", asdict(p))
    if second.get("resumed") and not second.get("share_group"):
        p.errors.append("second connection: resumed with no key_share in the ServerHello")
        return q.CheckResult(
            "server.exclusive-resumption", title, "fail",
            "Resumed a session without a key exchange (psk_ke).",
            f"{source}. A client that also offered psk_ke resumed with no key_share in the "
            "ServerHello, so the connection's keys come only from the earlier session and "
            "have no forward secrecy. In OpenSSL this comes from the AllowNoDHEKEX and "
            "PreferNoDHEKEX options (nginx: ssl_conf_command Options); remove them.",
            asdict(p))
    if not first.get("ticket"):
        summary = "The server sent no session ticket, so every connection is a full handshake."
    elif not second.get("resumed"):
        summary = "The server sent a session ticket but did not resume with it."
    else:
        summary = f"The resumed connection ran a new {second['share_group']} key exchange."
    return q.CheckResult("server.exclusive-resumption", title, "pass", summary, "", asdict(p))
