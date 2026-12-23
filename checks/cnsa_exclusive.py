"""Exclusive CNSA 2.0 server checks (pqassay.yml "profile: cnsa2-exclusive").

A server in exclusive CNSA 2.0 mode talks only to CNSA 2.0 clients, and a
client in that mode offers nothing else: TLS 1.3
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

import re
import tempfile
import uuid
from dataclasses import asdict
from pathlib import Path

import dockerops
import pq_probes
import pq_refserver
import pq_session
from pq_client_checks import _client_outcome
from pq_client_role import run_client_app
from pq_constants import CLASSICAL_SIGALGS
from pq_errors import InfraError
from pq_probes import MESSAGE_RE, RECORD_RE, Probe, fill_client_probe
from pq_refserver import start_openssl_trace_server
from pq_result import CheckResult
from pq_starttls import starttls_args, starttls_refusal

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
OTHER_SIGALGS = f"mldsa65:mldsa44:{CLASSICAL_SIGALGS}"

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


def probe(network: str, host: str, port: int, role, ref_image: str) -> list[CheckResult]:
    """Every exclusive-mode check of a TLS server (the application in its
    container, or a live endpoint)."""
    tls = starttls_args(role.starttls)
    cnsa = pq_probes.run_probe(network, ref_image, "reference", host, port, [*tls, *PROFILE_ARGS])
    refusals = [pq_probes.run_probe(network, ref_image, "reference", host, port, [*tls, *args])
                for _, _, _, args, _, _ in REFUSALS]
    refusal = starttls_refusal(role.starttls, [cnsa, *refusals])
    if refusal:
        raise InfraError(refusal)
    checks = [check_interop(cnsa)]
    checks += [check_refusal(spec, p, cnsa) for spec, p in zip(REFUSALS, refusals)]
    if cnsa.handshake_ok:
        session, conns = pq_session.run_session_probe(network, ref_image, host, port, role.starttls,
                                                      tuple(PROFILE_ARGS))
        checks.append(check_resumption(session, conns))
    return checks


def check_interop(p: Probe) -> CheckResult:
    """A client that follows the profile connects and gets exactly its
    parameters."""
    title = "Server: CNSA 2.0 client connects (exclusive mode)"
    offered = f"{GROUP}, {CIPHER} and {SIGNATURE} only"
    if not p.handshake_ok:
        return CheckResult(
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
        return CheckResult(
            "server.exclusive-interop", title, "fail",
            f"Connected, but negotiated {', '.join(wrong)}.",
            f"The client offered {offered}, so a CNSA 2.0 server can negotiate nothing else.",
            asdict(p))
    return CheckResult(
        "server.exclusive-interop", title, "pass",
        f"Connected with TLS 1.3, {GROUP}, {CIPHER} and an {SIGNATURE} signature.", "",
        asdict(p))


def check_refusal(spec: tuple, p: Probe, cnsa: Probe) -> CheckResult:
    """A client that differs from the profile in one respect is refused."""
    check_id, title, requirement, _, offered, section = spec
    source = ("NSA's CNSA 2.0 TLS profile (draft-becker-cnsa2-tls-profile, section "
              f"{section}) requires {requirement} in exclusive mode")
    if p.handshake_ok:
        got = ", ".join(f"{key} {value}" for key, value in (
            ("protocol", p.protocol), ("group", p.group), ("cipher suite", p.cipher),
            ("signature", p.signature)) if value)
        return CheckResult(
            check_id, title, "fail",
            f"Accepted a client that offered {offered}" + (f": {got}." if got else "."),
            f"{source}. Remove everything else from the server's configuration; "
            "profile: cnsa2 is the transition profile for servers that keep serving other "
            "clients.", asdict(p))
    if not cnsa.handshake_ok:
        # Every client was refused: the refusal says nothing about this
        # requirement (see the interop check).
        return CheckResult(
            check_id, title, "fail",
            "Refused, but so was the CNSA 2.0 client; see the CNSA 2.0 client check.",
            f"{source}. A server that refuses every client meets this requirement only "
            "vacuously.", asdict(p))
    return CheckResult(
        check_id, title, "pass",
        f"Refused a client that offered {offered}.", "", asdict(p))


def check_resumption(p: Probe, conns: list[dict]) -> CheckResult:
    """A resumed session runs a new ML-KEM-1024 key exchange (psk_dhe_ke),
    even for a client that also offers psk_ke (TLS profile section 9)."""
    title = "Server: Resumed sessions run a new key exchange (no psk_ke)"
    first, second = (conns + [{}, {}])[:2]
    source = ("NSA's CNSA 2.0 TLS profile (draft-becker-cnsa2-tls-profile, section 9) "
              "forbids psk_ke: every resumption needs a new key exchange")
    if not first.get("completed") or not second.get("completed"):
        return CheckResult(
            "server.exclusive-resumption", title, "warn",
            "Inconclusive: one of two consecutive CNSA 2.0 connections did not complete.",
            "The server accepted a single CNSA 2.0 handshake, but not two in a row with "
            "session resumption, so resumption cannot be judged.", asdict(p))
    if second.get("resumed") and not second.get("share_group"):
        p.errors.append("second connection: resumed with no key_share in the ServerHello")
        return CheckResult(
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
    return CheckResult("server.exclusive-resumption", title, "pass", summary, "", asdict(p))


# Client role. The application connects once to an OpenSSL 3.5 server that
# accepts only the profile (TLS 1.3, ML-KEM-1024, TLS_AES_256_GCM_SHA384, an
# ML-DSA-87 certificate issued by an ML-DSA-87 CA in $PQASSAY_CA_FILE). The
# server's trace shows the application's ClientHello, from which each
# requirement is judged.
CLIENT_SERVER_ARGS = ["-tls1_3", "-groups", GROUP, "-ciphersuites", CIPHER,
                      "-sigalgs", SIGNATURE]
# Not a cipher suite: a signal of secure renegotiation (RFC 5746) that
# TLS 1.2 clients put in the list.
SCSV = {"TLS_EMPTY_RENEGOTIATION_INFO_SCSV"}
HELLO_LISTS = {"cipher_suites": "ciphers",
               "extension_type=supported_groups(10)": "groups",
               "extension_type=signature_algorithms(13)": "sigalgs",
               "extension_type=supported_versions(43)": "versions",
               "extension_type=psk_key_exchange_modes(45)": "psk_modes"}


def parse_client_hello(trace: str) -> dict | None:
    """The lists of the first ClientHello in `openssl s_server -trace`
    output: cipher suites, groups, signature algorithms, versions and PSK
    key exchange modes, by name. None if the server received none."""
    lines = trace.splitlines()
    start = next((i for i, line in enumerate(lines)
                  if re.match(r"^\s+ClientHello, Length=\d+", line)), None)
    if start is None:
        return None
    hello = {key: [] for key in HELLO_LISTS.values()}
    current = None
    for line in lines[start + 1:]:
        if RECORD_RE.match(line) or MESSAGE_RE.match(line):
            break
        stripped = line.strip()
        label = next((key for key in HELLO_LISTS if stripped.startswith(key)), None)
        if label:
            current = HELLO_LISTS[label]
            continue
        if stripped.startswith(("extension_type=", "compression_methods")):
            current = None
            continue
        if current is None or not stripped:
            continue
        if current == "ciphers":
            m = re.match(r"^\{0x[0-9A-Fa-f]+, 0x[0-9A-Fa-f]+\} (\S+)$", stripped)
            if m and m.group(1) not in SCSV:
                hello["ciphers"].append(m.group(1))
            continue
        m = re.match(r"^(\S.*?) \((?:0x)?[0-9A-Fa-f]+\)$", stripped)
        if m:
            hello[current].append(m.group(1))
    return hello


def run_client(ref_image: str, app_image: str) -> list[CheckResult]:
    """Every exclusive-mode check of a TLS client application."""
    with tempfile.TemporaryDirectory(prefix="pqassay-") as tmp:
        server_dir, ca_dir = Path(tmp) / "server", Path(tmp) / "ca"
        server_dir.mkdir()
        ca_dir.mkdir()
        pq_refserver.make_server_certificate(ref_image, server_dir, ca_dir, key=(SIGNATURE,))
        p = Probe(peer="reference", peer_args=CLIENT_SERVER_ARGS, role="client")
        p.peer_desc = ("OpenSSL 3.5 `s_server` that accepts only TLS 1.3, ML-KEM-1024, "
                       "TLS_AES_256_GCM_SHA384 and an ML-DSA-87 certificate chain")
        run_id = uuid.uuid4().hex[:12]
        network, name = f"pqassay-{run_id}", f"pqassay-server-{run_id}"
        dockerops.docker("network", "create", "--internal", network)
        try:
            start_openssl_trace_server(network, name, ref_image, CLIENT_SERVER_ARGS,
                                       server_dir)
            app_exit, app_output = run_client_app(network, app_image, ca_dir)
            logs = dockerops.docker("logs", name, check=False)
        finally:
            dockerops.docker("rm", "--force", name, check=False)
            dockerops.docker("network", "rm", network, check=False)
    trace = logs.stdout + logs.stderr
    fill_client_probe(p, trace, app_exit, app_output)
    return client_checks(p, parse_client_hello(trace))


# (check id, title, ClientHello list, allowed entries, what it means, the
# section of the TLS profile, how to fix it, what an absent list means; None
# when leaving the list out meets the requirement).
CLIENT_OFFERS = [
    ("client.exclusive-key-exchange", "Client: Offers only ML-KEM-1024", "groups",
     {"MLKEM1024"}, "groups", "7.2.1",
     "Offer only MLKEM1024 (OpenSSL: SSL_CTX_set1_groups_list(ctx, \"MLKEM1024\")).",
     "The ClientHello has no supported_groups extension, so the application offers no "
     "ML-KEM-1024 key establishment."),
    ("client.exclusive-cipher-suite", f"Client: Offers only {CIPHER}", "ciphers",
     {CIPHER}, "cipher suites", "7.1",
     f"Offer only {CIPHER} (OpenSSL: SSL_CTX_set_ciphersuites(ctx, \"{CIPHER}\") and an "
     "empty TLS 1.2 cipher list).",
     f"The ClientHello lists no cipher suite, so it does not offer {CIPHER}."),
    ("client.exclusive-signature", "Client: Offers only ML-DSA-87 signatures", "sigalgs",
     {"mldsa87"}, "signature algorithms", "8",
     "Offer only mldsa87 (OpenSSL: SSL_CTX_set1_sigalgs_list(ctx, \"mldsa87\")).",
     "The ClientHello has no signature_algorithms extension, so the server may use TLS "
     "1.2's defaults (SHA-1 with RSA or ECDSA, RFC 5246 section 7.4.1.4.1)."),
    ("client.exclusive-tls13", "Client: Offers only TLS 1.3", "versions",
     {"TLS 1.3"}, "protocol versions", "6",
     "Allow only TLS 1.3 (OpenSSL: SSL_CTX_set_min_proto_version(ctx, TLS1_3_VERSION)).",
     "The ClientHello has no supported_versions extension, which every TLS 1.3 client "
     "sends (RFC 8446 section 4.2.1), so the application offers TLS 1.2 or earlier."),
    ("client.exclusive-resumption", "Client: Offers no resumption without a key exchange",
     "psk_modes", {"psk_dhe_ke"}, "PSK key exchange modes", "9",
     "Do not offer psk_ke (OpenSSL: do not set SSL_OP_ALLOW_NO_DHE_KEX).", None),
]


def client_checks(p: Probe, hello: dict | None) -> list[CheckResult]:
    checks = [check_client_interop(p)]
    for check_id, title, key, allowed, what, section, fix, absent in CLIENT_OFFERS:
        if hello is None:
            checks.append(CheckResult(
                check_id, title, "fail", "No ClientHello reached the reference server.",
                "The application did not start a TLS handshake, so what it offers cannot be "
                "judged (see the CNSA 2.0 server check).", asdict(p)))
            continue
        others = [name for name in hello[key] if name not in allowed]
        if not hello[key] and absent:
            # Offering nothing else is not enough: the requirement needs
            # the list, with the one allowed entry in it.
            checks.append(CheckResult(
                check_id, title, "fail", f"The application's ClientHello offers no {what}.",
                "NSA's CNSA 2.0 TLS profile (draft-becker-cnsa2-tls-profile, section "
                f"{section}) requires the profile's {what}. {absent} {fix}", asdict(p)))
        elif others:
            checks.append(CheckResult(
                check_id, title, "fail",
                f"The application's ClientHello also offers {', '.join(others)}.",
                "NSA's CNSA 2.0 TLS profile (draft-becker-cnsa2-tls-profile, section "
                f"{section}) allows a CNSA 2.0 client nothing else in its {what}. The "
                f"application offered: {', '.join(hello[key]) or 'none'}. {fix}", asdict(p)))
        else:
            checks.append(CheckResult(
                check_id, title, "pass",
                f"Offers {', '.join(hello[key]) or 'none'} in its {what}.", "", asdict(p)))
    return checks


def check_client_interop(p: Probe) -> CheckResult:
    title = "Client: Connects to a CNSA 2.0 server (exclusive mode)"
    common = _client_outcome(p)
    if common:
        status, summary, details = common
    elif not p.handshake_ok:
        status = "fail"
        summary = "Could not connect to a server that accepts only CNSA 2.0."
        details = ("The reference server accepts only TLS 1.3, ML-KEM-1024, "
                   f"{CIPHER} and an ML-DSA-87 certificate issued by an ML-DSA-87 CA that the "
                   "application was told to trust ($PQASSAY_CA_FILE). The application must "
                   "support all four (OpenSSL 3.5 or later).")
    else:
        status = "pass"
        summary = f"Connected with {p.group or 'an unknown group'}."
        details = ""
    return CheckResult("client.exclusive-interop", title, status, summary, details,
                       asdict(p))
