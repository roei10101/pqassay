"""Server-role TLS checks: interoperability with OpenSSL 3.5 offering only
the hybrid group, classic fallback, no downgrade, the policy group, cipher
suite and signature, the classical certificate for clients without ML-DSA,
mTLS client certificates, QUIC, and the hybrid preference when a client's
first key share is classical.

Moved out of pqassay.py unchanged; pqassay.py re-exports every name.
"""

from __future__ import annotations

from dataclasses import asdict

from pq_constants import CLASSICAL_GROUPS, HYBRID_GROUP
from pq_probes import QUIC_ALPN, Probe
from pq_result import (GO_MLDSA_CHAIN_NOTE, MLDSA_PEER_SUPPORT, CheckResult, _is_hybrid, _is_mldsa,
                       _is_pq, _other_pq_groups_note, policy_offer)

__all__ = [
    "CLIENT_CERTIFICATE_REQUESTED_NOTE",
    "KEYSHARE_OPENSSL_ADVICE",
    "check_interop",
    "check_fallback",
    "check_downgrade",
    "TLS13_CIPHER_SUITES",
    "cipher_offer",
    "check_cipher_suite",
    "check_policy_group",
    "_certificate_signed_with_mldsa",
    "check_policy_signature",
    "check_cert_fallback",
    "_first_error",
    "_mtls_refused",
    "check_client_certificate_required",
    "check_mldsa_client_auth",
    "_errors_sentence",
    "_quic_tcp_note",
    "check_quic_interop",
    "check_quic_downgrade",
    "check_quic_fallback",
    "_blame_mldsa_only_certificate",
    "check_keyshare_preference",
]


# The server asked for a client certificate, but pqassay was not told to
# test mutual TLS (found with ghostunnel, which requires one by default).
CLIENT_CERTIFICATE_REQUESTED_NOTE = (
    "The server asked for a client certificate (it sent a CertificateRequest), and these "
    "checks presented none. In TLS 1.3 the key exchange is complete before that, so the "
    "key exchange results stand, but how the server handles client certificates was not "
    "tested. For a server pqassay starts, 'client-certificate: required' in the server: "
    "section tests mutual TLS (docs/usage.md).")


def check_interop(p: Probe, mtls: bool = False, fallback: Probe | None = None) -> CheckResult:
    """fallback is the classic fallback check's probe: when that client
    without post-quantum support connected below TLS 1.3, the server does
    not speak TLS 1.3 at all, and the failure is named for that."""
    title = "Server: Interoperability with OpenSSL 3.5 (hybrid only)"
    if not p.handshake_ok and fallback is not None and fallback.handshake_ok and \
            fallback.protocol and fallback.protocol != "TLSv1.3":
        # coturn 4.6.1 (Ubuntu 26.04, checked 2026-12-24) serves TLS 1.2
        # only: the group list was never the problem.
        status, summary = "fail", f"Handshake failed when the client offered only {HYBRID_GROUP}."
        details = (f"An OpenSSL 3.5 client that offers only {HYBRID_GROUP} could not complete "
                   "a TLS handshake with the application, and a client without post-quantum "
                   f"support connected only with {fallback.protocol} (see the classic fallback "
                   "check): the server does not speak TLS 1.3, and hybrid ML-KEM key exchange "
                   "is only defined for TLS 1.3. Enable TLS 1.3 first: look for a maximum "
                   "protocol version or a protocol list from older configuration, or a "
                   "program or TLS library version without TLS 1.3. Then check that the group "
                   f"list includes {HYBRID_GROUP}.")
    elif not p.handshake_ok:
        status, summary = "fail", f"Handshake failed when the client offered only {HYBRID_GROUP}."
        details = (f"An OpenSSL 3.5 client that offers only {HYBRID_GROUP} could not complete "
                   "a TLS handshake with the application. The server does not accept the "
                   f"standard hybrid group {HYBRID_GROUP} (codepoint 0x11EC). Check that it is "
                   "enabled in the server's group list and that it is spelled exactly "
                   f"'{HYBRID_GROUP}' (pure 'MLKEM768' or draft Kyber groups are different "
                   "groups and do not interoperate with it).")
        details += " " + _other_pq_groups_note(p.accepted_pq_groups)
    elif p.protocol != "TLSv1.3":
        status, summary = "fail", f"Connected with {p.protocol}, not TLS 1.3."
        details = "Hybrid ML-KEM key exchange is only defined for TLS 1.3."
    elif not _is_hybrid(p.group):
        status, summary = "fail", f"Negotiated {p.group or 'an unknown group'} instead of {HYBRID_GROUP}."
        details = "The client offered only the hybrid group, but a different group was reported."
    else:
        status, summary = "pass", f"TLS 1.3 handshake completed with {HYBRID_GROUP}."
        details = ""
    if p.client_certificate_requested and not mtls:
        details = (details + " " + CLIENT_CERTIFICATE_REQUESTED_NOTE).strip()
    return CheckResult("server.interop", title, status, summary, details, asdict(p))


def check_fallback(p: Probe) -> CheckResult:
    title = "Server: Classic fallback for a client without PQC (OpenSSL 3.0)"
    if not p.handshake_ok:
        status = "fail"
        summary = "A client without post-quantum support cannot connect."
        details = ("An OpenSSL 3.0 client, which supports only classical key exchange, could not "
                   "complete a handshake. Clients that have not migrated yet are locked out. Keep "
                   f"a classical group (for example X25519) available after {HYBRID_GROUP}, "
                   f"e.g. the OpenSSL group list \"{HYBRID_GROUP} / X25519:P-256\".")
    elif _is_pq(p.group):
        status = "fail"
        summary = f"Legacy client reported a post-quantum group ({p.group})."
        details = "This should be impossible for OpenSSL 3.0; please report it as a pqassay bug."
    elif p.protocol != "TLSv1.3":
        status = "warn"
        summary = f"Legacy client connected, but with {p.protocol} and {p.group or 'an unknown group'}."
        details = ("The fallback works, but not over TLS 1.3. pqassay only judges TLS 1.3, so this "
                   "result is reported without being judged.")
    elif p.group not in CLASSICAL_GROUPS:
        status = "warn"
        summary = f"Legacy client connected with an unrecognised group ({p.group})."
        details = "The handshake succeeded, but pqassay does not recognise the reported group."
    else:
        status = "pass"
        summary = f"Legacy client connected over TLS 1.3 with {p.group}."
        details = ""
    return CheckResult("server.fallback", title, status, summary, details, asdict(p))


def check_downgrade(p: Probe, server_has_hybrid: bool = True) -> CheckResult:
    """server_has_hybrid is False when the interop check showed the server
    does not accept HYBRID_GROUP; the cause is then not a group order."""
    title = "Server: No downgrade when both sides support the hybrid group"
    if not p.handshake_ok:
        status = "fail"
        summary = "Handshake failed for a default OpenSSL 3.5 client."
        details = "A client with the OpenSSL 3.5 default group list could not connect at all."
    elif not _is_hybrid(p.group) and not server_has_hybrid:
        status = "fail"
        summary = f"Negotiated {p.group or 'an unknown group'}: the server does not accept {HYBRID_GROUP}."
        details = ("An OpenSSL 3.5 client with its default settings offers "
                   f"{HYBRID_GROUP} first, but the server does not accept it (see the "
                   "interoperability check), so the connection used a classical group.")
    elif not _is_hybrid(p.group):
        status = "fail"
        summary = f"Negotiated {p.group or 'an unknown group'} although both sides support {HYBRID_GROUP}."
        details = ("An OpenSSL 3.5 client with its default settings prefers and sends a key share "
                   f"for {HYBRID_GROUP}, and the server supports it, yet the connection used a "
                   "classical group. The usual cause is a server group order that lists a "
                   "classical group first while server preference is enabled "
                   "(SSL_OP_CIPHER_SERVER_PREFERENCE or equivalent). Put the hybrid group first, "
                   f"ideally in its own tuple: \"{HYBRID_GROUP} / X25519:P-256\".")
    else:
        status = "pass"
        summary = f"Default OpenSSL 3.5 client negotiated {HYBRID_GROUP}."
        details = ""
    return CheckResult("server.downgrade", title, status, summary, details, asdict(p))


# The TLS 1.3 cipher suites of RFC 8446 that OpenSSL enables by default.
TLS13_CIPHER_SUITES = ("TLS_AES_128_GCM_SHA256", "TLS_CHACHA20_POLY1305_SHA256",
                       "TLS_AES_256_GCM_SHA384")


def cipher_offer(required: str) -> str:
    """Cipher suite list of a client that supports the required suite but
    prefers every other one: only a server that imposes its own order
    selects the required suite."""
    return ":".join([*(c for c in TLS13_CIPHER_SUITES if c != required), required])


def check_cipher_suite(required: str, p: Probe) -> CheckResult:
    """The server selects the required cipher suite when the client offers
    it, even as the client's last choice (CNSA 2.0 TLS profile, section 7.1)."""
    title = f"Server: Selects {required} when the client offers it"
    offer = cipher_offer(required)
    preferred = offer.split(":")[0]
    if not p.handshake_ok:
        return CheckResult(
            "server.cipher-suite", title, "fail",
            f"Could not connect offering {offer.replace(':', ', ')}.",
            "The client offered every TLS 1.3 cipher suite, with the required one last, and "
            "the policy group, X25519MLKEM768 and X25519 as groups; the other checks show "
            "whether the server accepts those groups."
            + (f" Errors: {'; '.join(p.errors[:3])}" if p.errors else ""), asdict(p))
    if p.cipher == required:
        return CheckResult(
            "server.cipher-suite", title, "pass",
            f"Selected {required} although the client preferred {preferred}.", "", asdict(p))
    return CheckResult(
        "server.cipher-suite", title, "fail",
        f"Selected {p.cipher or 'an unknown cipher suite'}: the server follows the client's "
        f"order, so a client that prefers {preferred} does not get {required}.",
        f"The profile requires {required} whenever the client offers it (NSA's CNSA 2.0 TLS "
        "profile, draft-becker-cnsa2-tls-profile, section 7.1). The client offered "
        f"{offer.replace(':', ', ')}. Make the server impose its own order with {required} "
        "first, or allow only that suite. nginx: `ssl_prefer_server_ciphers on;` and "
        f"`ssl_conf_command Ciphersuites {required}:TLS_CHACHA20_POLY1305_SHA256:"
        "TLS_AES_128_GCM_SHA256;`. OpenSSL API: SSL_OP_CIPHER_SERVER_PREFERENCE with "
        f"SSL_CTX_set_ciphersuites(\"{required}:...\").", asdict(p))


def check_policy_group(required: str, only: Probe, preferred: Probe,
                       source: str = "require-group") -> CheckResult:
    """The server must accept the group the policy requires, and must not talk
    a client that prefers it into another group."""
    title = f"Server: Policy group {required}"
    probe = only
    fix = (f"List {required} in the same tuple as {HYBRID_GROUP}, or before it, e.g. the "
           f"OpenSSL group list \"{required}:{HYBRID_GROUP} / X25519:P-256\". Both hybrid "
           f"groups then work, and each client gets the one it prefers.")
    if not only.handshake_ok:
        status = "fail"
        summary = f"The policy requires {required}, but the server does not accept it."
        details = (f"pqassay.yml requires {required} ({source}). An OpenSSL 3.5 client "
                   f"that offers only {required} could not complete a handshake. " + fix)
    elif only.protocol != "TLSv1.3" or only.group != required:
        status = "fail"
        summary = (f"The policy requires {required}; a client offering only it got "
                   f"{only.protocol}, group {only.group or 'unknown'}.")
        details = "The policy group is only defined for TLS 1.3. " + fix
    elif not preferred.handshake_ok:
        probe = preferred
        status = "fail"
        summary = f"Handshake failed for a client that offers {policy_offer(required)}."
        details = (f"The server accepts {required} on its own, but a client that prefers it and "
                   f"also offers {HYBRID_GROUP} and X25519 could not connect.")
    elif preferred.group != required:
        probe = preferred
        status = "fail"
        summary = (f"The policy requires {required}, but a client that prefers it was given "
                   f"{preferred.group or 'an unknown group'}.")
        details = (f"An OpenSSL 3.5 client offered {policy_offer(required)}, with its key share "
                   f"for {required}. The server accepts {required} (a client offering only it "
                   f"connects), yet it chose {preferred.group or 'another group'}"
                   + (" after a HelloRetryRequest" if preferred.hello_retry_request else "")
                   + ". The server's group order puts that group in an earlier tuple (or "
                   "server preference is on), so clients that follow the policy are moved off "
                   f"it. " + fix)
    else:
        status = "pass"
        summary = f"Accepts {required}, and a client that prefers it gets it."
        details = ""
    return CheckResult("server.policy-group", title, status, summary, details, asdict(probe))


def _certificate_signed_with_mldsa(certificate: str) -> bool:
    signer = certificate.rpartition("signed with ")[2].lower().replace("-", "")
    return signer.startswith("mldsa")


def check_policy_signature(required: str, p: Probe,
                           source: str = "require-signature",
                           default_signature: str | None = None) -> CheckResult:
    """Server role: an OpenSSL 3.5 client that lists the required ML-DSA
    scheme first, then classical ones, must get that handshake signature
    (pqassay.yml "require-signature"). default_signature is what a default
    OpenSSL 3.5 client got, to name an ML-DSA certificate of another
    parameter set."""
    title = f"Server: Policy signature {required}"
    certificate = f" The server's certificate: {p.certificate}." if p.certificate else ""
    other_set = ""
    if _is_mldsa(default_signature) and default_signature != required:
        other_set = (f" A default OpenSSL 3.5 client got {default_signature}: the server has an "
                     "ML-DSA certificate, but for another parameter set than the policy "
                     "requires.")
    if not p.handshake_ok:
        status = "fail"
        summary = f"Handshake failed for a client that offers {required} first."
        details = ("An OpenSSL 3.5 client offering the required signature scheme and then the "
                   "classical ones could not connect, so the signature policy cannot be judged "
                   "(see the other checks).")
    elif p.signature != required:
        status = "fail"
        summary = (f"The policy requires {required}, but the server signed with "
                   f"{p.signature or 'an unknown algorithm'}.")
        details = (f"pqassay.yml requires {required} ({source}). An OpenSSL 3.5 "
                   f"client offering {required} first and classical signature schemes after it "
                   f"got {p.signature or 'an unknown signature'}."
                   + certificate + other_set
                   + f" Load an {required.upper().replace('MLDSA', 'ML-DSA-')} "
                   "certificate and key next to the classical ones (OpenSSL: once more "
                   "SSL_CTX_use_certificate_chain_file and SSL_CTX_use_PrivateKey_file; nginx: "
                   "a second ssl_certificate and ssl_certificate_key pair); the TLS library "
                   "then uses it for every client that supports it.")
    else:
        status = "pass"
        summary = f"Signs with {required} for a client that supports it." + (
            f" Certificate: {p.certificate}." if p.certificate else "")
        details = ""
        if _certificate_signed_with_mldsa(p.certificate):
            details = (GO_MLDSA_CHAIN_NOTE + ". Such clients get the classical certificate, "
                       "if the server has one (see the certificate check).")
    return CheckResult("server.policy-signature", title, status, summary, details, asdict(p))


def check_cert_fallback(p: Probe, pq_signature: str | None) -> CheckResult:
    """Run only when the server signed with ML-DSA for a default OpenSSL 3.5
    client: a client without ML-DSA must still get a classical signature."""
    title = "Server: Classical certificate for clients without ML-DSA"
    if not p.handshake_ok:
        status = "fail"
        summary = (f"The server signs with {pq_signature} and has no certificate for clients "
                   "without ML-DSA.")
        details = ("A default OpenSSL 3.5 client got an ML-DSA signature, but the same client "
                   "offering only classical signature algorithms (ECDSA, RSA-PSS, RSA, EdDSA) "
                   "could not connect. Most clients cannot verify ML-DSA yet: "
                   f"{MLDSA_PEER_SUPPORT}, and no public CA issues ML-DSA certificates. Serve "
                   "a classical certificate next to the ML-DSA one; the TLS library then picks "
                   "the one each client supports. With OpenSSL, load both "
                   "(SSL_CTX_use_certificate_chain_file and SSL_CTX_use_PrivateKey_file once "
                   "per key type); with nginx, use two ssl_certificate and "
                   "ssl_certificate_key pairs.")
    elif _is_mldsa(p.signature):
        status = "fail"
        summary = f"The server signed with {p.signature} although the client did not offer ML-DSA."
        details = "This should be impossible for OpenSSL 3.5; please report it as a pqassay bug."
    else:
        status = "pass"
        summary = (f"ML-DSA ({pq_signature}) for clients that support it, "
                   f"{p.signature or 'a classical signature'} for clients that do not.")
        details = ""
    return CheckResult("server.cert-fallback", title, status, summary, details, asdict(p))


def _first_error(p: Probe) -> str:
    return f" The client saw: {p.errors[0]}" if p.errors else ""


def _mtls_refused(p: Probe, baseline: Probe) -> str:
    """How the server refused probe p, or "" if it let it in. baseline is
    the same probe with the classical client certificate. A server can
    refuse in the handshake (an alert), or complete it and refuse the
    request: a different HTTP answer, or none where baseline got one."""
    if not p.handshake_ok:
        return "in the TLS handshake" + (f" ({p.errors[0]})" if p.errors else "")
    if baseline.app_response and p.app_response != baseline.app_response:
        answer = f"'{p.app_response}'" if p.app_response else "no answer"
        return (f"after the handshake: {answer} to an HTTP request, where the client with "
                f"the classical certificate got '{baseline.app_response}'")
    return ""


def check_client_certificate_required(no_cert: Probe, baseline: Probe,
                                      skipped_peers: list[str]) -> CheckResult:
    """mTLS mode: a client without a certificate must be refused, while the
    same client with the throwaway P-256 certificate (baseline) gets in."""
    title = "Server: Client certificate required (mTLS)"
    refused = _mtls_refused(no_cert, baseline)
    if not baseline.handshake_ok:
        status = "fail"
        summary = "Clients were refused even with a valid certificate."
        details = ("An OpenSSL 3.5 client presented a P-256 certificate issued by a CA from "
                   "$PQASSAY_CLIENT_CA_FILE and could not connect. Load that file as the "
                   "trusted client CA (nginx: ssl_client_certificate; OpenSSL: "
                   "SSL_CTX_load_verify_locations; Go: tls.Config.ClientCAs)."
                   + _first_error(baseline))
    elif not refused:
        status = "fail"
        summary = "A client without a certificate was let in."
        answer = (f" Both got '{baseline.app_response}' to an HTTP request."
                  if baseline.app_response else "")
        details = ("pqassay.yml says client-certificate: required, but an OpenSSL 3.5 client "
                   "that sent no certificate completed the handshake, was not refused within "
                   "3 seconds, and was treated like the client with a certificate." + answer +
                   " Make the certificate mandatory: nginx 'ssl_verify_client on' (not "
                   "'optional'), OpenSSL SSL_VERIFY_PEER | SSL_VERIFY_FAIL_IF_NO_PEER_CERT, "
                   "Go tls.RequireAndVerifyClientCert.")
    else:
        status = "pass"
        summary = "Refuses clients without a certificate, lets the test client certificate in."
        details = f"A client without a certificate was refused {refused}."
    if skipped_peers:
        details = (f"{details} Peers that cannot present a client certificate were left out of "
                   f"the peer matrix: {', '.join(skipped_peers)}.").strip()
    return CheckResult("server.client-certificate-required", title, status, summary, details,
                       asdict(no_cert))


def check_mldsa_client_auth(p: Probe, baseline: Probe, strict: bool = False) -> CheckResult:
    """mTLS mode: a client whose certificate, CA and CertificateVerify use
    ML-DSA-65 should be let in like the classical one. Warning by default:
    hardly any client has an ML-DSA certificate yet, but a server that
    cannot take one blocks the move to post-quantum client authentication."""
    title = "Server: Accepts an ML-DSA client certificate (mTLS)"
    bad = "fail" if strict else "warn"
    severity = (" This repository sets 'strict: true' in pqassay.yml, so this is a failure."
                if strict else " Warning only: few clients have ML-DSA certificates today. "
                "Set 'strict: true' in pqassay.yml to treat it as a failure.")
    refused = _mtls_refused(p, baseline)
    if not baseline.handshake_ok:
        status = bad
        summary = "Not judged: the server refused the classical client certificate too."
        details = "See the client certificate check." + severity
    elif not refused:
        status, summary, details = "pass", "Lets in a client that authenticates with ML-DSA-65.", ""
    else:
        status = bad
        summary = "Refused a client certificate that uses ML-DSA-65."
        details = (f"An OpenSSL 3.5 client with an ML-DSA-65 certificate, issued by an "
                   f"ML-DSA-65 CA from $PQASSAY_CLIENT_CA_FILE, was refused {refused}, while "
                   "the same client with a P-256 certificate got in. The server must offer "
                   "ML-DSA in the signature_algorithms of its CertificateRequest, and its "
                   "certificate verifier must support ML-DSA. OpenSSL 3.5 and later does both "
                   "by default; look for a SignatureAlgorithms or ClientSignatureAlgorithms "
                   "setting (nginx: ssl_conf_command) that leaves ML-DSA out, or a TLS library "
                   "older than OpenSSL 3.5." + severity)
    return CheckResult("server.mldsa-client-auth", title, status, summary, details, asdict(p))


def _errors_sentence(p: Probe) -> str:
    """The probe's first errors as a sentence, e.g. " The client saw: ..." """
    return f" The client saw: {'; '.join(p.errors[:2])}." if p.errors else ""


def _quic_tcp_note(tcp_ok: bool) -> str:
    return (" Over TCP the same client succeeded, so the QUIC (HTTP/3) listener uses other "
            "TLS settings or another TLS library than the TCP one.") if tcp_ok else ""


def check_quic_interop(p: Probe, tcp_ok: bool) -> CheckResult:
    """QUIC: an OpenSSL 3.5 client offering only X25519MLKEM768 over QUIC
    (HTTP/3 ALPN) must complete the handshake."""
    title = f"Server: QUIC (HTTP/3) interoperability ({HYBRID_GROUP} only)"
    packets = (f" The hybrid ClientHello took {p.initial_datagrams} Initial datagrams."
               if p.initial_datagrams else "")
    if p.handshake_ok and _is_hybrid(p.group):
        status = "pass"
        summary = f"QUIC handshake completed with {HYBRID_GROUP}."
        details = packets.strip() + (" A server must reassemble a ClientHello that spans "
                                     "several Initial packets; this one did." if
                                     (p.initial_datagrams or 0) > 1 else "")
    elif p.handshake_ok:
        status = "fail"
        summary = f"QUIC handshake completed with {p.group or 'an unknown group'}."
        details = f"The client offered only {HYBRID_GROUP}; please report this as a pqassay bug."
    else:
        status = "fail"
        summary = f"QUIC handshake failed when the client offered only {HYBRID_GROUP}."
        details = (f"An OpenSSL 3.5 QUIC client (ALPN {QUIC_ALPN}) offering only {HYBRID_GROUP} "
                   "could not connect." + packets + _errors_sentence(p)
                   + _quic_tcp_note(tcp_ok))
    return CheckResult("server.quic-interop", title, status, summary, details.strip(), asdict(p))


def check_quic_downgrade(p: Probe, tcp_hybrid: bool) -> CheckResult:
    """QUIC: a default OpenSSL 3.5 client (hybrid first, classical too) must
    get the hybrid group."""
    title = "Server: QUIC (HTTP/3) default client gets the hybrid group"
    if p.handshake_ok and _is_hybrid(p.group):
        status, summary, details = ("pass", f"Default OpenSSL 3.5 QUIC client negotiated "
                                    f"{HYBRID_GROUP}.", "")
    elif p.handshake_ok:
        status = "fail"
        summary = f"Negotiated {p.group or 'an unknown group'} over QUIC, not {HYBRID_GROUP}."
        details = ("A default OpenSSL 3.5 client, which offers the hybrid group first, got a "
                   "classical group over QUIC, so HTTP/3 traffic is not protected against "
                   "harvest-now-decrypt-later." + _quic_tcp_note(tcp_hybrid))
    else:
        status = "fail"
        summary = "QUIC handshake failed for a default OpenSSL 3.5 client."
        details = _errors_sentence(p).strip()
    return CheckResult("server.quic-downgrade", title, status, summary, details, asdict(p))


def check_quic_fallback(p: Probe) -> CheckResult:
    """QUIC: a client without post-quantum groups (X25519, P-256) must still
    connect."""
    title = "Server: QUIC (HTTP/3) classical fallback"
    if p.handshake_ok and not _is_pq(p.group):
        status = "pass"
        summary = f"A QUIC client without PQC connected with {p.group or 'a classical group'}."
        details = ""
    else:
        status = "fail"
        summary = "A QUIC client offering only X25519 and P-256 could not connect."
        details = ("HTTP/3 clients without a post-quantum group (older browsers and "
                   "libraries) cannot connect over QUIC; keep X25519 and P-256 next to the "
                   "hybrid group." + _errors_sentence(p))
    return CheckResult("server.quic-fallback", title, status, summary, details, asdict(p))


def _blame_mldsa_only_certificate(checks: list[CheckResult]) -> None:
    """Point failed handshakes at the certificate when the server has only an
    ML-DSA one, so they are not read as key exchange problems."""
    note = ("The server has only an ML-DSA certificate (see the certificate check), which "
            f"alone breaks handshakes with clients without ML-DSA: {MLDSA_PEER_SUPPORT}.")
    for check in checks:
        if check.status == "fail" and not check.probe["handshake_ok"] and (
                check.id == "server.fallback" or ".peer." in check.id):
            check.details = f"{check.details} {note}".strip()


# How an OpenSSL 3.5 server is made to prefer the hybrid group; replaced in
# the report when the application's TLS stack is known to be another one
# (pqassay.explain_old_openssl).
KEYSHARE_OPENSSL_ADVICE = (" With OpenSSL 3.5, putting the hybrid group in its own tuple "
                           f"(\"{HYBRID_GROUP} / X25519:P-256\") makes the server prefer it.")


def check_keyshare_preference(p: Probe, strict: bool = False,
                              server_has_hybrid: bool = True) -> CheckResult:
    title = "Server: Hybrid preferred when the client's first key share is classical"
    if p.handshake_ok and _is_hybrid(p.group):
        status = "pass"
        summary = f"Server selected {HYBRID_GROUP} although the client's only key share was X25519."
        details = ""
    elif p.handshake_ok and not server_has_hybrid:
        status = "fail" if strict else "warn"
        summary = f"Server accepted {p.group or 'an unknown group'}; it does not accept {HYBRID_GROUP} at all."
        details = (f"This check is about servers that support {HYBRID_GROUP} but take a "
                   "classical key share; this server does not support it (see the "
                   "interoperability check).")
    elif p.handshake_ok:
        status = "warn"
        summary = f"Server accepted {p.group or 'an unknown group'} although the client also supports {HYBRID_GROUP}."
        if strict:
            status = "fail"
            severity = ("This repository sets 'strict: true' in pqassay.yml, so this is "
                        "reported as a failure.")
        else:
            severity = ("This respects the client's stated preference, so it is a warning, not "
                        "a failure. Set 'strict: true' in pqassay.yml to treat it as a failure.")
        details = ("The client listed X25519 first and sent only an X25519 key share, but also "
                   f"advertised {HYBRID_GROUP}. The server took the classical key share instead "
                   f"of requesting {HYBRID_GROUP} with a HelloRetryRequest. " + severity +
                   KEYSHARE_OPENSSL_ADVICE)
    else:
        status = "fail" if strict else "warn"
        summary = "Handshake failed for a client preferring X25519 but supporting the hybrid group."
        details = "Unexpected: this client supports both a classical and the hybrid group."
    return CheckResult("server.keyshare-preference", title, status, summary, details, asdict(p))
