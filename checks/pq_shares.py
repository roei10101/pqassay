"""Invalid hybrid key shares, in both roles. Server role: hand-built
ClientHellos with a valid and two invalid X25519MLKEM768 shares must be
refused. Client role: a server that answers with invalid shares, or as a
middlebox that cuts the connection, must end the handshake, and the
client must not retry without the hybrid group.

Moved out of pqassay.py unchanged. pqassay.py re-exports every name; tests
patch run_hybrid_share_probes as pq_shares.run_hybrid_share_probes.
"""

from __future__ import annotations

import json
from concurrent.futures import ThreadPoolExecutor
from dataclasses import asdict

import dockerops
from pq_constants import HYBRID_GROUP, PROBE_TIMEOUT_S
from pq_probes import Probe, peer_image_tag
from pq_result import CheckResult

__all__ = [
    "SHARE_MODES",
    "SHARE_MODE_TEXT",
    "run_hybrid_share_probes",
    "_share_answer",
    "check_hybrid_share_validation",
    "CLIENT_SHARE_MODES",
    "CLIENT_SHARE_MODE_TEXT",
    "SHARE_ACCEPTED",
    "SHARE_REJECTED",
    "CLIENT_MIDDLEBOX_MODES",
    "CLIENT_MIDDLEBOX_MODE_TEXT",
    "MIDDLEBOX_CUT",
    "_client_share_answer",
    "check_client_hybrid_share_validation",
    "check_client_classical_retry",
]


SHARE_MODES = ("valid", "bad-coefficient", "short")
SHARE_MODE_TEXT = {
    "bad-coefficient": "an ML-KEM encapsulation key with a coefficient of 4095 (not below "
                       "q = 3329), which FIPS 203 requires an implementation to reject",
    "short": "a key share one byte too short (1215 instead of 1216 bytes)",
}


def run_hybrid_share_probes(network: str, host: str, port: int) -> tuple[Probe, dict]:
    """Hand-built ClientHellos with a valid and two invalid X25519MLKEM768
    shares (reference/go-tls/hybridshare.go). Returns the probe for the
    report and the parsed answer per mode."""
    def one(mode: str) -> tuple[str, dict, str]:
        proc = dockerops.docker_run_probe("--network", network, "--cap-drop", "ALL",
                                          "--security-opt", "no-new-privileges", "--read-only",
                                          peer_image_tag("go-tls"), "-connect", f"{host}:{port}",
                                          "-servername", host, "-hybrid-share", mode,
                                          timeout=PROBE_TIMEOUT_S)
        out = proc.stdout + proc.stderr
        line = next((ln for ln in reversed(out.splitlines()) if ln.startswith("{")), "")
        try:
            data = json.loads(line) if line else {}
        except json.JSONDecodeError:
            data = {}
        return mode, data if isinstance(data, dict) else {}, out.strip()

    with ThreadPoolExecutor(max_workers=len(SHARE_MODES)) as pool:
        results = list(pool.map(one, SHARE_MODES))
    probe = Probe(peer="go-hybrid-share", peer_args=["-hybrid-share", "valid|bad-coefficient|short"])
    probe.peer_desc = ("hand-built TLS 1.3 ClientHello offering only "
                       f"{HYBRID_GROUP} (Go, reference/go-tls/hybridshare.go)")
    probe.raw_tail = "\n".join(out for _, _, out in results)[-4000:]
    answers = {mode: data for mode, data, _ in results}
    probe.peer_version = answers.get("valid", {}).get("peer", "")
    return probe, answers


def _share_answer(data: dict) -> str:
    response = data.get("response") or "no answer"
    if response == "alert":
        return f"alert {data.get('alert', '')}".strip()
    if response in ("server_hello", "hello_retry_request"):
        return f"{response.replace('_', ' ')} selecting {data.get('group') or 'an unknown group'}"
    return response


def check_hybrid_share_validation(probe: Probe, answers: dict, strict: bool = False) -> CheckResult:
    """Run only when the server accepts HYBRID_GROUP: invalid hybrid key
    shares must end the handshake (RFC 8446 4.2.8, FIPS 203 7.2)."""
    title = "Server: Rejects invalid hybrid key shares"
    control = answers.get("valid", {})
    accepted = [m for m in SHARE_MODES[1:]
                if answers.get(m, {}).get("response") in ("server_hello", "hello_retry_request")]
    if control.get("response") != "server_hello" or control.get("group") != HYBRID_GROUP:
        status = "fail" if strict else "warn"
        summary = ("Inconclusive: the server did not accept pqassay's hand-built ClientHello "
                   f"with a valid share ({_share_answer(control)}).")
        details = ("The server completes handshakes with real clients, but answered the "
                   "minimal ClientHello this probe builds differently, so the answers to the "
                   "invalid shares cannot be judged. Please report this as a pqassay issue.")
        probe.errors.append(f"valid share: {_share_answer(control)}")
    elif accepted:
        status = "fail" if strict else "warn"
        what = "; ".join(f"{SHARE_MODE_TEXT[m]}: {_share_answer(answers[m])}" for m in accepted)
        summary = (f"The server continued the handshake after an invalid {HYBRID_GROUP} key "
                   f"share ({', '.join(accepted)}).")
        details = (f"pqassay sent ClientHellos that offer only {HYBRID_GROUP}. The server "
                   f"answered {what}. RFC 8446 (section 4.2.8) and the hybrid ML-KEM "
                   "specification require the server to abort with an alert, and FIPS 203 "
                   "requires the encapsulation key check; a server that goes on uses input "
                   "it should have rejected. Real clients do not send such shares, so this "
                   "does not break interoperability; it shows that the TLS stack does not "
                   "validate the hybrid share. "
                   + ("This repository sets 'strict: true', so it is a failure." if strict else
                      "It is a warning; set 'strict: true' in pqassay.yml to fail on it.")
                   + " Update the TLS library, or report it to its maintainers.")
        for m in accepted:
            probe.errors.append(f"{m} share: {_share_answer(answers[m])}")
    else:
        status = "pass"
        summary = ("Invalid hybrid key shares end the handshake ("
                   + "; ".join(f"{m}: {_share_answer(answers.get(m, {}))}"
                               for m in SHARE_MODES[1:]) + ").")
        details = ""
    probe.handshake_ok = False
    return CheckResult("server.hybrid-share-validation", title, status, summary, details,
                       asdict(probe))


CLIENT_SHARE_MODES = ("valid", "short", "zero-x25519")
CLIENT_SHARE_MODE_TEXT = {
    "short": "a key share one byte too short (1119 instead of 1120 bytes)",
    "zero-x25519": "an all-zero X25519 public key, which makes the X25519 shared secret "
                   "all zeros (RFC 8446, section 7.4.2, requires the client to abort)",
}
# Answers of the hand-built server (reference/go-tls/servershare.go) that
# mean the client went on with the handshake, and those that mean it stopped.
SHARE_ACCEPTED = ("waiting", "closed_late")
SHARE_REJECTED = ("alert", "closed")
# Middlebox personas of the same server: instead of answering a ClientHello
# that carries the hybrid key share, it resets the TCP connection or closes
# it, as some firewalls and TLS inspection boxes did when browsers turned on
# X25519MLKEM768. Only what the application does next matters.
CLIENT_MIDDLEBOX_MODES = ("middlebox-reset", "middlebox-close")
CLIENT_MIDDLEBOX_MODE_TEXT = {
    "middlebox-reset": "a middlebox reset the connection (TCP RST)",
    "middlebox-close": "a middlebox closed the connection without answering",
}
MIDDLEBOX_CUT = ("middlebox_reset", "middlebox_closed")


def _client_share_answer(data: dict) -> str:
    response = data.get("response") or "no answer"
    if response == "alert":
        return f"alert {data.get('alert', '')}".strip()
    return {"waiting": "kept waiting for the server's next message",
            "closed_late": "closed the connection only after waiting "
                           f"{data.get('elapsed_ms', '?')} ms",
            "closed": "closed the connection without an alert"}.get(response, response)


def check_client_hybrid_share_validation(probe: Probe, answers: dict,
                                         strict: bool = False) -> CheckResult | None:
    """Invalid hybrid key shares from the server must end the client's
    handshake (RFC 8446 4.2.8 and 7.4.2). None when the application sent no
    X25519MLKEM768 key share, so there was nothing to answer."""
    title = "Client: Rejects invalid hybrid key shares"
    control = answers.get("valid", {})
    if control.get("response") in (None, "no_hybrid_share", "no_client_hello"):
        return None
    accepted = [m for m in CLIENT_SHARE_MODES[1:]
                if answers.get(m, {}).get("response") in SHARE_ACCEPTED]
    severity = ("This repository sets 'strict: true', so it is a failure." if strict else
                "It is a warning; set 'strict: true' in pqassay.yml to fail on it.")
    if control.get("response") not in SHARE_ACCEPTED:
        status = "fail" if strict else "warn"
        summary = ("Inconclusive: the application did not accept pqassay's hand-built "
                   f"ServerHello with a valid share ({_client_share_answer(control)}).")
        details = ("A correct ServerHello for the application's own key share should leave "
                   "it waiting for the server's encrypted messages. The application ended "
                   "the handshake instead, so its answers to the invalid shares cannot be "
                   "judged. If it completes handshakes with real servers, please report this "
                   "as a pqassay issue.")
        probe.errors.append(f"valid share: {_client_share_answer(control)}")
    elif accepted:
        status = "fail" if strict else "warn"
        what = "; ".join(f"{CLIENT_SHARE_MODE_TEXT[m]}: the application "
                         f"{_client_share_answer(answers[m])}" for m in accepted)
        summary = (f"The application went on after an invalid {HYBRID_GROUP} key share from "
                   f"the server ({', '.join(accepted)}).")
        details = (f"pqassay answered the application's ClientHello with ServerHellos that "
                   f"select {HYBRID_GROUP} and carry an invalid share. For {what}. RFC 8446 "
                   "(sections 4.2.8 and 7.4.2) and the hybrid ML-KEM specification require "
                   "the client to abort with an alert; a client that goes on derives keys "
                   "from input it should have rejected. OpenSSL 3.5, Go, Java 27, BoringSSL "
                   "and wolfSSL all reject these shares, so this usually points to a custom "
                   "or outdated TLS stack. " + severity)
        for m in accepted:
            probe.errors.append(f"{m} share: {_client_share_answer(answers[m])}")
    else:
        status = "pass"
        summary = ("Invalid hybrid key shares from the server end the handshake ("
                   + "; ".join(f"{m}: {_client_share_answer(answers.get(m, {}))}"
                               for m in CLIENT_SHARE_MODES[1:]) + ").")
        details = ""
    probe.handshake_ok = False
    return CheckResult("client.hybrid-share-validation", title, status, summary, details,
                       asdict(probe))


def check_client_classical_retry(probe: Probe, answers: dict,
                                 strict: bool = False) -> CheckResult | None:
    """After a hybrid handshake fails, the client must not try again without
    the hybrid group: an active attacker could then force a classical key
    exchange by breaking the first handshake. None when there was no
    hybrid handshake to break."""
    title = "Client: No classical retry after a failed hybrid handshake"
    if answers.get("valid", {}).get("response") in (None, "no_hybrid_share", "no_client_hello"):
        return None

    def downgraded(mode: str) -> bool:
        return "no_hybrid_share" in answers.get(mode, {}).get("retries", [])
    retried = [m for m in CLIENT_SHARE_MODES[1:]
               if answers.get(m, {}).get("response") in SHARE_REJECTED and downgraded(m)]
    cut = [m for m in CLIENT_MIDDLEBOX_MODES
           if answers.get(m, {}).get("response") in MIDDLEBOX_CUT and downgraded(m)]
    if retried or cut:
        status = "fail" if strict else "warn"
        triggers = ([f"rejecting an invalid {HYBRID_GROUP} share ({', '.join(retried)})"]
                    if retried else [])
        triggers += [CLIENT_MIDDLEBOX_MODE_TEXT[m] for m in cut]
        summary = (f"The application connected again without offering {HYBRID_GROUP} after "
                   + "; and after ".join(triggers) + ".")
        details = ("A client that falls back to classical groups when a hybrid handshake "
                   "fails can be downgraded by anyone on the network path: breaking the "
                   "first handshake, with an invalid key share or simply by injecting a TCP "
                   "reset, is enough to get a classical key exchange, which a future "
                   "quantum computer can break. Retrying without the hybrid group \"in case "
                   "a middlebox chokes on the large ClientHello\" has exactly this effect. "
                   "Report the failure instead of retrying, or "
                   f"retry with {HYBRID_GROUP} still offered. "
                   + ("This repository sets 'strict: true', so it is a failure." if strict else
                      "It is a warning; set 'strict: true' in pqassay.yml to fail on it."))
        probe.errors.append("retried without the hybrid group after: "
                            + ", ".join(retried + cut))
    elif untested := [m for m in CLIENT_MIDDLEBOX_MODES if m in answers
                      and answers[m].get("response") not in MIDDLEBOX_CUT]:
        # The control got a hybrid ClientHello, but a middlebox persona did
        # not: its run says nothing about a retry after a reset or a close.
        status = "fail" if strict else "warn"
        summary = ("Inconclusive: the application did not retry without the hybrid group "
                   "after a failed hybrid handshake, but the middlebox test did not run ("
                   + "; ".join(f"{m}: {answers[m].get('response') or 'no answer'}"
                               for m in untested) + ").")
        details = ("The middlebox persona cuts the connection only when the ClientHello "
                   f"carries an {HYBRID_GROUP} key share. Here it saw none, although the same "
                   "application sent one to the other test servers, so whether it falls back "
                   "to classical groups after a reset or a closed connection is unknown. "
                   "If this repeats, please report it as a pqassay issue.")
        probe.errors.append("middlebox persona not exercised: " + ", ".join(untested))
    else:
        status = "pass"
        summary = ("The application did not retry without the hybrid group after a failed "
                   "hybrid handshake, nor after a middlebox reset or closed the connection.")
        details = ""
    probe.handshake_ok = False
    return CheckResult("client.no-classical-retry", title, status, summary, details,
                       asdict(probe))
