"""Session resumption: two connections from one OpenSSL 3.5 client, the
second resuming the first's session and also allowing resumption without
a key exchange, and the check that every connection, resumed or not, runs
a fresh key exchange with a new key share.

Moved out of pqassay.py unchanged. pqassay.py re-exports every name; tests
patch run_session_probe and check_session_keys as pq_session.<name>.
"""

from __future__ import annotations

import re
from dataclasses import asdict

import dockerops
from pq_constants import HYBRID_GROUP, PROBE_TIMEOUT_S
from pq_probes import Probe, _mtls_identity_args, parse_s_client
from pq_result import CheckResult
from pq_starttls import starttls_args

__all__ = [
    "SESSION_MARKER",
    "SESSION_SCRIPT",
    "parse_session_connection",
    "run_session_probe",
    "_server_x25519_half",
    "check_session_keys",
]


# Two connections from one OpenSSL 3.5 client: the first stores the session
# ticket the server sends (waiting up to 5 seconds for one, and no longer
# once it has arrived), the second resumes with it and, like some clients,
# also allows resumption without a key exchange (psk_ke). Without a ticket
# the second connection is a plain full handshake. Both run with -trace, so
# the server's key share of each connection is in the output.
SESSION_MARKER = "=== pqassay: second connection ==="
SESSION_SCRIPT = f"""set -u
cd /tmp
for i in $(seq 50); do [ -s sess.pem ] && break; sleep 0.1; done |
  openssl s_client -connect "$1:$2" -servername "$1" -sess_out sess.pem -trace "${{@:3}}" 2>&1
echo "{SESSION_MARKER}"
if [ -s sess.pem ]; then
  openssl s_client -connect "$1:$2" -servername "$1" -sess_in sess.pem \\
    -allow_no_dhe_kex -trace "${{@:3}}" </dev/null 2>&1
else
  openssl s_client -connect "$1:$2" -servername "$1" -trace "${{@:3}}" </dev/null 2>&1
fi
"""


def parse_session_connection(output: str) -> dict:
    """What one `s_client -trace` connection shows about session handling:
    whether it was resumed, whether the server sent tickets, and the
    server's key share (group and hex) in its ServerHello, if any."""
    info = {"resumed": bool(re.search(r"^Reused, TLSv1\.3", output, re.M)),
            "completed": bool(re.search(r"^(New|Reused), TLSv1\.3, Cipher is (?!\(NONE\))",
                                        output, re.M)),
            "ticket": "NewSessionTicket" in output,
            "share_group": None, "share": None}
    m = re.search(r"^\s*ServerHello, Length=\d+\n(.*?)(?=^Received TLS Record|^Sent TLS Record|\Z)",
                  output, re.M | re.S)
    if m:
        hello = m.group(1)
        g = re.search(r"extension_type=key_share\(51\).*?NamedGroup: (\S+).*?"
                      r"key_exchange:\s+\(len=\d+\): ([0-9A-Fa-f]+)", hello, re.S)
        if g:
            info["share_group"], info["share"] = g.group(1), g.group(2).upper()
    return info


def run_session_probe(network: str, ref_image: str, host: str, port: int,
                      starttls: str | None = None,
                      client_args: tuple[str, ...] = ()) -> tuple[Probe, list[dict]]:
    """Two connections, the second resuming the first's session and also
    offering psk_ke. client_args go to both s_client calls (for example the
    groups, cipher suite and signatures of the exclusive CNSA 2.0 profile)."""
    # In mTLS mode both connections present the classical client certificate.
    volume, cert_args = _mtls_identity_args("classical")
    proc = dockerops.docker_run_probe("--network", network, "--cap-drop", "ALL",
                                      "--security-opt", "no-new-privileges", "--read-only",
                                      "--tmpfs", "/tmp", *volume, "--entrypoint", "bash", ref_image,
                                      "-c", SESSION_SCRIPT, "session-probe", host, str(port),
                                      *starttls_args(starttls), *cert_args, *client_args,
                                      timeout=PROBE_TIMEOUT_S)
    out = proc.stdout + "\n" + proc.stderr
    first, _, second = out.partition(SESSION_MARKER)
    probe = Probe(peer="reference", peer_args=["-sess_out", "then", "-sess_in", "-allow_no_dhe_kex",
                                               *client_args])
    probe.peer_desc = ("OpenSSL 3.5 `s_client`, two connections: the second resumes the "
                       "first's session and also allows resumption without a key exchange")
    parse_s_client(second, probe)
    if not probe.group:
        # A resumption without a key exchange negotiates no group.
        probe.group = None
    return probe, [parse_session_connection(first), parse_session_connection(second)]


# The X25519 half of an X25519MLKEM768 server share: the last 32 bytes
# (draft-ietf-tls-ecdhe-mlkem, section 4.2: ciphertext, then X25519 share).
def _server_x25519_half(conn: dict) -> str | None:
    if conn.get("share_group") != HYBRID_GROUP or not conn.get("share"):
        return None
    return conn["share"][-64:]


def check_session_keys(probe: Probe, conns: list[dict], strict: bool = False) -> CheckResult:
    """Every connection, resumed or not, runs a fresh key exchange.

    Run only when the server accepts HYBRID_GROUP. Two findings, both
    warnings by default: resumption in psk_ke mode (no key exchange, so no
    forward secrecy for that connection) and the same ephemeral X25519
    share in two connections.
    """
    title = "Server: Fresh key exchange on every connection, including resumed ones"
    first, second = (conns + [{}, {}])[:2]
    severity = ("This repository sets 'strict: true', so it is a failure." if strict else
                "It is a warning; set 'strict: true' in pqassay.yml to fail on it.")
    problems, notes = [], []
    if not first.get("completed") or not second.get("completed"):
        status = "fail" if strict else "warn"
        summary = "Inconclusive: one of two consecutive connections did not complete."
        details = ("The server completes single handshakes with this client, but not two in "
                   "a row with session resumption, so session handling cannot be judged.")
        probe.errors.append("first connection " + ("completed" if first.get("completed")
                                                    else "failed"))
        return CheckResult("server.session-keys", title, status, summary, details, asdict(probe))
    if second.get("resumed") and not second.get("share_group"):
        problems.append("resumed")
    halves = [_server_x25519_half(c) for c in (first, second)]
    if halves[0] and halves[0] == halves[1]:
        problems.append("reused")
    if not first.get("ticket"):
        notes.append("the server sent no session ticket, so every connection is a full "
                     "handshake")
    elif not second.get("resumed"):
        notes.append("the server sent a session ticket but did not resume with it")
    else:
        notes.append(f"the resumed connection ran a new {second['share_group']} key exchange")
    if halves[0] and halves[1] and halves[0] != halves[1]:
        notes.append("the server's X25519 share differed between the two connections")
    if not problems:
        summary = "; ".join(notes)
        return CheckResult("server.session-keys", title, "pass",
                           summary[0].upper() + summary[1:] + ".", "", asdict(probe))
    status = "fail" if strict else "warn"
    parts, advice = [], []
    if "resumed" in problems:
        parts.append("resumed a session without a key exchange (psk_ke)")
        advice.append(
            "When a client allows it, this server resumes sessions in psk_ke mode: the "
            "connection's keys come only from the earlier session, with no new key exchange. "
            "Its traffic is only as quantum-resistant as the handshake that created the "
            f"ticket (here {first.get('share_group') or 'unknown'}), and it has no forward "
            "secrecy: anyone who "
            "later learns the session ticket key or the resumption secret can decrypt it. "
            "Most clients only offer psk_dhe_ke, so this affects the clients that also "
            "offer psk_ke. In OpenSSL this comes from the AllowNoDHEKEX and PreferNoDHEKEX "
            "options (nginx: ssl_conf_command Options); remove them.")
        probe.errors.append("second connection: resumed with no key_share in the ServerHello")
    if "reused" in problems:
        parts.append("sent the same X25519 share in two connections")
        advice.append(
            "The server's ephemeral X25519 share was identical in two connections. Reusing "
            "it weakens forward secrecy for the classical half of the hybrid key exchange "
            "and makes the connections linkable to each other. Generate "
            "a new key share for every handshake (most TLS libraries do unless configured "
            "to cache ephemeral keys).")
        probe.errors.append("X25519 share repeated: " + (halves[0] or "")[:16] + "...")
    summary = "The server " + " and ".join(parts) + "."
    details = " ".join(advice) + " " + severity
    return CheckResult("server.session-keys", title, status, summary, details, asdict(probe))
