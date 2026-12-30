"""TLS probes: one handshake from a reference peer (OpenSSL s_client, an
s_client over QUIC, or a peer matrix client) to the application, and the
parsers that turn s_client, -quic -trace, peer JSON and s_server -trace
output into a Probe.

Moved out of pqassay.py unchanged. pqassay.py re-exports every name except
MTLS_CLIENT_DIR, which the server role sets for the length of an mTLS run:
it is read and set only as pq_probes.MTLS_CLIENT_DIR, so there is a single
binding. Tests patch run_probe and the other helpers as pq_probes.<name>.
"""

from __future__ import annotations

import hashlib
import json
import re
from dataclasses import dataclass, field
from pathlib import Path

import dockerops
from pq_constants import PEER_IMAGE_PREFIX, PROBE_TIMEOUT_S, PeerProfile

__all__ = [
    "Probe",
    "parse_s_client",
    "MTLS_MOUNT",
    "MTLS_IDENTITIES",
    "QUIC_PEER_PROFILES",
    "MTLS_PEER_IMAGES",
    "MTLS_S_CLIENT_SCRIPT",
    "MTLS_HTTP_SCRIPT",
    "HTTP_STATUS_RE",
    "_mtls_identity_args",
    "run_probe",
    "QUIC_S_CLIENT_SCRIPT",
    "QUIC_ALPN",
    "TLS_ALERT_NAMES",
    "parse_quic_trace",
    "run_quic_probe",
    "parse_probe_json",
    "peer_image_tag",
    "run_peer_probe",
    "TRACE_GROUP_NAMES",
    "PQ_GROUP_CODEPOINTS",
    "CLIENT_SHARE_LAYOUT",
    "share_fingerprints",
    "RECORD_RE",
    "MESSAGE_RE",
    "parse_server_trace",
    "fill_client_probe",
]


@dataclass
class Probe:
    """One TLS handshake between a reference peer and the application.

    role is the application's role: for "server" the reference peer runs
    openssl s_client with peer_args; for "client" it runs openssl s_server
    with peer_args and the application connects to it.
    """

    peer: str            # "reference", "legacy" or a peer matrix profile id
    peer_args: list[str]
    role: str = "server"
    handshake_ok: bool = False
    protocol: str | None = None
    group: str | None = None
    cipher: str | None = None
    errors: list[str] = field(default_factory=list)
    raw_tail: str = ""
    # Client role only: the application's exit code and output, and the
    # groups of any further handshakes the application completed.
    app_exit: int | None = None
    app_output: str = ""
    other_groups: list[str] = field(default_factory=list)
    # Server role interop only: the other post-quantum groups the application
    # accepted when HYBRID_GROUP alone failed (see OTHER_HYBRID_GROUPS).
    accepted_pq_groups: list[str] = field(default_factory=list)
    # Client role, OpenSSL servers only: the groups in the application's first
    # ClientHello (supported_groups), in its order of preference.
    offered_groups: list[str] = field(default_factory=list)
    # Client role, OpenSSL servers only: how many ClientHellos the server
    # received from the application (None: not counted).
    client_hellos: int | None = None
    # Client role, OpenSSL servers only: the PSK key exchange modes in the
    # application's first ClientHello (psk_key_exchange_modes), e.g.
    # ["psk_dhe_ke"]; None if it sent no such extension.
    psk_modes: list[str] | None = None
    # Client role, OpenSSL servers only: fingerprints of the keys in the
    # application's key shares (share_fingerprints), one list per handshake
    # the server saw in this run of the application.
    client_shares: list[list[str]] = field(default_factory=list)
    # OpenSSL peers only: the server's handshake signature, e.g. "mldsa65" or
    # "ecdsa_secp256r1_sha256" (server role: as s_client reports it; client
    # role: the reference server's CertificateVerify).
    signature: str | None = None
    # Server role, OpenSSL clients only: the server certificate's key type
    # and the algorithm its issuer signed it with, as s_client shows them,
    # e.g. "ML-DSA-65 key, signed with ecdsa-with-SHA256".
    certificate: str = ""
    # Client role, mTLS only: how the application authenticated to the
    # reference server: its CertificateVerify scheme (e.g. "mldsa65"),
    # "no certificate", or "" if the server never asked or saw no answer.
    client_auth: str = ""
    # QUIC probes only: datagrams the client sent before the server's first
    # one (a hybrid ClientHello does not fit in one Initial packet).
    initial_datagrams: int | None = None
    # Server role, mTLS client certificate probes only: the first line of the
    # application's answer to an HTTP/1.0 request, e.g. "HTTP/1.1 200 OK".
    app_response: str = ""
    peer_desc: str = ""
    # Peer matrix only: what the peer reported about itself, e.g.
    # "go1.27.5 crypto/tls", and whether a HelloRetryRequest was needed.
    peer_version: str = ""
    hello_retry_request: bool = False
    # OpenSSL s_client only: bytes the client read and wrote up to the end of
    # a successful handshake ("SSL handshake has read N bytes and written M").
    handshake_bytes_read: int | None = None
    handshake_bytes_written: int | None = None
    # Server role, certificate chain probe only: one dict per certificate the
    # server sent, leaf first (see parse_chain_output).
    chain: list[dict] = field(default_factory=list)
    # Server role, OpenSSL s_client only: the server sent a CertificateRequest
    # (it asked the client for a certificate).
    client_certificate_requested: bool = False

    def __post_init__(self) -> None:
        if self.peer_desc or self.peer not in ("reference", "legacy"):
            return
        name = "OpenSSL 3.5" if self.peer == "reference" else "OpenSSL 3.0 (no PQC)"
        tool = "s_client" if self.role == "server" else "s_server"
        args = " ".join(self.peer_args) if self.peer_args else "(default groups)"
        self.peer_desc = f"{name} `{tool} {args}`"


def parse_s_client(output: str, probe: Probe) -> None:
    """Fill a Probe from `openssl s_client` output.

    s_client prints "Protocol: TLSv1.3" even when the handshake fails, so the
    handshake is only considered successful when a real cipher was agreed.
    """
    m = re.search(r"^New, (\S+), Cipher is (\S+)", output, re.M)
    if m and m.group(2) != "(NONE)":
        probe.handshake_ok = True
        probe.protocol = m.group(1).rstrip(",")
        probe.cipher = m.group(2)
    m = re.search(r"^Negotiated TLS1\.3 group: (\S+)", output, re.M)
    if m and m.group(1) != "<NULL>":
        probe.group = m.group(1)
    m = re.search(r"^Peer signature type: (\S+)", output, re.M)
    if m:
        probe.signature = m.group(1)
    # Certificate chain, first entry (the server's own certificate):
    #    a:PKEY: ML-DSA-65, 15616 (bit); sigalg: ecdsa-with-SHA256
    m = re.search(r"^\s+a:PKEY: ([^,;]+)[^;]*; sigalg: (\S+)", output, re.M)
    if m:
        probe.certificate = f"{m.group(1).strip()} key, signed with {m.group(2)}"
    if probe.group is None:
        # "Server Temp Key: X25519, 253 bits", but for NIST curves and
        # finite-field groups "ECDH, prime256v1, 256 bits" / "DH, ffdhe2048, ...":
        # there the second field is the group.
        m = re.search(r"^(?:Peer|Server) Temp Key: ([^,\s]+)(?:, ([^,\s]+), \d+ bits)?",
                      output, re.M)
        if m:
            probe.group = m.group(2) if m.group(1) in ("ECDH", "DH") and m.group(2) \
                else m.group(1)
    # s_client prints these only after a CertificateRequest ("No client
    # certificate CA names sent" appears either way; checked with 3.5).
    if re.search(r"^(?:Requested Signature Algorithms|Acceptable client certificate CA names)",
                 output, re.M):
        probe.client_certificate_requested = True
    m = re.search(r"^SSL handshake has read (\d+) bytes and written (\d+) bytes", output, re.M)
    if m and probe.handshake_ok:
        probe.handshake_bytes_read = int(m.group(1))
        probe.handshake_bytes_written = int(m.group(2))
    for line in output.splitlines():
        if re.search(r":error:|alert|handshake failure|connect:errno", line):
            probe.errors.append(line.strip())
    probe.raw_tail = "\n".join(output.strip().splitlines()[-25:])


# mTLS (pqassay.yml "client-certificate: required" in the server section).
# While a server-role run is in mTLS mode, MTLS_CLIENT_DIR holds throwaway
# client certificates (one subdirectory per identity, see MTLS_IDENTITIES)
# that every OpenSSL probe and the Go and OpenSSL 4.1 peers present.
MTLS_CLIENT_DIR: Path | None = None
MTLS_MOUNT = "/pqassay-client"
# The client certificates pqassay presents: P-256 for every probe, and an
# ML-DSA-65 one for the check that the server accepts post-quantum clients.
MTLS_IDENTITIES = {"classical": ("ec", "-pkeyopt", "ec_paramgen_curve:P-256"),
                   "mldsa": ("mldsa65",)}
# QUIC peer matrix (server role, with quic-port): HTTP/3 clients other
# than OpenSSL. Judged by check_peer like the TCP peers.
QUIC_PEER_PROFILES = [
    PeerProfile(
        id="quic-go-default", image="quic-go", expects="hybrid",
        label="quic-go HTTP/3 client, default settings",
        why="quic-go is the most used Go QUIC library (Caddy, many Go HTTP/3 clients); it "
            "uses crypto/tls and so offers X25519MLKEM768 by default since Go 1.24."),
    PeerProfile(
        id="quic-go-classical", image="quic-go", expects="classical",
        label="quic-go HTTP/3 client without PQC (X25519, P-256, P-384)",
        args=("-groups", "X25519:secp256r1:secp384r1"),
        why="An HTTP/3 client that has not migrated must still connect over QUIC."),
]
# Peer matrix images that can present a client certificate.
MTLS_PEER_IMAGES = ("go-tls", "openssl-4.1")
# In TLS 1.3 the client's handshake ends before the server has checked the
# client certificate, and a server that rejects it sends an alert right
# after. With stdin closed, s_client would often exit before reading it, so
# in mTLS mode stdin stays open until a session ticket or an alert arrives,
# for at most 3 seconds. No alert in that time counts as accepted, so a slow
# server can only make a rejection look like an acceptance, never the
# reverse.
MTLS_S_CLIENT_SCRIPT = """out=$(mktemp)
for i in $(seq 30); do
  grep -qE 'Session Ticket arrived|alert|:error:' "$out" && break
  sleep 0.1
done | openssl s_client "$@" >"$out" 2>&1
cat "$out"
"""
# The same for the client certificate checks, which also send an HTTP/1.0
# request ($1 is the Host) and wait for the answer: many servers (nginx with
# ssl_verify_client on, for one) complete the handshake without a valid
# client certificate and refuse the request instead (nginx: 400).
MTLS_HTTP_SCRIPT = """out=$(mktemp)
host=$1
shift
{ printf 'GET / HTTP/1.0\\r\\nHost: %s\\r\\n\\r\\n' "$host"
  for i in $(seq 30); do
    grep -qE 'HTTP/[0-9]|alert|:error:|closed' "$out" && break
    sleep 0.1
  done; } | openssl s_client "$@" >"$out" 2>&1
cat "$out"
"""
# mTLS probes: s_client's stdout and stderr go to one file, so its own
# lines ("read R BLOCK") can be interleaved with the answer; not anchored.
HTTP_STATUS_RE = re.compile(r"(HTTP/\d(?:\.\d)? [1-5]\d\d[^\r\n]*)")


def _mtls_identity_args(identity: str | None) -> tuple[list[str], list[str]]:
    """(docker run arguments, s_client arguments) to present a client
    certificate in mTLS mode; empty when not in mTLS mode or identity is None."""
    if MTLS_CLIENT_DIR is None or identity is None:
        return [], []
    return (["--volume", f"{MTLS_CLIENT_DIR}:{MTLS_MOUNT}:ro"],
            ["-cert", f"{MTLS_MOUNT}/{identity}/cert.pem",
             "-key", f"{MTLS_MOUNT}/{identity}/key.pem"])


def run_probe(network: str, image: str, peer: str, host: str, port: int,
              client_args: list[str], identity: str | None = "classical",
              http_request: bool = False) -> Probe:
    probe = Probe(peer=peer, peer_args=client_args)
    s_client = ["-connect", f"{host}:{port}", "-servername", host, *client_args]
    if MTLS_CLIENT_DIR is None:
        # No -i: the container's stdin is /dev/null, so s_client sees end of
        # input from the kernel as soon as the handshake is done and exits.
        # Through `docker run -i` with an empty stdin the end of input has to
        # travel the CLI's attach stream to the container; when it does not
        # arrive, s_client waits on stdin and s_server -www waits for a
        # request, and the probe hangs after a completed handshake.
        proc = dockerops.docker_run_probe(
            "--network", network, "--cap-drop", "ALL",
            "--security-opt", "no-new-privileges", image, "s_client", *s_client,
            timeout=PROBE_TIMEOUT_S,
        )
        parse_s_client(proc.stdout + "\n" + proc.stderr, probe)
        return probe
    volume, cert_args = _mtls_identity_args(identity)
    script = [MTLS_HTTP_SCRIPT, "mtls-probe", host] if http_request \
        else [MTLS_S_CLIENT_SCRIPT, "mtls-probe"]
    proc = dockerops.docker_run_probe(
        "--network", network, "--cap-drop", "ALL", "--security-opt", "no-new-privileges",
        *volume, "--entrypoint", "bash", image, "-c", *script,
        *s_client, *cert_args, timeout=PROBE_TIMEOUT_S,
    )
    parse_s_client(proc.stdout + "\n" + proc.stderr, probe)
    if http_request and (m := HTTP_STATUS_RE.search(proc.stdout)):
        probe.app_response = m.group(1).strip()
    if probe.handshake_ok and any(re.search(r"alert(?! close notify)", e) for e in probe.errors):
        # The handshake completed on the client's side, then the server
        # refused the connection (typically: the client certificate).
        probe.handshake_ok = False
    return probe


# QUIC (pqassay.yml "quic-port"): OpenSSL 3.5's s_client -quic does not
# print the session summary that parse_s_client reads, so QUIC probes run
# with -trace and parse_quic_trace reads the TLS messages and datagrams.
# Like the mTLS wrapper, stdin stays open until the handshake is done or
# the connection is closed (at most 3 s); `timeout` bounds a server that
# never answers, and `tr` drops the binary application data (HTTP/3
# control streams) that s_client prints. stderr goes to its own file:
# interleaved with the trace, it can split the lines the parser reads.
QUIC_S_CLIENT_SCRIPT = """out=$(mktemp)
for i in $(seq 30); do
  cat "$out" "$out.err" 2>/dev/null | grep -aqE 'Handshake done|Connection close|:error:' && break
  sleep 0.1
done | timeout 10 openssl s_client -quic -trace "$@" >"$out" 2>"$out.err"
cat "$out" "$out.err" | tr -cd '\\11\\12\\15\\40-\\176'
"""
# HTTP/3. QUIC requires ALPN, and most QUIC servers are HTTP/3 servers.
QUIC_ALPN = "h3"
# TLS alert names for QUIC CRYPTO_ERROR codes (0x100 + alert, RFC 9001 4.8).
TLS_ALERT_NAMES = {10: "unexpected_message", 40: "handshake_failure", 42: "bad_certificate",
                   47: "illegal_parameter", 50: "decode_error", 51: "decrypt_error",
                   70: "protocol_version", 80: "internal_error", 109: "missing_extension",
                   120: "no_application_protocol"}


def parse_quic_trace(output: str, probe: Probe) -> None:
    """Fill a Probe from `openssl s_client -quic -trace` output.

    Records the group of the (last) ServerHello, a HelloRetryRequest, how
    many datagrams the client sent before the server's first one (a hybrid
    ClientHello needs two Initial packets), and a CONNECTION_CLOSE the
    server sent. The handshake counts as completed once the client sent
    its Finished and the server did not close the connection with an error.
    """
    direction = message = None
    sent_finished = got_server_hello = False
    first_reply_seen = False
    initial_datagrams = 0
    close_from_server = None
    lines = output.splitlines()
    for i, line in enumerate(lines):
        if line.startswith("Sent Datagram"):
            if not first_reply_seen:
                initial_datagrams += 1
            continue
        if line.startswith("Received Datagram"):
            first_reply_seen = True
            continue
        m = RECORD_RE.match(line)
        if m:
            direction, message = m.group(1), None
            continue
        if line.startswith("Received Frame: Connection close"):
            code = next((ln for ln in lines[i + 1:i + 3] if "Error Code:" in ln), "")
            m = re.search(r"Error Code: (\d+)", code)
            close_from_server = int(m.group(1)) if m else -1
            continue
        m = MESSAGE_RE.match(line)
        if m:
            message = m.group(1)
            if direction == "Sent" and message == "Finished":
                sent_finished = True
            if direction == "Received" and message == "ServerHello":
                got_server_hello = True
            continue
        if direction == "Received" and message == "ServerHello":
            if re.search(r"extension_type=key_share\(51\), length=2\s*$", line):
                probe.hello_retry_request = True
            m = re.search(r"NamedGroup: (.+?) \((\d+)\)\s*$", line)
            if m:
                name = m.group(1).strip()
                if name == "UNKNOWN":
                    name = PQ_GROUP_CODEPOINTS.get(int(m.group(2)), name)
                probe.group = TRACE_GROUP_NAMES.get(name, re.sub(r" \(P-\d+\)$", "", name))
    probe.initial_datagrams = initial_datagrams
    if close_from_server not in (None, 0):
        alert = close_from_server - 0x100
        reason = (f"TLS alert {TLS_ALERT_NAMES.get(alert, alert)}"
                  if 0 <= alert < 0x100 else f"transport error {close_from_server}")
        probe.errors.append(f"the server closed the QUIC connection: {reason}")
    probe.handshake_ok = sent_finished and close_from_server in (None, 0)
    if probe.handshake_ok:
        probe.protocol = "TLSv1.3"
    else:
        probe.group = probe.group if got_server_hello else None
    if not first_reply_seen:
        probe.errors.append("no QUIC answer: is the server listening on this UDP port?")
    # stderr can be interleaved with a trace line, so keep only the error.
    probe.errors += [m.group(0) for ln in lines
                     if (m := re.search(r"error:[0-9A-F]{8}:[^\n]*", ln))][:2]
    probe.raw_tail = "\n".join(ln for ln in lines if not re.match(r"^\s+\w+ \(len=\d+\): [0-9A-F]{64}", ln)
                                and not re.match(r"^\s+[0-9a-f]{4} - ", ln))[-4000:]


def run_quic_probe(network: str, image: str, host: str, port: int,
                   client_args: list[str]) -> Probe:
    """One QUIC handshake (HTTP/3 ALPN) from OpenSSL 3.5 to the application."""
    probe = Probe(peer="reference-quic", peer_args=["-quic", *client_args])
    proc = dockerops.docker_run_probe(
        "--network", network, "--cap-drop", "ALL", "--security-opt", "no-new-privileges",
        "--entrypoint", "bash", image, "-c", QUIC_S_CLIENT_SCRIPT, "quic-probe",
        "-connect", f"{host}:{port}", "-servername", host, "-alpn", QUIC_ALPN, *client_args,
        timeout=PROBE_TIMEOUT_S,
    )
    parse_quic_trace(proc.stdout + "\n" + proc.stderr, probe)
    return probe


def parse_probe_json(output: str, probe: Probe) -> None:
    """Fill a Probe from the one-line JSON a tls-probe peer prints.

    Format (shared by every non-OpenSSL peer under reference/):
    {"peer": str, "ok": bool, "version": str, "group": str, "cipher": str,
     "hello_retry_request": bool, "error": str}; optional keys may be absent.
    """
    probe.raw_tail = "\n".join(output.strip().splitlines()[-25:])
    line = next((ln for ln in reversed(output.splitlines()) if ln.startswith("{")), None)
    try:
        data = json.loads(line) if line else None
    except json.JSONDecodeError:
        data = None
    if not isinstance(data, dict):
        probe.errors.append("the reference peer printed no result (see the output below)")
        probe.errors += output.strip().splitlines()[-5:]
        return
    probe.peer_version = str(data.get("peer", ""))
    probe.handshake_ok = data.get("ok") is True
    probe.hello_retry_request = data.get("hello_retry_request") is True
    if probe.handshake_ok:
        probe.protocol = data.get("version")
        probe.group = data.get("group")
        probe.cipher = data.get("cipher")
    if data.get("error"):
        probe.errors.append(str(data["error"]))


def peer_image_tag(name: str) -> str:
    return PEER_IMAGE_PREFIX + name


def run_peer_probe(network: str, profile: PeerProfile, host: str, port: int) -> Probe:
    """One handshake from a peer matrix client to the application (server role)."""
    probe = Probe(peer=profile.id, peer_args=list(profile.args))
    settings = " ".join([*profile.env, *profile.args]) or "default settings"
    probe.peer_desc = f"{profile.label} (`{settings}`)"
    env_args = [arg for pair in profile.env for arg in ("--env", pair)]
    volume, cert_args = _mtls_identity_args("classical")
    # The peers take -client-cert/-client-key where s_client takes -cert/-key.
    cert_args = [a.replace("-cert", "-client-cert").replace("-key", "-client-key")
                 if a.startswith("-") else a for a in cert_args]
    proc = dockerops.docker_run_probe(
        "--network", network, "--cap-drop", "ALL",
        "--security-opt", "no-new-privileges", "--read-only", "--tmpfs", "/tmp",
        *env_args, *volume, peer_image_tag(profile.image),
        "-connect", f"{host}:{port}", "-servername", host, *profile.args, *cert_args,
        timeout=PROBE_TIMEOUT_S,
    )
    parse_probe_json(proc.stdout + "\n" + proc.stderr, probe)
    return probe


# OpenSSL trace names for classical groups -> the names used in reports.
TRACE_GROUP_NAMES = {
    "ecdh_x25519": "X25519", "ecdh_x448": "X448", "secp256r1 (P-256)": "secp256r1",
    "secp384r1 (P-384)": "secp384r1", "secp521r1 (P-521)": "secp521r1",
}
# IANA codepoints of the post-quantum groups, for traces of OpenSSL versions
# that print them as "UNKNOWN (<codepoint>)".
PQ_GROUP_CODEPOINTS = {
    512: "MLKEM512", 513: "MLKEM768", 514: "MLKEM1024",
    4587: "SecP256r1MLKEM768", 4588: "X25519MLKEM768", 4589: "SecP384r1MLKEM1024",
}
# Layout of a client's key share per group: (component, bytes) in order. The
# hybrids concatenate the ML-KEM encapsulation key and the ECDH share in the
# order of draft-ietf-tls-ecdhe-mlkem (RFC 10024), section 4.1.
CLIENT_SHARE_LAYOUT = {
    "X25519MLKEM768": (("ML-KEM-768", 1184), ("X25519", 32)),
    "SecP256r1MLKEM768": (("P-256", 65), ("ML-KEM-768", 1184)),
    "SecP384r1MLKEM1024": (("P-384", 97), ("ML-KEM-1024", 1568)),
    "MLKEM512": (("ML-KEM-512", 800),), "MLKEM768": (("ML-KEM-768", 1184),),
    "MLKEM1024": (("ML-KEM-1024", 1568),),
    "X25519": (("X25519", 32),), "X448": (("X448", 56),),
    "secp256r1": (("P-256", 65),), "secp384r1": (("P-384", 97),),
    "secp521r1": (("P-521", 133),),
}


def share_fingerprints(group: str, share_hex: str) -> list[str]:
    """Short fingerprints of the key components in one client key share,
    e.g. ["ML-KEM-768 3f9a…", "X25519 c41d…"]: the first 16 hex digits of
    the SHA-256 of each component. A share of unexpected length is
    fingerprinted whole, under the group's name."""
    try:
        raw = bytes.fromhex(share_hex)
    except ValueError:
        return []
    layout = CLIENT_SHARE_LAYOUT.get(group)
    if not layout or sum(n for _, n in layout) != len(raw):
        layout = ((group, len(raw)),)
    out, offset = [], 0
    for name, n in layout:
        out.append(f"{name} {hashlib.sha256(raw[offset:offset + n]).hexdigest()[:16]}")
        offset += n
    return out


RECORD_RE = re.compile(r"^(Sent|Received) (?:TLS )?Record")
MESSAGE_RE = re.compile(r"^\s{4}(\w+), Length=")


def parse_server_trace(trace: str) -> list[dict]:
    """Split `openssl s_server -trace` output into handshakes.

    Returns one dict per ClientHello the server received, in order:
    {"group": key_share group the server chose, "tls13": bool, "completed":
    True once the client's Finished message was received, "offered": the
    client's supported_groups, "client_tls13": whether the client offered
    TLS 1.3 at all (supported_versions)}, plus "hello_retry_request": True
    when the server sent one, and "psk_modes": the client's
    psk_key_exchange_modes, e.g. ["psk_dhe_ke"], when it sent that extension
    in its first ClientHello. A ClientHello that answers a HelloRetryRequest is
    counted as part of the same handshake.
    Works with the trace formats of OpenSSL 3.0 and 3.5.
    """
    handshakes: list[dict] = []
    direction = None
    message = None
    in_groups = in_versions = in_psk = in_shares = False
    share_group = None
    for line in trace.splitlines():
        m = RECORD_RE.match(line)
        if m:
            direction, message, in_groups, in_versions = m.group(1), None, False, False
            in_psk = in_shares = False
            continue
        if direction == "Received" and message == "ClientHello" and handshakes:
            if "extension_type=" in line:
                # Only the first ClientHello: after a HelloRetryRequest the
                # client repeats the list.
                in_groups = ("extension_type=supported_groups(10)" in line
                             and not handshakes[-1]["offered"])
                in_versions = "extension_type=supported_versions(43)" in line
                in_psk = ("extension_type=psk_key_exchange_modes(45)" in line
                          and "psk_modes" not in handshakes[-1])
                if in_psk:
                    handshakes[-1]["psk_modes"] = []
                in_shares = "extension_type=key_share(51)" in line
                continue
            if in_shares:
                m = re.match(r"^\s+NamedGroup: (.+?) \((\d+)\)\s*$", line)
                if m:
                    name = m.group(1).strip()
                    if name == "UNKNOWN":
                        name = PQ_GROUP_CODEPOINTS.get(int(m.group(2)), name)
                    share_group = TRACE_GROUP_NAMES.get(name, name)
                    continue
                m = re.match(r"^\s+key_exchange:\s+\(len=\d+\): ([0-9A-Fa-f]+)\s*$", line)
                if m and share_group:
                    # Every key in the handshake's ClientHellos (both, after
                    # a HelloRetryRequest), as fingerprints.
                    handshakes[-1].setdefault("client_shares", []).extend(
                        share_fingerprints(share_group, m.group(1)))
                    share_group = None
                    continue
            m = re.match(r"^\s+(psk_(?:dhe_)?ke) \(\d+\)\s*$", line)
            if in_psk and m:
                handshakes[-1]["psk_modes"].append(m.group(1))
                continue
            # Without a supported_versions extension a client offers TLS 1.2
            # at most (RFC 8446, section 4.2.1).
            if in_versions and re.match(r"^\s+TLS 1\.3 \(772\)\s*$", line):
                handshakes[-1]["client_tls13"] = True
                continue
            m = re.match(r"^\s+(\S.*?) \((\d+)\)\s*$", line)
            if in_groups and m:
                name, codepoint = m.group(1).strip(), int(m.group(2))
                if name == "UNKNOWN":
                    name = PQ_GROUP_CODEPOINTS.get(codepoint, f"unknown ({codepoint})")
                name = TRACE_GROUP_NAMES.get(name, re.sub(r" \(P-\d+\)$", "", name))
                handshakes[-1].setdefault("offered_next", []).append(name)
                continue
        m = MESSAGE_RE.match(line)
        if m:
            message = m.group(1)
            if direction == "Received" and message == "ClientHello":
                # The second ClientHello after a HelloRetryRequest belongs to
                # the same handshake.
                if handshakes:
                    handshakes[-1]["offered"] = (handshakes[-1]["offered"]
                                                 or handshakes[-1].pop("offered_next", []))
                if not (handshakes and handshakes[-1].pop("hrr", False)):
                    handshakes.append({"group": None, "tls13": False, "completed": False,
                                       "offered": [], "client_tls13": False})
            elif direction == "Received" and message == "Finished" and handshakes:
                handshakes[-1]["completed"] = True
            continue
        if handshakes and direction == "Sent" and message == "ServerKeyExchange":
            # TLS 1.2 and older: the (EC)DHE group is named here, not in a
            # key_share. Finite-field DHE without a named group stays None.
            m = re.search(r"^\s+named_curve: (.+?) \(\d+\)\s*$", line)
            if m:
                name = m.group(1).strip()
                handshakes[-1]["group"] = TRACE_GROUP_NAMES.get(
                    name, re.sub(r" \(P-\d+\)$", "", name))
            continue
        if handshakes and direction == "Received" and message == "Certificate":
            # mTLS: the client's certificate; an empty list means none.
            m = re.search(r"^\s+certificate_list, length=(\d+)", line)
            if m:
                handshakes[-1]["client_certificate"] = int(m.group(1)) > 0
            continue
        if handshakes and direction == "Received" and message == "CertificateVerify":
            m = re.search(r"^\s+Signature Algorithm: (\S+) \(0x[0-9a-fA-F]+\)\s*$", line)
            if m:
                handshakes[-1]["client_signature"] = m.group(1)
            continue
        if handshakes and direction == "Sent" and message == "CertificateVerify":
            m = re.search(r"^\s+Signature Algorithm: (\S+) \(0x[0-9a-fA-F]+\)\s*$", line)
            if m:
                handshakes[-1]["signature"] = m.group(1)
            continue
        if not handshakes or direction != "Sent" or message != "ServerHello":
            continue
        m = re.search(r"^\s+server_version=0x30([0-3]) ", line)
        if m:
            handshakes[-1]["legacy_version"] = f"TLSv1.{int(m.group(1)) - 1}" \
                if m.group(1) != "0" else "SSLv3"
        # A HelloRetryRequest is traced as a ServerHello whose key_share holds
        # only the 2-byte group id, without a key.
        if re.search(r"extension_type=key_share\(51\), length=2\s*$", line):
            handshakes[-1]["hrr"] = True  # consumed by the next ClientHello
            handshakes[-1]["hello_retry_request"] = True
        m = re.search(r"NamedGroup: (.+?) \(\d+\)\s*$", line)
        if m:
            name = m.group(1).strip()
            handshakes[-1]["group"] = TRACE_GROUP_NAMES.get(name, name)
        elif re.search(r"^\s+TLS 1\.3 \(772\)\s*$", line):
            handshakes[-1]["tls13"] = True
    for h in handshakes:
        h["offered"] = h["offered"] or h.pop("offered_next", [])
        h.pop("offered_next", None)
        # ServerHello.server_version is 0x0303 in TLS 1.3 too (the real
        # version is in supported_versions), so it only counts without it.
        legacy = h.pop("legacy_version", None)
        if not h["tls13"] and legacy:
            h["version"] = legacy
    return handshakes


def fill_client_probe(probe: Probe, trace: str, app_exit: int, app_output: str) -> None:
    probe.app_exit = app_exit
    probe.app_output = "\n".join(app_output.strip().splitlines()[-25:])
    handshakes = parse_server_trace(trace)
    probe.client_hellos = len(handshakes)
    if handshakes:
        probe.offered_groups = handshakes[0]["offered"]
        probe.psk_modes = handshakes[0].get("psk_modes")
        probe.client_shares = [h["client_shares"] for h in handshakes if h.get("client_shares")]
        first = handshakes[0]
        if "client_signature" in first:
            probe.client_auth = first["client_signature"]
        elif first.get("client_certificate") is False:
            probe.client_auth = "no certificate"
        elif first.get("client_certificate"):
            probe.client_auth = "certificate without CertificateVerify"
    completed = [h for h in handshakes if h["completed"]]
    if completed:
        first = completed[0]
        probe.handshake_ok = True
        probe.protocol = "TLSv1.3" if first["tls13"] else first.get("version", "TLSv1.2 or older")
        probe.group = first["group"]
        probe.signature = first.get("signature")
        probe.hello_retry_request = bool(first.get("hello_retry_request"))
        probe.other_groups = [h["group"] or "unknown" for h in completed[1:]]
    elif handshakes:
        probe.errors.append(f"the server received {len(handshakes)} ClientHello(s) but no "
                            "handshake completed")
    else:
        probe.errors.append("the server never received a ClientHello from the application")
    for line in trace.splitlines():
        if re.search(r":error:|description=(?!close notify)", line):
            probe.errors.append(line.strip())
    probe.raw_tail = "\n".join(trace.strip().splitlines()[-25:])
