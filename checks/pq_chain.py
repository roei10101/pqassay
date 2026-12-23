"""The certificate chain check: the chain a client without ML-DSA gets (a
browser today), parsed from `openssl x509 -text`, and judged for expiry,
weak keys and signatures, and Chrome's distrust of P-256 CA keys.

Moved out of pqassay.py unchanged. pqassay.py re-exports every name; tests
patch run_chain_probe as pq_chain.run_chain_probe.
"""

from __future__ import annotations

import calendar
import re
import time
from dataclasses import asdict

import dockerops
from pq_constants import CLASSICAL_SIGALGS, PROBE_TIMEOUT_S
from pq_probes import Probe, _mtls_identity_args, parse_s_client
from pq_result import CheckResult
from pq_starttls import starttls_args

__all__ = [
    "CHAIN_MAX_CERTS",
    "CHAIN_SCRIPT",
    "CHAIN_CERT_MARKER",
    "CHAIN_END_MARKER",
    "_cert_field",
    "_cert_time",
    "_epoch",
    "parse_certificate_text",
    "parse_chain_output",
    "run_chain_probe",
    "CHROME_P256_CA_DISTRUST",
    "CERT_EXPIRY_WARN_DAYS",
    "WEAK_SIGNATURE_RE",
    "_cert_label",
    "chain_needs_check",
    "check_certificate_chain",
]


# Prints every certificate the server sends to a client without ML-DSA, the
# way a browser sees the chain today, as `openssl x509 -text` without the hex
# dumps. Arguments: host, port, then extra s_client arguments.
CHAIN_MAX_CERTS = 10
CHAIN_SCRIPT = r"""set -u
host=$1; port=$2; shift 2
openssl s_client -connect "$host:$port" -servername "$host" -showcerts "$@" \
  </dev/null >/tmp/chain.txt 2>/tmp/chain.err
awk '/-----BEGIN CERTIFICATE-----/{n++; f="/tmp/cert" n ".pem"}
     f{print > f}
     /-----END CERTIFICATE-----/{close(f); f=""}' /tmp/chain.txt
i=1
while [ -f "/tmp/cert$i.pem" ] && [ "$i" -le {CHAIN_MAX_CERTS} ]; do
  echo "=== pqassay certificate $i"
  openssl x509 -in "/tmp/cert$i.pem" -noout -text -nameopt RFC2253 \
    -certopt no_sigdump,no_serial,no_version | grep -v '^ *[0-9a-f][0-9a-f]:'
  i=$((i+1))
done
echo "=== pqassay s_client"
cat /tmp/chain.txt /tmp/chain.err | grep -v '^[A-Za-z0-9+/=]*$'
""".replace("{CHAIN_MAX_CERTS}", str(CHAIN_MAX_CERTS))
CHAIN_CERT_MARKER = "=== pqassay certificate "
CHAIN_END_MARKER = "=== pqassay s_client"


def _cert_field(text: str, pattern: str) -> str | None:
    match = re.search(pattern, text, re.MULTILINE)
    return match.group(1).strip() if match else None


def _cert_time(value: str | None) -> str | None:
    """OpenSSL's "Jan  6 18:41:49 2027 GMT" as ISO 8601 UTC, or None."""
    if not value:
        return None
    try:
        parsed = time.strptime(" ".join(value.split()), "%b %d %H:%M:%S %Y %Z")
    except ValueError:
        return None
    return time.strftime("%Y-%m-%dT%H:%M:%SZ", parsed)


def _epoch(iso: str) -> int:
    return calendar.timegm(time.strptime(iso, "%Y-%m-%dT%H:%M:%SZ"))


def parse_certificate_text(text: str) -> dict:
    """The facts the chain check needs from one `openssl x509 -text` dump:
    subject, issuer, key ("EC P-256", "RSA 2048", "ML-DSA-65", "ED25519"),
    signature algorithm, notBefore and notAfter (ISO 8601, UTC, None if
    unreadable) and whether it is a CA."""
    # [ \t]*, not \s*: an empty name must not run on into the next line.
    subject = _cert_field(text, r"^\s*Subject:[ \t]*(.*)$") or ""
    issuer = _cert_field(text, r"^\s*Issuer:[ \t]*(.*)$") or ""
    algorithm = _cert_field(text, r"^\s*Public Key Algorithm:\s*(.*)$") or "unknown"
    bits = _cert_field(text, r"Public-Key: \((\d+) bit\)")
    curve = _cert_field(text, r"^\s*NIST CURVE:\s*(.*)$") or _cert_field(
        text, r"^\s*ASN1 OID:\s*(.*)$")
    if algorithm == "id-ecPublicKey":
        key = f"EC {curve or 'unknown curve'}"
    elif algorithm in ("rsaEncryption", "rsassaPss"):
        key = f"RSA {bits or '?'}"
    else:
        key = algorithm
    return {
        "subject": subject, "issuer": issuer, "key": key,
        "key_bits": int(bits) if bits else None,
        "signature": _cert_field(text, r"^\s*Signature Algorithm:\s*(.*)$") or "unknown",
        "not_before": _cert_time(_cert_field(text, r"^\s*Not Before\s*:\s*(.*)$")),
        "not_after": _cert_time(_cert_field(text, r"^\s*Not After\s*:\s*(.*)$")),
        "ca": bool(re.search(r"^\s*CA:TRUE", text, re.MULTILINE)),
        "self_signed": bool(subject) and subject == issuer,
    }


def parse_chain_output(output: str) -> tuple[list[dict], str]:
    """Split CHAIN_SCRIPT output into the parsed certificates (leaf first)
    and the s_client part."""
    head, _, s_client = output.partition(CHAIN_END_MARKER)
    certs = [parse_certificate_text(part) for part in head.split(CHAIN_CERT_MARKER)[1:]]
    return certs, s_client


def run_chain_probe(network: str, ref_image: str, host: str, port: int,
                    starttls: str | None = None) -> Probe:
    """The certificate chain a client without ML-DSA gets, e.g. a browser.
    With starttls, the connection is upgraded first like every OpenSSL probe.
    In mTLS mode the probe presents the classical client certificate, so a
    server that aborts handshakes without one still shows its chain."""
    tls = starttls_args(starttls)
    probe = Probe(peer="reference",
                  peer_args=[*tls, "-showcerts", "-sigalgs", CLASSICAL_SIGALGS])
    probe.peer_desc = ("OpenSSL 3.5 `s_client -showcerts` with classical signature "
                       "algorithms only, like today's browsers")
    volume, cert_args = _mtls_identity_args("classical")
    proc = dockerops.docker_run_probe("--network", network, "--cap-drop", "ALL",
                                      "--security-opt", "no-new-privileges", "--read-only",
                                      "--tmpfs", "/tmp", *volume, "--entrypoint", "bash", ref_image,
                                      "-c", CHAIN_SCRIPT, "chain-probe", host, str(port),
                                      *tls, "-sigalgs", CLASSICAL_SIGALGS, *cert_args,
                                      timeout=PROBE_TIMEOUT_S)
    probe.chain, s_client = parse_chain_output(proc.stdout + "\n" + proc.stderr)
    parse_s_client(s_client, probe)
    return probe


# Chrome's plan for ECDSA P-256 CA keys, from Google's post "Keeping HTTPS
# connections safe in Chrome" (December 2026): chains to a Chrome Root Store
# root through a P-256 CA key get a full-page warning from this date.
# Locally trusted private PKIs are exempt.
CHROME_P256_CA_DISTRUST = "2027-03-15"
# The leaf warns when less than this many days, or less than a third of
# its lifetime, is left, whichever is shorter: a 90-day certificate warns at
# 14 days, a 6-day one (Let's Encrypt short-lived) at 2 days, so certificates
# that renew on schedule never warn.
CERT_EXPIRY_WARN_DAYS = 14
WEAK_SIGNATURE_RE = re.compile(r"sha1|md5|md2", re.IGNORECASE)


def _cert_label(index: int, cert: dict) -> str:
    kind = "leaf" if index == 0 else ("CA" if cert.get("ca") else "certificate")
    return f"#{index + 1} ({kind}, {cert.get('subject') or 'no subject'})"


def chain_needs_check(chain: list[dict]) -> bool:
    """A lone self-signed certificate is a test setup, not a chain anyone
    trusts publicly; the chain check has nothing to judge there."""
    return len(chain) > 1 or (len(chain) == 1 and not chain[0].get("self_signed"))


def check_certificate_chain(p: Probe, strict: bool = False,
                            now: float | None = None) -> CheckResult:
    """Judge the chain a browser gets: expired or weak certificates fail,
    a P-256 CA key (Chrome distrust from 2027-03-15) warns, or fails with
    strict. Run only when chain_needs_check(p.chain)."""
    title = "Server: Certificate chain (expiry, key sizes, Chrome P-256 CA distrust)"
    now = time.time() if now is None else now
    chain = p.chain
    failures, warnings, notes = [], [], []
    for index, cert in enumerate(chain):
        label = _cert_label(index, cert)
        starts, expires = cert.get("not_before"), cert.get("not_after")
        if not starts or not expires:
            notes.append(f"The validity period of {label} could not be read, so its expiry "
                         "was not checked.")
        else:
            left = _epoch(expires) - now
            lifetime = _epoch(expires) - _epoch(starts)
            threshold = min(CERT_EXPIRY_WARN_DAYS * 86400, lifetime / 3)
            if left < 0:
                failures.append(f"{label} expired on {expires}.")
            elif _epoch(starts) > now:
                failures.append(f"{label} is not valid before {starts}.")
            elif index == 0 and left < threshold:
                warnings.append(f"{label} expires on {expires}, with less than a third of "
                                f"its lifetime or {CERT_EXPIRY_WARN_DAYS} days left; check "
                                "that renewal works.")
        bits = cert.get("key_bits")
        if cert.get("key", "").startswith("RSA") and bits is not None and bits < 2048:
            failures.append(f"{label} has an RSA {bits}-bit key; "
                            "browsers and the CA/Browser Forum require at least 2048 bits.")
        if WEAK_SIGNATURE_RE.search(cert.get("signature", "")) and not cert.get("self_signed"):
            failures.append(f"{label} is signed with {cert['signature']}, which browsers "
                            "no longer accept.")
        if not cert.get("issuer"):
            failures.append(f"{label} has an empty issuer name. RFC 5280 (section 4.1.2.4) "
                            "requires one, and Java clients refuse to parse such a "
                            "certificate; give it an issuer (for a self-signed certificate, "
                            "a subject such as CN=<host name>).")
        if index > 0 and cert.get("key") == "EC P-256":
            warnings.append(f"{label} is a CA with an ECDSA P-256 key.")
    top = chain[-1] if chain else {}
    if (chain and not top.get("self_signed") and top.get("signature") == "ecdsa-with-SHA256"
            and not any(i > 0 and c.get("key") == "EC P-256" for i, c in enumerate(chain))):
        warnings.append(f"{_cert_label(len(chain) - 1, top)} is signed with ecdsa-with-SHA256 by "
                        f"{top.get('issuer') or 'a CA'} that the server does not send; that CA "
                        "probably has an ECDSA P-256 key (SHA-256 is the hash that goes with "
                        "P-256; P-384 CAs normally sign with SHA-384).")
    p256 = any("P-256" in w or "ecdsa-with-SHA256" in w for w in warnings)
    listing = "\n".join(
        f"- {_cert_label(i, c)}: key {c.get('key')}, signed with {c.get('signature')}, "
        f"valid until {c.get('not_after') or 'unknown'}"
        for i, c in enumerate(chain))
    mldsa = any("ML-DSA" in (c.get("key") or "") for c in chain)
    readiness = ("A certificate in this chain uses ML-DSA."
                 if mldsa else
                 "No certificate in this chain uses ML-DSA, as expected today: no public CA "
                 "issues ML-DSA certificates yet, and browsers cannot verify them.")
    if failures:
        status = "fail"
        summary = failures[0] if len(failures) == 1 else \
            f"{len(failures)} problems in the certificate chain, starting with: {failures[0]}"
    elif warnings:
        status = "fail" if strict else "warn"
        summary = warnings[0]
    else:
        status = "pass"
        count = f"{len(chain)} certificates" if len(chain) != 1 else "1 certificate"
        summary = (f"{count} checked: all within their validity period, no weak key or "
                   "signature, no ECDSA P-256 CA key.")
    parts = [f"The chain the server sends to a client without ML-DSA:\n{listing}"]
    if failures:
        parts.append("Failures:\n" + "\n".join(f"- {f}" for f in failures))
    if warnings:
        parts.append("Warnings:\n" + "\n".join(f"- {w}" for w in warnings))
    if p256:
        parts.append(
            f"Chrome plans to stop trusting ECDSA P-256 CA keys on {CHROME_P256_CA_DISTRUST} "
            "and to show a full-page warning for sites whose certificate chains through one. "
            "This applies to chains that end at a root in the Chrome Root Store; Chrome will not "
            "block P-256 CAs of locally trusted private PKIs, so if this server uses a private "
            "CA, this warning does not apply to it. Fix: get the certificate from a CA whose "
            "keys are not P-256 (Google suggests a CNSA 1.0 compliant one, i.e. P-384 or "
            "RSA 3072 or larger), and reissue the chain. "
            + ("This repository sets 'strict: true', so it is a failure." if strict else
               "It is a warning; set 'strict: true' in pqassay.yml to fail on it."))
    parts.append(readiness)
    if len(chain) >= CHAIN_MAX_CERTS:
        notes.append(f"Only the first {CHAIN_MAX_CERTS} certificates the server sent were "
                     "checked.")
    parts += notes
    return CheckResult("server.certificate-chain", title, status, summary,
                       "\n\n".join(parts), asdict(p))
