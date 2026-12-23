"""Known-answer tests (KAT) of the primitives behind the hybrid key exchange.

The handshake checks catch an implementation that derives a different shared
secret than the reference peers. They cannot catch bugs that honest peers
never trigger: an encapsulation key that should have been rejected, a
modified ciphertext that must be answered by implicit rejection, a low-order
X25519 public key. Those need known-answer tests: fixed inputs with known
outputs, here from Project Wycheproof (kat/vectors/wycheproof). The way the
hybrids join the two secrets (X25519MLKEM768 in TLS, mlkem768x25519-sha256 in
SSH) has its own vectors in kat/vectors/combiner, with every expected value
computed by OpenSSL 3.5 (tools/gen_combiner_vectors.py).

pqassay never computes any of these values itself. The application exposes
the code under test through a small harness program (the `kat:` section of
pqassay.yml) that answers JSON requests on stdin; see docs/checks.md. The harness
runs with no network, a read-only file system and no capabilities.
"""

from __future__ import annotations

import hashlib
import json
from dataclasses import dataclass, field
from pathlib import Path

import dockerops
from pq_errors import InfraError
from pq_result import CheckResult
from pq_sandbox import _hardened_run_args

VECTOR_DIR = Path(__file__).resolve().parent.parent / "kat" / "vectors" / "wycheproof"
COMBINER_DIR = VECTOR_DIR.parent / "combiner"
WYCHEPROOF_COMMIT = "cb2308fa39a7451e03405ef4796d62dc9924d82d"
HARNESS_TIMEOUT_S = 120
# Mismatches listed per check in the report.
MAX_LISTED = 10


@dataclass(frozen=True)
class KatSuite:
    """One KAT check: a Wycheproof file and how its tests map to requests."""

    id: str
    title: str
    file: str
    op: str
    inputs: dict[str, str]      # request field -> Wycheproof test field
    outputs: dict[str, str]     # response field -> Wycheproof test field
    why: str
    source: str = "wycheproof"  # wycheproof | combiner (the vector directory)
    group: str = ""             # only this testGroups type, if set


def mlkem_suites(size: int) -> list[KatSuite]:
    """The three ML-KEM checks of one parameter set (FIPS 203)."""
    name = f"ML-KEM-{size}"
    return [
        KatSuite(
            id=f"mlkem{size}-keygen", file=f"mlkem_{size}_keygen_seed_test.json",
            op=f"mlkem{size}.keygen", title=f"{name} key generation (Wycheproof)",
            inputs={"seed": "seed"}, outputs={"ek": "ek"},
            why="The encapsulation key derived from a 64-byte seed (d || z) must match FIPS "
                "203. A wrong seed layout or byte order gives keys that no other "
                "implementation can use."),
        KatSuite(
            id=f"mlkem{size}-encaps", file=f"mlkem_{size}_encaps_test.json",
            op=f"mlkem{size}.encaps", title=f"{name} encapsulation (Wycheproof)",
            inputs={"ek": "ek", "m": "m"}, outputs={"c": "c", "k": "K"},
            why="Encapsulation with fixed randomness must give the FIPS 203 ciphertext and "
                "shared secret, and must reject encapsulation keys that fail the modulus "
                "check (FIPS 203, section 7.2) or have the wrong length."),
        KatSuite(
            id=f"mlkem{size}-decaps", file=f"mlkem_{size}_test.json",
            op=f"mlkem{size}.decaps", title=f"{name} decapsulation (Wycheproof)",
            inputs={"seed": "seed", "c": "c"}, outputs={"k": "K"},
            why="Decapsulation must return the FIPS 203 shared secret, including the "
                "implicit-rejection secret for modified ciphertexts, and reject malformed "
                "keys and ciphertexts."),
    ]


# ML-KEM-768 is the one in X25519MLKEM768 and mlkem768x25519-sha256; 1024 is
# in CNSA 2.0 and the NIST-curve hybrids (SecP384r1MLKEM1024,
# mlkem1024nistp384-sha384); 512 is in FIPS 203 but no hybrid uses it. A
# harness answers "unsupported" for the sizes it does not implement.
SUITES = [
    *mlkem_suites(768),
    *mlkem_suites(1024),
    *mlkem_suites(512),
    KatSuite(
        id="x25519", file="x25519_test.json", op="x25519",
        title="X25519 (Wycheproof)",
        inputs={"private": "private", "public": "public"}, outputs={"shared": "shared"},
        why="The classical half of the hybrid: RFC 7748 X25519, including twist points, "
            "non-canonical and low-order public keys."),
]


def combiner_suites(op: str, file: str, name: str, secret: str) -> list[KatSuite]:
    """The two checks of one hybrid combiner: the client side (decapsulation)
    and the server side (encapsulation)."""
    refuse = ("It must also refuse low-order X25519 public keys (the X25519 secret is all "
              "zero; RFC 8446 section 7.4.2, RFC 8731 section 3) and shares of the wrong "
              "length.")
    return [
        KatSuite(
            id=f"{op}-decaps", file=file, op=f"{op}.decaps", source="combiner",
            group="HybridDecaps", title=f"{name} combiner, client side (OpenSSL 3.5 vectors)",
            inputs={"seed": "seed", "x25519_private": "x25519_private", "share": "share"},
            outputs={"k": "k"},
            why=f"The client splits the server's share into the ML-KEM-768 ciphertext and the "
                f"X25519 public key, in that order, and the shared secret is {secret}. A "
                f"swapped order or a different hash gives a secret no other implementation "
                f"derives. A modified ML-KEM ciphertext must give the implicit-rejection "
                f"secret, not an error. {refuse}"),
        KatSuite(
            id=f"{op}-encaps", file=file, op=f"{op}.encaps", source="combiner",
            group="HybridEncaps", title=f"{name} combiner, server side (OpenSSL 3.5 vectors)",
            inputs={"client_share": "client_share", "m": "m",
                    "x25519_private": "x25519_private"},
            outputs={"server_share": "server_share", "k": "k"},
            why=f"The server splits the client's share into the ML-KEM-768 encapsulation key "
                f"and the X25519 public key, answers with the ML-KEM ciphertext followed by its "
                f"X25519 public key, and the shared secret is {secret}. {refuse} Encapsulation "
                f"keys that fail the FIPS 203 modulus check must be refused."),
    ]


SUITES += [
    *combiner_suites("x25519mlkem768", "x25519mlkem768_test.json", "TLS X25519MLKEM768",
                     "the ML-KEM-768 secret followed by the X25519 secret"),
    *combiner_suites("mlkem768x25519-sha256", "mlkem768x25519_sha256_test.json",
                     "SSH mlkem768x25519-sha256",
                     "SHA-256 of the ML-KEM-768 secret followed by the X25519 secret "
                     "(RFC 10042)"),
]


class VectorError(InfraError):
    """A vendored vector file is missing or does not match SHA256SUMS."""


def load_vectors(directory: Path = VECTOR_DIR,
                 combiner_directory: Path = COMBINER_DIR) -> dict[str, dict]:
    """Load the vector files, refusing any that do not match SHA256SUMS."""
    directories = {"wycheproof": directory, "combiner": combiner_directory}
    sums: dict[str, dict[str, str]] = {}
    for source, path in directories.items():
        sums[source] = {}
        for line in (path / "SHA256SUMS").read_text().splitlines():
            digest, name = line.split(maxsplit=1)
            sums[source][name.lstrip("*")] = digest
    vectors = {}
    for suite in SUITES:
        if suite.file in vectors:
            continue
        data = (directories[suite.source] / suite.file).read_bytes()
        if hashlib.sha256(data).hexdigest() != sums[suite.source].get(suite.file):
            raise VectorError(
                f"{suite.file} does not match kat/vectors/{suite.source}/SHA256SUMS")
        vectors[suite.file] = json.loads(data)
    return vectors


@dataclass
class KatCase:
    suite: KatSuite
    tc_id: int
    result: str                 # valid | invalid | acceptable
    flags: list[str]
    comment: str
    request: dict
    expected: dict


def build_cases(vectors: dict[str, dict]) -> list[KatCase]:
    cases = []
    for suite in SUITES:
        for group in vectors[suite.file]["testGroups"]:
            if suite.group and group.get("type") != suite.group:
                continue
            for test in group["tests"]:
                rid = f"{suite.id}/{test['tcId']}"
                request = {"id": rid, "op": suite.op}
                request.update({k: test.get(v, "") for k, v in suite.inputs.items()})
                expected = {k: test.get(v, "") for k, v in suite.outputs.items()}
                cases.append(KatCase(suite, test["tcId"], test["result"],
                                     list(test.get("flags", [])), test.get("comment", ""),
                                     request, expected))
    return cases


def run_harness(image: str, cases: list[KatCase]) -> tuple[dict[str, dict], int, str]:
    """Send every request in one run; (responses by id, exit code, stderr tail)."""
    stdin = "".join(json.dumps(c.request, separators=(",", ":")) + "\n" for c in cases)
    proc = dockerops.docker("run", "--rm", "--interactive", "--network", "none",
                            *_hardened_run_args(), image,
                            stdin=stdin, timeout=HARNESS_TIMEOUT_S, check=False)
    responses = {}
    for line in proc.stdout.splitlines():
        line = line.strip()
        if not line.startswith("{"):
            continue
        try:
            data = json.loads(line)
        except ValueError:
            continue
        if isinstance(data, dict) and isinstance(data.get("id"), str):
            responses[data["id"]] = data
    tail = "\n".join(proc.stderr.strip().splitlines()[-15:])
    return responses, proc.returncode, tail


def judge(case: KatCase, response: dict | None) -> str | None:
    """None if the response is right, otherwise what is wrong."""
    if response is None:
        return "no response"
    if response.get("unsupported") is True:
        return "unsupported"
    rejected = "error" in response
    if case.result == "invalid":
        return None if rejected else "accepted an input that must be rejected"
    if rejected:
        if case.result == "acceptable":
            return None
        return f"rejected a valid input: {str(response['error'])[:200]}"
    for name, want in case.expected.items():
        got = response.get(name)
        if not isinstance(got, str) or got.lower() != want.lower():
            return f"wrong {name}"
    return None


@dataclass
class KatProbe:
    """What the report shows about one KAT check (the "probe" of a check)."""

    peer: str
    role: str = "kat"
    peer_args: list[str] = field(default_factory=list)
    peer_desc: str = ""
    peer_version: str = ""
    handshake_ok: bool = False      # the harness answered the requests
    tested: int = 0
    passed: int = 0
    failed: int = 0
    errors: list[str] = field(default_factory=list)
    app_exit: int | None = None
    app_output: str = ""


def evaluate(suite: KatSuite, cases: list[KatCase], responses: dict[str, dict],
             app_exit: int, app_output: str) -> CheckResult | None:
    """The check for one suite, or None when the harness does not implement it."""
    own = [c for c in cases if c.suite is suite]
    verdicts = [(c, judge(c, responses.get(c.request["id"]))) for c in own]
    if all(v == "unsupported" for _, v in verdicts):
        return None
    if suite.source == "combiner":
        peer, version = "combiner", "OpenSSL 3.5 combiner vectors"
        desc = f"pqassay combiner vectors `{suite.file}` (expected values from OpenSSL 3.5)"
    else:
        peer, version = "wycheproof", f"Wycheproof {WYCHEPROOF_COMMIT[:12]}"
        desc = f"Wycheproof `{suite.file}`"
    probe = KatProbe(peer=peer, peer_version=version, peer_desc=desc, tested=len(own),
                     app_exit=app_exit, app_output=app_output)
    bad = [(c, v) for c, v in verdicts if v is not None]
    probe.handshake_ok = any(responses.get(c.request["id"]) for c in own)
    probe.failed, probe.passed = len(bad), len(own) - len(bad)
    for c, verdict in bad[:MAX_LISTED]:
        label = ", ".join(filter(None, [c.comment, *c.flags])) or c.result
        probe.errors.append(f"tcId {c.tc_id} ({c.result}; {label}): {verdict}")
    if len(bad) > MAX_LISTED:
        probe.errors.append(f"... and {len(bad) - MAX_LISTED} more")
    if not bad:
        return CheckResult(f"kat.{suite.id}", suite.title, "pass",
                           f"All {len(own)} test vectors passed.", "", _asdict(probe))
    kinds = {v for _, v in bad}
    accepted = sum(v.startswith("accepted") for _, v in bad)
    summary = f"{len(bad)} of {len(own)} test vectors failed"
    if accepted:
        summary += f" ({accepted} invalid inputs accepted)"
    details = suite.why + " "
    if "no response" in kinds:
        details += ("The harness did not answer every request: it must print one JSON line "
                    "per request, with the request's id. ")
    if "unsupported" in kinds:
        details += ("The harness answered some requests of this operation as unsupported; "
                    "an operation must be supported for every input or for none. ")
    return CheckResult(f"kat.{suite.id}", suite.title, "fail", summary + ".",
                       details.strip(), _asdict(probe))


def _asdict(probe: KatProbe) -> dict:
    from dataclasses import asdict
    return asdict(probe)


def vectors_label(checks: list[CheckResult]) -> str:
    """The vector sets a run used, for the report's environment section."""
    label = f"Wycheproof {WYCHEPROOF_COMMIT[:12]}"
    if any(c.probe.get("peer") == "combiner" for c in checks):
        label += " and OpenSSL 3.5 combiner vectors"
    return label


def run_kat(app_image: str) -> list[CheckResult]:
    cases = build_cases(load_vectors())
    responses, app_exit, app_output = run_harness(app_image, cases)
    dockerops.log(f"kat: {len(responses)} of {len(cases)} requests answered, exit {app_exit}")
    checks = [r for s in SUITES if (r := evaluate(s, cases, responses, app_exit, app_output))]
    if not checks:
        probe = KatProbe(peer="wycheproof", peer_desc="Wycheproof", app_exit=app_exit,
                         app_output=app_output, handshake_ok=bool(responses))
        checks.append(CheckResult(
            "kat.harness", "Known-answer test harness", "fail",
            "The harness implements none of the operations.",
            "Every request was answered as unsupported or not at all. The harness must "
            "implement at least one operation; see the known-answer test section of docs/checks.md.",
            _asdict(probe)))
    return checks
