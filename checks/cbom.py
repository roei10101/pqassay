"""CycloneDX CBOM (cryptography bill of materials) from a pqassay result.

The CBOM lists the cryptography the application under test was *observed*
to use: the protocols it spoke in each role, the key exchange groups and
methods it negotiated with each reference peer, the groups it offered or
accepted where pqassay saw them, and the handshake signature the application
made (server role) or verified (client role). It
is evidence from a test run, not a static inventory of the source tree:
an algorithm the application supports but that no peer ended up using is
only listed if it was seen in an offer. Algorithms the known-answer tests
exercised are listed with the result of each suite.

Each component's properties say which checks and peers the observation
comes from, and metadata.properties records every check's status and the
version of every peer, so an auditor can see what was tested and against
what. Format: CycloneDX 1.7 (https://cyclonedx.org/docs/1.7/json/).

Modelling choices (CycloneDX has no dedicated field for hybrids):
a hybrid group such as X25519MLKEM768 is one algorithm with primitive
"kem", algorithmFamily "ML-KEM", the ML-KEM parameter set, the classical
curve in ellipticCurve and the ML-KEM security category; its description
names both parts. Security levels are the usual published estimates:
NIST categories from FIPS 203 and FIPS 204, classical bits from NIST SP
800-57 Part 1 for elliptic curves and from RFC 7919 for the ffdhe groups.
"""

from __future__ import annotations

import re
import uuid
from datetime import datetime, timezone

SPEC_VERSION = "1.7"


def _alg(primitive, family=None, param=None, curve=None, pq=None, classical=None,
         description=None):
    props = {"primitive": primitive}
    if family:
        props["algorithmFamily"] = family
    if param:
        props["parameterSetIdentifier"] = param
    if curve:
        props["ellipticCurve"] = curve
    if classical is not None:
        props["classicalSecurityLevel"] = classical
    if pq is not None:
        props["nistQuantumSecurityLevel"] = pq
    return props, description


_X25519 = "other/Curve25519"
_X448 = "other/Curve448"
_P256, _P384, _P521 = "nist/P-256", "nist/P-384", "nist/P-521"

# TLS named groups, by the names TLS stacks report (aliases included).
TLS_GROUPS = {
    "X25519MLKEM768": _alg("kem", "ML-KEM", "768", _X25519, 3, 128,
                           "Hybrid of ML-KEM-768 and X25519 (draft-ietf-tls-ecdhe-mlkem)"),
    "SecP256r1MLKEM768": _alg("kem", "ML-KEM", "768", _P256, 3, 128,
                              "Hybrid of ML-KEM-768 and ECDH P-256 (draft-ietf-tls-ecdhe-mlkem)"),
    "SecP384r1MLKEM1024": _alg("kem", "ML-KEM", "1024", _P384, 5, 192,
                               "Hybrid of ML-KEM-1024 and ECDH P-384 (draft-ietf-tls-ecdhe-mlkem)"),
    "MLKEM512": _alg("kem", "ML-KEM", "512", pq=1, description="ML-KEM-512 (FIPS 203)"),
    "MLKEM768": _alg("kem", "ML-KEM", "768", pq=3, description="ML-KEM-768 (FIPS 203)"),
    "MLKEM1024": _alg("kem", "ML-KEM", "1024", pq=5, description="ML-KEM-1024 (FIPS 203)"),
    "X25519": _alg("key-agree", "ECDH", curve=_X25519, pq=0, classical=128),
    "X448": _alg("key-agree", "ECDH", curve=_X448, pq=0, classical=224),
    "secp256r1": _alg("key-agree", "ECDH", curve=_P256, pq=0, classical=128),
    "secp384r1": _alg("key-agree", "ECDH", curve=_P384, pq=0, classical=192),
    "secp521r1": _alg("key-agree", "ECDH", curve=_P521, pq=0, classical=256),
    "ffdhe2048": _alg("key-agree", "FFDH", "2048", pq=0, classical=103),
    "ffdhe3072": _alg("key-agree", "FFDH", "3072", pq=0, classical=125),
    "ffdhe4096": _alg("key-agree", "FFDH", "4096", pq=0, classical=150),
    "ffdhe6144": _alg("key-agree", "FFDH", "6144", pq=0, classical=175),
    "ffdhe8192": _alg("key-agree", "FFDH", "8192", pq=0, classical=192),
}
TLS_GROUP_ALIASES = {"prime256v1": "secp256r1", "P-256": "secp256r1", "P-384": "secp384r1",
                     "P-521": "secp521r1", "x25519": "X25519", "x448": "X448"}

# SSH key exchange methods (RFC 10042, RFC 8731, RFC 9142, OpenSSH names).
SSH_KEX = {
    "mlkem768x25519-sha256": _alg(
        "kem", "ML-KEM", "768", _X25519, 3, 128,
        "Hybrid of ML-KEM-768 and X25519 with SHA-256 (RFC 10042)"),
    "mlkem768nistp256-sha256": _alg(
        "kem", "ML-KEM", "768", _P256, 3, 128,
        "Hybrid of ML-KEM-768 and ECDH P-256 with SHA-256"),
    "mlkem1024nistp384-sha384": _alg(
        "kem", "ML-KEM", "1024", _P384, 5, 192,
        "Hybrid of ML-KEM-1024 and ECDH P-384 with SHA-384"),
    # Streamlined NTRU Prime has no NIST security category.
    "sntrup761x25519-sha512": _alg(
        "kem", curve=_X25519, classical=128,
        description="Hybrid of Streamlined NTRU Prime sntrup761 and X25519 with SHA-512"),
    "curve25519-sha256": _alg("key-agree", "ECDH", curve=_X25519, pq=0, classical=128),
    "curve448-sha512": _alg("key-agree", "ECDH", curve=_X448, pq=0, classical=224),
    "ecdh-sha2-nistp256": _alg("key-agree", "ECDH", curve=_P256, pq=0, classical=128),
    "ecdh-sha2-nistp384": _alg("key-agree", "ECDH", curve=_P384, pq=0, classical=192),
    "ecdh-sha2-nistp521": _alg("key-agree", "ECDH", curve=_P521, pq=0, classical=256),
    "diffie-hellman-group1-sha1": _alg("key-agree", "FFDH", "1024", pq=0, classical=80),
    "diffie-hellman-group14-sha1": _alg("key-agree", "FFDH", "2048", pq=0, classical=112),
    "diffie-hellman-group14-sha256": _alg("key-agree", "FFDH", "2048", pq=0, classical=112),
    "diffie-hellman-group16-sha512": _alg("key-agree", "FFDH", "4096", pq=0, classical=152),
    "diffie-hellman-group18-sha512": _alg("key-agree", "FFDH", "8192", pq=0, classical=200),
}

# TLS 1.3 signature schemes as OpenSSL's s_client reports them.
SIGNATURES = {
    "mldsa44": _alg("signature", "ML-DSA", "44", pq=2, description="ML-DSA-44 (FIPS 204)"),
    "mldsa65": _alg("signature", "ML-DSA", "65", pq=3, description="ML-DSA-65 (FIPS 204)"),
    "mldsa87": _alg("signature", "ML-DSA", "87", pq=5, description="ML-DSA-87 (FIPS 204)"),
    "ecdsa_secp256r1_sha256": _alg("signature", "ECDSA", curve=_P256, pq=0, classical=128),
    "ecdsa_secp384r1_sha384": _alg("signature", "ECDSA", curve=_P384, pq=0, classical=192),
    "ecdsa_secp521r1_sha512": _alg("signature", "ECDSA", curve=_P521, pq=0, classical=256),
    "ed25519": _alg("signature", "EdDSA", curve="other/Ed25519", pq=0, classical=128),
    "ed448": _alg("signature", "EdDSA", curve="other/Ed448", pq=0, classical=224),
}
for _bits in ("256", "384", "512"):
    SIGNATURES[f"rsa_pss_rsae_sha{_bits}"] = _alg("signature", "RSASSA-PSS", pq=0)
    SIGNATURES[f"rsa_pss_pss_sha{_bits}"] = _alg("signature", "RSASSA-PSS", pq=0)
    SIGNATURES[f"rsa_pkcs1_sha{_bits}"] = _alg("signature", "RSASSA-PKCS1", pq=0)

# What older OpenSSL versions (3.0) print as "Peer signature type": the
# family only. Merged into the precise scheme of the same family when the
# run saw exactly one (the same certificate seen by a newer peer).
GENERIC_SIGNATURES = {
    "ECDSA": _alg("signature", "ECDSA"),
    "RSA-PSS": _alg("signature", "RSASSA-PSS", pq=0),
    "RSA": _alg("signature", "RSASSA-PKCS1", pq=0),
    "Ed25519": _alg("signature", "EdDSA", curve="other/Ed25519", pq=0, classical=128),
    "Ed448": _alg("signature", "EdDSA", curve="other/Ed448", pq=0, classical=224),
}

# Known-answer test suites (checks/kat.py) -> the algorithm they verify and
# the CycloneDX crypto function the suite exercises.
KAT_FUNCTIONS = {"keygen": "keygen", "encaps": "encapsulate", "decaps": "decapsulate"}
KAT_LEVELS = {"512": 1, "768": 3, "1024": 5}


def _kat_component(suite: str) -> tuple[str, dict, str | None] | None:
    """(bom-ref, component, crypto function) for a KAT suite id such as
    "mlkem768-encaps" or "x25519"; None for suites this table does not know."""
    m = re.fullmatch(r"mlkem(512|768|1024)-(keygen|encaps|decaps)", suite)
    if m:
        size, op = m.groups()
        props = {"primitive": "kem", "algorithmFamily": "ML-KEM",
                 "parameterSetIdentifier": size, "nistQuantumSecurityLevel": KAT_LEVELS[size]}
        name, description, function = f"ML-KEM-{size}", f"ML-KEM-{size} (FIPS 203)", \
            KAT_FUNCTIONS[op]
    elif suite == "x25519":
        props = {"primitive": "key-agree", "algorithmFamily": "ECDH",
                 "ellipticCurve": _X25519, "classicalSecurityLevel": 128,
                 "nistQuantumSecurityLevel": 0}
        name, description, function = "X25519 function", "X25519 (RFC 7748)", None
    else:
        return None
    ref = f"crypto/implementation/{name.split()[0]}"
    return ref, {"type": "cryptographic-asset", "bom-ref": ref, "name": name,
                 "description": f"{description}, as implemented by the application",
                 "cryptoProperties": {"assetType": "algorithm",
                                      "algorithmProperties": props}}, function


ROLE_LABELS = {"server": "application as TLS server", "client": "application as TLS client",
               "ssh-server": "application as SSH server",
               "ssh-client": "application as SSH client"}


def _ssh_name(method: str) -> str:
    return method.removesuffix("@openssh.com").removesuffix("@libssh.org")


def _algorithm_component(kind: str, name: str) -> dict:
    """A cryptographic-asset component for a group, method or signature."""
    if kind == "tls-group":
        canonical = TLS_GROUP_ALIASES.get(name, name)
        known = TLS_GROUPS.get(canonical)
    elif kind == "ssh-kex":
        canonical = name
        known = SSH_KEX.get(_ssh_name(name))
    else:
        canonical = name
        known = SIGNATURES.get(name) or GENERIC_SIGNATURES.get(name)
    props, description = known if known else (
        {"primitive": "signature" if kind == "signature" else "unknown"}, None)
    component = {
        "type": "cryptographic-asset",
        "bom-ref": f"crypto/{kind}/{canonical}",
        "name": canonical,
        "cryptoProperties": {"assetType": "algorithm", "algorithmProperties": dict(props)},
    }
    if description:
        component["description"] = description
    return component


def _short_peer(version: str) -> str:
    """"OpenSSL 3.0.2 15 Mar 2022 (Library: OpenSSL 3.0.2 15 Mar 2022)" -> without
    the library part, which repeats the version."""
    return re.sub(r" \(Library: [^)]*\)", "", version)


def _merge_generic_signatures(algorithms: dict, evidence: dict, protocols: dict) -> None:
    for name in GENERIC_SIGNATURES:
        generic = f"crypto/signature/{name}"
        if generic not in algorithms:
            continue
        family = algorithms[generic]["cryptoProperties"]["algorithmProperties"].get(
            "algorithmFamily")
        precise = [ref for ref, c in algorithms.items() if ref != generic
                   and ref.startswith("crypto/signature/")
                   and c["name"] not in GENERIC_SIGNATURES
                   and c["cryptoProperties"]["algorithmProperties"].get("algorithmFamily")
                   == family]
        if len(precise) != 1:
            continue
        del algorithms[generic]
        for item in evidence.pop(generic, []):
            if item not in evidence.setdefault(precise[0], []):
                evidence[precise[0]].append(item)
        for proto in protocols.values():
            if generic in proto["refs"]:
                proto["refs"].remove(generic)
                if precise[0] not in proto["refs"]:
                    proto["refs"].append(precise[0])


def _version_of(protocol: str | None) -> str | None:
    if not protocol:
        return None
    m = re.fullmatch(r"TLSv(1\.[0-3])", protocol)
    if m:
        return m.group(1)
    return "2.0" if protocol.startswith("SSH-2") else None


def build_cbom(result: dict, application: str = "application under test",
               timestamp: datetime | None = None, serial: str | None = None) -> dict:
    """The CBOM for one pqassay result (the dict written by --json-out)."""
    timestamp = timestamp or datetime.now(timezone.utc)
    env = result.get("environment", {})
    peer_versions = {**env.get("peers", {}), **env.get("ssh_peers", {})}
    algorithms: dict[str, dict] = {}
    evidence: dict[str, list[tuple[str, str]]] = {}
    protocols: dict[str, dict] = {}

    def note(ref: str, name: str, value: str) -> None:
        if (name, value) not in evidence.setdefault(ref, []):
            evidence[ref].append((name, value))

    def algorithm(kind: str, name: str) -> str:
        component = _algorithm_component(kind, name)
        algorithms.setdefault(component["bom-ref"], component)
        return component["bom-ref"]

    kat_vectors = env.get("kat_vectors", "")
    for check in result.get("checks", []):
        if not check["id"].startswith("kat."):
            continue
        known = _kat_component(check["id"].removeprefix("kat."))
        if known is None:
            continue
        ref, component, function = known
        component = algorithms.setdefault(ref, component)
        if function and check["status"] == "pass":
            functions = component["cryptoProperties"]["algorithmProperties"].setdefault(
                "cryptoFunctions", [])
            if function not in functions:
                functions.append(function)
        note(ref, "pqassay:known-answer-test",
             f"{check['id']}: {check['status']}" + (f" ({kat_vectors})" if kat_vectors else ""))

    for check in result.get("checks", []):
        probe = check.get("probe")
        role = check["id"].split(".", 1)[0]
        if not probe or role not in ROLE_LABELS:
            continue
        family = "ssh" if role.startswith("ssh-") else "tls"
        kind = "ssh-kex" if family == "ssh" else "tls-group"
        peer = probe.get("peer_version") or peer_versions.get(check["id"]) \
            or env.get(probe.get("peer", ""), "")
        source = f"{check['id']} ({_short_peer(peer)})" if peer else check["id"]

        # Seen without being negotiated: what the application offered (TLS
        # client role, SSH KEXINIT) and other post-quantum groups a TLS server
        # accepted when probed for them.
        offered = list(probe.get("offered_groups") or [])
        if family == "ssh":
            offered += probe.get("server_kex" if role == "ssh-server" else "client_kex") or []
        for name in offered:
            note(algorithm(kind, name), "pqassay:offered-in", check["id"])
        for name in probe.get("accepted_pq_groups") or []:
            note(algorithm(kind, name), "pqassay:accepted-in", check["id"])

        version = _version_of(probe.get("protocol"))
        if not probe.get("handshake_ok") or version is None:
            continue
        pkey = f"{family}-{version}/{role}"
        proto = protocols.setdefault(pkey, {"refs": [], "suites": {}, "sources": []})
        if check["id"] not in proto["sources"]:
            proto["sources"].append(check["id"])
        refs = []
        if probe.get("group"):
            ref = algorithm(kind, probe["group"])
            note(ref, "pqassay:negotiated-with", source)
            refs.append(ref)
        if probe.get("signature"):
            # Server role: the application signed. Client role: the reference
            # server signed and the application verified the signature.
            ref = algorithm("signature", probe["signature"])
            note(ref, "pqassay:signed-for" if role in ("server", "ssh-server")
                 else "pqassay:verified-in", source)
            refs.append(ref)
        for ref in refs:
            if ref not in proto["refs"]:
                proto["refs"].append(ref)
        if family == "tls" and probe.get("cipher"):
            suite = proto["suites"].setdefault(probe["cipher"], [])
            if probe.get("group") and probe["group"] not in suite:
                suite.append(probe["group"])

    _merge_generic_signatures(algorithms, evidence, protocols)
    components = []
    for pkey, proto in sorted(protocols.items()):
        family_version, role = pkey.split("/")
        family, version = family_version.split("-", 1)
        props: dict = {"type": family, "version": version}
        if proto["suites"]:
            props["cipherSuites"] = [
                {"name": name, **({"tlsGroups": groups} if groups else {})}
                for name, groups in sorted(proto["suites"].items())]
        if proto["refs"]:
            props["cryptoRefArray"] = proto["refs"]
        components.append({
            "type": "cryptographic-asset",
            "bom-ref": f"crypto/protocol/{pkey}",
            "name": f"{'TLS' if family == 'tls' else 'SSH'} {version} ({ROLE_LABELS[role]})",
            "cryptoProperties": {"assetType": "protocol", "protocolProperties": props},
            "properties": [{"name": "pqassay:observed-in", "value": cid}
                           for cid in proto["sources"]],
        })
    for ref in sorted(algorithms):
        component = algorithms[ref]
        if evidence.get(ref):
            component["properties"] = [{"name": n, "value": v} for n, v in evidence[ref]]
        components.append(component)

    metadata_props = [{"name": "pqassay:overall", "value": result.get("overall", "error")},
                      {"name": "pqassay:result-schema-version",
                       "value": str(result.get("schema_version", ""))}]
    for check in result.get("checks", []):
        metadata_props.append({"name": f"pqassay:check:{check['id']}",
                               "value": check["status"]})
    for key, value in env.items():
        if isinstance(value, dict):
            continue
        metadata_props.append({"name": f"pqassay:peer:{key}", "value": str(value)})
    for key, value in sorted(peer_versions.items()):
        metadata_props.append({"name": f"pqassay:peer:{key}", "value": str(value)})

    app_ref = "application"
    crypto_refs = [c["bom-ref"] for c in components]
    return {
        "bomFormat": "CycloneDX",
        "specVersion": SPEC_VERSION,
        "serialNumber": f"urn:uuid:{serial or uuid.uuid4()}",
        "version": 1,
        "metadata": {
            "timestamp": timestamp.strftime("%Y-%m-%dT%H:%M:%SZ"),
            "lifecycles": [{"phase": "post-build"}],
            "tools": {"components": [{
                "type": "application", "name": "pqassay",
                "description": "Post-quantum TLS and SSH migration checks; this CBOM lists "
                               "the cryptography observed in handshakes with reference peers.",
                "externalReferences": [{"type": "vcs",
                                        "url": "https://github.com/roei10101/pqassay"}]}]},
            "component": {"type": "application", "bom-ref": app_ref, "name": application},
            "properties": metadata_props,
        },
        "components": components,
        "dependencies": [{"ref": app_ref, "provides": crypto_refs}] if crypto_refs else [],
    }
