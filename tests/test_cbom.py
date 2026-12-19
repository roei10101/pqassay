"""Tests for checks/cbom.py: content of the CBOM and CycloneDX 1.7 validity."""

import json
import os
import sys
import unittest
from datetime import datetime, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "checks"))
sys.path.insert(0, str(ROOT / "tests"))
import cbom  # noqa: E402
import cbom_check  # noqa: E402


def probe(peer, group, ok=True, protocol="TLSv1.3", cipher="TLS_AES_256_GCM_SHA384",
          role="server", **extra):
    return {"peer": peer, "peer_args": [], "role": role, "handshake_ok": ok,
            "protocol": protocol if ok else None, "group": group if ok else None,
            "cipher": cipher if ok else None, "errors": [], "raw_tail": "",
            "offered_groups": [], "accepted_pq_groups": [], "signature": None,
            "peer_desc": "", "peer_version": "", "hello_retry_request": False, **extra}


def check(cid, status, p):
    return {"id": cid, "title": cid, "status": status, "summary": "", "details": "", "probe": p}


SERVER_RESULT = {
    "schema_version": 1, "tool": "pqassay", "overall": "fail",
    "checks": [
        check("server.interop", "pass",
              probe("reference", "X25519MLKEM768", signature="ecdsa_secp256r1_sha256")),
        check("server.fallback", "pass", probe("legacy", "X25519", signature="ECDSA")),
        check("server.peer.go-nist-only", "pass",
              probe("go-nist-only", "secp256r1", peer_version="go1.27.5 crypto/tls")),
        check("server.peer.rustls-default", "fail", probe("rustls-default", None, ok=False)),
        check("server.policy-group", "fail",
              probe("reference", None, ok=False, accepted_pq_groups=["SecP256r1MLKEM768"])),
    ],
    "environment": {
        "reference": "OpenSSL 3.5.10 1 Dec 2026 (Library: OpenSSL 3.5.10 1 Dec 2026) "
                     "(built from upstream tag openssl-3.5.10)",
        "legacy": "OpenSSL 3.0.2 15 Mar 2022 (Library: OpenSSL 3.0.2 15 Mar 2022)",
        "peers": {"server.peer.go-nist-only": "go1.27.5 crypto/tls",
                  "server.peer.rustls-default": "rustls 0.23.49"},
    },
}

CLIENT_SSH_RESULT = {
    "schema_version": 1, "tool": "pqassay", "overall": "pass",
    "checks": [
        check("client.interop", "pass",
              probe("reference", "X25519MLKEM768", role="client",
                    offered_groups=["X25519MLKEM768", "X25519", "secp256r1", "brainpoolP256r1"])),
        check("client.fallback", "pass",
              probe("legacy", "X25519", role="client", protocol="TLSv1.2",
                    cipher="ECDHE-ECDSA-AES256-GCM-SHA384")),
        check("ssh-server.interop", "pass",
              probe("openssh-10", "mlkem768x25519-sha256", role="ssh-server", protocol="SSH-2.0",
                    cipher=None, server_kex=["mlkem768x25519-sha256",
                                             "sntrup761x25519-sha512@openssh.com",
                                             "curve25519-sha256"])),
    ],
    "environment": {"reference": "OpenSSL 3.5.10", "legacy": "OpenSSL 3.0.2",
                    "openssh-10": "OpenSSH_10.2p1"},
}


def build(result):
    return cbom.build_cbom(result, "acme/payments",
                           timestamp=datetime(2026, 12, 17, 9, 0, tzinfo=timezone.utc),
                           serial="00000000-0000-4000-8000-000000000000")


def by_name(bom):
    return {c["name"]: c for c in bom["components"]}


def props(component, name):
    return [p["value"] for p in component.get("properties", []) if p["name"] == name]


class CbomContentTest(unittest.TestCase):
    def test_hybrid_group_and_evidence(self):
        comps = by_name(build(SERVER_RESULT))
        hybrid = comps["X25519MLKEM768"]["cryptoProperties"]["algorithmProperties"]
        self.assertEqual(hybrid, {"primitive": "kem", "algorithmFamily": "ML-KEM",
                                  "parameterSetIdentifier": "768",
                                  "ellipticCurve": "other/Curve25519",
                                  "classicalSecurityLevel": 128,
                                  "nistQuantumSecurityLevel": 3})
        self.assertEqual(props(comps["X25519MLKEM768"], "pqassay:negotiated-with"),
                         ["server.interop (OpenSSL 3.5.10 1 Dec 2026 "
                          "(built from upstream tag openssl-3.5.10))"])
        self.assertEqual(props(comps["secp256r1"], "pqassay:negotiated-with"),
                         ["server.peer.go-nist-only (go1.27.5 crypto/tls)"])
        x25519 = comps["X25519"]["cryptoProperties"]["algorithmProperties"]
        self.assertEqual(x25519["nistQuantumSecurityLevel"], 0)

    def test_accepted_but_not_negotiated(self):
        comps = by_name(build(SERVER_RESULT))
        nist = comps["SecP256r1MLKEM768"]
        self.assertEqual(props(nist, "pqassay:accepted-in"), ["server.policy-group"])
        self.assertEqual(props(nist, "pqassay:negotiated-with"), [])

    def test_failed_handshakes_add_nothing(self):
        bom = build(SERVER_RESULT)
        protocol = by_name(bom)["TLS 1.3 (application as TLS server)"]
        self.assertNotIn("server.peer.rustls-default", props(protocol, "pqassay:observed-in"))

    def test_legacy_signature_merges_into_the_precise_scheme(self):
        comps = by_name(build(SERVER_RESULT))
        self.assertNotIn("ECDSA", comps)
        self.assertEqual(props(comps["ecdsa_secp256r1_sha256"], "pqassay:signed-for"),
                         ["server.interop (OpenSSL 3.5.10 1 Dec 2026 "
                          "(built from upstream tag openssl-3.5.10))",
                          "server.fallback (OpenSSL 3.0.2 15 Mar 2022)"])

    def test_client_role_signature_is_verified_not_signed(self):
        result = {"schema_version": 1, "overall": "pass", "checks": [
            check("client.policy-signature", "pass",
                  probe("reference", "X25519MLKEM768", role="client", signature="mldsa65"))]}
        mldsa = by_name(build(result))["mldsa65"]
        self.assertEqual(props(mldsa, "pqassay:signed-for"), [])
        self.assertEqual(len(props(mldsa, "pqassay:verified-in")), 1)
        self.assertTrue(props(mldsa, "pqassay:verified-in")[0].startswith("client.policy-signature"))

    def test_protocol_component(self):
        protocol = by_name(build(SERVER_RESULT))["TLS 1.3 (application as TLS server)"]
        pp = protocol["cryptoProperties"]["protocolProperties"]
        self.assertEqual(pp["type"], "tls")
        self.assertEqual(pp["version"], "1.3")
        self.assertEqual(pp["cipherSuites"], [{"name": "TLS_AES_256_GCM_SHA384",
                                               "tlsGroups": ["X25519MLKEM768", "X25519",
                                                             "secp256r1"]}])
        self.assertIn("crypto/signature/ecdsa_secp256r1_sha256", pp["cryptoRefArray"])
        self.assertNotIn("crypto/signature/ECDSA", pp["cryptoRefArray"])

    def test_metadata_records_checks_and_peers(self):
        meta = build(SERVER_RESULT)["metadata"]
        values = {p["name"]: p["value"] for p in meta["properties"]}
        self.assertEqual(values["pqassay:overall"], "fail")
        self.assertEqual(values["pqassay:check:server.peer.rustls-default"], "fail")
        self.assertEqual(values["pqassay:peer:server.peer.rustls-default"], "rustls 0.23.49")
        self.assertEqual(meta["component"]["name"], "acme/payments")
        self.assertEqual(meta["timestamp"], "2026-12-17T09:00:00Z")

    def test_client_offers_tls12_and_ssh(self):
        comps = by_name(build(CLIENT_SSH_RESULT))
        self.assertIn("TLS 1.2 (application as TLS client)", comps)
        self.assertEqual(props(comps["secp256r1"], "pqassay:offered-in"), ["client.interop"])
        unknown = comps["brainpoolP256r1"]["cryptoProperties"]["algorithmProperties"]
        self.assertEqual(unknown, {"primitive": "unknown"})
        ssh = comps["SSH 2.0 (application as SSH server)"]
        self.assertEqual(ssh["cryptoProperties"]["protocolProperties"]["type"], "ssh")
        mlkem = comps["mlkem768x25519-sha256"]["cryptoProperties"]["algorithmProperties"]
        self.assertEqual(mlkem["nistQuantumSecurityLevel"], 3)
        ntru = comps["sntrup761x25519-sha512@openssh.com"]
        self.assertEqual(ntru["cryptoProperties"]["algorithmProperties"]["primitive"], "kem")
        self.assertNotIn("nistQuantumSecurityLevel",
                         ntru["cryptoProperties"]["algorithmProperties"])

    def test_known_answer_tests(self):
        def kat(cid, status):
            return {"id": cid, "title": cid, "status": status, "summary": "", "details": ""}
        result = {"schema_version": 1, "overall": "fail",
                  "checks": [kat("kat.mlkem768-keygen", "pass"),
                             kat("kat.mlkem768-decaps", "fail"),
                             kat("kat.x25519", "pass"), kat("kat.harness", "pass")],
                  "environment": {"kat_vectors": "Wycheproof cb2308fa39a7"}}
        bom = build(result)
        comps = by_name(bom)
        mlkem = comps["ML-KEM-768"]
        # Only suites that passed count as verified functions.
        self.assertEqual(mlkem["cryptoProperties"]["algorithmProperties"]["cryptoFunctions"],
                         ["keygen"])
        self.assertEqual(props(mlkem, "pqassay:known-answer-test"),
                         ["kat.mlkem768-keygen: pass (Wycheproof cb2308fa39a7)",
                          "kat.mlkem768-decaps: fail (Wycheproof cb2308fa39a7)"])
        self.assertIn("X25519 function", comps)
        self.assertEqual(len(bom["components"]), 2)  # kat.harness is not an algorithm
        self.assertEqual(cbom_check.validate(bom), [])

    def test_error_result(self):
        bom = build({"schema_version": 1, "overall": "error", "error": "x", "checks": []})
        self.assertEqual(bom["components"], [])
        self.assertEqual(bom["dependencies"], [])

    def test_every_known_algorithm_is_schema_valid(self):
        result = {"schema_version": 1, "overall": "pass", "checks": [
            check("client.interop", "pass",
                  probe("reference", "X25519MLKEM768", role="client",
                        offered_groups=sorted(cbom.TLS_GROUPS) + sorted(cbom.TLS_GROUP_ALIASES))),
            check("ssh-server.interop", "pass",
                  probe("openssh-10", "curve25519-sha256", role="ssh-server",
                        protocol="SSH-2.0", cipher=None, server_kex=sorted(cbom.SSH_KEX))),
        ] + [check(f"server.sig-{name}", "pass", probe("reference", "X25519", signature=name))
             for name in sorted(cbom.SIGNATURES) + sorted(cbom.GENERIC_SIGNATURES)]}
        self.assertEqual(cbom_check.validate(build(result)), [])


class CbomSchemaTest(unittest.TestCase):
    def setUp(self):
        if not cbom_check.full_validation_available():
            self.skipTest("jsonschema is not installed (see tests/requirements-schema.txt)")

    def test_examples_are_valid(self):
        for result in (SERVER_RESULT, CLIENT_SSH_RESULT):
            self.assertEqual(cbom_check.validate(build(result)), [])

    def test_invalid_documents_are_caught(self):
        bom = build(SERVER_RESULT)
        bom["components"][1]["cryptoProperties"]["algorithmProperties"]["primitive"] = "bogus"
        bom["specVersion"] = "9.9"
        errors = cbom_check.validate(bom)
        self.assertTrue(any("bogus" in e for e in errors), errors)

    def test_document_round_trips_as_json(self):
        bom = build(CLIENT_SSH_RESULT)
        self.assertEqual(cbom_check.validate(json.loads(json.dumps(bom))), [])


@unittest.skipUnless(os.environ.get("PQASSAY_REQUIRE_JSONSCHEMA"), "only where CI requires it")
class CbomCiTest(unittest.TestCase):
    def test_full_validation_runs_in_ci(self):
        self.assertTrue(cbom_check.full_validation_available())


if __name__ == "__main__":
    unittest.main()
