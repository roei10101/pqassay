"""Tests for the certificate chain probe parser and server.certificate-chain."""

import calendar
import sys
import time
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "checks"))
import pqassay  # noqa: E402

# Recorded `openssl x509 -text` output of OpenSSL 3.5.5, as CHAIN_SCRIPT
# prints it (hex dumps removed).
LEAF_P256 = """Certificate:
    Data:
        Signature Algorithm: ecdsa-with-SHA256
        Issuer: CN=Example Issuing CA
        Validity
            Not Before: Dec 17 18:41:49 2026 GMT
            Not After : Jan  6 18:41:49 2027 GMT
        Subject: CN=app
        Subject Public Key Info:
            Public Key Algorithm: id-ecPublicKey
                Public-Key: (256 bit)
                pub:
                ASN1 OID: prime256v1
                NIST CURVE: P-256
        X509v3 extensions:
            X509v3 Basic Constraints:
                CA:FALSE
"""
CA_P256 = """Certificate:
    Data:
        Signature Algorithm: ecdsa-with-SHA384
        Issuer: CN=Example Root CA
        Validity
            Not Before: Dec 17 18:41:49 2026 GMT
            Not After : Dec 14 18:41:49 2036 GMT
        Subject: CN=Example Issuing CA
        Subject Public Key Info:
            Public Key Algorithm: id-ecPublicKey
                Public-Key: (256 bit)
                pub:
                ASN1 OID: prime256v1
                NIST CURVE: P-256
        X509v3 extensions:
            X509v3 Basic Constraints: critical
                CA:TRUE
"""
CA_P384 = CA_P256.replace("(256 bit)", "(384 bit)").replace(
    "prime256v1", "secp384r1").replace("P-256", "P-384")
RSA_1024_SHA1 = """Certificate:
    Data:
        Signature Algorithm: sha1WithRSAEncryption
        Issuer: CN=Example Root CA
        Validity
            Not Before: Dec 17 18:42:10 2026 GMT
            Not After : Dec 18 18:42:10 2036 GMT
        Subject: CN=Old CA
        Subject Public Key Info:
            Public Key Algorithm: rsaEncryption
                Public-Key: (1024 bit)
                Modulus:
                Exponent: 65537 (0x10001)
        X509v3 extensions:
            X509v3 Basic Constraints: critical
                CA:TRUE
"""
MLDSA_SELF_SIGNED = """Certificate:
    Data:
        Signature Algorithm: ML-DSA-65
        Issuer: CN=x
        Validity
            Not Before: Dec 17 18:42:10 2026 GMT
            Not After : Dec 18 18:42:10 2026 GMT
        Subject: CN=x
        Subject Public Key Info:
            Public Key Algorithm: ML-DSA-65
                ML-DSA-65 Public-Key:
                pub:
"""
NOW = calendar.timegm(time.strptime("2026-12-17T20:00:00Z", "%Y-%m-%dT%H:%M:%SZ"))


def output(*certs):
    parts = [f"{pqassay.CHAIN_CERT_MARKER}{i + 1}\n{c}" for i, c in enumerate(certs)]
    return "".join(parts) + pqassay.CHAIN_END_MARKER + "\nProtocol: TLSv1.3\n"


def check(*certs, strict=False):
    probe = pqassay.Probe(peer="reference", peer_args=[])
    probe.chain, _ = pqassay.parse_chain_output(output(*certs))
    return pqassay.check_certificate_chain(probe, strict=strict, now=NOW)


class ParseTest(unittest.TestCase):
    def test_parses_each_certificate(self):
        chain, s_client = pqassay.parse_chain_output(output(LEAF_P256, CA_P384))
        self.assertEqual(len(chain), 2)
        self.assertIn("Protocol: TLSv1.3", s_client)
        leaf, ca = chain
        self.assertEqual(leaf["key"], "EC P-256")
        self.assertEqual(leaf["signature"], "ecdsa-with-SHA256")
        self.assertEqual(leaf["not_after"], "2027-01-06T18:41:49Z")
        self.assertFalse(leaf["ca"])
        self.assertFalse(leaf["self_signed"])
        self.assertEqual(ca["key"], "EC P-384")
        self.assertTrue(ca["ca"])

    def test_rsa_and_mldsa_keys(self):
        rsa = pqassay.parse_certificate_text(RSA_1024_SHA1)
        self.assertEqual((rsa["key"], rsa["key_bits"]), ("RSA 1024", 1024))
        mldsa = pqassay.parse_certificate_text(MLDSA_SELF_SIGNED)
        self.assertEqual(mldsa["key"], "ML-DSA-65")
        self.assertTrue(mldsa["self_signed"])

    def test_lone_self_signed_certificate_is_not_judged(self):
        chain, _ = pqassay.parse_chain_output(output(MLDSA_SELF_SIGNED))
        self.assertFalse(pqassay.chain_needs_check(chain))
        self.assertFalse(pqassay.chain_needs_check([]))
        chain, _ = pqassay.parse_chain_output(output(LEAF_P256))
        self.assertTrue(pqassay.chain_needs_check(chain))


# A self-signed certificate with empty subject and issuer names and the host
# name only in a critical subjectAltName, as recorded from OpenSSL 3.5.
EMPTY_NAMES = LEAF_P256.replace("Issuer: CN=Example Issuing CA", "Issuer: ").replace(
    "Subject: CN=app", "Subject: ").replace("Jan  6", "Jun  6")


class EmptyNameTest(unittest.TestCase):
    def test_empty_names_do_not_run_on_into_the_next_line(self):
        cert = pqassay.parse_certificate_text(EMPTY_NAMES)
        self.assertEqual((cert["subject"], cert["issuer"]), ("", ""))
        self.assertFalse(cert["self_signed"])
        chain, _ = pqassay.parse_chain_output(output(EMPTY_NAMES))
        self.assertTrue(pqassay.chain_needs_check(chain))

    def test_an_empty_issuer_fails(self):
        result = check(EMPTY_NAMES)
        self.assertEqual(result.status, "fail")
        self.assertIn("empty issuer name", result.summary)
        self.assertIn("RFC 5280", result.summary)
        self.assertIn("#1 (leaf, no subject)", result.summary)


class CheckTest(unittest.TestCase):
    def test_p384_chain_passes(self):
        result = check(LEAF_P256.replace("Jan  6", "Jun  6"), CA_P384)
        self.assertEqual(result.status, "pass", result.details)

    def test_p256_ca_warns_and_cites_chrome(self):
        result = check(LEAF_P256.replace("Jan  6", "Jun  6"), CA_P256)
        self.assertEqual(result.status, "warn")
        self.assertIn("ECDSA P-256 key", result.summary)
        self.assertIn("2027-03-15", result.details)
        self.assertIn("private PKI", result.details)
        self.assertEqual(check(LEAF_P256.replace("Jan  6", "Jun  6"), CA_P256,
                               strict=True).status, "fail")

    def test_unsent_issuer_signing_with_sha256_warns(self):
        # Only the leaf is sent; its issuer signed with ecdsa-with-SHA256.
        result = check(LEAF_P256.replace("Jan  6", "Jun  6"))
        self.assertEqual(result.status, "warn")
        self.assertIn("probably has an ECDSA P-256 key", result.summary)

    def test_expired_ca_fails(self):
        expired = CA_P384.replace("Dec 14 18:41:49 2036", "Jan  1 00:00:00 2025")
        result = check(LEAF_P256.replace("Jan  6", "Jun  6"), expired)
        self.assertEqual(result.status, "fail")
        self.assertIn("expired on 2025-01-01", result.summary)

    def test_leaf_expiring_soon_warns(self):
        # A 90-day certificate with 3 days left.
        leaf = LEAF_P256.replace("Dec 17 18:41:49 2026", "Sep 21 18:41:49 2026").replace(
            "Jan  6 18:41:49 2027", "Dec 20 18:41:49 2026")
        result = check(leaf, CA_P384)
        self.assertEqual(result.status, "warn")
        self.assertIn("expires on 2026-12-20", result.summary)

    def test_short_lived_leaf_on_schedule_passes(self):
        # A 6-day certificate (Let's Encrypt short-lived) with 3 days left:
        # half its lifetime, so renewal is on schedule.
        leaf = LEAF_P256.replace("Dec 17 18:41:49 2026", "Dec 14 20:00:00 2026").replace(
            "Jan  6 18:41:49 2027", "Dec 20 20:00:00 2026")
        self.assertEqual(check(leaf, CA_P384).status, "pass")

    def test_not_yet_valid_fails(self):
        leaf = LEAF_P256.replace("Dec 17 18:41:49 2026", "Dec 30 00:00:00 2026").replace(
            "Jan  6", "Jun  6")
        result = check(leaf, CA_P384)
        self.assertEqual(result.status, "fail")
        self.assertIn("not valid before 2026-12-30", result.summary)

    def test_unreadable_validity_is_reported(self):
        leaf = LEAF_P256.replace("Not After : Jan  6 18:41:49 2027 GMT", "Not After : soon")
        result = check(leaf, CA_P384)
        self.assertEqual(result.status, "pass")
        self.assertIn("could not be read", result.details)

    def test_rsa_of_unknown_size_is_not_failed(self):
        rsa = RSA_1024_SHA1.replace("Public-Key: (1024 bit)", "Public-Key:").replace(
            "sha1WithRSAEncryption", "sha256WithRSAEncryption")
        result = check(LEAF_P256.replace("Jan  6", "Jun  6"), rsa)
        self.assertEqual(result.status, "pass", result.details)
        self.assertIn("key RSA ?", result.details)

    def test_weak_rsa_and_sha1_fail(self):
        result = check(LEAF_P256.replace("Jan  6", "Jun  6"), RSA_1024_SHA1)
        self.assertEqual(result.status, "fail")
        self.assertIn("2 problems", result.summary)
        self.assertIn("1024-bit", result.details)
        self.assertIn("sha1WithRSAEncryption", result.details)

    def test_long_chain_says_what_was_checked(self):
        cas = [CA_P384] * (pqassay.CHAIN_MAX_CERTS - 1)
        result = check(LEAF_P256.replace("Jan  6", "Jun  6"), *cas)
        self.assertIn(f"Only the first {pqassay.CHAIN_MAX_CERTS} certificates", result.details)
        self.assertIn('[ "$i" -le 10 ]', pqassay.CHAIN_SCRIPT)

    def test_mldsa_readiness_is_reported(self):
        result = check(LEAF_P256.replace("Jan  6", "Jun  6"), CA_P384)
        self.assertIn("No certificate in this chain uses ML-DSA", result.details)


if __name__ == "__main__":
    unittest.main()
