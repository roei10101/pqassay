"""Tests for profile: cnsa2-exclusive (checks/cnsa_exclusive.py)."""

import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "checks"))
import cnsa_exclusive  # noqa: E402
import pqassay  # noqa: E402


def probe(ok=True, group="MLKEM1024", cipher="TLS_AES_256_GCM_SHA384", signature="mldsa87",
          protocol="TLSv1.3"):
    if not ok:
        return pqassay.Probe(peer="reference", peer_args=[], errors=["handshake failure"])
    return pqassay.Probe(peer="reference", peer_args=[], handshake_ok=True, protocol=protocol,
                         group=group, cipher=cipher, signature=signature)


def spec(check_id):
    return next(s for s in cnsa_exclusive.REFUSALS if s[0] == check_id)


class OffersTest(unittest.TestCase):
    def test_each_refusal_probe_leaves_out_only_its_own_requirement(self):
        for check_id, _, _, args, _, _ in cnsa_exclusive.REFUSALS:
            offer = dict(zip(args[::2], args[1::2])) if "-tls1_2" not in args else {}
            if check_id == "server.exclusive-tls13":
                self.assertEqual(args, ["-tls1_2"])
                continue
            groups = offer["-groups"].split(":")
            ciphers = offer["-ciphersuites"].split(":")
            sigalgs = offer["-sigalgs"].split(":")
            missing = {"server.exclusive-key-exchange": "MLKEM1024" not in groups,
                       "server.exclusive-cipher-suite":
                           "TLS_AES_256_GCM_SHA384" not in ciphers,
                       "server.exclusive-signature": "mldsa87" not in sigalgs}
            self.assertEqual([k for k, v in missing.items() if v], [check_id])
        self.assertIn("SecP384r1MLKEM1024", cnsa_exclusive.OTHER_GROUPS.split(":"))
        self.assertIn("X25519MLKEM768", cnsa_exclusive.OTHER_GROUPS.split(":"))


class CheckTest(unittest.TestCase):
    def test_interop(self):
        c = cnsa_exclusive.check_interop(probe())
        self.assertEqual((c.id, c.status), ("server.exclusive-interop", "pass"))
        self.assertEqual(cnsa_exclusive.check_interop(probe(ok=False)).status, "fail")
        wrong = cnsa_exclusive.check_interop(probe(signature="ecdsa_secp256r1_sha256"))
        self.assertEqual(wrong.status, "fail")
        self.assertIn("signature ecdsa_secp256r1_sha256", wrong.summary)

    def test_refusal(self):
        s = spec("server.exclusive-key-exchange")
        refused = cnsa_exclusive.check_refusal(s, probe(ok=False), probe())
        self.assertEqual((refused.id, refused.status), ("server.exclusive-key-exchange", "pass"))
        accepted = cnsa_exclusive.check_refusal(s, probe(group="X25519MLKEM768"), probe())
        self.assertEqual(accepted.status, "fail")
        self.assertIn("group X25519MLKEM768", accepted.summary)
        self.assertIn("section 7.2.1", accepted.details)

    def test_refusal_is_not_credited_when_every_client_is_refused(self):
        c = cnsa_exclusive.check_refusal(spec("server.exclusive-tls13"), probe(ok=False),
                                         probe(ok=False))
        self.assertEqual(c.status, "fail")
        self.assertIn("so was the CNSA 2.0 client", c.summary)


class ResumptionTest(unittest.TestCase):
    def check(self, second, first=None):
        first = first or {"completed": True, "ticket": True}
        return cnsa_exclusive.check_resumption(probe(), [first, second])

    def test_psk_ke_fails(self):
        c = self.check({"completed": True, "resumed": True, "share_group": None})
        self.assertEqual((c.id, c.status), ("server.exclusive-resumption", "fail"))
        self.assertIn("section 9", c.details)

    def test_psk_dhe_ke_passes(self):
        c = self.check({"completed": True, "resumed": True, "share_group": "MLKEM1024"})
        self.assertEqual(c.status, "pass")
        self.assertIn("new MLKEM1024 key exchange", c.summary)
        no_ticket = self.check({"completed": True}, {"completed": True, "ticket": False})
        self.assertEqual(no_ticket.status, "pass")
        self.assertIn("no session ticket", no_ticket.summary)

    def test_incomplete_connections_are_inconclusive(self):
        self.assertEqual(self.check({"completed": False}).status, "warn")


HELLO_TRACE = """Received TLS Record
Header:
  Version = TLS 1.0 (0x301)
  Content Type = Handshake (22)
  Length = 1729
    ClientHello, Length=1725
      client_version=0x303 (TLS 1.2)
      cipher_suites (len=6)
        {0x13, 0x02} TLS_AES_256_GCM_SHA384
        {0x13, 0x01} TLS_AES_128_GCM_SHA256
        {0x00, 0xFF} TLS_EMPTY_RENEGOTIATION_INFO_SCSV
      compression_methods (len=1)
        No Compression (0x00)
      extensions, length = 1638
        extension_type=supported_groups(10), length=6
          MLKEM1024 (514)
          ecdh_x25519 (29)
        extension_type=session_ticket(35), length=0
        extension_type=signature_algorithms(13), length=6
          mldsa87 (0x0906)
          ecdsa_secp256r1_sha256 (0x0403)
        extension_type=supported_versions(43), length=5
          TLS 1.3 (772)
          TLS 1.2 (771)
        extension_type=psk_key_exchange_modes(45), length=3
          psk_ke (0)
          psk_dhe_ke (1)
        extension_type=key_share(51), length=1574
          NamedGroup: MLKEM1024 (514)
Sent TLS Record
    ServerHello, Length=1610
"""


class ClientTest(unittest.TestCase):
    def test_parse_client_hello(self):
        hello = cnsa_exclusive.parse_client_hello(HELLO_TRACE)
        self.assertEqual(hello, {
            "ciphers": ["TLS_AES_256_GCM_SHA384", "TLS_AES_128_GCM_SHA256"],
            "groups": ["MLKEM1024", "ecdh_x25519"],
            "sigalgs": ["mldsa87", "ecdsa_secp256r1_sha256"],
            "versions": ["TLS 1.3", "TLS 1.2"],
            "psk_modes": ["psk_ke", "psk_dhe_ke"]})
        self.assertIsNone(cnsa_exclusive.parse_client_hello("no handshake\n"))

    def test_client_checks(self):
        p = pqassay.Probe(peer="reference", peer_args=[], role="client", handshake_ok=True,
                          group="MLKEM1024", app_exit=0, client_hellos=1)
        hello = cnsa_exclusive.parse_client_hello(HELLO_TRACE)
        status = {c.id: c.status for c in cnsa_exclusive.client_checks(p, hello)}
        self.assertEqual(status, {
            "client.exclusive-interop": "pass", "client.exclusive-key-exchange": "fail",
            "client.exclusive-cipher-suite": "fail", "client.exclusive-signature": "fail",
            "client.exclusive-tls13": "fail", "client.exclusive-resumption": "fail"})
        clean = {key: [value[0]] for key, value in hello.items()}
        clean["psk_modes"] = ["psk_dhe_ke"]
        self.assertTrue(all(c.status == "pass"
                            for c in cnsa_exclusive.client_checks(p, clean)))
        # A ClientHello that leaves a list out offers nothing else, but does
        # not meet the requirement either: a TLS 1.2 client has no
        # supported_versions extension. Leaving psk_ke out is fine.
        empty = {key: [] for key in hello}
        empty["ciphers"] = ["TLS_AES_256_GCM_SHA384"]
        status = {c.id: c.status for c in cnsa_exclusive.client_checks(p, empty)}
        self.assertEqual(status, {
            "client.exclusive-interop": "pass", "client.exclusive-key-exchange": "fail",
            "client.exclusive-cipher-suite": "pass", "client.exclusive-signature": "fail",
            "client.exclusive-tls13": "fail", "client.exclusive-resumption": "pass"})
        none = cnsa_exclusive.client_checks(
            pqassay.Probe(peer="reference", peer_args=[], role="client", app_exit=1,
                          client_hellos=0), None)
        self.assertTrue(all(c.status == "fail" for c in none))


class ConfigTest(unittest.TestCase):
    def load(self, text):
        with tempfile.TemporaryDirectory() as d:
            (Path(d) / "Dockerfile").write_text("FROM scratch\n")
            path = Path(d) / "pqassay.yml"
            path.write_text(text)
            return pqassay.load_config(path)

    def test_profile_sets_exclusive_mode(self):
        cfg = self.load("version: 0\nprofile: cnsa2-exclusive\nserver:\n  port: 1\n")
        self.assertTrue(cfg.server.exclusive)
        self.assertEqual(cfg.server.require_group, "MLKEM1024")
        self.assertEqual(cfg.server.require_signature, "mldsa87")
        endpoint = self.load("version: 0\nprofile: cnsa2-exclusive\nendpoint:\n"
                             "  host: example.com\n").endpoint
        self.assertTrue(endpoint.exclusive)
        client = self.load("version: 0\nprofile: cnsa2-exclusive\nclient:\n"
                           "  dockerfile: Dockerfile\n").client
        self.assertTrue(client.exclusive)
        self.assertFalse(self.load("version: 0\nprofile: cnsa2\nserver:\n  port: 1\n")
                         .server.exclusive)

    def test_unsupported_combinations_are_errors(self):
        for text, message in (
                ("client:\n  dockerfile: Dockerfile\n  quic: true\n", "'client.quic'"),
                ("server:\n  port: 1\n  require-group: SecP384r1MLKEM1024\n",
                 "requires ML-KEM-1024"),
                ("server:\n  port: 1\n  client-certificate: required\n",
                 "'server.client-certificate'"),
                ("server:\n  port: 1\n  quic-port: 1\n", "'server.quic-port'"),
                ("server:\n  port: 1\n  max-handshake-ms: 50\n", "'server.max-handshake-ms'")):
            with self.subTest(message):
                with self.assertRaises(pqassay.ConfigError) as ctx:
                    self.load("version: 0\nprofile: cnsa2-exclusive\n" + text)
                self.assertIn(message, str(ctx.exception))


if __name__ == "__main__":
    unittest.main()
