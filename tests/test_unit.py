"""Unit tests for checks/pqproof.py that do not need Docker.

Run with: python3 -m unittest discover -s tests
"""

import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "checks"))

import pqproof  # noqa: E402

FIXTURES = Path(__file__).resolve().parent / "fixtures"


def probe_from_fixture(name, peer="reference", args=()):
    p = pqproof.Probe(peer=peer, client_args=list(args))
    pqproof.parse_s_client((FIXTURES / name).read_text(), p)
    return p


class ParseSClientTest(unittest.TestCase):
    def test_hybrid_handshake(self):
        p = probe_from_fixture("s_client-3.5-hybrid-ok.txt")
        self.assertTrue(p.handshake_ok)
        self.assertEqual(p.protocol, "TLSv1.3")
        self.assertEqual(p.group, "X25519MLKEM768")

    def test_classical_handshake_on_3_5(self):
        p = probe_from_fixture("s_client-3.5-classic-ok.txt")
        self.assertTrue(p.handshake_ok)
        self.assertEqual(p.group, "X25519")

    def test_classical_handshake_on_3_0(self):
        p = probe_from_fixture("s_client-3.0-classic-ok.txt", peer="legacy")
        self.assertTrue(p.handshake_ok)
        self.assertEqual(p.protocol, "TLSv1.3")
        self.assertEqual(p.group, "X25519")

    def test_failed_handshake_is_not_success(self):
        # s_client still prints "Protocol: TLSv1.3" here; it must not count.
        p = probe_from_fixture("s_client-3.0-handshake-failure.txt", peer="legacy")
        self.assertFalse(p.handshake_ok)
        self.assertIsNone(p.group)
        self.assertTrue(any("handshake failure" in e for e in p.errors))

    def test_empty_output_is_failure(self):
        p = pqproof.Probe(peer="reference", client_args=[])
        pqproof.parse_s_client("", p)
        self.assertFalse(p.handshake_ok)


def ok_probe(group, protocol="TLSv1.3", peer="reference"):
    return pqproof.Probe(peer=peer, client_args=[], handshake_ok=True,
                         protocol=protocol, group=group, cipher="TLS_AES_256_GCM_SHA384")


def failed_probe(peer="reference"):
    return pqproof.Probe(peer=peer, client_args=[])


class CheckLogicTest(unittest.TestCase):
    def test_interop(self):
        self.assertEqual(pqproof.check_interop(ok_probe("X25519MLKEM768")).status, "pass")
        self.assertEqual(pqproof.check_interop(failed_probe()).status, "fail")
        self.assertEqual(pqproof.check_interop(ok_probe("X25519")).status, "fail")
        self.assertEqual(pqproof.check_interop(ok_probe("MLKEM768")).status, "fail")
        self.assertEqual(pqproof.check_interop(ok_probe("X25519MLKEM768", "TLSv1.2")).status, "fail")

    def test_fallback(self):
        self.assertEqual(pqproof.check_fallback(ok_probe("X25519", peer="legacy")).status, "pass")
        self.assertEqual(pqproof.check_fallback(ok_probe("secp256r1", peer="legacy")).status, "pass")
        self.assertEqual(pqproof.check_fallback(failed_probe("legacy")).status, "fail")
        self.assertEqual(pqproof.check_fallback(ok_probe("X25519", "TLSv1.2", "legacy")).status, "warn")
        self.assertEqual(pqproof.check_fallback(ok_probe("weird", peer="legacy")).status, "warn")

    def test_downgrade(self):
        self.assertEqual(pqproof.check_downgrade(ok_probe("X25519MLKEM768")).status, "pass")
        self.assertEqual(pqproof.check_downgrade(ok_probe("X25519")).status, "fail")
        self.assertEqual(pqproof.check_downgrade(ok_probe(None)).status, "fail")
        self.assertEqual(pqproof.check_downgrade(failed_probe()).status, "fail")

    def test_keyshare_preference_warns_by_default(self):
        self.assertEqual(pqproof.check_keyshare_preference(ok_probe("X25519MLKEM768")).status, "pass")
        self.assertEqual(pqproof.check_keyshare_preference(ok_probe("X25519")).status, "warn")
        self.assertEqual(pqproof.check_keyshare_preference(failed_probe()).status, "warn")

    def test_keyshare_preference_fails_in_strict_mode(self):
        check = pqproof.check_keyshare_preference
        self.assertEqual(check(ok_probe("X25519MLKEM768"), strict=True).status, "pass")
        self.assertEqual(check(ok_probe("X25519"), strict=True).status, "fail")
        self.assertEqual(check(failed_probe(), strict=True).status, "fail")


class ConfigTest(unittest.TestCase):
    def test_valid(self):
        data = pqproof.parse_config_text(
            "# comment\nversion: 0\nserver:\n  dockerfile: Dockerfile  # c\n  port: '4433'\n")
        self.assertEqual(data, {"version": "0",
                                "server": {"dockerfile": "Dockerfile", "port": "4433"}})

    def test_rejects_lists_and_deep_nesting(self):
        with self.assertRaises(pqproof.ConfigError):
            pqproof.parse_config_text("server:\n  - a\n")
        with self.assertRaises(pqproof.ConfigError):
            pqproof.parse_config_text("server:\n  a:\n    b: 1\n")

    def test_load_examples(self):
        cfg = pqproof.load_config(ROOT / "examples" / "good-migration" / "pqproof.yml")
        self.assertEqual(cfg.port, 4433)
        self.assertTrue(cfg.dockerfile.is_file())

    def test_strict_flag(self):
        import tempfile
        with tempfile.TemporaryDirectory() as d:
            path = Path(d) / "pqproof.yml"
            (Path(d) / "Dockerfile").write_text("FROM scratch\n")
            path.write_text("version: 0\nserver:\n  port: 1\n")
            self.assertFalse(pqproof.load_config(path).strict)
            path.write_text("version: 0\nstrict: true\nserver:\n  port: 1\n")
            self.assertTrue(pqproof.load_config(path).strict)
            path.write_text("version: 0\nstrict: yes\nserver:\n  port: 1\n")
            with self.assertRaises(pqproof.ConfigError):
                pqproof.load_config(path)

    def test_rejects_unknown_keys(self):
        import tempfile
        with tempfile.TemporaryDirectory() as d:
            path = Path(d) / "pqproof.yml"
            path.write_text("version: 0\nserver:\n  port: 1\n  command: x\n")
            with self.assertRaises(pqproof.ConfigError):
                pqproof.load_config(path)
            path.write_text("version: 1\nserver:\n  port: 1\n")
            with self.assertRaises(pqproof.ConfigError):
                pqproof.load_config(path)


if __name__ == "__main__":
    unittest.main()
