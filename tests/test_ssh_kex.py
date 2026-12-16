"""Unit tests for checks/ssh_kex.py that do not need Docker.

The fixtures are real `ssh -vv` logs of the reference clients against the
SSH examples in examples/ssh-*.

Run with: python3 -m unittest discover -s tests
"""

import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "checks"))

import ssh_kex  # noqa: E402

FIXTURES = Path(__file__).resolve().parent / "fixtures"


def probe(name, peer="openssh-10", args=()):
    p = ssh_kex.SshProbe(peer=peer, peer_args=list(args))
    ssh_kex.parse_ssh_client_log((FIXTURES / name).read_text(), p)
    return p


class ParseSshClientLogTest(unittest.TestCase):
    def test_mlkem_key_exchange(self):
        p = probe("ssh-10-mlkem-ok.txt")
        self.assertTrue(p.handshake_ok)
        self.assertEqual(p.protocol, "SSH-2.0")
        self.assertEqual(p.group, "mlkem768x25519-sha256")
        self.assertEqual(p.server_kex[0], "mlkem768x25519-sha256")
        self.assertNotIn("ext-info-s", p.server_kex)
        self.assertNotIn("kex-strict-s-v00@openssh.com", p.server_kex)
        self.assertTrue(p.server_software.startswith("OpenSSH_10.2"))
        self.assertEqual(p.errors, [])
        self.assertFalse(p.client_pq_warning)

    def test_ntru_class_client(self):
        p = probe("ssh-9.6-sntrup-ok.txt", peer="openssh-9.6")
        self.assertTrue(p.handshake_ok)
        self.assertEqual(p.group, "sntrup761x25519-sha512@openssh.com")

    def test_classical_on_old_client(self):
        p = probe("ssh-8.9-classic-ok.txt", peer="openssh-8.9")
        self.assertTrue(p.handshake_ok)
        self.assertEqual(p.group, "curve25519-sha256")

    def test_classical_on_openssh_10_records_user_warning(self):
        p = probe("ssh-10-classic-ok.txt")
        self.assertTrue(p.handshake_ok)
        self.assertEqual(p.group, "curve25519-sha256")
        self.assertTrue(p.client_pq_warning)

    def test_no_matching_method_keeps_server_offer(self):
        p = probe("ssh-10-no-match.txt")
        self.assertFalse(p.handshake_ok)
        self.assertIsNone(p.group)
        self.assertEqual(p.server_kex, ["sntrup761x25519-sha512@openssh.com",
                                        "curve25519-sha256", "curve25519-sha256@libssh.org"])
        self.assertTrue(any("Unable to negotiate" in e for e in p.errors))

    def test_unreachable_server(self):
        p = probe("ssh-10-unreachable.txt")
        self.assertFalse(p.handshake_ok)
        self.assertEqual(p.server_kex, [])
        self.assertTrue(any("Could not resolve" in e for e in p.errors))

    def test_newkeys_without_service_accept_is_not_a_completed_exchange(self):
        # The algorithm was agreed and NEWKEYS arrived, but the connection broke
        # before any message under the new keys: the keys did not match.
        text = (FIXTURES / "ssh-10-mlkem-ok.txt").read_text()
        cut = text.split("debug1: SSH2_MSG_SERVICE_ACCEPT received")[0]
        cut = cut.split("debug1: SSH2_MSG_EXT_INFO received")[0]
        p = ssh_kex.SshProbe(peer="openssh-10", peer_args=[])
        ssh_kex.parse_ssh_client_log(cut + "Corrupted MAC on input.\n", p)
        self.assertFalse(p.handshake_ok)
        self.assertTrue(p.keys_unconfirmed)
        result = ssh_kex.check_ssh_interop(p)
        self.assertEqual(result.status, "fail")
        self.assertIn("derived different keys", result.details)


class SshChecksTest(unittest.TestCase):
    def test_interop(self):
        self.assertEqual(ssh_kex.check_ssh_interop(probe("ssh-10-mlkem-ok.txt")).status, "pass")
        failed = ssh_kex.check_ssh_interop(probe("ssh-10-no-match.txt"))
        self.assertEqual(failed.status, "fail")
        self.assertIn("missing from that list", failed.details)
        self.assertIn("sntrup761x25519-sha512@openssh.com", failed.details)

    def test_fallback(self):
        ok = probe("ssh-8.9-classic-ok.txt", peer="openssh-8.9")
        self.assertEqual(ssh_kex.check_ssh_fallback(ok).status, "pass")
        locked_out = probe("ssh-8.9-no-match.txt", peer="openssh-8.9")
        result = ssh_kex.check_ssh_fallback(locked_out)
        self.assertEqual(result.status, "fail")
        self.assertIn("mlkem768x25519-sha256", result.details)

    def test_downgrade(self):
        self.assertEqual(ssh_kex.check_ssh_downgrade(probe("ssh-10-mlkem-ok.txt")).status, "pass")
        self.assertEqual(ssh_kex.check_ssh_downgrade(probe("ssh-10-sntrup-ok.txt")).status, "pass")
        classical = ssh_kex.check_ssh_downgrade(probe("ssh-10-classic-ok.txt"))
        self.assertEqual(classical.status, "fail")
        self.assertIn("WARNING", classical.details)

    def test_ntru_clients_warn_by_default_and_fail_when_strict(self):
        ok = probe("ssh-9.6-sntrup-ok.txt", peer="openssh-9.6")
        self.assertEqual(ssh_kex.check_ssh_ntru_clients(ok).status, "pass")
        weak = probe("ssh-9.6-classic-ok.txt", peer="openssh-9.6")
        self.assertEqual(ssh_kex.check_ssh_ntru_clients(weak).status, "warn")
        self.assertEqual(ssh_kex.check_ssh_ntru_clients(weak, strict=True).status, "fail")

    def test_peer_description(self):
        p = ssh_kex.SshProbe(peer="openssh-8.9", peer_args=ssh_kex.LEGACY_CLASSICAL_ONLY)
        self.assertIn("OpenSSH 8.9", p.peer_desc)
        self.assertIn("KexAlgorithms=-sntrup761x25519-sha512@openssh.com", p.peer_desc)


if __name__ == "__main__":
    unittest.main()
