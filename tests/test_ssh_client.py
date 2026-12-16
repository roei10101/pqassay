"""Unit tests for the SSH client role in checks/ssh_kex.py (no Docker needed).

The fixtures are real `sshd -D -e -o LogLevel=DEBUG2` logs of the reference
servers while the examples in examples/ssh-client-* connected to them.

Run with: python3 -m unittest discover -s tests
"""

import sys
import unittest
from dataclasses import asdict
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "checks"))

import pqlitmus  # noqa: E402
import ssh_kex  # noqa: E402

FIXTURES = Path(__file__).resolve().parent / "fixtures"
MLKEM_ONLY = ["-o", "KexAlgorithms=mlkem768x25519-sha256"]


def probe(name, app_exit=0, peer="openssh-10", args=()):
    p = ssh_kex.SshProbe(peer=peer, peer_args=list(args), role="ssh-client")
    ssh_kex.fill_ssh_client_probe(p, (FIXTURES / name).read_text(), app_exit, "")
    return p


class ParseSshdLogTest(unittest.TestCase):
    def test_mlkem_login(self):
        conns = ssh_kex.parse_sshd_log((FIXTURES / "sshd-10-mlkem-ok.txt").read_text())
        self.assertEqual(len(conns), 1)
        self.assertEqual(conns[0]["kex"], "mlkem768x25519-sha256")
        self.assertTrue(conns[0]["kex_done"])
        self.assertTrue(conns[0]["authenticated"])
        self.assertEqual(conns[0]["client_kex"][0], "mlkem768x25519-sha256")
        self.assertNotIn("ext-info-c", conns[0]["client_kex"])

    def test_openssh_8_9_log_format(self):
        conns = ssh_kex.parse_sshd_log((FIXTURES / "sshd-8.9-classic-ok.txt").read_text())
        self.assertEqual(conns[0]["kex"], "curve25519-sha256")
        self.assertTrue(conns[0]["kex_done"])
        self.assertTrue(conns[0]["authenticated"])

    def test_no_matching_method(self):
        p = probe("sshd-10-mlkem-no-match.txt", app_exit=255, args=MLKEM_ONLY)
        self.assertFalse(p.handshake_ok)
        self.assertIsNone(p.group)
        self.assertNotIn("mlkem768x25519-sha256", p.client_kex)
        self.assertTrue(any("Unable to negotiate" in e for e in p.errors))

    def test_no_connection(self):
        p = ssh_kex.SshProbe(peer="openssh-10", peer_args=[], role="ssh-client")
        ssh_kex.fill_ssh_client_probe(p, "Server listening on 0.0.0.0 port 2222.\n", 255, "")
        self.assertFalse(p.handshake_ok)
        self.assertIn("never received a connection", p.errors[0])


class SshClientChecksTest(unittest.TestCase):
    def test_interop(self):
        ok = probe("sshd-10-mlkem-ok.txt", args=MLKEM_ONLY)
        self.assertEqual(ssh_kex.check_ssh_client_interop(ok).status, "pass")
        missing = ssh_kex.check_ssh_client_interop(
            probe("sshd-10-mlkem-no-match.txt", app_exit=255, args=MLKEM_ONLY))
        self.assertEqual(missing.status, "fail")
        self.assertIn("does not offer mlkem768x25519-sha256", missing.details)

    def test_fallback(self):
        ok = probe("sshd-8.9-classic-ok.txt", peer="openssh-8.9")
        self.assertEqual(ssh_kex.check_ssh_client_fallback(ok).status, "pass")

    def test_downgrade(self):
        ok = probe("sshd-10-mlkem-ok.txt")
        self.assertEqual(ssh_kex.check_ssh_client_downgrade(ok).status, "pass")
        classical = ssh_kex.check_ssh_client_downgrade(probe("sshd-10-default-classic-ok.txt"))
        self.assertEqual(classical.status, "fail")
        self.assertIn("client's order decides", classical.details)

    def test_exit_code_must_match_the_server_log(self):
        lied = ssh_kex.check_ssh_client_interop(
            probe("sshd-10-mlkem-no-match.txt", app_exit=0, args=MLKEM_ONLY))
        self.assertEqual(lied.status, "fail")
        self.assertIn("exited 0", lied.summary)
        failed_after_success = ssh_kex.check_ssh_client_interop(
            probe("sshd-10-mlkem-ok.txt", app_exit=1, args=MLKEM_ONLY))
        self.assertEqual(failed_after_success.status, "fail")
        self.assertIn("exited with code 1", failed_after_success.summary)

    def test_report_names_the_server_and_the_client_offer(self):
        check = ssh_kex.check_ssh_client_interop(
            probe("sshd-10-mlkem-no-match.txt", app_exit=255, args=MLKEM_ONLY))
        report = pqlitmus.render_markdown({
            "overall": "fail", "scope": "MVP 0: SSH", "strict": False,
            "checks": [asdict(check)], "environment": {}, "config_hints": []})
        self.assertIn("- Reference server: OpenSSH 10.2 `sshd -o KexAlgorithms="
                      "mlkem768x25519-sha256`", report)
        self.assertIn("- Application offered: `sntrup761x25519-sha512@openssh.com,"
                      "curve25519-sha256`", report)
        self.assertIn("- Application exit code: 255", report)


if __name__ == "__main__":
    unittest.main()
