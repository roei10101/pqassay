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

import pqassay  # noqa: E402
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

    def test_old_openssh_client_is_told_to_upgrade(self):
        # Real log: the ssh-client-baseline example (Ubuntu 24.04, OpenSSH
        # 9.6p1) against the ML-KEM-only reference server. 9.6 has no
        # mlkem768x25519-sha256, so "add it to KexAlgorithms" was wrong advice.
        p = probe("sshd-10-mlkem-no-match-openssh-9.6.txt", app_exit=255, args=MLKEM_ONLY)
        self.assertEqual(p.client_software, "OpenSSH_9.6p1 Ubuntu-3ubuntu13.20")
        check = ssh_kex.check_ssh_client_interop(p)
        self.assertEqual(check.status, "fail")
        self.assertIn("it reports OpenSSH_9.6p1 Ubuntu-3ubuntu13.20: OpenSSH added "
                      "mlkem768x25519-sha256 in 9.9, so no setting adds it to this version. "
                      "Upgrade the OpenSSH client", check.details)
        self.assertNotIn("KexAlgorithms", check.details)

    def test_current_openssh_client_is_told_to_configure_it(self):
        p = probe("sshd-10-mlkem-no-match.txt", app_exit=255, args=MLKEM_ONLY)
        self.assertEqual(p.client_software, "OpenSSH_10.2p1 Ubuntu-2ubuntu3.8")
        details = ssh_kex.check_ssh_client_interop(p).details
        self.assertIn("Add it first to the client's key exchange list (KexAlgorithms", details)
        self.assertNotIn("Upgrade", details)

    def test_client_advice_for_other_software_and_altered_versions(self):
        advice = ssh_kex._missing_mlkem_client_advice
        other = advice("AsyncSSH_2.10.0", ["curve25519-sha256"])
        self.assertIn("KexAlgorithms", other)
        self.assertIn("The client reports AsyncSSH_2.10.0: if its library has no such "
                      "setting", other)
        altered = advice("OpenSSH_9.6", ["sntrup761x25519-sha512", "curve25519-sha256"])
        self.assertIn("the version string was probably changed", altered)
        self.assertNotIn("Upgrade", advice(None, ["curve25519-sha256"]))

    def test_client_libraries_get_their_own_advice(self):
        # Software versions as the reference server logged them for the
        # broken client examples (paramiko's from its transport.py).
        advice = ssh_kex._missing_mlkem_client_advice
        classic = ["curve25519-sha256"]
        cases = {
            "Go": "Upgrade golang.org/x/crypto in go.mod; if the program sets "
                  "Config.KeyExchanges",
            "Renci.SshNet.SshClient.2024.2.0": "SSH.NET added mlkem768x25519-sha256 in "
                                               "2025.0.0: upgrade the SSH.NET package.",
            "Renci.SshNet.SshClient.2026.0.1": "keep it there, first",
            "russh_0.66.2": "add \"kex-mlkem\" to its features",
            "russh_0.54.5": "russh added mlkem768x25519-sha256 in 0.54.6 and 0.55",
            "paramiko_5.0.1": "paramiko added mlkem768x25519-sha256 in 5.1.0",
            "paramiko_5.1.0": "upgrade cryptography",
            "Erlang/5.2.11.4": "ssh added mlkem768x25519-sha256 in 5.5 (Erlang/OTP 28.4)",
            "Erlang/5.5": "put it first with the option {modify_algorithms",
        }
        for software, expected in cases.items():
            with self.subTest(software=software):
                text = advice(software, classic)
                self.assertIn(expected, text)
                self.assertNotIn("KexAlgorithms", text)

    def test_fallback(self):
        ok = probe("sshd-8.9-classic-ok.txt", peer="openssh-8.9")
        self.assertEqual(ssh_kex.check_ssh_client_fallback(ok).status, "pass")

    def test_downgrade(self):
        ok = probe("sshd-10-mlkem-ok.txt")
        self.assertEqual(ssh_kex.check_ssh_client_downgrade(ok).status, "pass")
        classical = ssh_kex.check_ssh_client_downgrade(probe("sshd-10-default-classic-ok.txt"))
        self.assertEqual(classical.status, "fail")
        self.assertIn("client's order decides", classical.details)

    def test_an_application_that_never_connects_is_not_told_to_change_its_methods(self):
        """No connection reached the server (a wrong option, a wrong host):
        nothing is known about the client's offer, so no check may advise on
        its key exchange list."""
        p = ssh_kex.SshProbe(peer="openssh-8.9", peer_args=[], role="ssh-client")
        ssh_kex.fill_ssh_client_probe(p, "Server listening on 0.0.0.0 port 2222.\n", 2,
                                      "curl: option --pubkey: blank argument")
        for check in (ssh_kex.check_ssh_client_interop, ssh_kex.check_ssh_client_fallback,
                      ssh_kex.check_ssh_client_downgrade):
            result = check(p)
            with self.subTest(check=result.id):
                self.assertEqual(result.status, "fail")
                self.assertEqual(result.summary,
                                 "The application did not connect to the reference SSH server.")
                self.assertIn("exited with code 2", result.details)
                self.assertIn("pqassay-ssh-server:2222", result.details)
                self.assertNotIn("Keep a classical method", result.details)
        p.app_exit = ssh_kex.APP_TIMED_OUT
        self.assertIn("was stopped after", ssh_kex.check_ssh_client_fallback(p).details)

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
        report = pqassay.render_markdown({
            "overall": "fail", "scope": "MVP 0: SSH", "strict": False,
            "checks": [asdict(check)], "environment": {}, "config_hints": []})
        self.assertIn("- Reference server: OpenSSH 10.2 `sshd -o KexAlgorithms="
                      "mlkem768x25519-sha256`", report)
        self.assertIn("- Application offered: `sntrup761x25519-sha512@openssh.com,"
                      "curve25519-sha256`", report)
        self.assertIn("- Application exit code: 255", report)


# Real stdout of the Go x/crypto/ssh server peer (reference/go-ssh, -serve)
# while examples connected to it.
GO_SERVER_PQ = ('{"peer":"Go x/crypto/ssh v0.62.0 (go1.27.5)","ok":true,'
                '"kex":"mlkem768x25519-sha256","authenticated":true}')
GO_SERVER_CLASSICAL = ('{"peer":"Go x/crypto/ssh v0.62.0 (go1.27.5)","ok":true,'
                       '"kex":"curve25519-sha256","authenticated":true}')
GO_SERVER_NO_COMMON = (
    '{"peer":"Go x/crypto/ssh v0.62.0 (go1.27.5)","ok":false,"error":"ssh: no common '
    'algorithm for key exchange; we offered: [\\"ecdh-sha2-nistp384\\" \\"ecdh-sha2-nistp521\\" '
    '\\"curve25519-sha256\\" \\"curve25519-sha256@libssh.org\\" \\"ecdh-sha2-nistp256\\" '
    '\\"diffie-hellman-group14-sha256\\" \\"diffie-hellman-group14-sha1\\" '
    '\\"kex-strict-s-v00@openssh.com\\"], peer offered: [\\"mlkem768x25519-sha256\\" '
    '\\"ext-info-c\\" \\"kex-strict-c-v00@openssh.com\\"]"}')
DEFAULT, CLASSICAL = ssh_kex.SSH_CLIENT_PEER_PROFILES[:2]


def go_probe(stdout, app_exit, profile=DEFAULT):
    p = ssh_kex.SshProbe(peer=profile.id, peer_args=list(profile.args), role="ssh-client")
    ssh_kex.fill_ssh_client_peer_probe(p, stdout, "ssh-probe: listening on port 2222\n",
                                       app_exit, "")
    return p


class SshClientPeerMatrixTest(unittest.TestCase):
    def test_parses_the_go_server_result(self):
        p = go_probe(GO_SERVER_PQ, 0)
        self.assertTrue(p.handshake_ok)
        self.assertTrue(p.authenticated)
        self.assertEqual(p.group, "mlkem768x25519-sha256")
        self.assertEqual(p.peer_version, "Go x/crypto/ssh v0.62.0 (go1.27.5)")

    def test_migrated_client_passes_both_servers(self):
        self.assertEqual(ssh_kex.check_ssh_client_peer(DEFAULT, go_probe(GO_SERVER_PQ, 0)).status,
                         "pass")
        result = ssh_kex.check_ssh_client_peer(CLASSICAL,
                                               go_probe(GO_SERVER_CLASSICAL, 0, CLASSICAL))
        self.assertEqual((result.id, result.status), ("ssh-client.peer.go-classical", "pass"))

    def test_classical_kex_with_a_pq_capable_server_fails(self):
        result = ssh_kex.check_ssh_client_peer(DEFAULT, go_probe(GO_SERVER_CLASSICAL, 0))
        self.assertEqual(result.status, "fail")
        self.assertIn("client's order decides", result.details)

    def test_no_classical_fallback_fails_and_reports_the_offer(self):
        p = go_probe(GO_SERVER_NO_COMMON, 255, CLASSICAL)
        self.assertFalse(p.handshake_ok)
        self.assertEqual(p.client_kex, ["mlkem768x25519-sha256"])
        result = ssh_kex.check_ssh_client_peer(CLASSICAL, p)
        self.assertEqual(result.status, "fail")
        self.assertIn("Keep classical methods", result.details)

    def test_exit_code_must_match_the_server_result(self):
        result = ssh_kex.check_ssh_client_peer(CLASSICAL,
                                               go_probe(GO_SERVER_NO_COMMON, 0, CLASSICAL))
        self.assertEqual(result.status, "fail")
        self.assertIn("exited 0", result.summary)

    def test_no_connection(self):
        p = go_probe("", 1)
        self.assertEqual(p.errors, ["the server never received a connection from the application"])
        for profile in (DEFAULT, CLASSICAL):
            result = ssh_kex.check_ssh_client_peer(profile, p)
            with self.subTest(peer=profile.id):
                self.assertEqual(result.status, "fail")
                self.assertIn("did not connect", result.summary)
                self.assertNotIn("Keep classical methods", result.details)


if __name__ == "__main__":
    unittest.main()
