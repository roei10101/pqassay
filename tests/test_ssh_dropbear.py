"""Unit tests for the Dropbear peers in checks/ssh_kex.py (no Docker needed).

The fixtures are real ssh-relay reports (reference/ssh-relay) from runs
against the examples: relay-dbclient-* with the Dropbear client against an
example SSH server, relay-dropbear-* with an example SSH client against the
Dropbear server.

Run with: python3 -m unittest discover -s tests
"""

import json
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "checks"))

import pqassay  # noqa: E402,F401  (registers the core module for ssh_kex)
import ssh_kex  # noqa: E402

FIXTURES = Path(__file__).resolve().parent / "fixtures"
SERVER_PEERS = {p.id: p for p in ssh_kex.SSH_SERVER_PEER_PROFILES}
CLIENT_PEERS = {p.id: p for p in ssh_kex.SSH_CLIENT_PEER_PROFILES}


def client_probe(name, peer):
    p = ssh_kex.SshProbe(peer=peer, peer_args=[])
    ssh_kex.fill_relay_client_probe(p, (FIXTURES / f"{name}.json").read_text())
    return p


def server_probe(name, peer, app_exit):
    p = ssh_kex.SshProbe(peer=peer, peer_args=[], role="ssh-client")
    ssh_kex.fill_relay_server_probe(p, (FIXTURES / f"{name}.json").read_text(), "",
                                    app_exit, "")
    return p


class NegotiateTest(unittest.TestCase):
    def test_client_order_decides(self):
        self.assertEqual(ssh_kex.negotiate_kex(["a", "b"], ["b", "a"]), "a")

    def test_pseudo_methods_never_match(self):
        self.assertIsNone(ssh_kex.negotiate_kex(
            ["kexguess2@matt.ucc.asn.au", "x"], ["kexguess2@matt.ucc.asn.au", "y"]))


class DropbearClientTest(unittest.TestCase):
    """Dropbear as the client, the application as the SSH server."""

    def test_completed_exchange(self):
        p = client_probe("relay-dbclient-2025-ok", "dropbear-2025")
        self.assertTrue(p.handshake_ok)
        # Dropbear lists sntrup761 before ML-KEM; OpenSSH 10 supports both.
        self.assertEqual(p.group, "sntrup761x25519-sha512")
        self.assertEqual(p.peer_version, "Dropbear 2025.89")
        self.assertNotIn("kex-strict-s-v00@openssh.com", p.server_kex)
        check = ssh_kex.check_ssh_peer(SERVER_PEERS["dropbear-2025"], p)
        self.assertEqual((check.id, check.status), ("ssh-server.peer.dropbear-2025", "pass"))

    def test_wrong_shared_secret(self):
        p = client_probe("relay-dbclient-2025-bad-signature", "dropbear-2025")
        self.assertFalse(p.handshake_ok)
        self.assertEqual(p.group, "mlkem768x25519-sha256")
        self.assertEqual(p.errors, ["Bad hostkey signature"])
        check = ssh_kex.check_ssh_peer(SERVER_PEERS["dropbear-2025"], p)
        self.assertEqual(check.status, "fail")
        self.assertIn("did not verify", check.details)

    def test_classical_client_with_password_prompts(self):
        # dbclient 2020.81 cannot disable passwords; the prompts come after
        # the key exchange and prove it completed.
        p = client_probe("relay-dbclient-2020-ok", "dropbear-2020")
        self.assertTrue(p.handshake_ok)
        self.assertEqual(p.group, "curve25519-sha256")
        self.assertEqual(ssh_kex.check_ssh_peer(SERVER_PEERS["dropbear-2020"], p).status, "pass")

    def test_no_common_method(self):
        p = client_probe("relay-dbclient-2020-no-common", "dropbear-2020")
        self.assertFalse(p.handshake_ok)
        self.assertIsNone(p.group)
        self.assertEqual(p.server_kex, ["mlkem768x25519-sha256"])
        self.assertEqual(p.errors, ["No matching algo kex"])
        self.assertEqual(ssh_kex.check_ssh_peer(SERVER_PEERS["dropbear-2020"], p).status, "fail")

    def test_no_report(self):
        p = ssh_kex.SshProbe(peer="dropbear-2025", peer_args=[])
        ssh_kex.fill_relay_client_probe(p, "", "exec failed")
        self.assertFalse(p.handshake_ok)
        self.assertIn("exec failed", p.errors[0])


class DropbearServerTest(unittest.TestCase):
    """Dropbear as the server, the application as the SSH client."""

    def test_login(self):
        p = server_probe("relay-dropbear-2025-login", "dropbear-2025", 0)
        self.assertTrue(p.handshake_ok)
        self.assertTrue(p.authenticated)
        self.assertEqual(p.group, "mlkem768x25519-sha256")
        self.assertEqual(p.client_kex[0], "mlkem768x25519-sha256")
        self.assertNotIn("ext-info-c", p.client_kex)
        check = ssh_kex.check_ssh_client_peer(CLIENT_PEERS["dropbear-2025"], p)
        self.assertEqual((check.id, check.status), ("ssh-client.peer.dropbear-2025", "pass"))

    def test_classical_login(self):
        p = server_probe("relay-dropbear-2020-login", "dropbear-2020", 0)
        self.assertTrue(p.authenticated)
        self.assertEqual(p.group, "curve25519-sha256")
        self.assertEqual(
            ssh_kex.check_ssh_client_peer(CLIENT_PEERS["dropbear-2020"], p).status, "pass")

    def test_no_common_method(self):
        p = server_probe("relay-dropbear-2020-no-common", "dropbear-2020", 255)
        self.assertFalse(p.handshake_ok)
        self.assertEqual(p.client_kex, ["mlkem768x25519-sha256"])
        self.assertIn("no common key exchange method", p.errors)
        check = ssh_kex.check_ssh_client_peer(CLIENT_PEERS["dropbear-2020"], p)
        self.assertEqual(check.status, "fail")
        self.assertIn("Keep classical methods", check.details)

    def test_exit_code_must_match(self):
        p = server_probe("relay-dropbear-2020-no-common", "dropbear-2020", 0)
        check = ssh_kex.check_ssh_client_peer(CLIENT_PEERS["dropbear-2020"], p)
        self.assertEqual(check.status, "fail")
        self.assertIn("exited 0", check.summary)

    def test_never_connected(self):
        p = server_probe("relay-dropbear-2020-no-common", "dropbear-2020", 1)
        p2 = ssh_kex.SshProbe(peer="dropbear-2020", peer_args=[], role="ssh-client")
        ssh_kex.fill_relay_server_probe(p2, "", "", 1, "")
        self.assertEqual(p2.errors, ["the server never received a connection from the application"])
        self.assertNotEqual(p.errors, p2.errors)


if __name__ == "__main__":
    unittest.main()


class PuttyClientTest(unittest.TestCase):
    """PuTTY's plink as the client, the application as the SSH server."""

    def test_default_negotiates_sntrup_first(self):
        p = client_probe("relay-plink-0.83-ok", "putty-0.83")
        self.assertTrue(p.handshake_ok)
        self.assertEqual(p.peer_version, "PuTTY 0.83")
        self.assertTrue(p.group.startswith("sntrup761x25519-sha512"))
        check = ssh_kex.check_ssh_peer(SERVER_PEERS["putty-0.83"], p)
        self.assertEqual((check.id, check.status), ("ssh-server.peer.putty-0.83", "pass"))

    def test_classical_server_fails(self):
        p = client_probe("relay-plink-0.83-classical", "putty-0.83")
        self.assertTrue(p.handshake_ok)
        check = ssh_kex.check_ssh_peer(SERVER_PEERS["putty-0.83"], p)
        self.assertEqual(check.status, "fail")
        self.assertIn("Fell back to curve25519-sha256", check.summary)

    def test_bad_signature_is_explained(self):
        p = client_probe("relay-plink-0.83-bad-signature", "putty-0.83")
        self.assertFalse(p.handshake_ok)
        self.assertEqual(p.errors, ["Signature from server's host key is invalid"])
        check = ssh_kex.check_ssh_peer(SERVER_PEERS["putty-0.83"], p)
        self.assertEqual(check.status, "fail")
        self.assertIn("different shared secret", check.details)

    def test_server_that_lets_anyone_in(self):
        # Real reports from soft-serve e87b6c0 (2026-12-22), which logs in
        # any user and has no "true" command: dbclient 2020 (it tries an
        # empty password) and plink both got a session, and the command
        # failed with exit 1. Both used to count as failed key exchanges.
        for name, peer, group in (
                ("relay-dbclient-2020-open-login", "dropbear-2020", "curve25519-sha256"),
                ("relay-plink-0.83-open-login", "putty-0.83", "mlkem768x25519-sha256")):
            with self.subTest(peer=peer):
                p = client_probe(name, peer)
                self.assertTrue(p.handshake_ok, p.errors)
                self.assertEqual(p.group, group)
                self.assertEqual(ssh_kex.check_ssh_peer(SERVER_PEERS[peer], p).status, "pass")

    def test_dbclient_exit_message_still_means_failure(self):
        # The same report with dbclient's own exit line is a failure.
        report = json.loads((FIXTURES / "relay-dbclient-2020-open-login.json").read_text())
        report["command_output"] += ("\ndbclient: Connection to pqassay@127.0.0.1:1 exited: "
                                     "Remote closed the connection")
        p = ssh_kex.SshProbe(peer="dropbear-2020", peer_args=[])
        ssh_kex.fill_relay_client_probe(p, json.dumps(report))
        self.assertFalse(p.handshake_ok)
        self.assertEqual(p.errors, ["Remote closed the connection"])

    def test_publickey_only_server_counts_as_completed(self):
        report = ('{"client_version": "SSH-2.0-PuTTY_Release_0.83", '
                  '"server_version": "SSH-2.0-Go", "client_kex": ["mlkem768x25519-sha256"], '
                  '"server_kex": ["mlkem768x25519-sha256"], "client_newkeys": true, '
                  '"server_newkeys": true, "command_exit": 1, "command_output": '
                  '"FATAL ERROR: No supported authentication methods available '
                  '(server sent: publickey)"}')
        p = ssh_kex.SshProbe(peer="putty-0.83", peer_args=[])
        ssh_kex.fill_relay_client_probe(p, report)
        self.assertTrue(p.handshake_ok)
        self.assertEqual(p.group, "mlkem768x25519-sha256")
