"""Unit tests for the libssh peers in checks/ssh_kex.py (no Docker needed).

The JSON lines are libssh-probe output (reference/libssh) from runs against
the examples and against OpenSSH 10.2; the "no match" cases keep libssh's
real message format with shortened method lists.

Run with: python3 -m unittest discover -s tests
"""

import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "checks"))

import pqlitmus  # noqa: E402,F401  (registers the core module for ssh_kex)
import ssh_kex  # noqa: E402

SERVER_PEERS = {p.id: p for p in ssh_kex.SSH_SERVER_PEER_PROFILES}
CLIENT_PEERS = {p.id: p for p in ssh_kex.SSH_CLIENT_PEER_PROFILES}


def client_probe(line, peer):
    p = ssh_kex.SshProbe(peer=peer, peer_args=[])
    ssh_kex.fill_ssh_peer_probe(p, line + "\n")
    return p


def server_probe(line, peer, app_exit):
    p = ssh_kex.SshProbe(peer=peer, peer_args=[], role="ssh-client")
    ssh_kex.fill_ssh_client_peer_probe(p, line + "\n", "ssh-probe: listening on port 2222\n",
                                       app_exit, "")
    return p


class LibsshClientTest(unittest.TestCase):
    """libssh as the client, the application as the SSH server."""

    def test_012_negotiates_mlkem(self):
        p = client_probe('{"peer": "libssh 0.12.2", "ok": true, "kex": "mlkem768x25519-sha256"}',
                         "libssh-0.12")
        self.assertEqual(p.peer_version, "libssh 0.12.2")
        check = ssh_kex.check_ssh_peer(SERVER_PEERS["libssh-0.12"], p)
        self.assertEqual((check.id, check.status), ("ssh-server.peer.libssh-0.12", "pass"))

    def test_012_classical_server_fails(self):
        p = client_probe('{"peer": "libssh 0.12.2", "ok": true, "kex": "curve25519-sha256"}',
                         "libssh-0.12")
        check = ssh_kex.check_ssh_peer(SERVER_PEERS["libssh-0.12"], p)
        self.assertEqual(check.status, "fail")
        self.assertIn("Fell back to curve25519-sha256", check.summary)

    def test_012_bad_signature_is_explained(self):
        p = client_probe('{"peer": "libssh 0.12.2", "ok": false, "error": "key exchange failed: '
                         'Failed to verify server hostkey signature"}', "libssh-0.12")
        check = ssh_kex.check_ssh_peer(SERVER_PEERS["libssh-0.12"], p)
        self.assertEqual(check.status, "fail")
        self.assertIn("different shared secret", check.details)

    def test_011_no_common_method_lists_server_methods(self):
        p = client_probe(
            '{"peer": "libssh 0.11.3", "ok": false, "error": "key exchange failed: kex error : '
            'no match for method kex algos: server [mlkem768x25519-sha256,'
            'kex-strict-s-v00@openssh.com], client [curve25519-sha256,ecdh-sha2-nistp256]"}',
            "libssh-0.11")
        self.assertFalse(p.handshake_ok)
        self.assertEqual(p.server_kex, ["mlkem768x25519-sha256"])
        check = ssh_kex.check_ssh_peer(SERVER_PEERS["libssh-0.11"], p)
        self.assertEqual(check.status, "fail")
        self.assertIn("libssh 0.11.3 is what Ubuntu 26.04 LTS ships", check.details)

    def test_011_classical_passes(self):
        p = client_probe('{"peer": "libssh 0.11.3", "ok": true, "kex": "curve25519-sha256"}',
                         "libssh-0.11")
        self.assertEqual(ssh_kex.check_ssh_peer(SERVER_PEERS["libssh-0.11"], p).status, "pass")


class LibsshServerTest(unittest.TestCase):
    """libssh as the server, the application as the SSH client."""

    def test_012_login_after_mlkem(self):
        p = server_probe('{"peer": "libssh 0.12.2", "ok": true, "kex": "mlkem768x25519-sha256", '
                         '"authenticated": true}', "libssh-0.12", 0)
        self.assertTrue(p.authenticated)
        check = ssh_kex.check_ssh_client_peer(CLIENT_PEERS["libssh-0.12"], p)
        self.assertEqual((check.id, check.status), ("ssh-client.peer.libssh-0.12", "pass"))

    def test_011_no_common_method_lists_client_methods(self):
        p = server_probe(
            '{"peer": "libssh 0.11.3", "ok": false, "error": "key exchange failed: kex error : '
            'no match for method kex algos: client [mlkem768x25519-sha256,ext-info-c], '
            'server [curve25519-sha256]"}', "libssh-0.11", 255)
        self.assertEqual(p.client_kex, ["mlkem768x25519-sha256"])
        check = ssh_kex.check_ssh_client_peer(CLIENT_PEERS["libssh-0.11"], p)
        self.assertEqual(check.status, "fail")


if __name__ == "__main__":
    unittest.main()
