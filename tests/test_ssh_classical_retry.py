"""ssh-client.no-classical-retry: after a reset, an SSH client must not
connect again without a post-quantum key exchange."""

import json
import subprocess
import sys
import unittest
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "checks"))

import dockerops  # noqa: E402
import ssh_kex  # noqa: E402

OPENSSH_10 = ["mlkem768x25519-sha256", "sntrup761x25519-sha512", "curve25519-sha256"]
CLASSICAL = ["curve25519-sha256"]


def probe() -> ssh_kex.SshProbe:
    return ssh_kex.SshProbe(peer="cut", peer_args=["-cut"], role="ssh-client")


def control(kex=OPENSSH_10) -> ssh_kex.SshProbe:
    """The interop probe: what the application offered a normal server."""
    p = ssh_kex.SshProbe(peer="openssh-10", peer_args=[], role="ssh-client")
    p.client_kex = list(kex)
    return p


def check(connections, strict=False, kex=OPENSSH_10):
    return ssh_kex.check_ssh_client_classical_retry(probe(), connections, control(kex), strict)


class ClassicalRetryCheckTest(unittest.TestCase):

    def test_a_classical_retry_is_a_warning_or_with_strict_a_failure(self):
        c = check([OPENSSH_10, CLASSICAL])
        self.assertEqual((c.id, c.status), ("ssh-client.no-classical-retry", "warn"))
        self.assertIn("Connection 2 then offered only: curve25519-sha256", c.details)
        self.assertIn("mlkem768x25519-sha256, sntrup761x25519-sha512", c.details)
        self.assertIn("connection 2 offered no post-quantum method after a reset",
                      c.probe["errors"])
        self.assertIn("set 'strict: true' in pqassay.yml to fail on it", c.details)
        self.assertEqual(check([OPENSSH_10, CLASSICAL], strict=True).status, "fail")
        # The retry can come after other attempts that still offered ML-KEM.
        self.assertIn("Connection 3 then offered only",
                      check([OPENSSH_10, OPENSSH_10, CLASSICAL]).details)

    def test_no_classical_retry_passes_and_is_reported(self):
        # As client.no-classical-retry for TLS: a pass is reported too.
        c = check([OPENSSH_10])
        self.assertEqual(c.status, "pass")
        self.assertEqual(c.summary, "The application did not connect again without a "
                                    "post-quantum key exchange after a middlebox reset its "
                                    "connection.")
        # Several connections by design, each still offering ML-KEM.
        c = check([OPENSSH_10, OPENSSH_10, OPENSSH_10])
        self.assertEqual(c.status, "pass")
        self.assertIn("it connected 2 more time(s), still offering one", c.summary)

    def test_an_untested_retry_is_inconclusive(self):
        for connections, seen in (([], "did not connect to it"),
                                  ([CLASSICAL], "first connection there offered only")):
            with self.subTest(connections=connections):
                c = check(connections)
                self.assertEqual(c.status, "warn")
                self.assertTrue(c.summary.startswith("Inconclusive:"))
                self.assertIn(seen, c.summary)
                self.assertEqual(check(connections, strict=True).status, "fail")

    def test_not_reported_for_a_client_without_post_quantum(self):
        # Nothing post-quantum to break.
        self.assertIsNone(check([CLASSICAL, CLASSICAL], kex=CLASSICAL))
        self.assertIsNone(check([], kex=[]))

    def test_reported_for_an_sntrup_only_client(self):
        # OpenSSH 9.6 (examples/ssh-client-baseline) fails ssh-client.interop
        # for lack of ML-KEM, but a reset can still downgrade its sntrup offer.
        sntrup = ["sntrup761x25519-sha512@openssh.com", "curve25519-sha256"]
        self.assertEqual(check([sntrup], kex=sntrup).status, "pass")
        self.assertEqual(check([sntrup, CLASSICAL], kex=sntrup).status, "warn")


class CutProbeTest(unittest.TestCase):

    def test_every_connection_the_persona_printed_is_read(self):
        lines = [json.dumps({"peer": "Go x/crypto/ssh v0.62.0 (go1.27.5)",
                             "client_version": "SSH-2.0-OpenSSH_10.2p1",
                             "client_kex": [*kex, "ext-info-c", "kex-strict-c-v00@openssh.com"]})
                 for kex in (OPENSSH_10, CLASSICAL)]
        # A connection without a KEXINIT (a port check) offers nothing.
        lines.insert(1, json.dumps({"peer": "Go", "client_version": "",
                                    "client_kex": None, "error": "no identification string: EOF"}))
        runs = []

        def docker(*args, **kwargs):
            if args[0] == "run":
                runs.append(args)
            out = "\n".join(lines) + "\n" if args[0] == "logs" else ""
            return subprocess.CompletedProcess(args, 0, out, "ssh-probe: listening on port")

        with mock.patch.object(dockerops, "docker", docker), \
                mock.patch.object(ssh_kex, "wait_for_sshd"), \
                mock.patch.object(ssh_kex, "run_ssh_client_app", return_value=(255, "reset")):
            p, connections = ssh_kex.run_ssh_client_cut_probe("pqassay/ssh:go-ssh", "app",
                                                              Path("/tmp"))
        self.assertEqual(connections, [OPENSSH_10, CLASSICAL])
        self.assertIn("a connection sent no KEXINIT: no identification string: EOF", p.errors)
        self.assertEqual((p.client_kex, p.client_software, p.app_exit),
                         (OPENSSH_10, "OpenSSH_10.2p1", 255))
        (run,) = runs
        self.assertIn("-cut", run)
        self.assertEqual(run[run.index("--network-alias") + 1], ssh_kex.SSH_SERVER_HOST)
        for kept in ("--read-only", "no-new-privileges"):
            self.assertIn(kept, run)


if __name__ == "__main__":
    unittest.main()
