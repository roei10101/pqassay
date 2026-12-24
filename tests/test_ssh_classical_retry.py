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


class ClassicalRetryCheckTest(unittest.TestCase):

    def test_a_classical_retry_is_a_warning_or_with_strict_a_failure(self):
        c = ssh_kex.check_ssh_client_classical_retry(probe(), [OPENSSH_10, CLASSICAL])
        self.assertEqual((c.id, c.status), ("ssh-client.no-classical-retry", "warn"))
        self.assertIn("Connection 2 then offered only: curve25519-sha256", c.details)
        self.assertIn("mlkem768x25519-sha256, sntrup761x25519-sha512", c.details)
        self.assertIn("connection 2 offered no post-quantum method after a reset",
                      c.probe["errors"])
        strict = ssh_kex.check_ssh_client_classical_retry(probe(), [OPENSSH_10, CLASSICAL],
                                                          strict=True)
        self.assertEqual(strict.status, "fail")
        # The retry can come after other attempts that still offered ML-KEM.
        later = ssh_kex.check_ssh_client_classical_retry(
            probe(), [OPENSSH_10, OPENSSH_10, CLASSICAL])
        self.assertIn("Connection 3 then offered only", later.details)

    def test_a_retry_that_still_offers_post_quantum_passes(self):
        c = ssh_kex.check_ssh_client_classical_retry(probe(), [OPENSSH_10, OPENSSH_10])
        self.assertEqual(c.status, "pass")
        self.assertIn("connected 1 more time(s) and still offered", c.summary)

    def test_not_reported_without_a_retry_or_without_post_quantum(self):
        self.assertIsNone(ssh_kex.check_ssh_client_classical_retry(probe(), []))
        self.assertIsNone(ssh_kex.check_ssh_client_classical_retry(probe(), [OPENSSH_10]))
        # Nothing post-quantum to break: ssh-client.interop already fails.
        self.assertIsNone(ssh_kex.check_ssh_client_classical_retry(probe(),
                                                                   [CLASSICAL, CLASSICAL]))


class CutProbeTest(unittest.TestCase):

    def test_every_connection_the_persona_printed_is_read(self):
        lines = [json.dumps({"peer": "Go x/crypto/ssh v0.62.0 (go1.27.5)",
                             "client_version": "SSH-2.0-OpenSSH_10.2p1",
                             "client_kex": [*kex, "ext-info-c", "kex-strict-c-v00@openssh.com"]})
                 for kex in (OPENSSH_10, CLASSICAL)]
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
        self.assertEqual((p.client_kex, p.client_software, p.app_exit),
                         (OPENSSH_10, "OpenSSH_10.2p1", 255))
        (run,) = runs
        self.assertIn("-cut", run)
        self.assertEqual(run[run.index("--network-alias") + 1], ssh_kex.SSH_SERVER_HOST)
        for kept in ("--read-only", "no-new-privileges"):
            self.assertIn(kept, run)


if __name__ == "__main__":
    unittest.main()
