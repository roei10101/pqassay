"""pqassay.yml "server-name" in the client and ssh-client sections: the
name the application connects to, so that a client that picks its settings
by that name (an ssh_config Host block) is tested with them."""

import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "checks"))

import dockerops  # noqa: E402
import pq_client_role  # noqa: E402
import pq_refserver  # noqa: E402
import pqassay  # noqa: E402
import ssh_kex  # noqa: E402

CLIENT = "version: 0\nclient:\n  image: app:1\n"
SSH_CLIENT = "version: 0\nssh-client:\n  image: app:1\n"


def load(text: str):
    with tempfile.TemporaryDirectory() as d:
        path = Path(d) / "pqassay.yml"
        path.write_text(text)
        return pqassay.load_config(path)


def error(text: str) -> str:
    with tempfile.TemporaryDirectory() as d:
        path = Path(d) / "pqassay.yml"
        path.write_text(text)
        try:
            pqassay.load_config(path)
        except pqassay.ConfigError as e:
            return str(e)
    raise AssertionError("no ConfigError")


def fake_docker(calls: list):
    def docker(*args, **kwargs):
        calls.append(args)
        out = "0\n" if args[0] == "wait" else ""
        return subprocess.CompletedProcess(args, 0, out, "")
    return docker


class ClientServerNameConfigTest(unittest.TestCase):

    def test_both_client_sections_take_it_with_the_server_rules(self):
        self.assertEqual(load(CLIENT + "  server-name: API.Example.com.\n").client.server_name,
                         "api.example.com")
        self.assertEqual(load(SSH_CLIENT + "  server-name: git.example.com\n")
                         .ssh_client.server_name, "git.example.com")
        self.assertIsNone(load(CLIENT).client.server_name)
        for text in (CLIENT, SSH_CLIENT):
            section = text.split("\n")[1].rstrip(":")
            for value, message in (("192.0.2.1", "not an IP address"),
                                   ("'*.example.com'", "must be a host name such as"),
                                   ("localhost", "a name other than")):
                with self.subTest(section=section, value=value):
                    self.assertIn(f"'{section}.server-name'",
                                  error(text + f"  server-name: {value}\n"))
                    self.assertIn(message, error(text + f"  server-name: {value}\n"))

    def test_combinations_it_does_not_support_yet(self):
        for extra in ("  quic: true\n", "  grpc: true\n"):
            with self.subTest(extra=extra):
                self.assertIn("'client.server-name' cannot be combined with quic, grpc",
                              error(CLIENT + extra + "  server-name: api.example.com\n"))
        self.assertIn("cannot be combined",
                      error("profile: cnsa2-exclusive\n" + CLIENT
                            + "  server-name: api.example.com\n"))
        self.assertIn("'client.server-name' and 'service-db' use the same name",
                      error(CLIENT + "  server-name: db\n"
                            "service-db:\n  image: postgres:18.7\n  port: 5432\n"))


class ClientServerNameRunTest(unittest.TestCase):

    def test_tls_client_connects_to_the_name_the_servers_answer_to(self):
        calls = []
        with mock.patch.object(dockerops, "docker", fake_docker(calls)), \
                mock.patch.object(pq_client_role, "start_openssl_trace_server") as start, \
                mock.patch.object(pq_client_role, "fill_client_probe"):
            pq_client_role.run_client_probe("ref", "reference", [], "app", Path("/s"),
                                            Path("/c"), "api.example.com")
        self.assertEqual(start.call_args.args[-1], "api.example.com")
        create = next(c for c in calls if c[0] == "create")
        self.assertIn("PQASSAY_HOST=api.example.com", create)
        # The default stays as before.
        self.assertIn(f"PQASSAY_HOST={pqassay.SERVER_HOST}",
                      self._created_without_name())
        self.assertEqual(pq_refserver.reference_aliases("api.example.com"),
                         ["--network-alias", pqassay.SERVER_HOST,
                          "--network-alias", "api.example.com"])
        self.assertEqual(pq_refserver.reference_aliases(),
                         ["--network-alias", pqassay.SERVER_HOST])

    @staticmethod
    def _created_without_name():
        calls = []
        with mock.patch.object(dockerops, "docker", fake_docker(calls)):
            pq_client_role.run_client_app("net", "app", Path("/c"))
        return next(c for c in calls if c[0] == "create")

    def test_the_classical_retry_middlebox_answers_to_the_name(self):
        calls = []
        with mock.patch.object(dockerops, "docker", fake_docker(calls)), \
                mock.patch.object(ssh_kex, "wait_for_sshd"):
            ssh_kex.run_ssh_client_cut_probe("cut", "app", Path("/k"), "git.example.com")
        server = next(c for c in calls if "-cut" in c)
        aliases = [server[i + 1] for i, a in enumerate(server) if a == "--network-alias"]
        self.assertEqual(aliases, [ssh_kex.SSH_SERVER_HOST, "git.example.com"])
        app = next(c for c in calls if c[0] == "create" and "-cut" not in c)
        self.assertIn("PQASSAY_HOST=git.example.com", app)

    def test_ssh_client_gets_the_name_and_a_known_hosts_line_for_it(self):
        calls = []
        with mock.patch.object(dockerops, "docker", fake_docker(calls)):
            ssh_kex.run_ssh_client_app("net", "app-x", "app", Path("/k"), "git.example.com")
        create = next(c for c in calls if c[0] == "create")
        self.assertIn("PQASSAY_HOST=git.example.com", create)
        self.assertEqual(ssh_kex.ssh_server_aliases("git.example.com"),
                         ["--network-alias", ssh_kex.SSH_SERVER_HOST,
                          "--network-alias", "git.example.com"])
        with tempfile.TemporaryDirectory() as d:
            server_dir, app_dir = Path(d) / "s", Path(d) / "a"
            server_dir.mkdir()
            app_dir.mkdir()

            def keygen(*args, **kwargs):
                out = Path(args[args.index("--volume") + 1].split(":")[0])
                name = "ssh_host_ed25519_key" if out == server_dir else "id_ed25519"
                (out / f"{name}.pub").write_text("ssh-ed25519 AAAAkey pqassay\n")
                return subprocess.CompletedProcess(args, 0, "", "")

            with mock.patch.object(dockerops, "docker", keygen):
                ssh_kex.make_ssh_keys("img", server_dir, app_dir, "git.example.com")
            self.assertEqual((app_dir / "known_hosts").read_text(),
                             f"[{ssh_kex.SSH_SERVER_HOST}]:{ssh_kex.SSH_SERVER_PORT},"
                             f"[git.example.com]:{ssh_kex.SSH_SERVER_PORT} ssh-ed25519 AAAAkey\n")


class UntestedClientNamesTest(unittest.TestCase):
    """Without server-name, a passing client whose configuration still lists
    only classical key exchange gets a note naming those lines
    (examples/ssh-client-broken-host-block with pqassay.default-name.yml,
    2026-12-24: a full pass)."""

    def test_classical_only_kex_lines(self):
        hints = ["ssh_config:5: KexAlgorithms curve25519-sha256",
                 "ssh_config:9: KexAlgorithms mlkem768x25519-sha256,curve25519-sha256",
                 "sshd_config:2: KexAlgorithms -mlkem768x25519-sha256,sntrup761x25519-sha512",
                 "ssh_config:1: # KexAlgorithms curve25519-sha256",
                 "nginx.conf:3: ssl_ecdh_curve X25519:prime256v1;",
                 "main.go:20: KeyExchanges: []string{ssh.KeyExchangeCurve25519},"]
        self.assertEqual(pqassay.classical_only_kex_lines(hints),
                         [hints[0], hints[2], hints[5]])

    def run_note(self, cfg, checks, hints):
        return pqassay.untested_server_names(cfg, checks, hints)

    def test_a_passing_ssh_client_gets_the_note(self):
        cfg = pqassay.Config(server=None, client=None,
                             ssh_client=pqassay.RoleConfig(dockerfile=Path("D"),
                                                           context=Path(".")))
        checks = [pqassay.CheckResult("ssh-client.interop", "t", "pass", "s", "", {})]
        hints = ["ssh_config:5: KexAlgorithms curve25519-sha256",
                 "nginx.conf:3: ssl_ecdh_curve X25519:prime256v1;"]
        out, untested = self.run_note(cfg, checks, hints)
        self.assertEqual(untested, ["ssh_config:5: KexAlgorithms curve25519-sha256"])
        self.assertTrue(out[0].details.startswith(
            f"The application connected only to the name {ssh_kex.SSH_SERVER_HOST}"))
        self.assertIn("'server-name' in the ssh-client: section", out[0].details)
        # With server-name, or without a pass, nothing is said.
        cfg.ssh_client.server_name = "git.example.com"
        self.assertEqual(self.run_note(cfg, checks, hints)[1], [])
        cfg.ssh_client.server_name = None
        failed = [pqassay.CheckResult("ssh-client.interop", "t", "fail", "s", "d", {})]
        self.assertEqual(self.run_note(cfg, failed, hints), (failed, []))
        # A classical retry already explains the classical-only list
        # (examples/ssh-client-broken-classical-retry).
        retried = checks + [pqassay.CheckResult("ssh-client.no-classical-retry", "t", "warn",
                                                "s", "d", {})]
        self.assertEqual(self.run_note(cfg, retried, hints), (retried, []))
        passed = checks + [pqassay.CheckResult("ssh-client.no-classical-retry", "t", "pass",
                                               "s", "", {})]
        self.assertEqual(self.run_note(cfg, passed, hints)[1],
                         ["ssh_config:5: KexAlgorithms curve25519-sha256"])

    def test_a_passing_tls_client_gets_the_note_for_group_lines(self):
        cfg = pqassay.Config(server=None,
                             client=pqassay.RoleConfig(dockerfile=Path("D"), context=Path(".")))
        checks = [pqassay.CheckResult("client.interop", "t", "pass", "s", "Ok.", {})]
        out, untested = self.run_note(cfg, checks,
                                      ["client.py:7: ctx.set_ecdh_curve('prime256v1')",
                                       "client.py:9: GROUPS = \"X25519:P-256\"",
                                       "ssh_config:5: KexAlgorithms curve25519-sha256"])
        self.assertEqual(untested, ["client.py:7: ctx.set_ecdh_curve('prime256v1')",
                                    "client.py:9: GROUPS = \"X25519:P-256\""])
        self.assertIn(f"connected only to the name {pqassay.SERVER_HOST}", out[0].details)
        self.assertTrue(out[0].details.startswith("Ok. "))


if __name__ == "__main__":
    unittest.main()
