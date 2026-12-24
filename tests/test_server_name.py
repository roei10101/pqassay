"""pqassay.yml "server.server-name": the name every server probe sends as
SNI, so that a server that picks its TLS settings by name is tested with
the settings its real clients get."""

import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "checks"))

import dockerops  # noqa: E402
import pq_config  # noqa: E402
import pq_proxy  # noqa: E402
import pq_refserver  # noqa: E402
import pq_server_role  # noqa: E402
import pqassay  # noqa: E402

SERVER = "version: 0\nserver:\n  image: traefik:v3.8\n  port: 8443\n"


def load(text: str, files: dict[str, str] | None = None):
    with tempfile.TemporaryDirectory() as d:
        for name, content in (files or {}).items():
            (Path(d) / name).write_text(content)
        path = Path(d) / "pqassay.yml"
        path.write_text(text)
        return pqassay.load_config(path)


class ServerNameConfigTest(unittest.TestCase):

    def error(self, text: str, files: dict[str, str] | None = None) -> str:
        with self.assertRaises(pqassay.ConfigError) as ctx:
            load(text, files)
        return str(ctx.exception)

    def test_default_is_the_container_name(self):
        role = load(SERVER).server
        self.assertIsNone(role.server_name)
        self.assertEqual(role.host, "app-under-test")
        self.assertEqual(pq_config.network_aliases(role),
                         ["--network-alias", "app-under-test"])

    def test_a_name_is_lowercased_and_loses_its_final_dot(self):
        role = load(SERVER + "  server-name: App.Example.COM.\n").server
        self.assertEqual(role.server_name, "app.example.com")
        self.assertEqual(role.host, "app.example.com")
        # The container keeps its usual name too.
        self.assertEqual(pq_config.network_aliases(role),
                         ["--network-alias", "app-under-test",
                          "--network-alias", "app.example.com"])
        self.assertEqual(load(SERVER + "  server-name: intranet\n").server.host, "intranet")

    def test_config_errors(self):
        for value, message in (
                ("192.0.2.10", "not an IP address"),
                ("localhost", "a name other than app-under-test, localhost"),
                ("app-under-test", "a name other than"),
                ("'*.example.com'", "must be a host name such as app.example.com"),
                ("'-servername'", "must be a host name such as app.example.com"),
                ("'a b'", "must be a host name such as app.example.com")):
            with self.subTest(value=value):
                self.assertIn(message, self.error(SERVER + f"  server-name: {value}\n"))
        for section in ("client:\n  image: app:1\n", "ssh-server:\n  image: app:1\n  port: 22\n"):
            with self.subTest(section=section):
                self.assertIn("unknown keys",
                              self.error("version: 0\n" + section + "  server-name: a.example\n"))

    def test_the_name_cannot_be_another_containers(self):
        self.assertIn("'server.server-name' and 'service-db' use the same name",
                      self.error(SERVER + "  server-name: db\n"
                                 "service-db:\n  image: postgres:18.7\n  port: 5432\n"))
        self.assertIn("'server.server-name' and 'upstream.host' use the same name",
                      self.error(SERVER + "  server-name: app\n"
                                 "upstream:\n  port: 8080\n  host: app\n",
                                 files={"Dockerfile": "FROM x\n"}))

    def test_the_schema_lists_the_key(self):
        import json
        schema = json.loads((ROOT / "schema" / "pqassay.schema.json").read_text())
        self.assertIn("server-name", schema["$defs"]["tlsServerRole"]["properties"])


class ServerNameRunTest(unittest.TestCase):

    def test_the_container_answers_to_it_and_every_probe_uses_it(self):
        role = load(SERVER + "  server-name: app.example.com\n").server
        runs, seen = [], {}

        def docker(*args, **kwargs):
            if args[0] == "run":
                runs.append(args)
            return subprocess.CompletedProcess(args, 0, "", "")

        def probe_tls_server(network, host, port, *args, **kwargs):
            seen["probe_host"] = host
            raise pqassay.InfraError("stop here")

        with mock.patch.object(dockerops, "docker", docker), \
                mock.patch.object(pq_server_role, "wait_until_ready",
                                  lambda network, ref, app, host, *a, **k:
                                  seen.setdefault("ready_host", host)), \
                mock.patch.object(pq_server_role, "probe_tls_server", probe_tls_server), \
                self.assertRaises(pqassay.InfraError):
            pqassay.run_server_role(role, "ref", "legacy", "app", False)
        (run,) = runs
        aliases = [run[i + 1] for i, a in enumerate(run) if a == "--network-alias"]
        self.assertEqual(aliases, ["app-under-test", "app.example.com"])
        self.assertEqual(seen, {"ready_host": "app.example.com",
                                "probe_host": "app.example.com"})

    def test_the_proxy_rerun_uses_it_for_sni_and_host(self):
        role = load(SERVER + "  server-name: app.example.com\n").server
        upstream = mock.Mock(host="app", path="/", role=mock.Mock(port=8080))
        runs, probes = [], []

        def docker(*args, **kwargs):
            if args[0] == "run":
                runs.append(args)
            return subprocess.CompletedProcess(args, 0, "", "")

        def run_probe(*args, **kwargs):
            probes.append(args)
            return subprocess.CompletedProcess(args, 0, "", "")

        with mock.patch.object(dockerops, "docker", docker), \
                mock.patch.object(dockerops, "docker_run_probe", run_probe), \
                mock.patch.object(pq_refserver, "make_server_certificate"), \
                mock.patch.object(pq_refserver, "wait_for_listening_server"), \
                mock.patch.object(pq_proxy, "wait_until_ready"):
            pqassay.run_proxy_upstream_probe(role, upstream, "ref", "proxy")
        self.assertIn("app.example.com", runs[-1])
        (probe,) = probes
        self.assertEqual(probe[probe.index("-servername") + 1], "app.example.com")

    def test_the_forwarding_request_sends_the_name_as_sni_and_host(self):
        calls = []

        def run_probe(*args, **kwargs):
            calls.append((args, kwargs))
            return subprocess.CompletedProcess(args, 0, "", "")

        with mock.patch.object(dockerops, "docker_run_probe", run_probe):
            pq_proxy.run_forwarding_probe("net", "ref", "app.example.com", 8443, "/")
        args, kwargs = calls[0]
        self.assertEqual(args[args.index("-servername") + 1], "app.example.com")
        self.assertIn("Host: app.example.com\r\n", kwargs["stdin"])


class UntestedServerNamesTest(unittest.TestCase):
    """Without server-name, a passing server whose configuration still lists
    only classical groups gets a note: those may be the settings of its real
    host name (Traefik 3.8.2, examples/traefik-broken-sni-options without
    server-name, 2026-12-24: a full pass)."""

    hints = ["dynamic.yml:35: curvePreferences: [X25519, CurveP256]",
             "nginx.conf:12: ssl_ecdh_curve X25519MLKEM768:X25519;",
             "nginx.conf:3: # ssl_ecdh_curve X25519:prime256v1;",
             "sshd_config:4: KexAlgorithms curve25519-sha256",
             "nginx.conf:13: ssl_protocols TLSv1.3;",
             # nginx's own connections to its upstream, not what it serves.
             "nginx.conf:33: proxy_ssl_conf_command Groups X25519:P-256;"]

    def test_classical_only_lines(self):
        self.assertEqual(pqassay.classical_only_lines(self.hints),
                         ["dynamic.yml:35: curvePreferences: [X25519, CurveP256]"])
        self.assertEqual(pqassay.classical_only_lines(
            ["app.go:9: CurvePreferences: []tls.CurveID{tls.X25519MLKEM768, tls.X25519}"]), [])

    def run_note(self, server_name=None, status="pass"):
        cfg = pqassay.Config(server=pqassay.RoleConfig(dockerfile=Path("D"), context=Path("."),
                                                       server_name=server_name), client=None)
        checks = [pqassay.CheckResult("server.interop", "t", status, "s", "Handshake ok.", {}),
                  pqassay.CheckResult("server.downgrade", "t", "pass", "s", "d", {})]
        return pqassay.untested_server_names(cfg, checks, self.hints)

    def test_a_pass_under_the_default_name_gets_the_note(self):
        checks, untested = self.run_note()
        self.assertEqual(untested, ["dynamic.yml:35: curvePreferences: [X25519, CurveP256]"])
        self.assertIn("Only the server name app-under-test was tested", checks[0].details)
        self.assertEqual(checks[0].status, "pass")
        self.assertEqual(checks[1].details, "d")
        report = pqassay.render_markdown({"overall": "pass", "checks": [], "environment": {},
                                          "scope": "x", "server_name_hints": untested})
        self.assertIn("### Server names not tested", report)
        self.assertIn("```\ndynamic.yml:35: curvePreferences: [X25519, CurveP256]\n```", report)

    def test_no_note_with_server_name_or_without_a_pass(self):
        self.assertEqual(self.run_note("app.example.com")[1], [])
        checks, untested = self.run_note(status="fail")
        self.assertEqual(untested, [])
        self.assertEqual(checks[0].details, "Handshake ok.")
        report = pqassay.render_markdown({"overall": "pass", "checks": [], "environment": {},
                                          "scope": "x"})
        self.assertNotIn("Server names not tested", report)


if __name__ == "__main__":
    unittest.main()
