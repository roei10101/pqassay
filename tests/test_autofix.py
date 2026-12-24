"""Tests for checks/autofix.py and checks/suggest.py that do not need Docker.

The end-to-end verification of the fixes (rebuild and re-run every check)
runs in tests/run_examples.py for the examples listed under "verify" in
tests/autofix_expected.json.
"""

import hashlib
import json
import os
import sys
import tempfile
import unittest
import urllib.error
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "checks"))

import pqassay  # noqa: E402
import autofix  # noqa: E402
import dep_bump  # noqa: E402
import image_bump  # noqa: E402
import suggest  # noqa: E402
import fork_comment  # noqa: E402
import cargo_bump  # noqa: E402

sys.path.insert(0, str(ROOT / "tests"))
from update_autofix_expected import example_config, failed_result, changes_for  # noqa: E402

EXPECTED = json.loads((ROOT / "tests" / "autofix_expected.json").read_text())
EXAMPLES = {k: v for k, v in json.loads((ROOT / "tests" / "expected.json").read_text()).items()
            if not k.startswith("_")}


class InRepo(unittest.TestCase):
    """Runs with the repository root as working directory, as the action does,
    so example paths are relative to it."""

    def setUp(self):
        self._cwd = os.getcwd()
        os.chdir(ROOT)

    def tearDown(self):
        os.chdir(self._cwd)


class ExampleChangesTest(InRepo):
    def test_no_crypto_policy_change_when_the_application_sets_its_groups(self):
        # The run found the policy is not what decides (tls_library.
        # interop_cause): the crypto-policy change could not fix it.
        key = "openssl-server-broken-rhel9-own-groups"
        checks = EXAMPLES[key]["checks"]
        self.assertEqual([c["template"] for c in changes_for(key, checks)],
                         ["dockerfile-crypto-policy-pq"])
        self.assertEqual(changes_for(key, checks, {"server.interop": "application-groups"}), [])
        self.assertEqual(changes_for(key, checks, {"server.interop": "crypto-policy"}),
                         changes_for(key, checks))

    def test_every_failing_example_gets_exactly_the_expected_change(self):
        for key, want in EXAMPLES.items():
            if want["exit"] != 1:
                continue
            with self.subTest(example=key):
                self.assertEqual(
                    changes_for(key, want["checks"], want.get("root_causes")),
                    EXPECTED["changes"].get(key, []),
                    "tests/autofix_expected.json does not match the fix pqassay proposes "
                    "for this example; run python3 tests/update_autofix_expected.py "
                    "and review the diff")

    def test_update_script_leaves_the_file_unchanged(self):
        # The committed file is exactly what the regeneration script writes,
        # so running it after adding an example shows only the new entries.
        import update_autofix_expected
        with mock.patch("sys.stdout"):
            self.assertEqual(update_autofix_expected.main(["--check"]), 0)

    def test_update_script_check_and_write(self):
        import update_autofix_expected as tool
        stale = json.loads(tool.EXPECTED_FILE.read_text())
        removed = next(iter(stale["changes"]))
        del stale["changes"][removed]
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "autofix_expected.json"
            path.write_text(tool.render(stale))
            with mock.patch.object(tool, "EXPECTED_FILE", path), mock.patch("sys.stdout"):
                self.assertEqual(tool.main(["--check"]), 1)
                self.assertNotIn(removed, json.loads(path.read_text())["changes"])
                self.assertEqual(tool.main([]), 0)
                self.assertEqual(json.loads(path.read_text()), EXPECTED)

    def test_failures_no_key_exchange_setting_fixes_get_no_suggestion(self):
        cfg = example_config("nginx-weak-flat-list")
        self.assertTrue(autofix.find_changes(cfg, failed_result({"server.interop": "fail"})))
        for check in sorted(autofix.NOT_KEY_EXCHANGE):
            with self.subTest(check=check):
                result = failed_result({f"server.{check}": "fail", "server.interop": "pass"})
                self.assertEqual(autofix.find_changes(cfg, result), [])

    def test_every_template_has_a_verified_example(self):
        verified_templates = set()
        for key, status in EXPECTED["verify"].items():
            self.assertIn(key, EXAMPLES, key)
            if status == "verified":
                self.assertIn(key, EXPECTED["changes"], key)
                verified_templates |= {c["template"] for c in EXPECTED["changes"][key]}
        templates = (set(autofix.TLS_TEMPLATES) | set(autofix.SSH_TEMPLATES)
                     | set(image_bump.UPGRADES) | dep_bump.TEMPLATES)
        self.assertEqual(templates - verified_templates, set())

    def test_fixes_are_stable(self):
        # A fixed line is left alone when pqassay looks at it again.
        templates = {**autofix.TLS_TEMPLATES, **autofix.SSH_TEMPLATES}
        for key, changes in EXPECTED["changes"].items():
            cfg = example_config(key)
            roles = [r for r in (cfg.server, cfg.client) if r is not None]
            prefer = next((r.require_group for r in roles if r.require_group), autofix.HYBRID)
            for change in changes:
                with self.subTest(example=key, line=change["line"]), \
                        tempfile.TemporaryDirectory() as tmp:
                    path = Path(tmp) / Path(change["path"]).name
                    path.write_text("\n".join(change["new"]) + "\n")
                    self.assertEqual(autofix.find_changes_in_file(path, path.name, templates,
                                                                  prefer), [])

    def test_changes_stay_in_the_target_stage(self):
        # The crypto policy template edits the final stage; with a target
        # that is the target stage. Stages after it are not in the image
        # tested, so their images are not upgraded either.
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "Dockerfile").write_text("FROM almalinux:9 AS release\n"
                                             "FROM almalinux:9 AS debug\n"
                                             "FROM ubuntu:24.04 AS tests\n")
            result = failed_result({"server.interop": "fail"})
            for target, expected in (("release", [(1, "dockerfile-crypto-policy-pq")]),
                                     ("debug", [(2, "dockerfile-crypto-policy-pq")]),
                                     (None, [(3, "image-ubuntu-26.04")])):
                with self.subTest(target=target):
                    (root / "pqassay.yml").write_text(
                        "version: 0\nserver:\n  port: 8443\n"
                        + (f"  target: {target}\n" if target else ""))
                    cfg = pqassay.load_config(root / "pqassay.yml")
                    self.assertEqual([(c.start_line, c.template)
                                      for c in autofix.find_changes(cfg, result)], expected)

    def test_a_prebuilt_image_role_is_left_alone(self):
        # image: has no source in the checkout to change; the built role of
        # the same configuration still gets its fix, and verification copies
        # and relocates only the built role.
        from dataclasses import replace
        cfg = example_config("nginx-broken-old-curves")
        cfg = replace(cfg, client=pqassay.RoleConfig(dockerfile=None, context=None,
                                                     image="prebuilt/client:1"))
        changes = autofix.find_changes(cfg, failed_result(
            EXAMPLES["nginx-broken-old-curves"]["checks"]))
        self.assertEqual([c.path for c in changes],
                         ["examples/nginx-broken-old-curves/nginx.conf"])
        with tempfile.TemporaryDirectory() as tmp:
            autofix._copy_sources(cfg, Path(tmp))
            moved = autofix._relocate(cfg, Path(tmp))
            copied = Path(tmp) / "examples" / "nginx-broken-old-curves"
            self.assertEqual(moved.server.context, copied)
            self.assertTrue((copied / "nginx.conf").is_file())
        self.assertEqual(moved.client.image, "prebuilt/client:1")
        self.assertIsNone(moved.client.context)

    def test_patch_applies_and_matches_changes(self):
        cfg = example_config("nginx-broken-old-curves")
        changes = autofix.find_changes(cfg, failed_result(
            EXAMPLES["nginx-broken-old-curves"]["checks"]))
        patch = autofix.unified_diff(cfg.source_root, changes)
        self.assertIn("-        ssl_ecdh_curve X25519:secp384r1;", patch)
        self.assertIn('+        ssl_ecdh_curve "X25519MLKEM768 / X25519:secp384r1:P-256";', patch)
        self.assertTrue(patch.startswith("--- a/examples/nginx-broken-old-curves/nginx.conf\n"
                                         "+++ b/examples/nginx-broken-old-curves/nginx.conf\n"))


class GroupListTest(unittest.TestCase):
    def test_openssl_lists(self):
        f = autofix.fix_openssl_groups
        self.assertEqual(f("X25519:P-256"), "X25519MLKEM768 / X25519:P-256")
        self.assertEqual(f("X25519MLKEM768"), "X25519MLKEM768 / X25519:P-256")
        self.assertEqual(f("prime256v1"), "X25519MLKEM768 / X25519:prime256v1")
        self.assertEqual(f("X25519MLKEM768:X25519:P-256"), "X25519MLKEM768 / X25519:P-256")
        self.assertEqual(f("x25519:secp384r1", spaced=False),
                         "X25519MLKEM768/x25519:secp384r1:P-256")
        self.assertIsNone(f("X25519MLKEM768 / X25519:P-256"))
        self.assertIsNone(f("x25519mlkem768 / x25519 : p-256"))

    def test_openssl_lists_with_a_policy_group(self):
        f = autofix.fix_openssl_groups
        self.assertEqual(f("X25519MLKEM768 / SecP384r1MLKEM1024 / X25519:P-256",
                           prefer="SecP384r1MLKEM1024"),
                         "SecP384r1MLKEM1024:X25519MLKEM768 / X25519:P-256")
        self.assertIsNone(f("SecP384r1MLKEM1024:X25519MLKEM768 / X25519:P-256",
                            prefer="SecP384r1MLKEM1024"))

    def test_unknown_or_advanced_syntax_is_left_alone(self):
        for value in ("DEFAULT", "?X25519:P-256", "*X25519MLKEM768 / X25519", "-X448:X25519",
                      "X25519:brainpool-something", "X25519::P-256", ""):
            with self.subTest(value=value):
                self.assertIsNone(autofix.fix_openssl_groups(value))

    def test_flat_name_lists(self):
        go = (autofix.GO_PQ, autofix.GO_CLASSICAL, "X25519MLKEM768", "X25519", "CurveP256")
        self.assertEqual(autofix.fix_name_list(["CurveP256"], *go),
                         ["X25519MLKEM768", "X25519", "CurveP256"])
        self.assertIsNone(autofix.fix_name_list(["X25519MLKEM768", "X25519", "CurveP256"], *go))
        self.assertIsNone(autofix.fix_name_list(["CurveP256", "Bogus"], *go))

    def test_ssh_kex(self):
        f = autofix.fix_ssh_kex
        self.assertEqual(f("curve25519-sha256"),
                         "mlkem768x25519-sha256,sntrup761x25519-sha512@openssh.com,"
                         "curve25519-sha256")
        self.assertEqual(f("mlkem768x25519-sha256"),
                         "mlkem768x25519-sha256,sntrup761x25519-sha512@openssh.com,"
                         "curve25519-sha256,curve25519-sha256@libssh.org")
        self.assertIsNone(f("mlkem768x25519-sha256,sntrup761x25519-sha512,curve25519-sha256"))
        for relative in ("+mlkem768x25519-sha256", "-diffie-hellman-group1-sha1", "^x"):
            self.assertIsNone(f(relative))
        self.assertIsNone(f("curve25519-sha256,BAD NAME"))


class TemplateTest(unittest.TestCase):
    def changes(self, name: str, text: str, prefer: str = autofix.HYBRID):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / name
            path.write_text(text)
            templates = {**autofix.TLS_TEMPLATES, **autofix.SSH_TEMPLATES}
            return autofix.find_changes_in_file(path, name, templates, prefer)

    def test_comments_are_skipped(self):
        for name, line in (("nginx.conf", "# ssl_ecdh_curve X25519;"),
                           ("server.py", "# ctx.set_ecdh_curve('prime256v1')"),
                           ("server.js", "// ecdhCurve: 'X25519',"),
                           ("sshd_config", "#KexAlgorithms curve25519-sha256")):
            with self.subTest(name=name):
                self.assertEqual(self.changes(name, line + "\n"), [])

    def test_postgres_ssl_groups_on_the_command_line(self):
        hybrid = "ssl_groups=X25519MLKEM768/X25519:prime256v1"
        for name, text, want in (
                # Shell form, in a Dockerfile, a script and a compose file.
                ("Dockerfile", "FROM postgres:18\nCMD postgres -c ssl=on -c port=5433\n",
                 f"CMD postgres -c ssl=on -c {hybrid} -c port=5433"),
                ("start.sh", 'exec postgres -c ssl=on -c "ssl_groups=X25519:P-256"\n',
                 'exec postgres -c ssl=on -c "ssl_groups=X25519MLKEM768/X25519:P-256"'),
                ("compose.yml", "    command: postgres -c ssl=on\n",
                 f"    command: postgres -c ssl=on -c {hybrid}"),
                # Exec form, also with --NAME=VALUE.
                ("Dockerfile", 'FROM postgres:18\nCMD ["postgres", "--ssl=on"]\n',
                 f'CMD ["postgres", "--ssl=on", "-c", "{hybrid}"]')):
            with self.subTest(name=name, text=text):
                [c] = self.changes(name, text)
                self.assertEqual((c.template, c.new), ("postgres-command-ssl-groups", [want]))
        for name, text in (
                ("Dockerfile", 'FROM ubuntu:26.04\nCMD ["-c", "ssl=on"]\n'),  # not postgres
                ("Dockerfile", 'FROM postgres:17\nCMD ["-c", "ssl=on", "-c", '
                               '"ssl_ecdh_curve=prime256v1"]\n'),  # PostgreSQL 17
                ("Dockerfile", 'FROM postgres:18\nCMD ["-c", "ssl=off"]\n'),
                ("Dockerfile", f'FROM postgres:18\nCMD ["-c", "ssl=on", "-c", "{hybrid}"]\n'),
                ("start.sh", "exec postgres -c ssl=on \\\n  -c port=5433\n"),  # continued
                ("app.py", 'run("postgres -c ssl=on")\n')):
            with self.subTest(name=name, text=text):
                self.assertEqual([c.template for c in self.changes(name, text)
                                  if c.template == "postgres-command-ssl-groups"], [])

    def test_c_preprocessor_is_not_a_comment(self):
        [c] = self.changes("server.c", '#define TLS_GROUPS "X25519:P-256"\n')
        self.assertEqual(c.new, ['#define TLS_GROUPS "X25519MLKEM768 / X25519:P-256"'])

    def test_go_mod_old_go_line_gets_godebug(self):
        [c] = self.changes("go.mod", "module x\n\ngo 1.23.4\n\nrequire a v1\n")
        self.assertEqual((c.template, c.start_line, c.end_line), ("go-mod-tlsmlkem", 3, 3))
        self.assertEqual(c.new[0], "go 1.23.4")
        self.assertEqual(c.new[-1], "godebug tlsmlkem=1")

    def test_go_mod_new_go_line_is_left_alone(self):
        for line in ("go 1.24", "go 1.24.0", "go 1.27.5", "go 2.0"):
            with self.subTest(line=line):
                self.assertEqual(self.changes("go.mod", f"module x\n{line}\n"), [])

    def test_go_mod_explicit_setting_wins_over_the_go_line(self):
        [c] = self.changes("go.mod", "module x\ngo 1.21\ngodebug tlsmlkem=0\n")
        self.assertEqual((c.start_line, c.new), (3, ["godebug tlsmlkem=1"]))
        [c] = self.changes("go.mod", "module x\ngo 1.21\ngodebug (\n\tdefault=go1.21\n"
                                     "\ttlsmlkem=0\n)\n")
        self.assertEqual((c.start_line, c.new), (5, ["\ttlsmlkem=1"]))
        # Already turned on: nothing to do.
        self.assertEqual(self.changes("go.mod", "go 1.21\ngodebug tlsmlkem=1\n"), [])

    def test_go_mod_comments_do_not_count_as_settings(self):
        [c] = self.changes("go.mod", "// we used to set tlsmlkem=0 here\ngo 1.22\n")
        self.assertEqual(c.start_line, 2)
        self.assertEqual(self.changes("go.mod", "go 1.24\n// godebug tlsmlkem=0\n"), [])

    def test_go_debug_directive(self):
        [c] = self.changes("main.go", "//go:debug x509sha1=1,tlsmlkem=0\npackage main\n")
        self.assertEqual(c.new, ["//go:debug x509sha1=1,tlsmlkem=1"])
        # Only the directive: the same text in a string or a comment is left alone.
        self.assertEqual(self.changes("main.go", 'package main\nvar s = "tlsmlkem=0"\n'
                                                 "// tlsmlkem=0\n"), [])

    def test_dockerfile_crypto_policy_pq(self):
        for line in ("FROM almalinux:9", "FROM rockylinux:9.6-minimal",
                     "FROM docker.io/rockylinux/rockylinux:9 AS final",
                     "FROM --platform=linux/amd64 ${REGISTRY}/almalinux:9@sha256:abc",
                     "from almalinux:9.9"):
            with self.subTest(line=line):
                [c] = self.changes("Dockerfile", f"{line}\nCOPY app /app\n")
                self.assertEqual((c.template, c.start_line, c.new),
                                 ("dockerfile-crypto-policy-pq", 1,
                                  [line, "RUN update-crypto-policies --set DEFAULT:PQ"]))
        # Only the final stage: an earlier build stage is not the image that runs.
        [c] = self.changes("Dockerfile", "FROM almalinux:9 AS build\nRUN make\n"
                                         "FROM almalinux:9\nCOPY --from=build /a /a\n")
        self.assertEqual(c.start_line, 3)
        self.assertEqual(self.changes("Dockerfile", "FROM almalinux:9 AS build\n"
                                                    "FROM debian:13\n"), [])
        # Other images (no command, or the hybrids already in DEFAULT), a
        # crypto policy already set, or not a Dockerfile: left alone.
        for name, text in (("Dockerfile", "FROM almalinux:10\n"),
                           ("Dockerfile", "FROM amazonlinux:2023\n"),
                           ("Dockerfile", "FROM oraclelinux:9\n"),
                           ("Dockerfile", "FROM fedora:43\n"),
                           ("Dockerfile", "FROM almalinux:8\n"),
                           ("Dockerfile", "FROM almalinux:90\n"),
                           ("Dockerfile", "FROM almalinux:9\n"
                                          "RUN update-crypto-policies --set FUTURE\n"),
                           ("notes.yml", "FROM almalinux:9\n")):
            with self.subTest(name=name, text=text):
                self.assertEqual(self.changes(name, text), [])

    def test_dockerfile_godebug(self):
        for old, new in (("ENV GODEBUG=tlsmlkem=0", "ENV GODEBUG=tlsmlkem=1"),
                         ("ENV GODEBUG=x509sha1=1,tlsmlkem=0,http2client=0",
                          "ENV GODEBUG=x509sha1=1,tlsmlkem=1,http2client=0"),
                         ('ENV PORT=8443 GODEBUG="tlsmlkem=0"', 'ENV PORT=8443 GODEBUG="tlsmlkem=1"'),
                         ("ENV GODEBUG tlsmlkem=0", "ENV GODEBUG tlsmlkem=1")):
            with self.subTest(line=old):
                [c] = self.changes("Dockerfile", old + "\n")
                self.assertEqual((c.template, c.new), ("dockerfile-godebug-tlsmlkem", [new]))
        # Already on, a variable, a RUN line, a comment, or not a Dockerfile: left alone.
        for name, line in (("Dockerfile", "ENV GODEBUG=tlsmlkem=1"), ("Dockerfile", "ENV GODEBUG=$X"),
                           ("Dockerfile", "RUN GODEBUG=tlsmlkem=0 go test ./..."),
                           ("Dockerfile", "# ENV GODEBUG=tlsmlkem=0"),
                           ("notes.yml", "ENV GODEBUG=tlsmlkem=0")):
            with self.subTest(name=name, line=line):
                self.assertEqual(self.changes(name, line + "\n"), [])

    def test_go_mod_is_searched(self):
        with tempfile.TemporaryDirectory() as tmp:
            (Path(tmp) / "go.mod").write_text("go 1.23\n")
            self.assertEqual([p.name for p in autofix._source_files(Path(tmp))], ["go.mod"])

    def test_perl_ssl_ecdh_curve(self):
        [c] = self.changes("server.pl", "my %o = (SSL_ecdh_curve => 'X25519:prime256v1');\n")
        self.assertEqual(c.template, "perl-ssl-ecdh-curve")
        self.assertEqual(c.new, ["my %o = (SSL_ecdh_curve => 'X25519MLKEM768 / X25519:prime256v1');"])
        self.assertEqual(c.alternative, ["my %o = (SSL_ecdh_curve => 'X25519MLKEM768:X25519:prime256v1');"])
        # A single curve becomes a list (it has a ":", so IO::Socket::SSL
        # passes it to SSL_CTX_set1_groups_list); quoted keys work too.
        [c] = self.changes("Server.pm", '    "SSL_ecdh_curve" => "prime256v1",\n')
        self.assertEqual(c.new, ['    "SSL_ecdh_curve" => "X25519MLKEM768 / X25519:prime256v1",'])
        # Already hybrid, a variable, or "auto": left alone.
        for line in ("SSL_ecdh_curve => 'X25519MLKEM768 / X25519:P-256',", "SSL_ecdh_curve => $c,",
                     "SSL_ecdh_curve => 'auto',"):
            with self.subTest(line=line):
                self.assertEqual(self.changes("server.pl", line + "\n"), [])


    def test_openssl_max_proto_version_leaves_version_setter_tables_alone(self):
        # haproxy src/ssl_sock.c (local clone, 2026-12-23): one function per
        # configurable version sets it as the maximum or the minimum. The
        # template rewrote all of them, so every 'ssl-max-ver' meant TLS 1.3.
        table = ("static void ctx_set_TLSv12_func(SSL_CTX *ctx, set_context_func c) {\n"
                 "\tc == SET_MAX ? SSL_CTX_set_max_proto_version(ctx, TLS1_2_VERSION)\n"
                 "\t\t: SSL_CTX_set_min_proto_version(ctx, TLS1_2_VERSION);\n}\n")
        self.assertEqual(self.changes("ssl_sock.c", table), [])
        flipped = ("\tc == SET_MIN ? SSL_set_min_proto_version(ssl, TLS1_1_VERSION)\n"
                   "\t\t: SSL_set_max_proto_version(ssl, TLS1_1_VERSION);\n")
        self.assertEqual(self.changes("conn.c", flipped), [])
        # A minimum and a maximum of the same version in a row is a real cap.
        cap = ("    if (!SSL_CTX_set_min_proto_version(ctx, TLS1_2_VERSION)\n"
               "        || !SSL_CTX_set_max_proto_version(ctx, TLS1_2_VERSION))\n")
        [c] = self.changes("server.c", cap)
        self.assertEqual(c.new, ["        || !SSL_CTX_set_max_proto_version(ctx, TLS1_3_VERSION))"])

    def test_openssl_max_proto_version(self):
        for old in ("TLS1_2_VERSION", "TLS1_1_VERSION", "TLS1_VERSION"):
            with self.subTest(old=old):
                [c] = self.changes("server.c", f"    || !SSL_CTX_set_max_proto_version(ctx, {old})\n")
                self.assertEqual(c.template, "openssl-max-proto-version")
                self.assertEqual(c.new, ["    || !SSL_CTX_set_max_proto_version(ctx, TLS1_3_VERSION)"])
        [c] = self.changes("conn.cpp", "SSL_set_max_proto_version(ssl.get(), TLS1_2_VERSION);\n")
        self.assertEqual(c.new, ["SSL_set_max_proto_version(ssl.get(), TLS1_3_VERSION);"])
        # The minimum, TLS 1.3 already, "highest" (0) and other languages: left alone.
        for name, line in (("server.c", "SSL_CTX_set_min_proto_version(ctx, TLS1_2_VERSION);"),
                           ("server.c", "SSL_CTX_set_max_proto_version(ctx, TLS1_3_VERSION);"),
                           ("server.c", "SSL_CTX_set_max_proto_version(ctx, 0);"),
                           ("server.py", "SSL_CTX_set_max_proto_version(ctx, TLS1_2_VERSION)")):
            with self.subTest(line=line):
                self.assertEqual(self.changes(name, line + "\n"), [])

    def test_nginx_ssl_protocols(self):
        [c] = self.changes("nginx.conf", "    ssl_protocols TLSv1.2;\n")
        self.assertEqual(c.template, "nginx-ssl-protocols")
        self.assertEqual(c.new, ["    ssl_protocols TLSv1.2 TLSv1.3;"])
        [c] = self.changes("site.conf", "ssl_protocols TLSv1 TLSv1.1 TLSv1.2; # legacy\n")
        self.assertEqual(c.new, ["ssl_protocols TLSv1 TLSv1.1 TLSv1.2 TLSv1.3; # legacy"])
        # TLS 1.3 already allowed, a variable, or a comment: left alone.
        for line in ("ssl_protocols TLSv1.2 TLSv1.3;", "ssl_protocols TLSv1.3;",
                     "ssl_protocols $protocols;", "# ssl_protocols TLSv1.2;"):
            with self.subTest(line=line):
                self.assertEqual(self.changes("nginx.conf", line + "\n"), [])

    def test_go_max_version(self):
        for old in ("VersionTLS12", "VersionTLS11", "VersionTLS10"):
            with self.subTest(old=old):
                [c] = self.changes("main.go", f"\t\tMaxVersion: tls.{old},\n")
                self.assertEqual((c.template, c.new), ("go-max-version", ["\t\tMaxVersion: tls.VersionTLS13,"]))
        [c] = self.changes("tls.go", "cfg.MaxVersion = tls.VersionTLS12 // legacy\n")
        self.assertEqual(c.new, ["cfg.MaxVersion = tls.VersionTLS13 // legacy"])
        # TLS 1.3, MinVersion, a variable, or not Go: left alone.
        for name, line in (("main.go", "MaxVersion: tls.VersionTLS13,"),
                           ("main.go", "MinVersion: tls.VersionTLS12,"),
                           ("main.go", "MaxVersion: maxVersion,"),
                           ("main.py", "MaxVersion: tls.VersionTLS12,")):
            with self.subTest(line=line):
                self.assertEqual(self.changes(name, line + "\n"), [])

    def test_python_max_version(self):
        for old in ("TLSv1_2", "TLSv1_1", "TLSv1"):
            with self.subTest(old=old):
                [c] = self.changes("server.py", f"    ctx.maximum_version = ssl.TLSVersion.{old}\n")
                self.assertEqual((c.template, c.new),
                                 ("python-max-version", ["    ctx.maximum_version = ssl.TLSVersion.TLSv1_3"]))
        [c] = self.changes("app.py", "context.maximum_version = TLSVersion.TLSv1_2  # legacy\n")
        self.assertEqual(c.new, ["context.maximum_version = TLSVersion.TLSv1_3  # legacy"])
        # TLS 1.3, MAXIMUM_SUPPORTED, minimum_version, or not Python: left alone.
        for name, line in (("server.py", "ctx.maximum_version = ssl.TLSVersion.TLSv1_3"),
                           ("server.py", "ctx.maximum_version = ssl.TLSVersion.MAXIMUM_SUPPORTED"),
                           ("server.py", "ctx.minimum_version = ssl.TLSVersion.TLSv1_2"),
                           ("server.rb", "ctx.maximum_version = ssl.TLSVersion.TLSv1_2")):
            with self.subTest(line=line):
                self.assertEqual(self.changes(name, line + "\n"), [])

    def test_nginx_proxy_ssl_conf_command(self):
        # The groups nginx offers the proxied application, not its clients.
        [c] = self.changes("nginx.conf", "    proxy_ssl_conf_command Groups X25519:P-256;\n")
        self.assertEqual(c.template, "nginx-proxy-ssl-conf-command")
        self.assertEqual(c.new, ['    proxy_ssl_conf_command Groups "X25519MLKEM768 / X25519:P-256";'])
        self.assertIn("for backend servers without post-quantum support", c.explanation)
        [c] = self.changes("nginx.conf", "    ssl_conf_command Groups X25519:P-256;\n")
        self.assertEqual(c.template, "nginx-ssl-conf-command")
        self.assertEqual(self.changes(
            "nginx.conf", '    proxy_ssl_conf_command Groups "X25519MLKEM768 / X25519:P-256";\n'),
            [])

    def test_nginx_proxy_ssl_protocols(self):
        [c] = self.changes("nginx.conf", "    proxy_ssl_protocols TLSv1.2;\n")
        self.assertEqual(c.template, "nginx-ssl-protocols")
        self.assertEqual(c.new, ["    proxy_ssl_protocols TLSv1.2 TLSv1.3;"])
        self.assertIn("proxied application", c.explanation)
        self.assertIn("older backend servers", c.explanation)
        [c] = self.changes("nginx.conf", "    ssl_protocols TLSv1.2;\n")
        self.assertIn("older clients", c.explanation)
        self.assertEqual(self.changes("nginx.conf", "    proxy_ssl_protocols TLSv1.2 TLSv1.3;\n"),
                         [])

    def test_openldap_tls_ecname(self):
        [c] = self.changes("slapd.conf", "TLSECName prime256v1\n")
        self.assertEqual((c.template, c.new),
                         ("openldap-tls-ecname", ['TLSECName "X25519MLKEM768 / X25519:prime256v1"']))
        [c] = self.changes("slapd.conf", 'TLSECName "X25519:P-256"\n')
        self.assertEqual(c.new, ['TLSECName "X25519MLKEM768 / X25519:P-256"'])
        [c] = self.changes("config.ldif", "olcTLSECName: prime256v1\n")
        self.assertEqual(c.new, ["olcTLSECName: X25519MLKEM768/X25519:prime256v1"])
        self.assertIn("OpenLDAP", c.explanation)
        for name, line in (("slapd.conf", 'TLSECName "X25519MLKEM768 / X25519:P-256"\n'),
                           ("config.ldif", "olcTLSECName:: cHJpbWUyNTZ2MQ==\n"),
                           ("nginx.conf", "TLSECName prime256v1\n"),
                           ("app.py", "TLSECName prime256v1\n")):
            self.assertEqual(self.changes(name, line), [], (name, line))

    def test_postgres_ssl_groups_default(self):
        conf = "listen_addresses = '*'\nssl = on\nssl_cert_file = 'c.pem'\n"
        [c] = self.changes("postgresql.conf", conf)
        self.assertEqual((c.template, c.start_line, c.new),
                         ("postgres-ssl-groups-default", 2,
                          ["ssl = on", "ssl_groups = 'X25519MLKEM768 / X25519:prime256v1'"]))
        self.assertEqual(c.alternative, ["ssl = on", "ssl_groups = 'X25519MLKEM768:X25519:prime256v1'"])
        # Any file name, if it has a setting only postgresql.conf has.
        [c] = self.changes("pg.conf", "ssl = 'true'\nssl_key_file = 'k.pem'\n")
        self.assertEqual(c.template, "postgres-ssl-groups-default")
        for name, text in (
                ("postgresql.conf", conf + "ssl_groups = 'X25519MLKEM768'\n"),  # set already
                ("postgresql.conf", conf + "ssl_ecdh_curve = 'prime256v1'\n"),  # PostgreSQL 17
                ("postgresql.conf", "ssl = off\n"),
                ("dovecot.conf", "ssl = yes\nssl_cert = </etc/c.pem\n"),
                ("postgresql.yml", "ssl = on\n")):
            with self.subTest(name=name, text=text):
                self.assertEqual([c.template for c in self.changes(name, text)
                                  if c.template == "postgres-ssl-groups-default"], [])

    def test_dovecot_ssl_curve_list(self):
        [c] = self.changes("dovecot.conf", "ssl_curve_list = X25519:prime256v1\n")
        self.assertEqual((c.template, c.new),
                         ("dovecot-ssl-curve-list",
                          ["ssl_curve_list = X25519MLKEM768/X25519:prime256v1"]))
        self.assertIn("Dovecot", c.explanation)
        [c] = self.changes("10-ssl.conf", 'ssl_curve_list = "P-256:P-384"  # FIPS\n')
        self.assertEqual(c.new, ['ssl_curve_list = "X25519MLKEM768 / X25519:P-256:P-384"  # FIPS'])
        for name, line in (("dovecot.conf", "ssl_curve_list = X25519MLKEM768 / X25519:P-256\n"),
                           ("dovecot.conf", "#ssl_curve_list = X25519:prime256v1\n"),
                           ("dovecot.conf", "ssl_curve_list =\n"),
                           ("nginx.conf", "ssl_curve_list = X25519:prime256v1\n"),
                           ("app.py", "ssl_curve_list = X25519:prime256v1\n")):
            self.assertEqual(self.changes(name, line), [], (name, line))

    def test_apache_ssl_protocol(self):
        # mod_ssl: "+x" adds, "-x" removes, a bare "x" replaces the set, so
        # "+TLSv1.3" goes last, where it always applies.
        for old, new in (("    SSLProtocol -all +TLSv1.2", "    SSLProtocol -all +TLSv1.2 +TLSv1.3"),
                         ("SSLProtocol TLSv1.2", "SSLProtocol TLSv1.2 +TLSv1.3"),
                         ("SSLProtocol all -TLSv1.3", "SSLProtocol all +TLSv1.3"),
                         ("SSLProtocol +TLSv1.3 +TLSv1.2 -all +TLSv1.2",
                          "SSLProtocol +TLSv1.3 +TLSv1.2 -all +TLSv1.2 +TLSv1.3")):
            with self.subTest(line=old):
                [c] = self.changes("httpd.conf", old + "\n")
                self.assertEqual((c.template, c.new), ("apache-sslprotocol", [new]))
        # TLS 1.3 already allowed ("all" includes it), a variable, or a comment: left alone.
        for line in ("SSLProtocol -all +TLSv1.2 +TLSv1.3", "SSLProtocol all -SSLv3 -TLSv1 -TLSv1.1",
                     "SSLProtocol TLSv1.3", "SSLProtocol ${TLS_PROTOCOLS}", "# SSLProtocol TLSv1.2"):
            with self.subTest(line=line):
                self.assertEqual(self.changes("ssl.conf", line + "\n"), [])

    ENVOY_UPSTREAM = """clusters:
- name: app
  transport_socket:
    name: envoy.transport_sockets.tls
    typed_config:
      "@type": type.googleapis.com/envoy.extensions.transport_sockets.tls.v3.UpstreamTlsContext
{rest}"""

    def envoy_upstream(self, rest: str):
        """The changes for an Envoy cluster, and the YAML after applying them."""
        import yaml
        text = self.ENVOY_UPSTREAM.format(rest=rest)
        changes = self.changes("envoy.yaml", text)
        lines = text.splitlines()
        for c in reversed(changes):
            lines[c.start_line - 1:c.end_line] = c.new
        tls = yaml.safe_load("\n".join(lines))["clusters"][0]["transport_socket"]["typed_config"]
        return changes, tls

    def test_envoy_upstream_without_tls_params_gets_tls13(self):
        for rest in ("      sni: app\n",
                     "      sni: app\n      common_tls_context:\n"
                     "        validation_context: {trusted_ca: {filename: /ca.pem}}\n",
                     "      common_tls_context:\n        tls_params:\n"
                     "          ecdh_curves: [X25519MLKEM768, X25519, P-256]\n      sni: app\n"):
            with self.subTest(rest=rest):
                [c], tls = self.envoy_upstream(rest)
                self.assertEqual(c.template, "envoy-upstream-tls13")
                self.assertEqual(tls["common_tls_context"]["tls_params"]
                                 ["tls_maximum_protocol_version"], "TLSv1_3")
                self.assertIn("default to TLSv1_2", c.explanation)
        # The other keys stay where they were.
        _, tls = self.envoy_upstream(
            "      sni: app\n      common_tls_context:\n"
            "        validation_context: {trusted_ca: {filename: /ca.pem}}\n")
        self.assertEqual(tls["sni"], "app")
        self.assertEqual(tls["common_tls_context"]["validation_context"],
                         {"trusted_ca": {"filename": "/ca.pem"}})

    def test_envoy_explicit_maximum(self):
        [c], tls = self.envoy_upstream("      common_tls_context:\n        tls_params:\n"
                                       "          tls_maximum_protocol_version: TLSv1_2\n")
        self.assertEqual(c.new, ["          tls_maximum_protocol_version: TLSv1_3"])
        changes, _ = self.envoy_upstream("      common_tls_context:\n        tls_params:\n"
                                         "          tls_maximum_protocol_version: TLSv1_3\n")
        self.assertEqual(changes, [])
        # A downstream (server) context keeps Envoy's TLSv1_3 default: no change.
        self.assertEqual(self.changes("envoy.yaml", (
            '"@type": type.googleapis.com/envoy.extensions.transport_sockets.tls.v3.'
            'DownstreamTlsContext\n')), [])
        # JSON is not edited.
        self.assertEqual(self.changes("envoy.json", (
            '"@type": "type.googleapis.com/envoy.extensions.transport_sockets.tls.v3.'
            'UpstreamTlsContext",\n')), [])

    def test_redis_tls_protocols(self):
        for line, want in (('tls-protocols "TLSv1.2"', 'tls-protocols "TLSv1.2 TLSv1.3"'),
                           ("tls-protocols TLSv1.2", 'tls-protocols "TLSv1.2 TLSv1.3"'),
                           ('tls-protocols "TLSv1.1 TLSv1.2"  # old',
                            'tls-protocols "TLSv1.1 TLSv1.2 TLSv1.3"  # old')):
            [c] = self.changes("redis.conf", line + "\n")
            self.assertEqual((c.template, c.new), ("redis-tls-protocols", [want]), line)
        self.assertIn("Redis/Valkey", c.explanation)
        for name, line in (("redis.conf", 'tls-protocols "TLSv1.2 TLSv1.3"'),
                           ("redis.conf", 'tls-protocols "$PROTOCOLS"'),
                           ("redis.yaml", 'tls-protocols "TLSv1.2"')):
            self.assertEqual(self.changes(name, line + "\n"), [], (name, line))

    def test_haproxy_bind_line(self):
        [c] = self.changes("haproxy.cfg", "    bind :443 ssl crt /x.pem curves X25519:P-256 alpn h2\n")
        self.assertEqual(c.new, ["    bind :443 ssl crt /x.pem curves X25519MLKEM768/X25519:P-256 alpn h2"])
        self.assertIn("for clients without post-quantum support", c.explanation)

    def test_haproxy_backend_lines_speak_of_servers(self):
        for line in ("    ssl-default-server-curves X25519:P-256\n",
                     "    server app app:9443 ssl verify none curves X25519:P-256\n",
                     "    default-server ssl curves X25519:P-256\n"):
            [c] = self.changes("haproxy.cfg", line)
            self.assertIn("X25519MLKEM768/X25519:P-256", c.new[0], line)
            self.assertIn("for backend servers without post-quantum support", c.explanation)

    def test_yaml_flow_and_toml_lists(self):
        [c] = self.changes("dynamic.toml", 'curvePreferences = ["CurveP256"]\n')
        self.assertEqual(c.new, ['curvePreferences = ["X25519MLKEM768", "X25519", "CurveP256"]'])
        [c] = self.changes("envoy.yaml", '  ecdh_curves: ["P-256"]\n')
        self.assertEqual(c.new, ['  ecdh_curves: ["X25519MLKEM768", "X25519", "P-256"]'])

    def test_java_system_property_and_erlang_tuple(self):
        [c] = self.changes("Main.java",
                           '    System.setProperty("jdk.tls.namedGroups", "secp256r1");\n')
        self.assertEqual(c.new, ['    System.setProperty("jdk.tls.namedGroups", '
                                 '"X25519MLKEM768,x25519,secp256r1");'])
        [c] = self.changes("sys.config", "  {supported_groups, [x25519, secp256r1]},\n")
        self.assertEqual(c.new, ["  {supported_groups, [x25519mlkem768, x25519, secp256r1]},"])

    def test_policy_restricts_to_openssl_lists(self):
        self.assertEqual(self.changes("main.go", "\tCurvePreferences: []tls.CurveID{tls.X25519},\n",
                                      prefer="SecP384r1MLKEM1024"), [])
        [c] = self.changes("nginx.conf", "ssl_ecdh_curve X25519;\n", prefer="SecP384r1MLKEM1024")
        self.assertEqual(c.new, ['ssl_ecdh_curve "SecP384r1MLKEM1024:X25519MLKEM768 / '
                                 'X25519:P-256";'])

    def test_multi_line_change_keeps_line_numbers(self):
        text = "a: 1\ncurvePreferences:\n  - CurveP256\nb: 2\n"
        [c] = self.changes("dynamic.yml", text)
        self.assertEqual((c.start_line, c.end_line), (2, 3))
        with tempfile.TemporaryDirectory() as tmp:
            (Path(tmp) / "dynamic.yml").write_text(text)
            autofix.apply_changes(Path(tmp), [c])
            self.assertEqual((Path(tmp) / "dynamic.yml").read_text(),
                             "a: 1\ncurvePreferences:\n  - X25519MLKEM768\n  - X25519\n"
                             "  - CurveP256\nb: 2\n")

    def test_apply_refuses_a_changed_file(self):
        [c] = self.changes("nginx.conf", "ssl_ecdh_curve X25519;\n")
        with tempfile.TemporaryDirectory() as tmp:
            (Path(tmp) / "nginx.conf").write_text("ssl_ecdh_curve P-256;\n")
            with self.assertRaises(ValueError):
                autofix.apply_changes(Path(tmp), [c])


class ProposeTest(InRepo):
    KEY = "nginx-broken-old-curves"

    def setUp(self):
        super().setUp()
        self.cfg = example_config(self.KEY)
        self.result = failed_result(EXAMPLES[self.KEY]["checks"])

    def passing(self, cfg, suffix):
        # The relocated copy has the fix applied and lives elsewhere.
        self.assertNotEqual(cfg.source_root, self.cfg.source_root)
        fixed = (cfg.server.context / "nginx.conf").read_text()
        self.assertIn('ssl_ecdh_curve "X25519MLKEM768 / X25519:secp384r1:P-256";', fixed)
        return failed_result({cid: "pass" for cid in EXAMPLES[self.KEY]["checks"]})

    def test_verified(self):
        fixes = autofix.propose(self.cfg, self.result, self.passing)
        self.assertEqual(fixes["status"], "verified")
        self.assertEqual(fixes["changes"][0]["template"], "nginx-ssl-ecdh-curve")
        report = "\n".join(autofix.render(fixes))
        self.assertIn("### 🔧 Verified fix", report)
        self.assertIn("```diff", report)

    def test_not_verified_when_still_failing_or_worse(self):
        def still_failing(cfg, suffix):
            checks = dict(EXAMPLES[self.KEY]["checks"])
            checks["server.fallback"] = "fail"  # passed before
            return failed_result(checks)
        fixes = autofix.propose(self.cfg, self.result, still_failing)
        self.assertEqual(fixes["status"], "not-verified")
        report = "\n".join(autofix.render(fixes))
        self.assertIn("### No verified fix", report)
        self.assertIn("got worse: `server.fallback`", report)
        self.assertIn("not verified as a fix; do not apply blindly", report)

    def test_not_verified_when_the_change_stops_the_application(self):
        def does_not_start(cfg, suffix):
            raise pqassay.InfraError(
                "the application container exited during start-up (exit code 1):\n"
                "FATAL:  unrecognized configuration parameter \"ssl_groups\"\n"
                "``` not a fence")
        fixes = autofix.propose(self.cfg, self.result, does_not_start)
        self.assertEqual(fixes["status"], "not-verified")
        self.assertEqual(fixes["message"], "the changed application could not be checked: the "
                         "application container exited during start-up (exit code 1)")
        self.assertEqual(fixes["error_output"][0],
                         'FATAL:  unrecognized configuration parameter "ssl_groups"')
        report = "\n".join(autofix.render(fixes))
        self.assertIn("(exit code 1).\n\nOutput with the change:\n\n````\nFATAL:", report)
        self.assertNotIn("TLS library", report)
        self.assertIn("not verified as a fix; do not apply blindly", report)

    def test_the_report_names_the_kind_of_change_tried(self):
        # Found with lighttpd on Ubuntu 24.04: only the image upgrade was
        # found (no lighttpd template), it did not help because the
        # configuration listed classical curves, and the report said the
        # cause was probably a TLS library without post-quantum support.
        def change(template):
            return {"path": "Dockerfile", "start_line": 1, "template": template}
        def report(templates):
            return "\n".join(autofix.render({
                "status": "not-verified", "changes": [change(t) for t in templates],
                "patch": "--- a/x\n+++ b/x\n",
                "verification": {"overall": "fail", "checks": [
                    {"id": "server.interop", "before": "fail", "after": "fail"}]}}))
        upgraded = report(["image-ubuntu-26.04"])
        self.assertIn("pqassay tried a base image upgrade, but", upgraded)
        self.assertIn("lists the key exchange groups or curves without a post-quantum one",
                      upgraded)
        self.assertNotIn("TLS library without post-quantum support", upgraded)
        self.assertIn("pqassay tried a library upgrade, but",
                      report([sorted(dep_bump.TEMPLATES)[0]]))
        self.assertIn("pqassay tried a configuration change, but",
                      report(["nginx-ssl-ecdh-curve"]))
        self.assertIn("TLS library without post-quantum support",
                      report(["nginx-ssl-ecdh-curve"]))
        self.assertIn("pqassay tried a configuration change together with an upgrade, but",
                      report(["nginx-ssl-ecdh-curve", "image-ubuntu-26.04"]))

    def test_flat_list_is_the_second_attempt(self):
        seen = []

        def tuples_rejected(cfg, suffix):
            fixed = (cfg.server.context / "nginx.conf").read_text()
            seen.append(fixed)
            if " / " in fixed:
                raise pqassay.InfraError("the application container exited during start-up")
            return self.passing_flat()
        fixes = autofix.propose(self.cfg, self.result, tuples_rejected)
        self.assertEqual(len(seen), 2)
        self.assertEqual((fixes["status"], fixes["attempt"]), ("verified", 2))
        self.assertEqual(fixes["changes"][0]["new"],
                         ['        ssl_ecdh_curve "X25519MLKEM768:X25519:secp384r1:P-256";'])
        self.assertIn("one plain list", fixes["changes"][0]["explanation"])
        self.assertNotIn("alternative", fixes["changes"][0])

    def test_python_without_set_groups_gets_the_call_removed(self):
        # Ubuntu 26.04 ships Python 3.14, which has no set_groups(): the
        # first choice stopped the server with AttributeError. Removing
        # set_ecdh_curve leaves OpenSSL 3.5's defaults, hybrid first.
        cfg = example_config("python-ssl-broken-ecdh-curve")
        result = failed_result(EXAMPLES["python-ssl-broken-ecdh-curve"]["checks"])
        seen = []

        def no_set_groups(cfg, suffix):
            fixed = (cfg.server.context / "server.py").read_text()
            seen.append(fixed)
            if "    ctx.set_groups(" in fixed:  # the code, not the docstring
                raise pqassay.InfraError(
                    "the application container exited during start-up (exit code 1):\n"
                    "AttributeError: 'SSLContext' object has no attribute 'set_groups'")
            return failed_result({cid: "pass" for cid in
                                  EXAMPLES["python-ssl-broken-ecdh-curve"]["checks"]})
        fixes = autofix.propose(cfg, result, no_set_groups)
        self.assertEqual((fixes["status"], fixes["attempt"]), ("verified", 2))
        self.assertNotIn("    ctx.set_ecdh_curve(", seen[1])
        self.assertEqual(fixes["changes"][0]["new"], [])
        self.assertIn("Without the call, Python uses OpenSSL's default groups",
                      fixes["changes"][0]["explanation"])
        self.assertNotIn("one plain list", fixes["changes"][0]["explanation"])

    def test_python_set_ecdh_curve_removal(self):
        def alternative(text, prefer=autofix.HYBRID):
            with tempfile.TemporaryDirectory() as tmp:
                path = Path(tmp) / "server.py"
                path.write_text(text)
                [change] = autofix.find_changes_in_file(
                    path, "server.py", {"python-set-ecdh-curve":
                                        autofix.TLS_TEMPLATES["python-set-ecdh-curve"]},
                    prefer)
                return change.new, change.alternative
        new, alt = alternative("ctx = make()\nctx.set_ecdh_curve('prime256v1')\nrun(ctx)\n")
        self.assertEqual((new, alt), (["ctx.set_groups('X25519MLKEM768 / X25519:prime256v1')"], []))
        # The only statement of a block becomes pass.
        _, alt = alternative("if strict:\n    self.ctx.set_ecdh_curve(\"prime256v1\")  # pin\n"
                             "serve()\n")
        self.assertEqual(alt, ["    pass"])
        _, alt = alternative("def setup(ctx):\n    ctx.set_ecdh_curve('secp384r1')\n")
        self.assertEqual(alt, ["    pass"])
        # Part of a larger expression, or a policy group to require: no
        # second choice.
        self.assertIsNone(alternative("ok = ctx.set_ecdh_curve('prime256v1') or True\n")[1])
        self.assertIsNone(alternative("ctx.set_ecdh_curve('prime256v1')\n",
                                      "SecP384r1MLKEM1024")[1])

    def passing_flat(self):
        return failed_result({cid: "pass" for cid in EXAMPLES[self.KEY]["checks"]})

    def test_infrastructure_error_is_not_verified(self):
        def broken(cfg, suffix):
            raise pqassay.InfraError("docker build failed:\nlog")
        fixes = autofix.propose(self.cfg, self.result, broken)
        self.assertEqual(fixes["status"], "not-verified")
        self.assertIn("docker build failed", fixes["message"])

    def test_skipped_without_enough_time(self):
        fixes = autofix.propose(self.cfg, self.result, self.fail_if_called,
                                time_left=lambda: 60.0, estimated_run_s=100.0)
        self.assertEqual(fixes["status"], "skipped")
        self.assertIn("timeout-minutes", fixes["message"])

    def fail_if_called(self, cfg, suffix):
        self.fail("verification must not run")

    def test_nothing_to_change_and_not_needed(self):
        # The certificate, not a key exchange setting, is what fails here.
        cfg = example_config("broken-mldsa-only")
        fixes = autofix.propose(cfg, failed_result(EXAMPLES["broken-mldsa-only"]["checks"]),
                                self.fail_if_called)
        self.assertEqual(fixes["status"], "none")
        self.assertEqual(autofix.propose(self.cfg, {"overall": "pass", "checks": []},
                                         self.fail_if_called), {"status": "not-needed"})

    def test_checks_that_stop_applying(self):
        before = failed_result({"client.policy-group": "fail",
                                "client.hybrid-share-validation": "pass"})
        verified, outcome = autofix.judge(before, failed_result({"client.policy-group": "pass"}))
        self.assertTrue(verified)
        self.assertIn({"id": "client.hybrid-share-validation", "before": "pass", "after": None},
                      outcome)
        before["checks"][1]["status"] = "warn"
        self.assertFalse(autofix.judge(before, failed_result({"client.policy-group": "pass"}))[0])

    def test_report_cannot_be_broken_out_of(self):
        fixes = {"status": "verified", "patch": "+x ``````` y\n",
                 "changes": [{"path": "a`b/c", "start_line": 1, "explanation": "e"}],
                 "verification": {"overall": "pass", "checks": []}}
        report = autofix.render(fixes)
        self.assertIn("````````diff", report)
        self.assertIn("`a?b/c`", "\n".join(report))


class ImageBumpTest(unittest.TestCase):
    PINNED = "sha256:" + "a" * 64
    NEW = "sha256:" + "b" * 64

    def test_parse_ref(self):
        ref = image_bump.parse_ref(f"localhost:5000/team/php:8.5-apache-bookworm@{self.PINNED}")
        self.assertEqual((ref.name, ref.tag, ref.digest),
                         ("localhost:5000/team/php", "8.5-apache-bookworm", self.PINNED))
        self.assertEqual(image_bump.parse_ref("ubuntu").tag, None)
        self.assertIsNone(image_bump.parse_ref("php:8@sha256:short"))

    def test_debian_trixie(self):
        f = image_bump.debian_trixie
        self.assertEqual(f("ruby", "4.0-slim-bookworm"), "4.0-slim-trixie")
        self.assertEqual(f("python", "3.15-slim-bookworm"), "3.15-slim-trixie")
        self.assertIsNone(f("php", "8.5-apache"))
        self.assertIsNone(f("x", "notbookwormish"))
        # OpenResty bundles its own OpenSSL; trixie would change nothing.
        self.assertIsNone(f("openresty", "1.31.9.1-2-bookworm"))

    def test_temurin_25(self):
        f = image_bump.temurin_25
        self.assertEqual(f("eclipse-temurin", "21.0.13.1_2-jre"), "25-jre")
        self.assertEqual(f("eclipse-temurin", "25.0.1_8-jdk-noble"), "25-jdk-noble")
        self.assertEqual(f("eclipse-temurin", "17"), "25")
        self.assertIsNone(f("eclipse-temurin", "25.0.5.1_2-jre"))
        self.assertIsNone(f("eclipse-temurin", "27.0.1.1_4-jdk"))
        self.assertIsNone(f("eclipse-temurin", "latest"))
        self.assertEqual(f("maven", "3.10.3-eclipse-temurin-21"), "3.10.3-eclipse-temurin-25")
        self.assertEqual(f("gradle", "9.1-jdk21"), "9.1-jdk25")
        # Tomcat images carry their Temurin JDK or JRE in the tag.
        self.assertEqual(f("tomcat", "10.1-jdk21-temurin-noble"), "10.1-jdk25-temurin-noble")
        self.assertEqual(f("tomcat", "9.0-jre17"), "9.0-jre25")
        self.assertIsNone(f("tomcat", "10.1-jdk25-temurin-noble"))
        self.assertIsNone(f("tomcat", "10.1"))
        # Another vendor's JDK: its 25.0.5 build was not checked.
        self.assertIsNone(f("tomcat", "10.1-jdk21-corretto"))
        # From Java 21 the upgrade is a major one: the fix text says so.
        self.assertIn("major Java version upgrade: test the application",
                      image_bump.UPGRADES["image-temurin-25"].explanation)
        # A build stage's JDK is left alone: only the final stage runs.
        self.assertIsNone(f("maven", "3.10.3-eclipse-temurin-21", False))
        self.assertIsNone(f("maven", "3.10.3-eclipse-temurin-27"))

    def test_otp_29(self):
        f = image_bump.otp_29
        self.assertEqual(f("elixir", "1.20-otp-28-slim"), "1.20-otp-29-slim")
        self.assertEqual(f("elixir", "1.20-otp-28.5-alpine"), "1.20-otp-29-alpine")
        self.assertEqual(f("erlang", "28.5-slim"), "29-slim")
        self.assertEqual(f("erlang", "27"), "29")
        self.assertIsNone(f("elixir", "1.20-otp-29-slim"))
        self.assertIsNone(f("erlang", "29.1"))
        self.assertIsNone(f("erlang", "latest"))

    def test_envoy_1_40(self):
        f = image_bump.envoy_1_40
        self.assertEqual(f("envoy", "v1.39.6"), "v1.40-latest")
        self.assertEqual(f("envoy", "distroless-v1.39-latest"), "distroless-v1.40-latest")
        self.assertEqual(f("envoy", "contrib-v1.38.2"), "contrib-v1.40-latest")
        self.assertIsNone(f("envoy", "v1.40.2"))
        self.assertIsNone(f("envoy", "dev-0123abc"))
        self.assertIsNone(f("nginx", "v1.39.6"))

    def test_dotnet_resolute(self):
        f = image_bump.dotnet_resolute
        self.assertEqual(f("aspnet", "10.0"), "10.0-resolute")
        self.assertEqual(f("aspnet", "10.0.1-noble-chiseled"), "10.0-resolute-chiseled")
        self.assertEqual(f("runtime-deps", "10.0-azurelinux3.0"), "10.0-resolute")
        self.assertEqual(f("sdk", "10.0"), "10.0-resolute")
        self.assertIsNone(f("sdk", "10.0", False))  # build stage
        self.assertIsNone(f("aspnet", "10.0-alpine3.22"))
        self.assertIsNone(f("aspnet", "10.0-resolute"))
        self.assertIsNone(f("aspnet", "9.0"))
        self.assertIsNone(f("runtime-deps", "10.0-azurelinux3.0-chiseled"))

    def test_deno_latest(self):
        f = image_bump.deno_latest
        self.assertEqual(f("deno", "2.4.1"), "latest")
        self.assertEqual(f("deno", "alpine-2.4.1"), "alpine")
        self.assertEqual(f("deno", "distroless-2.0.6"), "distroless")
        self.assertIsNone(f("deno", "2.4.2"))
        self.assertIsNone(f("deno", "latest"))
        self.assertIsNone(f("node", "2.4.1"))

    def test_node_lts(self):
        f = image_bump.node_lts
        self.assertEqual(f("node", "20-bookworm-slim"), "24-bookworm-slim")
        self.assertEqual(f("node", "18.20.4-alpine3.20"), "24-alpine")
        self.assertEqual(f("node", "20"), "24")
        self.assertIsNone(f("node", "22-slim"))
        self.assertIsNone(f("node", "lts-iron"))
        # Node bundles OpenSSL: a newer Debian under it changes nothing.
        self.assertIsNone(image_bump.debian_trixie("node", "24-bookworm-slim"))
        [(_, template, new, _, _)] = image_bump.find_upgrades(["FROM node:20-bookworm-slim"])
        self.assertEqual((template, new), ("image-node-lts", "FROM node:24-bookworm-slim"))

    def test_rabbitmq_4_4(self):
        f = image_bump.rabbitmq_4_4
        self.assertEqual(f("rabbitmq", "4.1"), "4.4")
        self.assertEqual(f("rabbitmq", "4.1.8"), "4.4")
        self.assertEqual(f("rabbitmq", "4.2-management-alpine"), "4.4-management-alpine")
        self.assertEqual(f("rabbitmq", "4.3.1-management"), "4.4-management")
        self.assertIsNone(f("rabbitmq", "4.4"))
        self.assertIsNone(f("rabbitmq", "4"))
        self.assertIsNone(f("rabbitmq", "management"))
        # 3.x to 4.x needs feature flags enabled first: not a FROM change.
        self.assertIsNone(f("rabbitmq", "3.13-management"))
        self.assertIsNone(f("erlang", "4.1"))
    def test_redis_8(self):
        f = image_bump.redis_8
        self.assertEqual(f("redis", "7.4"), "8")
        self.assertEqual(f("redis", "7.4.7-bookworm"), "8-trixie")
        self.assertEqual(f("redis", "6.2.20"), "8")
        self.assertIsNone(f("redis", "8.2"))
        self.assertIsNone(f("redis", "latest"))
        # Alpine's OpenSSL follows the Alpine release, not Redis.
        self.assertIsNone(f("redis", "7.4-alpine"))
        self.assertIsNone(f("redis", "7.2-alpine3.21"))
        self.assertIsNone(f("valkey", "7.2"))
        # No 7.x trixie tags exist: the Redis template wins over the
        # generic Debian one.
        [(_, template, new, _, _)] = image_bump.find_upgrades(["FROM redis:7.4-bookworm"])
        self.assertEqual((template, new), ("image-redis-8", "FROM redis:8-trixie"))

    def test_ubuntu_resolute(self):
        f = image_bump.ubuntu_resolute
        self.assertEqual(f("ubuntu", "24.04"), "26.04")
        self.assertEqual(f("ubuntu", "22.04"), "26.04")
        self.assertEqual(f("ubuntu", "20.04"), "26.04")
        self.assertEqual(f("ubuntu", "noble"), "resolute")
        self.assertEqual(f("ubuntu", "jammy-20251013"), "resolute")
        self.assertIsNone(f("ubuntu", "26.04"))
        self.assertIsNone(f("ubuntu", "25.10"))  # not an LTS release
        self.assertIsNone(f("ubuntu", "latest"))
        self.assertIsNone(f("swift", "6.4.4-noble"))

    def test_image_digest_is_the_hash_of_the_manifest_bytes(self):
        raw = b'{"schemaVersion":2,"mediaType":"application/vnd.oci.image.index.v1+json"}'
        done = mock.Mock(returncode=0, stdout=raw)
        with mock.patch.object(pqassay.subprocess, "run", return_value=done) as run:
            digest = pqassay.image_digest("mirror.gcr.io/library/php:8.5-apache-trixie")
        self.assertEqual(digest, "sha256:" + hashlib.sha256(raw).hexdigest())
        self.assertIn("--raw", run.call_args.args[0])
        for proc in (mock.Mock(returncode=1, stdout=b""),
                     mock.Mock(returncode=0, stdout=b"not json"),
                     mock.Mock(returncode=0, stdout=b'{"schemaVersion":1}')):
            with mock.patch.object(pqassay.subprocess, "run", return_value=proc):
                self.assertIsNone(pqassay.image_digest("x:1"))

    def test_from_lines(self):
        lines = ["ARG REG=mirror.gcr.io/library",
                 f"FROM --platform=linux/amd64 ${{REG}}/php:8.5-bookworm@{self.PINNED} AS base",
                 "RUN true", "FROM php:8.5-cli-bookworm AS tools", "FROM base AS app",
                 "COPY --from=tools /usr/local/bin/php /tools/php", "FROM app"]
        found = image_bump.find_upgrades(lines)
        # base is under the final stage (FROM app, FROM base). tools is only
        # copied from, and moves with base so both stay on one release.
        self.assertEqual([(i, new) for i, _, new, _, _ in found], [
            (1, "FROM --platform=linux/amd64 ${REG}/php:8.5-trixie@"
                + image_bump.DIGEST_PLACEHOLDER + " AS base"),
            (3, "FROM php:8.5-cli-trixie AS tools")])
        self.assertEqual(image_bump.runtime_stages(lines), {1, 4, 6})
        self.assertEqual(image_bump.arg_defaults(lines), {"REG": "mirror.gcr.io/library"})

    def test_build_stage_on_bookworm_is_not_upgraded(self):
        # A Haskell (or Go, Rust) build on a bookworm image whose binary is
        # copied onto another runtime image: the runtime's OpenSSL counts.
        lines = ["FROM haskell:9.14.1-slim-bookworm AS build", "RUN cabal build",
                 "FROM ubuntu:26.04", "COPY --from=build /out/server /app/server"]
        self.assertEqual(image_bump.find_upgrades(lines), [])
        self.assertEqual(image_bump.runtime_stages(lines), {2})
        self.assertEqual(image_bump.runtime_stages(["RUN true"]), set())

    def test_build_stage_follows_its_runtime_stage(self):
        # Gems with C extensions built on bookworm and run on trixie: both
        # stages move to trixie together.
        lines = ["FROM ruby:4.0-bookworm AS build", "RUN bundle install",
                 "FROM ruby:4.0-slim-bookworm",
                 "COPY --from=build /usr/local/bundle /usr/local/bundle"]
        self.assertEqual([(i, new) for i, _, new, _, _ in image_bump.find_upgrades(lines)],
                         [(0, "FROM ruby:4.0-trixie AS build"), (2, "FROM ruby:4.0-slim-trixie")])

    def test_target_stage_and_the_stages_before_it(self):
        # docker build --target release: the stages after release are not
        # built, so their images are not upgraded (and image_changes in
        # autofix gets the same lines, so the fix edits the stage tested).
        lines = ["FROM ubuntu:24.04 AS release", "RUN apt-get install -y openssl",
                 "FROM ubuntu:24.04 AS tests", "RUN make check",
                 "FROM release AS debug"]
        self.assertEqual(image_bump.up_to_stage(lines, "Release"), lines[:2])
        self.assertEqual(image_bump.up_to_stage(lines, "debug"), lines)
        self.assertEqual(image_bump.up_to_stage(lines, None), lines)
        # Docker's reading of the file decides where a stage ends: not a
        # FROM line inside a heredoc, and a FROM split over two lines counts.
        heredoc = ["FROM ubuntu:24.04 AS release", "RUN <<EOF", "FROM x AS fake", "EOF",
                   "RUN make", "FROM ubuntu:24.04 \\", "    AS tests", "RUN make check"]
        self.assertEqual(image_bump.up_to_stage(heredoc, "release"), heredoc[:5])
        self.assertEqual([i for i, *_ in image_bump.find_upgrades(
            image_bump.up_to_stage(lines, "release"))], [0])
        # Without a target the last stage (FROM release) is built: the
        # tests stage is a build stage moved along with release.
        self.assertEqual([i for i, *_ in image_bump.find_upgrades(lines)], [0, 2])

    def test_lookup_names(self):
        regs = ["mirror.gcr.io/library", "public.ecr.aws/docker/library"]
        self.assertEqual(image_bump.lookup_names("${PQASSAY_BASE_REGISTRY}/php", {}, regs),
                         ["mirror.gcr.io/library/php", "public.ecr.aws/docker/library/php"])
        self.assertEqual(image_bump.lookup_names("php", {}, regs),
                         ["php", "mirror.gcr.io/library/php", "public.ecr.aws/docker/library/php"])
        self.assertEqual(image_bump.lookup_names("${UNKNOWN}/php", {}, regs), [])
        self.assertEqual(image_bump.lookup_names("${R}/php", {"R": "ghcr.io/o"}, regs),
                         ["ghcr.io/o/php"])

    def change(self, lookup=("a:1", "b:1")):
        return autofix.Change("Dockerfile", 1, 1, ["FROM x:bookworm@" + self.PINNED],
                              ["FROM x:trixie@" + image_bump.DIGEST_PLACEHOLDER],
                              "image-debian-trixie", "e", lookup=list(lookup))

    def test_pins_are_resolved_or_the_change_is_dropped(self):
        asked = []

        def resolver(ref):
            asked.append(ref)
            return self.NEW if ref == "b:1" else None
        done, dropped = autofix.resolve_pins([self.change()], resolver)
        self.assertEqual(asked, ["a:1", "b:1"])
        self.assertEqual(done[0].new, ["FROM x:trixie@" + self.NEW])
        self.assertEqual(dropped, [])
        done, dropped = autofix.resolve_pins([self.change()], lambda ref: "sha256:bad")
        self.assertEqual(done, [])
        self.assertIn("could not look up the digest", dropped[0])


class ImageFixTest(InRepo):
    KEY = "php-apache-broken-bookworm"

    def test_image_upgrade_is_verified_with_the_new_digest(self):
        cfg = example_config(self.KEY)
        result = failed_result(EXAMPLES[self.KEY]["checks"])
        digest = "sha256:" + "c" * 64

        def run(fixed_cfg, suffix):
            text = fixed_cfg.server.dockerfile.read_text()
            self.assertIn(f"php:8.5-apache-trixie@{digest}", text)
            return failed_result({cid: "pass" for cid in EXAMPLES[self.KEY]["checks"]})
        fixes = autofix.propose(cfg, result, run, resolve_digest=lambda ref: digest)
        self.assertEqual(fixes["status"], "verified")
        self.assertNotIn("lookup", fixes["changes"][0])
        self.assertIn(digest, fixes["patch"])

    def test_library_upgrade_is_resolved_before_verifying(self):
        key = "python-paramiko-client-broken-old-cryptography"
        cfg = example_config(key)
        new_hash = "e" * 64

        def run(fixed_cfg, suffix):
            text = (fixed_cfg.ssh_client.context / "requirements.txt").read_text()
            self.assertIn(f"cryptography==51.0.1 --hash=sha256:{new_hash}\n", text)
            return failed_result({cid: "pass" for cid in EXAMPLES[key]["checks"]})
        fixes = autofix.propose(cfg, failed_result(EXAMPLES[key]["checks"]), run,
                                resolve_pypi=lambda pending: ("51.0.1", [new_hash]))
        self.assertEqual(fixes["status"], "verified")
        self.assertNotIn("pending", fixes["changes"][0])

    def test_no_digest_no_fix(self):
        cfg = example_config(self.KEY)
        fixes = autofix.propose(cfg, failed_result(EXAMPLES[self.KEY]["checks"]),
                                lambda c, s: self.fail("must not run"),
                                resolve_digest=lambda ref: None)
        self.assertEqual(fixes["status"], "none")
        self.assertIn("could not look up the digest", fixes["message"])

    def test_configuration_is_tried_before_the_image(self):
        digest = "sha256:" + "d" * 64
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "pqassay.yml").write_text("version: 0\nserver:\n  port: 8443\n")
            (root / "Dockerfile").write_text(
                "FROM php:8.5-apache-bookworm@sha256:" + "a" * 64 + "\n")
            (root / "httpd.conf").write_text("SSLOpenSSLConfCmd Curves X25519:P-256\n")
            cwd = os.getcwd()
            os.chdir(root)
            try:
                cfg = pqassay.load_config(Path("pqassay.yml"))
            finally:
                os.chdir(cwd)
            result = failed_result({"server.interop": "fail"})
            # What makes the server pass: the configuration alone, the image
            # alone, or only both.
            for needs, expected_runs, expected in (
                    ("config", 1, ["apache-sslopensslconfcmd"]),
                    ("image", 3, ["image-debian-trixie"]),
                    ("both", 4, ["apache-sslopensslconfcmd", "image-debian-trixie"])):
                runs = []

                def run(fixed_cfg, suffix):
                    runs.append((fixed_cfg.server.dockerfile.read_text(),
                                 (fixed_cfg.server.context / "httpd.conf").read_text()))
                    image_changed = "trixie" in runs[-1][0]
                    config_changed = "X25519MLKEM768" in runs[-1][1]
                    ok = {"config": config_changed, "image": image_changed,
                          "both": image_changed and config_changed}[needs]
                    return failed_result({"server.interop": "pass" if ok else "fail"})
                with self.subTest(needs=needs):
                    fixes = autofix.propose(cfg, result, run, resolve_digest=lambda ref: digest)
                    self.assertEqual(fixes["status"], "verified")
                    self.assertEqual(len(runs), expected_runs)
                    # The first attempt changes only the configuration.
                    self.assertNotIn("trixie", runs[0][0])
                    self.assertIn("X25519MLKEM768", runs[0][1])
                    # Attempts: tuples, flat list, the image alone, then both.
                    self.assertEqual([c["template"] for c in fixes["changes"]], expected)
                    if needs != "config":
                        self.assertIn(f"php:8.5-apache-trixie@{digest}", runs[-1][0])
                    if needs == "image":
                        self.assertNotIn("X25519MLKEM768", runs[-1][1])
            # With time for one more run only, the upgrade alone is left out:
            # the combined attempt verifies whenever it would, and a fix that
            # needs both is not lost to the deadline.
            needs = "both"
            runs = []
            left = [130.0, 90.0, 50.0, 10.0]
            fixes = autofix.propose(cfg, result, run, resolve_digest=lambda ref: digest,
                                    time_left=lambda: left[min(len(runs), 3)],
                                    estimated_run_s=10.0)
            self.assertEqual((fixes["status"], fixes["attempt"], len(runs)), ("verified", 3, 3))
            self.assertEqual([c["template"] for c in fixes["changes"]],
                             ["apache-sslopensslconfcmd", "image-debian-trixie"])

    def test_test_code_is_not_changed(self):
        # Found on ghostunnel (cbf8c6d): MaxVersion TLS 1.2 in a Go test file
        # and a Python test client would have been "fixed".
        for rel, expected in (("certloader/session_generation_test.go", True),
                              ("tests/test-server-acme-tls-alpn-renewal.py", True),
                              ("internal/testdata/server.go", True),
                              ("src/__tests__/tls.js", True),
                              ("web/tls.spec.ts", True),
                              ("test_client.py", True),
                              ("server.go", False), ("conf/nginx.conf", False),
                              ("testing/server.go", False), ("contest.py", False)):
            with self.subTest(rel=rel):
                self.assertEqual(autofix.is_test_source(rel), expected)
        # A test directory the application is built from is not test code:
        # its Dockerfile lives there, next to the configuration it copies.
        for rel, dockerfile_dir, expected in (
                ("tests/docker/nginx.conf", "tests/docker", False),
                ("test/nginx.conf", "test", False),
                ("tests/docker/conf/nginx.conf", "tests/docker", False),
                ("tests/other/nginx.conf", "tests/docker", True),
                ("tests/docker/main_test.go", "tests/docker", True),
                ("tests/docker/nginx.conf", ".", True)):
            with self.subTest(rel=rel, dockerfile_dir=dockerfile_dir):
                self.assertEqual(autofix.is_test_source(rel, dockerfile_dir), expected)
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "pqassay.yml").write_text("version: 0\nserver:\n  port: 8443\n")
            (root / "Dockerfile").write_text("FROM golang:1.26\n")
            (root / "main_test.go").write_text("\tMaxVersion: tls.VersionTLS12,\n")
            (root / "main.go").write_text("\tMaxVersion: tls.VersionTLS12,\n")
            cwd = os.getcwd()
            os.chdir(root)
            try:
                cfg = pqassay.load_config(Path("pqassay.yml"))
            finally:
                os.chdir(cwd)
            changes = autofix.find_changes(cfg, failed_result({"server.interop": "fail"}))
            self.assertEqual([c.path for c in changes if c.template == "go-max-version"],
                             ["main.go"])

    def test_test_directory_with_the_dockerfile_is_searched(self):
        # The application of a repository's integration tests, built from
        # tests/docker/Dockerfile with the repository root as context.
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "pqassay.yml").write_text(
                "version: 0\nserver:\n  dockerfile: tests/docker/Dockerfile\n"
                "  context: .\n  port: 8443\n")
            (root / "tests" / "docker").mkdir(parents=True)
            (root / "tests" / "docker" / "Dockerfile").write_text("FROM golang:1.26\n")
            (root / "tests" / "docker" / "main.go").write_text(
                "\tMaxVersion: tls.VersionTLS12,\n")
            (root / "tests" / "unit").mkdir()
            (root / "tests" / "unit" / "client.go").write_text(
                "\tMaxVersion: tls.VersionTLS12,\n")
            cwd = os.getcwd()
            os.chdir(root)
            try:
                cfg = pqassay.load_config(Path("pqassay.yml"))
            finally:
                os.chdir(cwd)
            changes = autofix.find_changes(cfg, failed_result({"server.interop": "fail"}))
            self.assertEqual([c.path for c in changes if c.template == "go-max-version"],
                             ["tests/docker/main.go"])

    def test_upgrades_are_not_crowded_out_by_setting_lines(self):
        # Found on the haproxy source tree built on Ubuntu 24.04: eight
        # setting-like lines in haproxy's own C sources filled MAX_CHANGES,
        # and the base image upgrade (the fix) was never tried.
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "pqassay.yml").write_text("version: 0\nserver:\n  port: 8443\n")
            (root / "Dockerfile").write_text("FROM ubuntu:24.04\n")
            (root / "src").mkdir()
            (root / "src" / "defaults.h").write_text("".join(
                f'#define CURVES_{i} "P-256:P-384"\n' for i in range(autofix.MAX_CHANGES + 2)))
            cwd = os.getcwd()
            os.chdir(root)
            try:
                cfg = pqassay.load_config(Path("pqassay.yml"))
            finally:
                os.chdir(cwd)
            changes = autofix.find_changes(cfg, failed_result({"server.interop": "fail"}))
            templates = [c.template for c in changes]
            self.assertEqual(templates.count("openssl-source-group-list"), autofix.MAX_CHANGES)
            self.assertEqual(templates[-1], "image-ubuntu-26.04")


class DepBumpTest(unittest.TestCase):
    OLD = "a" * 64
    SDIST = "b" * 64

    def pypi(self, version="51.0.1"):
        releases = {
            "47.0.0": [("cryptography-47.0.0-cp311-abi3-manylinux_2_34_x86_64.whl", self.OLD),
                       ("cryptography-47.0.0.tar.gz", self.SDIST),
                       ("cryptography-47.0.0-cp311-abi3-win_amd64.whl", "c" * 64)],
            version: [(f"cryptography-{version}-cp311-abi3-manylinux_2_34_x86_64.whl", "1" * 64),
                      (f"cryptography-{version}.tar.gz", "2" * 64),
                      (f"cryptography-{version}-cp311-abi3-macosx_11_0_arm64.whl", "3" * 64)]}

        def get(url):
            files = releases["47.0.0" if "/47.0.0/" in url else version]
            return {"info": {"version": version},
                    "urls": [{"filename": f, "digests": {"sha256": h}} for f, h in files]}
        return get

    def pin(self, line):
        [(_, template, pending)] = dep_bump.find_pins([line])
        self.assertEqual(template, "pip-cryptography")
        return pending

    def test_find_pins(self):
        self.assertEqual(dep_bump.find_pins(["cryptography==48.0.0", "paramiko==5.1.0",
                                             "cryptography>=40", "# cryptography==47.0.0",
                                             "cryptography==47.0.0 \\", "  --hash=sha256:x"]),
                         [])
        pending = self.pin(f"Cryptography[ssh]==47.0.0 --hash=sha256:{self.OLD}  # pinned")
        self.assertEqual((pending["version"], pending["hashes"]), ("47.0.0", [self.OLD]))
        self.assertEqual(dep_bump.render_pin(pending, "51.0.1", ["1" * 64]),
                         f"Cryptography[ssh]==51.0.1 --hash=sha256:{'1' * 64}  # pinned")
        self.assertTrue(dep_bump.is_requirements_file("requirements-dev.txt"))
        self.assertTrue(dep_bump.is_requirements_file("requirements.in"))
        self.assertFalse(dep_bump.is_requirements_file("README.txt"))

    def test_hashes_follow_the_platforms(self):
        get = self.pypi()
        line = f"cryptography==47.0.0 --hash=sha256:{self.OLD} --hash=sha256:{self.SDIST}"
        self.assertEqual(dep_bump.newest_release(self.pin(line), get),
                         ("51.0.1", ["1" * 64, "2" * 64]))
        # An old hash with no counterpart (Windows wheel): list every file.
        line = f"cryptography==47.0.0 --hash=sha256:{'c' * 64}"
        self.assertEqual(dep_bump.newest_release(self.pin(line), get)[1],
                         ["1" * 64, "2" * 64, "3" * 64])
        self.assertEqual(dep_bump.newest_release(self.pin("cryptography==47.0.0"), get),
                         ("51.0.1", []))

    def test_no_release_new_enough_or_no_pypi(self):
        self.assertIsNone(dep_bump.newest_release(self.pin("cryptography==46.0.0"),
                                                  self.pypi("47.0.1")))

        def offline(url):
            raise urllib.error.URLError("no network")
        self.assertIsNone(dep_bump.newest_release(self.pin("cryptography==47.0.0"), offline))


class CargoBumpTest(InRepo):
    MANIFEST = [
        "[package]",
        'name = "x"',
        "[dependencies]",
        '# rustls = { version = "1", features = ["ring"] }',
        'rustls = { version = "0.23", default-features = false, features = ["ring", "std"] }',
        'tokio = { version = "1", features = ["ring"] }',
        "[dev-dependencies]",
        'rustls = { version = "0.23", default-features = false, features = ["ring"] }',
        "[target.'cfg(unix)'.dependencies.rustls]",
        "features = ['std', 'ring']",
    ]

    def test_manifest_changes(self):
        self.assertEqual(cargo_bump.manifest_changes(self.MANIFEST), [
            (4, 'rustls = { version = "0.23", default-features = false, '
                'features = ["aws_lc_rs", "std"] }'),
            (9, "features = ['std', 'aws_lc_rs']")])

    def test_both_providers_keep_only_aws_lc_rs(self):
        self.assertEqual(cargo_bump._switch_features('"ring", "aws_lc_rs"'), '"aws_lc_rs"')
        self.assertEqual(cargo_bump._switch_features('"aws_lc_rs", "ring"'), '"aws_lc_rs"')
        self.assertIsNone(cargo_bump._switch_features('"std", "tls12"'))

    def test_source_changes(self):
        self.assertEqual(cargo_bump.source_changes([
            "    Arc::new(rustls::crypto::ring::default_provider())",
            "// rustls::crypto::ring in a comment",
            "use rustls::crypto::ring;  // was rustls::crypto::ring",
            "let d = ring::digest::digest(&ring::digest::SHA256, b\"x\");",
        ]), [(0, "    Arc::new(rustls::crypto::aws_lc_rs::default_provider())"),
             (2, "use rustls::crypto::aws_lc_rs;  // was rustls::crypto::ring")])

    def test_rust_image(self):
        lines = ["ARG PQASSAY_BASE_REGISTRY=mirror.gcr.io/library",
                 "FROM ${PQASSAY_BASE_REGISTRY}/rust:1.100.1@sha256:" + "a" * 64 + " AS build",
                 "FROM gcr.io/distroless/cc"]
        self.assertEqual(cargo_bump.rust_image(lines, ["r1", "r2"]),
                         ["r1/rust:1.100.1@sha256:" + "a" * 64, "r2/rust:1.100.1@sha256:" + "a" * 64])
        self.assertEqual(cargo_bump.rust_image(["FROM golang:1.27 AS build"], ["r1"]), [])

    def test_lock_hunks_rebuild_the_new_file(self):
        old = ["a", "b", "c", "d", "e", "f"]
        for new in (["X", "a", "b", "c", "y", "y", "d", "d", "e", "f", "f"], ["b", "c", "Z"],
                    ["a", "b", "c", "d", "e", "f", "g"]):
            with self.subTest(new=new):
                hunks = cargo_bump.lock_hunks(old, new)
                lines = list(old)
                previous_end = 0
                for start, end, was, now in sorted(hunks):
                    self.assertGreater(start, previous_end)  # disjoint ranges
                    self.assertEqual(lines[start - 1:end], was)
                    previous_end = end
                for start, end, was, now in sorted(hunks, reverse=True):
                    lines[start - 1:end] = now
                self.assertEqual(lines, new)

    def propose(self, resolver):
        key = "rust-rustls-server-broken-ring"
        calls = []

        def run_checks(cfg, suffix):
            calls.append(cfg)
            return failed_result({cid: "pass" for cid in EXAMPLES[key]["checks"]})
        fixes = autofix.propose(example_config(key), failed_result(EXAMPLES[key]["checks"]),
                                run_checks, resolve_cargo_lock=resolver)
        return fixes, calls

    def test_the_switch_is_verified_with_the_regenerated_lock(self):
        lock = Path("examples/rust-rustls-server-broken-ring/Cargo.lock").read_text().splitlines()
        seen = {}

        def resolver(pending, edits):
            seen.update(pending=pending, edits=edits)
            return lock[:3] + ["[[package]]", 'name = "aws-lc-rs"', ""] + lock[3:]
        fixes, calls = self.propose(resolver)
        self.assertEqual(fixes["status"], "verified")
        self.assertEqual(len(calls), 1)
        self.assertEqual(seen["pending"]["manifest"],
                         "examples/rust-rustls-server-broken-ring/Cargo.toml")
        self.assertTrue(seen["pending"]["images"][0].startswith(pqassay.BASE_REGISTRIES[0] + "/rust:"))
        [(line, new)] = seen["edits"]
        self.assertIn('"aws_lc_rs"', new)
        templates = {c["template"] for c in fixes["changes"]}
        self.assertEqual(templates, cargo_bump.TEMPLATES)
        self.assertIn('+name = "aws-lc-rs"', fixes["patch"])

    def test_report_groups_the_lock_hunks(self):
        lock = Path("examples/rust-rustls-server-broken-ring/Cargo.lock").read_text().splitlines()
        new = lock[:3] + ["[[package]]", 'name = "a"', ""] + lock[3:10] + ["x"] + lock[10:]
        fixes, _ = self.propose(lambda pending, edits: new)
        report = "\n".join(autofix.render(fixes))
        self.assertEqual(report.count("Cargo.lock` "), 1)
        self.assertIn("Cargo.lock` lines 3 and 10:", report)

    def test_no_lock_means_no_switch(self):
        fixes, calls = self.propose(lambda pending, edits: None)
        self.assertEqual(calls, [])
        self.assertEqual(fixes["status"], "none")
        self.assertIn("could not regenerate the lock file", fixes["message"])


class SuggestTest(unittest.TestCase):
    CHANGE = {"path": "conf/nginx.conf", "start_line": 3, "end_line": 3,
              "old": ["ssl_ecdh_curve X25519;"], "new": ['ssl_ecdh_curve "x ``` y";'],
              "template": "nginx-ssl-ecdh-curve", "explanation": "why"}

    def result(self, **change):
        return {"overall": "fail", "fixes": {"status": "verified",
                                             "changes": [{**self.CHANGE, **change}]}}

    def test_only_verified_fixes_with_safe_paths(self):
        self.assertEqual(len(suggest.valid_changes(self.result())), 1)
        for bad in ({"path": "/etc/passwd"}, {"path": "a/../../b"}, {"path": "a\\b"},
                    {"start_line": 0}, {"end_line": 1}, {"new": "text"}):
            with self.subTest(bad=bad):
                self.assertEqual(suggest.valid_changes(self.result(**bad)), [])
        unverified = self.result()
        unverified["fixes"]["status"] = "not-verified"
        self.assertEqual(suggest.valid_changes(unverified), [])

    def test_generated_files_are_not_suggested(self):
        result = self.result()
        lock = {**self.CHANGE, "path": "app/Cargo.lock", "template": "cargo-lock-aws-lc-rs"}
        # Lock hunks first and more than the cap: the real suggestion still goes through.
        result["fixes"]["changes"] = [lock] * 9 + result["fixes"]["changes"]
        self.assertEqual([c["path"] for c in suggest.valid_changes(result)], ["conf/nginx.conf"])
        self.assertEqual(suggest.generated_files(result), ["Cargo.lock"])
        out = self.run_main(result, lambda method, url, token, body=None:
                            [] if method == "GET" else {})
        self.assertTrue(any("regenerates Cargo.lock" in line for line in out))

    def test_suggestion_fence_is_longer_than_any_backtick_run(self):
        body = suggest.suggestion_body(self.CHANGE)
        self.assertTrue(body.startswith(suggest.MARKER_PREFIX))
        self.assertIn("\n````suggestion\nssl_ecdh_curve \"x ``` y\";\n````\n", body)

    def run_main(self, result, api):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "result.json"
            path.write_text(json.dumps(result))
            env = {"GITHUB_TOKEN": "t", "GITHUB_REPOSITORY": "o/r", "PR_NUMBER": "5",
                   "HEAD_SHA": "a" * 40}
            with mock.patch.dict(os.environ, env), mock.patch.object(suggest.comment, "api", api), \
                    mock.patch("builtins.print") as printed:
                self.assertEqual(suggest.main(["suggest.py", str(path)]), 0)
            return [" ".join(map(str, c.args)) for c in printed.call_args_list]

    def test_posts_once_and_skips_duplicates(self):
        posted = []

        def api(method, url, token, body=None):
            if method == "GET":
                return [] if "page=2" in url else [{"body": marker + "\nold"} for marker in seen]
            posted.append((url, body))
            return {}
        seen = []
        self.run_main(self.result(), api)
        self.assertEqual(len(posted), 1)
        url, body = posted[0]
        self.assertTrue(url.endswith("/repos/o/r/pulls/5/comments"))
        self.assertEqual((body["path"], body["line"], body["side"], body["commit_id"]),
                         ("conf/nginx.conf", 3, "RIGHT", "a" * 40))
        self.assertNotIn("start_line", body)
        seen.append(suggest.marker(self.CHANGE))
        self.run_main(self.result(), api)
        self.assertEqual(len(posted), 1)

    def test_line_outside_the_diff_is_a_notice(self):
        def api(method, url, token, body=None):
            if method == "GET":
                return []
            raise urllib.error.HTTPError(url, 422, "Unprocessable", {}, None)
        out = self.run_main(self.result(path="x\n::set-output name=a::b"), api)
        self.assertTrue(any("not part of this pull request's diff" in line for line in out))
        self.assertFalse(any("\n::" in line for line in out))

    def test_multi_line_range(self):
        posted = []

        def api(method, url, token, body=None):
            if method == "GET":
                return []
            posted.append(body)
            return {}
        self.run_main(self.result(start_line=2, end_line=4), api)
        self.assertEqual((posted[0]["start_line"], posted[0]["line"]), (2, 4))


class ForkCommentTest(unittest.TestCase):
    def test_verified_fix_is_mentioned_without_any_text_from_the_artifact(self):
        result = {"overall": "fail", "checks": [{"id": "server.interop", "status": "fail"}],
                  "fixes": {"status": "verified", "patch": "@someone evil"}}
        status = fork_comment.fix_status(result)
        overall, pairs = fork_comment.checked_values(result)
        body = fork_comment.render(overall, pairs, "https://example.invalid/run", status)
        self.assertIn("verified it by rebuilding", body)
        self.assertNotIn("evil", body)
        result["fixes"]["status"] = "bogus"
        self.assertIsNone(fork_comment.fix_status(result))



class NghttpxTemplatesTest(unittest.TestCase):
    def changes(self, text, name):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / name
            path.write_text(text)
            return [(c.template, c.start_line, c.new) for c in
                    autofix.find_changes_in_file(path, name, autofix.TLS_TEMPLATES)]

    def test_command_line(self):
        # No --groups: nghttpx 1.68 sets X25519:P-256:P-384:P-521 itself.
        self.assertEqual(self.changes('FROM x\n# no --groups here\nCMD ["nghttpx", "--frontend=*,443", '
                                      '"/k.pem", "/c.pem"]\n', "Dockerfile"),
                         [("nghttpx-groups-command", 3, [
                             'CMD ["nghttpx", "--groups=X25519MLKEM768/X25519:P-256:P-384:P-521", '
                             '"--frontend=*,443", "/k.pem", "/c.pem"]'])])
        self.assertEqual(self.changes('FROM x\nENTRYPOINT ["/usr/sbin/nghttpx", '
                                      '"--ecdh-curves=P-256:P-384"]\n', "Dockerfile"),
                         [("nghttpx-groups-command", 2, [
                             'ENTRYPOINT ["/usr/sbin/nghttpx", '
                             '"--ecdh-curves=X25519MLKEM768/X25519:P-256:P-384"]'])])
        # The value in its own argument, and a shell-form command: left alone.
        for text in ('FROM x\nCMD ["nghttpx", "--groups", "P-256"]\n',
                     "FROM x\nCMD nghttpx --frontend=*,443\n",
                     'FROM x\nCMD ["nginx", "-g", "daemon off;"]\n'):
            with self.subTest(text=text):
                self.assertEqual(self.changes(text, "Dockerfile"), [])

    def test_configuration_file(self):
        conf = "frontend=0.0.0.0,8443\nbackend=127.0.0.1,8080\n"
        self.assertEqual(self.changes(conf + "groups=P-256:P-384  # NIST only\n", "nghttpx.conf"),
                         [("nghttpx-groups-conf", 3,
                           ["groups=X25519MLKEM768/X25519:P-256:P-384  # NIST only"])])
        self.assertEqual(self.changes(conf, "nghttpx.conf"),
                         [("nghttpx-groups-conf", 1, [
                             "frontend=0.0.0.0,8443",
                             "groups=X25519MLKEM768/X25519:P-256:P-384:P-521"])])
        # Not nghttpx's (no backend), or not a .conf file.
        self.assertEqual(self.changes("frontend=x\ngroups=P-256\n", "a.conf"), [])
        self.assertEqual(self.changes(conf, "nghttpx.cfg"), [])

    def test_command_left_alone_when_the_configuration_sets_groups(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "Dockerfile").write_text('FROM x\nCMD ["nghttpx"]\n')
            # With or without a groups line: nghttpx-groups-conf fixes or
            # adds it there, so the command line gets no second list.
            for conf in ("frontend=*,443\nbackend=b,80\ngroups=P-256\n",
                         "frontend=*,443\nbackend=b,80\n"):
                (root / "nghttpx.conf").write_text(conf)
                with self.subTest(conf=conf):
                    self.assertEqual(autofix.find_changes_in_file(
                        root / "Dockerfile", "Dockerfile",
                        {"nghttpx-groups-command":
                         autofix.TLS_TEMPLATES["nghttpx-groups-command"]}), [])


class StunnelTemplateTest(unittest.TestCase):
    def changes(self, text, name="stunnel.conf"):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / name
            path.write_text(text)
            return [(c.template, c.new, c.alternative) for c in
                    autofix.find_changes_in_file(path, name, autofix.TLS_TEMPLATES)]

    def test_curves(self):
        self.assertEqual(self.changes("[https]\naccept = 8443\nconnect = 127.0.0.1:8080\n"
                                      "curves = X25519:prime256v1\n"),
                         [("stunnel-curves", ["curves = X25519MLKEM768/X25519:prime256v1"],
                           ["curves = X25519MLKEM768:X25519:prime256v1"])])
        # The older single-curve name, with a comment kept.
        self.assertEqual(self.changes("[a]\naccept=443\nexec=/bin/cat\ncurve = prime256v1 # old\n"
                                      )[0][1], ["curve = X25519MLKEM768/X25519:prime256v1 # old"])
        # Without a service line it is not a stunnel configuration.
        self.assertEqual(self.changes("curves = X25519:prime256v1\n"), [])


class LighttpdTemplatesTest(unittest.TestCase):
    def changes(self, text, name="lighttpd.conf"):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / name
            path.write_text(text)
            return [(c.template, c.start_line, c.new) for c in
                    autofix.find_changes_in_file(path, name, autofix.TLS_TEMPLATES)]

    def test_explicit_curves_in_ssl_conf_cmd(self):
        self.assertEqual(self.changes('ssl.openssl.ssl-conf-cmd = ("Curves" => "X25519:P-256")\n'),
                         [("lighttpd-ssl-conf-cmd", 1, [
                             'ssl.openssl.ssl-conf-cmd = ("Curves" => "X25519MLKEM768 / '
                             'X25519:P-256")'])])
        # Over several lines, next to other commands; "Groups" is the same.
        self.assertEqual(self.changes('ssl.engine = "enable"\nssl.openssl.ssl-conf-cmd = (\n'
                                      '  "MinProtocol" => "TLSv1.2",\n'
                                      "  'Groups' => 'prime256v1',\n)\n"),
                         [("lighttpd-ssl-conf-cmd", 4,
                           ["  'Groups' => 'X25519MLKEM768 / X25519:prime256v1',"])])
        # "Curves" => outside ssl-conf-cmd is something else.
        self.assertEqual(self.changes('setenv.add-environment = ("Curves" => "X25519:P-256")\n'),
                         [])

    def test_no_curves_command_gets_one(self):
        # lighttpd 1.4.82 (Ubuntu 26.04) sets X25519:P-256:P-384:X448 itself.
        line = '("Curves" => "X25519MLKEM768 / X25519:P-256:P-384:X448")'
        self.assertEqual(self.changes('server.port = 8443\nssl.engine = "enable"\n'),
                         [("lighttpd-default-groups", 2, [
                             'ssl.engine = "enable"', f"ssl.openssl.ssl-conf-cmd = {line}"])])
        # After an existing ssl-conf-cmd, with +=: lighttpd refuses a second
        # "=" for one setting, and a "=" after "+=" (checked with lighttpd
        # 1.4.82 -tt).
        self.assertEqual(self.changes('ssl.engine = "enable"\nssl.openssl.ssl-conf-cmd = (\n'
                                      '  "MinProtocol" => "TLSv1.2" # TLS 1.2+ (old)\n)\n'
                                      'server.port = 8443\n'),
                         [("lighttpd-default-groups", 4,
                           [")", f"ssl.openssl.ssl-conf-cmd += {line}"])])
        # Inside a conditional block, indented like the ssl.engine line.
        self.assertEqual(self.changes('$SERVER["socket"] == ":8443" {\n  ssl.engine = "enable"\n}\n'),
                         [("lighttpd-default-groups", 2, [
                             '  ssl.engine = "enable"', f"  ssl.openssl.ssl-conf-cmd = {line}"])])
        self.assertEqual(self.changes('ssl.engine = "enable"\n', name="other.cfg"), [])
        self.assertEqual(self.changes('ssl.engine = "disable"\n'), [])

    def test_no_curves_command_added_when_another_file_sets_commands(self):
        # lighttpd.conf with TLS on and conf-enabled/10-ssl.conf setting the
        # command list: a Curves line added to lighttpd.conf could replace a
        # list chosen there, or repeat an "=" lighttpd refuses. The other
        # file's own Curves line is fixed in place instead.
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "conf-enabled").mkdir()
            main = root / "lighttpd.conf"
            main.write_text('ssl.engine = "enable"\ninclude "conf-enabled/*.conf"\n')
            included = root / "conf-enabled" / "10-ssl.conf"
            included.write_text('ssl.openssl.ssl-conf-cmd = ("Curves" => "P-384")\n')
            self.assertEqual(autofix.find_changes_in_file(main, "lighttpd.conf",
                                                          autofix.TLS_TEMPLATES), [])
            self.assertEqual([(c.template, c.new) for c in autofix.find_changes_in_file(
                included, "conf-enabled/10-ssl.conf", autofix.TLS_TEMPLATES)],
                [("lighttpd-ssl-conf-cmd", ['ssl.openssl.ssl-conf-cmd = ("Curves" => '
                                            '"X25519MLKEM768 / X25519:P-384:P-256")'])])
            # TLS turned on in the included file, the commands in lighttpd.conf.
            main.write_text('ssl.openssl.ssl-conf-cmd = ("MinProtocol" => "TLSv1.3")\n')
            included.write_text('ssl.engine = "enable"\n')
            self.assertEqual(autofix.find_changes_in_file(
                included, "conf-enabled/10-ssl.conf", autofix.TLS_TEMPLATES), [])


class GoProgramGodebugTest(unittest.TestCase):
    def change(self, dockerfile, target=None):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "Dockerfile").write_text(dockerfile)
            role = pqassay.RoleConfig(dockerfile=root / "Dockerfile", context=root, target=target)
            change = autofix.godebug_env_change(role, root)
            return change and (change.start_line, change.new)

    def test_added_after_the_built_stage_from_line(self):
        self.assertEqual(self.change("FROM ubuntu:26.04\nRUN apt-get install -y etcd-server\n"),
                         (1, ["FROM ubuntu:26.04", autofix.GODEBUG_ENV_LINE]))
        self.assertEqual(self.change("FROM golang AS build\nRUN go build\n"
                                     "FROM debian AS run\nCOPY --from=build /x /x\n"
                                     "FROM run AS debug\n", target="run"),
                         (3, ["FROM debian AS run", autofix.GODEBUG_ENV_LINE]))
        # The new line keeps a GODEBUG inherited from the base image or an
        # earlier stage (BuildKit expands ${GODEBUG:+$GODEBUG,} to it).
        self.assertEqual(autofix.GODEBUG_ENV_LINE,
                         "ENV GODEBUG=${GODEBUG:+$GODEBUG,}tlsmlkem=1")

    def test_joined_to_an_existing_godebug(self):
        self.assertEqual(self.change('FROM x\nENV GODEBUG="http2client=0"\n'),
                         (2, ['ENV GODEBUG="http2client=0,tlsmlkem=1"']))
        self.assertEqual(self.change("FROM x\nENV GODEBUG http2client=0\n"),
                         (2, ["ENV GODEBUG http2client=0,tlsmlkem=1"]))
        # tlsmlkem already set (the dockerfile-godebug-tlsmlkem template's
        # case), or a form not understood: no change.
        self.assertIsNone(self.change("FROM x\nENV GODEBUG=tlsmlkem=0\n"))
        self.assertIsNone(self.change("FROM x\nENV A=1 GODEBUG=x=1\n"))
        # The last ENV GODEBUG of the stage is the one in effect.
        self.assertEqual(self.change("FROM x\nENV GODEBUG=a=1\nRUN y\nENV GODEBUG=b=0\n"),
                         (4, ["ENV GODEBUG=b=0,tlsmlkem=1"]))

    def test_not_when_pqassay_yml_sets_godebug(self):
        # The server's env from pqassay.yml replaces the image's GODEBUG at
        # run time, so a Dockerfile change could not help.
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "Dockerfile").write_text("FROM x\n")
            role = pqassay.RoleConfig(dockerfile=root / "Dockerfile", context=root,
                                      env=(("GODEBUG", "http2client=0"),))
            self.assertIsNone(autofix.godebug_env_change(role, root))

    def test_only_when_the_run_found_it(self):
        cfg = example_config("etcd-broken-go-tlsmlkem")
        failed = failed_result({"server.interop": "fail"})
        self.assertEqual(autofix.find_changes(cfg, failed), [])
        found = failed_result({"server.interop": "fail"}, {"server.interop": "go-tlsmlkem-off"})
        self.assertEqual([c.template for c in autofix.find_changes(cfg, found)],
                         ["dockerfile-env-godebug-tlsmlkem"])
        # A go.mod in the build context is fixed there instead.
        cfg = example_config("go-net-http-broken-gomod-1.23")
        self.assertEqual([c.template for c in autofix.find_changes(cfg, found)],
                         ["go-mod-tlsmlkem"])


class OpenJdkPackageTemplateTest(unittest.TestCase):
    def changes(self, text):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "Dockerfile"
            path.write_text(text)
            return [(c.start_line, c.new) for c in autofix.find_changes_in_file(
                path, "Dockerfile", {"dockerfile-openjdk-25":
                                     autofix.TLS_TEMPLATES["dockerfile-openjdk-25"]})]

    def test_final_stage_on_ubuntu_24_04_or_26_04(self):
        self.assertEqual(self.changes(
            "FROM ubuntu:24.04\nRUN apt-get install -y openjdk-21-jdk-headless openssl\n"),
            [(2, ["RUN apt-get install -y openjdk-25-jdk-headless openssl"])])
        # A continuation line of RUN, a digest-pinned base behind a registry
        # variable, and the jre package.
        self.assertEqual(self.changes(
            "FROM ${R}/ubuntu:26.04@sha256:ab AS run\nRUN apt-get update \\\n"
            " && apt-get install -y \\\n    openjdk-17-jre maven\n"),
            [(4, ["    openjdk-25-jre maven"])])

    def test_left_alone(self):
        for text in (
                # A build stage whose output is copied onto another runtime.
                "FROM ubuntu:24.04 AS build\nRUN apt-get install -y openjdk-21-jdk\n"
                "FROM eclipse-temurin:25\nCOPY --from=build /x /x\n",
                # Debian: no OpenJDK 25.0.5 package checked there.
                "FROM debian:12\nRUN apt-get install -y openjdk-17-jre-headless\n",
                # Not a RUN instruction.
                "FROM ubuntu:24.04\n# RUN apt-get install openjdk-21-jdk\nLABEL x=openjdk-21-jdk\n",
                # Already 25.
                "FROM ubuntu:24.04\nRUN apt-get install -y openjdk-25-jre-headless\n"):
            with self.subTest(text=text):
                self.assertEqual(self.changes(text), [])


class OpenJdkHomeTemplateTest(unittest.TestCase):
    TEMPLATES = {k: autofix.TLS_TEMPLATES[k]
                 for k in ("dockerfile-openjdk-25", "dockerfile-openjdk-25-home")}

    def changes(self, text):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "Dockerfile"
            path.write_text(text)
            return [(c.start_line, c.template, c.new) for c in
                    autofix.find_changes_in_file(path, "Dockerfile", self.TEMPLATES)]

    def test_old_jdk_directory_follows_the_package(self):
        # JAVA_HOME, update-alternatives on the install line and an
        # ENTRYPOINT path would otherwise name a directory that is gone.
        self.assertEqual(self.changes(
            "FROM ubuntu:26.04\nARG TARGETARCH\n"
            "ENV JAVA_HOME=/usr/lib/jvm/java-21-openjdk-${TARGETARCH}\n"
            "RUN apt-get install -y openjdk-21-jre-headless && update-alternatives "
            "--set java /usr/lib/jvm/java-21-openjdk-amd64/bin/java\n"
            'ENTRYPOINT ["/usr/lib/jvm/java-21-openjdk-amd64/bin/java", "-jar", "a.jar"]\n'), [
            (3, "dockerfile-openjdk-25-home",
             ["ENV JAVA_HOME=/usr/lib/jvm/java-25-openjdk-${TARGETARCH}"]),
            (4, "dockerfile-openjdk-25",
             ["RUN apt-get install -y openjdk-25-jre-headless && update-alternatives "
              "--set java /usr/lib/jvm/java-25-openjdk-amd64/bin/java"]),
            (5, "dockerfile-openjdk-25-home",
             ['ENTRYPOINT ["/usr/lib/jvm/java-25-openjdk-amd64/bin/java", "-jar", "a.jar"]'])])

    def test_left_alone(self):
        for text in (
                # A pinned package keeps the old Java: changing the rest of
                # the stage would point it at a JDK that is not installed.
                "FROM ubuntu:24.04\nENV JAVA_HOME=/usr/lib/jvm/java-21-openjdk-amd64\n"
                "RUN apt-get install -y openjdk-21-jre-headless=21.0.9+10-1 \\\n"
                "    openjdk-17-jre\n",
                # The directory in a build stage that is not the runtime.
                "FROM ubuntu:24.04 AS build\nRUN apt-get install -y openjdk-21-jdk\n"
                "ENV JAVA_HOME=/usr/lib/jvm/java-21-openjdk-amd64\n"
                "FROM eclipse-temurin:25\nCOPY --from=build /x /x\n",
                # No old package installed in the stage.
                "FROM ubuntu:24.04\nENV JAVA_HOME=/usr/lib/jvm/java-21-openjdk-amd64\n"):
            with self.subTest(text=text):
                self.assertEqual(self.changes(text), [])


class HintsCoverFixesTest(unittest.TestCase):
    """The report's "where to look" lines (find_config_hints) must point at
    every setting a verified fix changes: when no fix is proposed or it
    cannot be verified, those lines are all the reader gets."""

    # Fixes that change no existing setting line: they add a line, bump an
    # image, a toolchain or a dependency, or change a structure that a
    # one-line pattern cannot recognise.
    NOT_A_SETTING_LINE = {"dockerfile-crypto-policy-pq", "dockerfile-openjdk-25",
                          "dockerfile-openjdk-25-home", "dockerfile-env-godebug-tlsmlkem",
                          "envoy-upstream-tls13",
                          "go-mod-tlsmlkem", "pip-cryptography",
                          "cargo-lock-aws-lc-rs", "cargo-rustls-aws-lc-rs",
                          "rust-rustls-aws-lc-rs-provider"}

    def test_every_changed_setting_is_hinted(self):
        missing = []
        for example, changes in EXPECTED["changes"].items():
            root = ROOT / "examples" / example.split("/")[0]
            hinted = {h.split(": ", 1)[0]
                      for h in pqassay.find_config_hints(root, ROOT, limit=500)}
            for change in changes:
                template = change["template"]
                if template in self.NOT_A_SETTING_LINE or template.startswith("image-"):
                    continue
                if f"{change['path']}:{change['line']}" not in hinted:
                    missing.append(f"{example}: {template} {change['path']}:{change['line']}")
        self.assertEqual(missing, [])

if __name__ == "__main__":
    unittest.main()
