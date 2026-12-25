"""Tests for checks/tls_library.py (system OpenSSL of the application image)."""

import sqlite3
import struct
import sys
import tempfile
import json
import unittest
import unittest.mock
from dataclasses import replace
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "checks"))
import pqassay  # noqa: E402
import tls_library  # noqa: E402

# Excerpts of real /var/lib/dpkg/status files: Debian 12 (php:8.4-apache on
# bookworm) and Ubuntu 24.04.
DPKG_BOOKWORM = """Package: libssl3
Status: install ok installed
Priority: optional
Architecture: amd64
Source: openssl
Version: 3.0.22-1~deb12u2
Description: Secure Sockets Layer toolkit - shared libraries

Package: openssl
Status: install ok installed
Version: 3.0.22-1~deb12u2
"""
DPKG_NOBLE_WITH_REMOVED = """Package: libssl1.1
Status: deinstall ok config-files
Version: 1.1.1f-1ubuntu2.24

Package: libssl3t64
Status: install ok installed
Version: 3.0.13-0ubuntu3.4
"""
# Distroless images keep one file per package under status.d.
DISTROLESS_LIBSSL = """Package: libssl3t64
Version: 3.5.9-1~deb13u1
Architecture: amd64
"""
APK_INSTALLED = """C:Q1abc=
P:musl
V:1.2.5-r1

C:Q1def=
P:libssl3
V:3.3.2-r0
A:x86_64
"""


# The real go_program, for the tests that fake docker underneath it.
REAL_GO_PROGRAM = tls_library.go_program


def setUpModule():
    # explain_old_openssl also reads the container's program; these tests
    # never run Docker.
    for name in ("go_program", "rust_program", "erlang_runtime"):
        patcher = unittest.mock.patch.object(tls_library, name, return_value=None)
        patcher.start()
        unittest.addModuleCleanup(patcher.stop)


def go_executable(version: str, modinfo: str) -> bytes:
    """Bytes with Go 1.18+ build information, as the linker writes it."""
    def uvarint(n):
        out = bytearray()
        while True:
            out.append((n & 0x7F) | (0x80 if n > 0x7F else 0))
            n >>= 7
            if not n:
                return bytes(out)
    framed = "0" * 16 + modinfo + "\n" + "1" * 16 if modinfo else ""
    header = tls_library.GO_BUILDINFO_MAGIC + bytes([8, 2])
    header += b"\0" * (32 - len(header))
    return (b"\x7fELF" + b"\0" * 12 + header + uvarint(len(version)) + version.encode()
            + uvarint(len(framed)) + framed.encode())


ETCD_MODINFO = ("path\tgo.etcd.io/etcd/server\nbuild\t-compiler=gc\n"
                "build\tDefaultGODEBUG=asynctimerchan=1,tls10server=1,tlsmlkem=0,tlsrsakex=1")


class GoProgramTest(unittest.TestCase):
    def test_build_information(self):
        self.assertEqual(tls_library.parse_go_buildinfo(go_executable("go1.25.0", ETCD_MODINFO)),
                         ("go1.25.0", ETCD_MODINFO + "\n"))
        self.assertIsNone(tls_library.parse_go_buildinfo(b"\x7fELF not go"))
        # The magic not at a 16-byte boundary is not the header.
        self.assertIsNone(tls_library.parse_go_buildinfo(b"x" + go_executable("go1.25.0", "")))

    def test_tlsmlkem(self):
        # Ubuntu 26.04 etcd 3.5.16 (checked 2026-12-24): Go 1.25.0, but go.mod
        # says go 1.22, so the build keeps tlsmlkem=0.
        etcd = tls_library.GoProgram("/usr/bin/etcd", "go1.25.0",
                                     "asynctimerchan=1,tlsmlkem=0,tlsrsakex=1", None)
        self.assertFalse(etcd.has_pq)
        self.assertEqual(etcd.describe(), "/usr/bin/etcd, a Go program built with go1.25.0 "
                         "(no X25519MLKEM768, built with tlsmlkem=0 as its default)")
        self.assertIn("Set GODEBUG=tlsmlkem=1", tls_library.go_hint(etcd))
        self.assertTrue(etcd.old_go_line)
        self.assertIn("declares a Go version older than 1.24", tls_library.go_hint(etcd))
        # The environment wins over the build's default, and the last
        # setting in GODEBUG wins.
        self.assertTrue(tls_library.GoProgram("p", "go1.25.0", "tlsmlkem=0",
                                              "http2client=0,tlsmlkem=1").has_pq)
        off = tls_library.GoProgram("p", "go1.24.3", "", "tlsmlkem=1,tlsmlkem=0")
        self.assertFalse(off.has_pq)
        self.assertIn("GODEBUG in its environment sets tlsmlkem=0", tls_library.go_hint(off))
        # Go 1.24 or later with nothing set: on, no note.
        self.assertTrue(tls_library.GoProgram("p", "go1.24.0", "", None).has_pq)
        self.assertEqual(tls_library.go_hint(tls_library.GoProgram("p", "go1.26.1", "", None)), "")
        # Before Go 1.24 there is nothing to switch on.
        old = tls_library.GoProgram("p", "go1.23.4", "", "tlsmlkem=1")
        self.assertFalse(old.has_pq)
        self.assertIn("built with Go 1.24 or later", tls_library.go_hint(old))

    def test_go_hint_names_a_godebug_directive(self):
        """A module on a current go line that sets tlsmlkem=0 itself (a
        godebug line in go.mod, checked 2026-12-24 with miniflux on go 1.27
        built by go1.27.5) records only that setting; the note must not
        blame the go line, and raising it would change nothing."""
        own = tls_library.GoProgram("/usr/bin/miniflux", "go1.27.5", "tlsmlkem=0", None)
        self.assertFalse(own.has_pq)
        self.assertFalse(own.old_go_line)
        hint = tls_library.go_hint(own)
        self.assertIn("its main module sets tlsmlkem=0 itself", hint)
        self.assertIn("`godebug tlsmlkem=0` line in go.mod", hint)
        self.assertIn("remove that setting or set it to 1", hint)
        self.assertIn("Set GODEBUG=tlsmlkem=1", hint)
        self.assertNotIn("older than 1.24 in go.mod", hint)
        self.assertNotIn("raise the go line", hint)
        # Another setting of a current go line next to it changes nothing.
        self.assertFalse(tls_library.GoProgram("p", "go1.27.5", "tlsmlkem=0,tlssha1=1",
                                               None).old_go_line)
        # Ubuntu 26.04 rclone 1.60 (Go 1.26.0, checked 2026-12-24) records the
        # whole set of an old go line, among them randseednop=0.
        rclone = tls_library.GoProgram(
            "/usr/bin/rclone", "go1.26.0",
            "asynctimerchan=1,gotestjsonbuildtext=1,panicnil=1,randseednop=0,tlsmlkem=0,"
            "x509rsacrt=0,x509usepolicies=0", None)
        self.assertTrue(rclone.old_go_line)
        hint = tls_library.go_hint(rclone)
        self.assertIn("raise the go line", hint)
        # An old go line can hide the module's own tlsmlkem=0 (both give the
        # same DefaultGODEBUG entry), and raising the line keeps that one.
        self.assertIn("and remove any `godebug tlsmlkem=0` line or `//go:debug tlsmlkem=0` "
                      "directive", hint)

    def test_go_hint_does_not_call_a_client_the_server(self):
        """The note goes on the server and the client role alike (Ubuntu
        26.04's rclone 1.60 is a Go 1.26 client built with tlsmlkem=0)."""
        for program in (tls_library.GoProgram("/usr/bin/rclone", "go1.26.0", "tlsmlkem=0", None),
                        tls_library.GoProgram("/app", "go1.26.0", "", "tlsmlkem=0"),
                        tls_library.GoProgram("/app", "go1.23.4", "", None)):
            hint = tls_library.go_hint(program)
            with self.subTest(program=program):
                self.assertIn(f"the container runs {program.path}, a Go program", hint)
                self.assertNotIn("server", hint)

    def test_program_arguments(self):
        argv = tls_library._program_argv
        self.assertEqual(argv({"Entrypoint": ["/usr/bin/tini", "--"], "Cmd": ["etcd", "-x"]}, ()),
                         ["etcd", "-x"])
        self.assertEqual(argv({"Entrypoint": ["dumb-init"], "Cmd": ["srv"]}, ("other", "-y")),
                         ["other", "-y"])
        self.assertEqual(argv({"Cmd": None}, ()), [])

    def test_program_arguments_skip_user_switchers(self):
        # gosu is itself a Go program (often built with an old go.mod): the
        # server is what it runs.
        argv = tls_library._program_argv
        self.assertEqual(argv({"Entrypoint": ["gosu", "app"], "Cmd": ["etcd"]}, ()), ["etcd"])
        self.assertEqual(argv({"Entrypoint": ["tini", "--", "su-exec", "app:app", "srv"]}, ()),
                         ["srv"])

    def go_program_of(self, data: bytes):
        """go_program on an image whose program is data, with docker faked."""
        def docker(*args, **kwargs):
            out = unittest.mock.Mock(returncode=0, stdout="")
            if args[:2] == ("image", "inspect"):
                out.stdout = '{"Entrypoint": ["/usr/bin/srv"]}'
            elif args[0] == "create":
                out.stdout = "cid\n"
            elif args[0] == "cp":
                Path(args[-1]).write_bytes(data)
            return out
        with unittest.mock.patch.object(tls_library.dockerops, "docker", side_effect=docker):
            return REAL_GO_PROGRAM("img")

    def go_program_in_image(self, config: str, files: dict[str, bytes]):
        """go_program on an image with this Config and these files, docker
        faked; returns (program, the paths it copied out)."""
        copied = []

        def docker(*args, **kwargs):
            out = unittest.mock.Mock(returncode=0, stdout="")
            if args[:2] == ("image", "inspect"):
                out.stdout = config
            elif args[0] == "create":
                out.stdout = "cid\n"
            elif args[0] == "cp":
                path = args[-2].split(":", 1)[1]
                copied.append(path)
                if path in files:
                    Path(args[-1]).write_bytes(files[path])
            return out
        with unittest.mock.patch.object(tls_library.dockerops, "docker", side_effect=docker):
            return REAL_GO_PROGRAM("img"), copied

    def test_a_start_script_is_followed_to_the_program_it_execs(self):
        # Ubuntu 26.04 rclone (Go 1.26, tlsmlkem=0) started by a script, as
        # client images usually are (examples/rclone-client-broken-go-tlsmlkem).
        rclone = go_executable("go1.26.0", ETCD_MODINFO) + b"crypto/tls.(*Conn).Handshake"
        script = (b"#!/bin/sh\nset -eu\n# exec is used below\n"
                  b"exec rclone copyurl --ca-cert \"$PQASSAY_CA_FILE\" \\\n"
                  b"  \"https://$PQASSAY_HOST:$PQASSAY_PORT/\" /tmp/page.html\n")
        for config, files in (
                ('{"Entrypoint": ["/bin/sh", "/app/fetch.sh"]}', {"/app/fetch.sh": script}),
                ('{"Entrypoint": ["sh", "fetch.sh"], "WorkingDir": "/app"}',
                 {"/app/fetch.sh": script}),
                ('{"Entrypoint": ["/app/fetch.sh"]}', {"/app/fetch.sh": script}),
                ('{"Cmd": ["sh", "-c", "exec rclone copyurl x y"]}', {}),
                # docker-entrypoint.sh: exec "$@" hands over to the CMD.
                ('{"Entrypoint": ["docker-entrypoint.sh"], "Cmd": ["rclone", "serve"]}',
                 {"/usr/local/bin/docker-entrypoint.sh":
                  b"#!/usr/bin/env bash\nif [ \"$1\" = x ]; then exec gosu app \"$@\"; fi\n"
                  b"exec >/tmp/log 2>&1\nexec \"$@\"\n"})):
            files = {**files, "/usr/bin/rclone": rclone}
            found, _ = self.go_program_in_image(config, files)
            with self.subTest(config=config):
                self.assertEqual((found.path, found.go_version, found.has_pq),
                                 ("/usr/bin/rclone", "go1.26.0", False))

    def test_a_start_script_that_names_its_program_by_a_variable_gives_nothing(self):
        rclone = go_executable("go1.26.0", ETCD_MODINFO) + b"crypto/tls.(*Conn).Handshake"
        for script in (b"#!/bin/sh\nexec \"$APP\" --serve\n", b"#!/bin/sh\nrclone serve\n",
                       b"#!/bin/sh\nexec $(which rclone)\n", b"#!/bin/sh\nexec 'unterminated\n"):
            found, _ = self.go_program_in_image('{"Entrypoint": ["/start.sh"]}',
                                                {"/start.sh": script, "/usr/bin/rclone": rclone})
            with self.subTest(script=script):
                self.assertIsNone(found)

    def test_a_script_with_exec_lines_for_different_programs_gives_nothing(self):
        """Which branch of an if or case runs is only known at run time: when
        the exec lines start different programs, pqassay names none."""
        rclone = go_executable("go1.26.0", ETCD_MODINFO) + b"crypto/tls.(*Conn).Handshake"
        files = {"/usr/bin/rclone": rclone, "/usr/bin/other": rclone}
        for script in (b"#!/bin/sh\nif [ -n \"$DEBUG\" ]; then\n  exec other serve\nelse\n"
                       b"  exec rclone serve\nfi\n",
                       b"#!/bin/sh\ncase \"$1\" in\n  serve)\n    exec other\n    ;;\nesac\n"
                       b"exec rclone serve\n",
                       b"#!/bin/sh\nif [ $# -gt 0 ]; then\n  exec \"$@\"\nfi\nexec rclone serve\n",
                       b"#!/bin/sh\nif [ -n \"$APP\" ]; then\n  exec \"$APP\"\nfi\nexec rclone\n"):
            found, _ = self.go_program_in_image('{"Entrypoint": ["/start.sh"]}',
                                                {**files, "/start.sh": script})
            with self.subTest(script=script):
                self.assertIsNone(found)
        same = b"#!/bin/sh\nif [ -n \"$V\" ]; then\n  exec rclone -vv serve\nfi\nexec rclone serve\n"
        found, _ = self.go_program_in_image('{"Entrypoint": ["/start.sh"]}',
                                            {**files, "/start.sh": same})
        self.assertEqual(found.path, "/usr/bin/rclone")

    def test_scripts_that_start_each_other_end(self):
        loop = b"#!/bin/sh\nexec /a.sh\n"
        found, copied = self.go_program_in_image('{"Entrypoint": ["/a.sh"]}', {"/a.sh": loop})
        self.assertIsNone(found)
        self.assertEqual(len(copied), tls_library.MAX_SCRIPT_DEPTH + 1)

    def test_a_large_or_non_shell_script_is_not_read(self):
        big = b"#!/bin/sh\n" + b"#" * tls_library.MAX_SCRIPT_BYTES + b"\nexec rclone\n"
        python = b"#!/usr/bin/python3\nimport os\nos.execvp('rclone', ['rclone'])\n"
        rclone = go_executable("go1.26.0", ETCD_MODINFO) + b"crypto/tls.(*Conn).Handshake"
        for script in (big, python):
            found, _ = self.go_program_in_image('{"Entrypoint": ["/s"]}',
                                                {"/s": script, "/usr/bin/rclone": rclone})
            self.assertIsNone(found)

    def test_only_a_go_program_that_uses_crypto_tls(self):
        # A Go wrapper or supervisor without crypto/tls is not the TLS server.
        binary = go_executable("go1.25.0", ETCD_MODINFO)
        self.assertIsNone(self.go_program_of(binary))
        found = self.go_program_of(binary + b"crypto/tls.(*Conn).Handshake")
        self.assertEqual((found.path, found.go_version), ("/usr/bin/srv", "go1.25.0"))

    def test_go_note_comes_first_and_names_the_cause(self):
        cfg = pqassay.Config(server=pqassay.RoleConfig(dockerfile=Path("D"), context=Path(".")),
                             client=None)
        failed = pqassay.CheckResult("server.interop", "t", "fail", "s", "x", {})
        checks, environment = [failed], {}
        openssl = tls_library.SystemOpenSSL("libssl3t64", "3.5.5-1ubuntu3.7", "dpkg")
        etcd = tls_library.GoProgram("/usr/bin/etcd", "go1.25.0", "tlsmlkem=0", None)
        with unittest.mock.patch.object(tls_library, "system_libraries",
                                        return_value=(openssl, None, None)), \
                unittest.mock.patch.object(tls_library, "go_program", return_value=etcd):
            pqassay.explain_old_openssl(cfg, {"server": "app"}, checks, environment)
        self.assertIn("built with tlsmlkem=0", environment["server_app_go"])
        self.assertTrue(checks[0].details.startswith("x\n\nRoot cause to check first: the "
                                                     "container runs /usr/bin/etcd"))
        self.assertEqual(checks[0].probe["root_cause"], "go-tlsmlkem-off")


class RustProgramTest(unittest.TestCase):
    """A Rust program names the rustls version and crypto provider it was
    built with in its crate paths."""

    @staticmethod
    def binary(*crates: str) -> bytes:
        registry = "/usr/local/cargo/registry/src/index.crates.io-1949cf8c6b5b557f"
        return b"\x7fELF" + b"".join(f"\0{registry}/{c}/src/lib.rs\0".encode() for c in crates)

    def test_ring_only(self):
        # static-web-server (checked 2026-12-24): rustls 0.23.49, ring 0.17.14.
        found = tls_library.parse_rust_program(
            "/static-web-server",
            self.binary("rustls-0.23.49", "ring-0.17.14", "tokio-rustls-0.26.6"))
        self.assertEqual(found.rustls, (0, 23, 49))
        self.assertTrue(found.ring_only)
        self.assertFalse(found.has_pq)
        self.assertEqual(found.describe(), "/static-web-server, a Rust program built with "
                         "rustls 0.23.49 (ring 0.17.14)")
        hint = tls_library.rust_hint(found)
        self.assertIn("on the ring crypto provider (ring 0.17.14)", hint)
        self.assertIn("ring has no ML-KEM", hint)
        self.assertIn("update rustls to 0.23.27 or later", hint)
        self.assertNotIn("server", hint.replace("static-web-server", ""))

    def test_aws_lc(self):
        # The repository's rust-rustls-server-good build: both providers'
        # crates can be linked (ring through another dependency).
        found = tls_library.parse_rust_program("/app", self.binary(
            "rustls-0.23.49", "aws-lc-sys-0.33.0", "aws-lc-rs-1.20.0", "ring-0.17.14"))
        self.assertFalse(found.ring_only)
        self.assertTrue(found.has_pq)
        self.assertEqual(found.aws_lc, "aws-lc-rs 1.20.0")
        self.assertEqual(tls_library.rust_hint(found), "")

    def test_old_rustls(self):
        found = tls_library.parse_rust_program("/app", self.binary("rustls-0.23.20",
                                                                   "aws-lc-rs-1.12.0"))
        self.assertFalse(found.has_pq)
        self.assertIn("only from 0.23.22", tls_library.rust_hint(found))
        self.assertFalse(tls_library.parse_rust_program(
            "/app", self.binary("rustls-0.21.12", "ring-0.16.20")).has_pq)

    def test_not_a_rustls_program(self):
        self.assertIsNone(tls_library.parse_rust_program("/app", self.binary("ring-0.17.14")))
        self.assertIsNone(tls_library.parse_rust_program("/app", b"\x7fELF rustls-0.23.49"))
        # Two rustls versions: which one serves TLS is unknown.
        self.assertIsNone(tls_library.parse_rust_program(
            "/app", self.binary("rustls-0.21.12", "rustls-0.23.49", "ring-0.17.14")))

    def test_another_tls_library_gives_no_result(self):
        # An OpenSSL (or native-tls, BoringSSL...) server with a rustls HTTP
        # client: rustls may not be what serves TLS, so it is not blamed.
        for other in ("openssl-0.10.75", "openssl-sys-0.9.111", "native-tls-0.2.14",
                      "boring-sys-4.18.0", "s2n-tls-0.3.20"):
            with self.subTest(other=other):
                self.assertIsNone(tls_library.parse_rust_program("/app", self.binary(
                    "rustls-0.23.49", "ring-0.17.14", other)))
        # openssl-probe (certificate paths, used by rustls-native-certs) is
        # not a TLS library.
        self.assertIsNotNone(tls_library.parse_rust_program("/app", self.binary(
            "rustls-0.23.49", "ring-0.17.14", "openssl-probe-0.1.6")))

    def test_rust_note_clears_an_openssl_root_cause(self):
        # rustls on ring in an image whose system OpenSSL is old: a newer base
        # image would not help, so root_cause does not say old-openssl.
        cfg = pqassay.Config(server=pqassay.RoleConfig(dockerfile=Path("D"), context=Path(".")),
                             client=None)
        checks = [pqassay.CheckResult("server.interop", "t", "fail", "s", "x", {})]
        old = tls_library.SystemOpenSSL("libssl3", "3.0.17-1~deb12u2", "dpkg")
        sws = tls_library.RustProgram("/app", (0, 23, 49), "0.17.14", None)
        with unittest.mock.patch.object(tls_library, "system_libraries",
                                        return_value=(old, None, None)), \
                unittest.mock.patch.object(tls_library, "rust_program", return_value=sws):
            pqassay.explain_old_openssl(cfg, {"server": "app"}, checks, {})
        self.assertNotIn("root_cause", checks[0].probe)
        self.assertIn("ring has no ML-KEM", checks[0].details)

    def test_rust_note_comes_first(self):
        cfg = pqassay.Config(server=pqassay.RoleConfig(dockerfile=Path("D"), context=Path(".")),
                             client=None)
        failed = pqassay.CheckResult("server.interop", "t", "fail", "s", "x", {})
        checks, environment = [failed], {}
        openssl = tls_library.SystemOpenSSL("libssl3t64", "3.5.5-1ubuntu3.7", "dpkg")
        sws = tls_library.RustProgram("/static-web-server", (0, 23, 49), "0.17.14", None)
        with unittest.mock.patch.object(tls_library, "system_libraries",
                                        return_value=(openssl, None, None)), \
                unittest.mock.patch.object(tls_library, "rust_program", return_value=sws):
            pqassay.explain_old_openssl(cfg, {"server": "app"}, checks, environment)
        self.assertEqual(environment["server_app_rust"],
                         "/static-web-server, a Rust program built with rustls 0.23.49 "
                         "(ring 0.17.14)")
        self.assertTrue(checks[0].details.startswith("x\n\nRoot cause to check first: the "
                                                     "container runs /static-web-server"))
        self.assertNotIn("root_cause", checks[0].probe)


class RootCauseSchemaTest(unittest.TestCase):
    """probe.root_cause values the code can write must be ones the result
    schema allows: a new cause missing from the schema made every example
    with it fail schema validation in CI, and no unit test noticed."""

    CHECKS = Path(__file__).resolve().parent.parent / "checks"

    def test_schema_lists_exactly_the_root_causes(self):
        schema = json.loads((self.CHECKS.parent / "schema" / "result.schema.json").read_text())
        prop = schema["$defs"]["check"]["properties"]["probe"]["properties"]["root_cause"] \
            if "$defs" in schema and "check" in schema["$defs"] else None
        if prop is None:
            found = []

            def walk(node):
                if isinstance(node, dict):
                    if "root_cause" in node.get("properties", {}):
                        found.append(node["properties"]["root_cause"])
                    for value in node.values():
                        walk(value)
                elif isinstance(node, list):
                    for value in node:
                        walk(value)
            walk(schema)
            self.assertEqual(len(found), 1)
            prop = found[0]
        self.assertEqual(set(prop["enum"]), set(tls_library.ROOT_CAUSES))
        for cause in tls_library.ROOT_CAUSES:
            self.assertIn(cause, prop["description"])

    def test_every_cause_the_code_writes_is_listed(self):
        # Every string the checks compare with or assign as a root cause:
        # interop_cause's returns, "cause = ..." and .get("root_cause") == ...
        import ast
        written = set()
        for path in sorted(self.CHECKS.glob("*.py")):
            tree = ast.parse(path.read_text())
            for node in ast.walk(tree):
                if isinstance(node, ast.FunctionDef) and node.name == "interop_cause":
                    written |= {c.value for c in ast.walk(node)
                                if isinstance(c, ast.Constant) and isinstance(c.value, str)
                                and c.value and " " not in c.value and c.value == c.value.lower()
                                and "-" in c.value}
                if isinstance(node, ast.Assign) and any(
                        isinstance(t, ast.Name) and t.id == "cause" for t in node.targets):
                    written |= {c.value for c in ast.walk(node.value)
                                if isinstance(c, ast.Constant) and isinstance(c.value, str)
                                and c.value}
                if isinstance(node, ast.Compare) and isinstance(node.left, ast.Call) and \
                        any(isinstance(a, ast.Constant) and a.value == "root_cause"
                            for a in node.left.args):
                    written |= {c.value for c in node.comparators
                                if isinstance(c, ast.Constant) and isinstance(c.value, str)}
        self.assertTrue(written, "no root cause found: the scan no longer matches the code")
        self.assertEqual(written - set(tls_library.ROOT_CAUSES), set())


class ParseTest(unittest.TestCase):
    def test_dpkg(self):
        found = tls_library.parse_dpkg(DPKG_BOOKWORM)
        self.assertEqual([(f.package, f.version) for f in found],
                         [("libssl3", "3.0.22-1~deb12u2")])
        self.assertEqual(found[0].upstream, (3, 0, 22))
        self.assertFalse(found[0].has_pq)
        self.assertEqual(found[0].describe(),
                         "OpenSSL 3.0.22 (dpkg package libssl3 3.0.22-1~deb12u2)")

    def test_dpkg_skips_removed_packages(self):
        found = tls_library.parse_dpkg(DPKG_NOBLE_WITH_REMOVED)
        self.assertEqual([f.package for f in found], ["libssl3t64"])

    def test_apk(self):
        found = tls_library.parse_apk(APK_INSTALLED)
        self.assertEqual([(f.package, f.upstream, f.manager) for f in found],
                         [("libssl3", (3, 3, 2), "apk")])

    def test_epoch_and_unknown_versions(self):
        self.assertEqual(tls_library.SystemOpenSSL("libssl3", "1:3.5.1-1", "dpkg").upstream,
                         (3, 5, 1))
        odd = tls_library.SystemOpenSSL("libssl3", "git-snapshot", "dpkg")
        self.assertIsNone(odd.upstream)
        self.assertIsNone(odd.has_pq)
        self.assertEqual(tls_library.interop_hint(odd), "")

    def test_databases_in_an_image_layout(self):
        with tempfile.TemporaryDirectory() as d:
            root = Path(d)
            (root / "var/lib/dpkg/status.d").mkdir(parents=True)
            (root / "var/lib/dpkg/status.d/libssl3t64").write_text(DISTROLESS_LIBSSL)
            (root / "lib/apk/db").mkdir(parents=True)
            (root / "lib/apk/db/installed").write_text(APK_INSTALLED)
            found = tls_library.parse_databases(root)
        self.assertEqual(sorted(f.package for f in found), ["libssl3", "libssl3t64"])
        self.assertEqual(tls_library.newest(found).version, "3.5.9-1~deb13u1")

    def test_newest_prefers_the_highest_version(self):
        old = tls_library.SystemOpenSSL("libssl1.1", "1.1.1w-0+deb11u1", "dpkg")
        new = tls_library.SystemOpenSSL("libssl3", "3.0.22-1~deb12u2", "dpkg")
        self.assertEqual(tls_library.newest([old, new]), new)
        self.assertIsNone(tls_library.newest([]))


def rpm_header(**tags) -> bytes:
    """An RPM header blob as rpmdb.sqlite stores it (see rpm_header_fields)."""
    numbers = {"name": 1000, "version": 1001, "release": 1002, "epoch": 1003}
    index, data = b"", b""
    for key, value in tags.items():
        if isinstance(value, int):
            data += b"\0" * (-len(data) % 4)
            index += struct.pack(">IIiI", numbers[key], 4, len(data), 1)
            data += struct.pack(">I", value)
        else:
            index += struct.pack(">IIiI", numbers[key], 6, len(data), 1)
            data += value.encode() + b"\0"
    return struct.pack(">II", len(tags), len(data)) + index + data


def write_rpmdb(path: Path, blobs: list[bytes]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    db = sqlite3.connect(path)
    db.execute("CREATE TABLE Packages (hnum INTEGER PRIMARY KEY AUTOINCREMENT, blob BLOB NOT NULL)")
    db.executemany("INSERT INTO Packages (blob) VALUES (?)", [(b,) for b in blobs])
    db.commit()
    db.close()


class RpmTest(unittest.TestCase):
    def test_header_fields(self):
        blob = rpm_header(name="openssl-libs", version="3.5.9", release="1.el9_9", epoch=1)
        self.assertEqual(tls_library.rpm_header_fields(blob),
                         {1000: "openssl-libs", 1001: "3.5.9", 1002: "1.el9_9", 1003: "1"})

    def test_malformed_headers_are_ignored(self):
        good = rpm_header(name="openssl-libs", version="3.5.9")
        for blob in (b"", b"\0\0\0\1", struct.pack(">II", 2**31, 0),
                     good[:-3],  # data shorter than announced
                     struct.pack(">II", 1, 4) + struct.pack(">IIiI", 1000, 6, 99, 1) + b"abc\0",
                     struct.pack(">II", 1, 4) + struct.pack(">IIiI", 1000, 6, -5, 1) + b"abc\0"):
            with self.subTest(blob=blob[:24]):
                self.assertEqual(tls_library.rpm_header_fields(blob), {})

    def test_rpmdb(self):
        with tempfile.TemporaryDirectory() as d:
            db = Path(d) / "var/lib/rpm/rpmdb.sqlite"
            write_rpmdb(db, [rpm_header(name="bash", version="5.1.8", release="9.el9"),
                             rpm_header(name="openssl-libs", version="3.5.9",
                                        release="1.el9_9", epoch=1),
                             rpm_header(name="openssl", version="3.5.9", release="1.el9_9")])
            found = tls_library.parse_databases(Path(d))
        self.assertEqual(found, [tls_library.SystemOpenSSL("openssl-libs", "1:3.5.9-1.el9_9",
                                                           "rpm")])
        self.assertEqual(found[0].upstream, (3, 5, 9))
        self.assertEqual(found[0].describe(),
                         "OpenSSL 3.5.9 (rpm package openssl-libs 1:3.5.9-1.el9_9)")

    def test_old_rpm_openssl_gets_the_hint(self):
        old = tls_library.SystemOpenSSL("openssl-libs", "1:3.2.2-6.amzn2023.0.2", "rpm")
        self.assertIn("ships OpenSSL 3.2.2 (rpm package", tls_library.interop_hint(old))

    def test_not_a_package_database(self):
        with tempfile.TemporaryDirectory() as d:
            db = Path(d) / "usr/lib/sysimage/rpm/rpmdb.sqlite"
            db.parent.mkdir(parents=True)
            db.write_bytes(b"not sqlite at all")
            other = Path(d) / "var/lib/rpm/rpmdb.sqlite"
            other.parent.mkdir(parents=True)
            sqlite3.connect(other).execute("CREATE TABLE Other (x)").connection.close()
            self.assertEqual(tls_library.parse_databases(Path(d)), [])

    def test_linked_directory_is_read_once(self):
        # Fedora: /var/lib/rpm -> ../../usr/lib/sysimage/rpm
        with tempfile.TemporaryDirectory() as d:
            write_rpmdb(Path(d) / "usr/lib/sysimage/rpm/rpmdb.sqlite",
                        [rpm_header(name="openssl-libs", version="3.5.9", release="1.fc43")])
            (Path(d) / "var/lib").mkdir(parents=True)
            (Path(d) / "var/lib/rpm").symlink_to("../../usr/lib/sysimage/rpm")
            found = tls_library.parse_databases(Path(d))
        self.assertEqual([f.version for f in found], ["3.5.9-1.fc43"])

    def test_symbolic_links_are_not_followed(self):
        with tempfile.TemporaryDirectory() as d, tempfile.TemporaryDirectory() as outside:
            secret = Path(outside) / "status"
            secret.write_text(DPKG_BOOKWORM)
            (Path(d) / "var/lib/dpkg").mkdir(parents=True)
            (Path(d) / "var/lib/dpkg/status").symlink_to(secret)
            (Path(d) / "lib/apk/db").mkdir(parents=True)
            (Path(d) / "lib/apk/db/installed").symlink_to(secret)
            self.assertEqual(tls_library.parse_databases(Path(d)), [])


# /etc/crypto-policies/back-ends/opensslcnf.config of almalinux:9 (9.9),
# DEFAULT policy, and the Groups line after update-crypto-policies --set
# DEFAULT:PQ.
RHEL9_DEFAULT_OPENSSLCNF = """CipherString = @SECLEVEL=2:kEECDH:kRSA:kEDH:kPSK:kDHEPSK:kECDHEPSK:kRSAPSK:-aDSS:-3DES:!DES:!RC4:!RC2:!IDEA:-SEED:!eNULL:!aNULL:!MD5:-SHA384:-CAMELLIA:-ARIA:-AESCCM8
Ciphersuites = TLS_AES_256_GCM_SHA384:TLS_CHACHA20_POLY1305_SHA256:TLS_AES_128_GCM_SHA256:TLS_AES_128_CCM_SHA256
TLS.MinProtocol = TLSv1.2
TLS.MaxProtocol = TLSv1.3
Groups = *X25519:secp256r1:X448:secp521r1:secp384r1:ffdhe2048:ffdhe3072:ffdhe4096:ffdhe6144:ffdhe8192
"""
RHEL9_PQ_GROUPS = ("*?X25519MLKEM768:?x25519_mlkem768:?SecP256r1MLKEM768:?p256_mlkem768:"
                   "?SecP384r1MLKEM1024:?p384_mlkem1024/*X25519:secp256r1:X448:secp521r1:"
                   "secp384r1:ffdhe2048:ffdhe3072:ffdhe4096:ffdhe6144:ffdhe8192")
RHEL9_OPENSSL = tls_library.SystemOpenSSL("openssl-libs", "1:3.5.9-1.el9_9", "rpm")


class CryptoPolicyTest(unittest.TestCase):
    def policy(self, config: str | None, backend: str | None):
        with tempfile.TemporaryDirectory() as d:
            root = Path(d) / "etc/crypto-policies"
            (root / "back-ends").mkdir(parents=True)
            if config is not None:
                (root / "config").write_text(config)
            if backend is not None:
                (root / "back-ends/opensslcnf.config").write_text(backend)
            (Path(d) / "usr/bin").mkdir(parents=True)
            (Path(d) / "usr/bin/update-crypto-policies").write_text("#!/usr/bin/python3\n")
            return tls_library.parse_crypto_policy(Path(d))

    def test_default_without_mlkem(self):
        policy = self.policy("# comment\nDEFAULT\n", RHEL9_DEFAULT_OPENSSLCNF)
        self.assertEqual(policy.name, "DEFAULT")
        self.assertTrue(policy.groups.startswith("*X25519:secp256r1"))
        self.assertIs(policy.has_pq, False)
        found = replace(RHEL9_OPENSSL, crypto_policy=policy)
        self.assertTrue(found.policy_blocks_pq)
        self.assertEqual(found.describe(), "OpenSSL 3.5.9 (rpm package openssl-libs "
                         "1:3.5.9-1.el9_9), crypto policy DEFAULT without ML-KEM groups")
        hint = tls_library.interop_hint(found)
        self.assertIn("crypto policy (DEFAULT) sets OpenSSL's default groups to *X25519:", hint)
        self.assertIn("RUN update-crypto-policies --set DEFAULT:PQ", hint)

    def test_a_server_with_its_own_group_list_is_not_blamed_on_the_policy(self):
        # mysql:9 (MySQL 9.7.4, Oracle Linux 9, OpenSSL 3.5.10, policy
        # DEFAULT), recorded 2026-12-22: the default OpenSSL 3.5 client got
        # prime256v1 where the policy's groups would have given X25519.
        found = replace(RHEL9_OPENSSL, crypto_policy=self.policy(
            "DEFAULT\n", RHEL9_DEFAULT_OPENSSLCNF))
        hint = tls_library.interop_hint(found, "prime256v1")
        self.assertIn("that policy is not what decides here", hint)
        self.assertIn("would have given the default OpenSSL 3.5 client X25519, and it gave "
                      "prime256v1", hint)
        self.assertNotIn("update-crypto-policies", hint)
        self.assertEqual(tls_library.interop_cause(found, "prime256v1"), "application-groups")
        self.assertEqual(tls_library.interop_cause(found, "X25519"), "crypto-policy")
        old = tls_library.SystemOpenSSL("libssl3", "3.0.15-1~deb12u1", "dpkg")
        self.assertEqual(tls_library.interop_cause(old, "prime256v1"), "old-openssl")
        self.assertEqual(tls_library.interop_cause(RHEL9_OPENSSL, "prime256v1"), "")
        # X25519, or nothing negotiated: the policy hint stays.
        for negotiated in ("X25519", "x25519", None):
            self.assertIn("RUN update-crypto-policies --set DEFAULT:PQ",
                          tls_library.interop_hint(found, negotiated), negotiated)

    def test_policy_expected_group(self):
        expected = tls_library.policy_expected_group
        self.assertEqual(expected("*X25519:secp256r1:X448"), "x25519")
        self.assertEqual(expected("secp384r1:secp256r1"), None)  # preferences disagree
        self.assertEqual(expected("P-256"), "secp256r1")
        self.assertEqual(expected("secp256r1/secp384r1"), "secp256r1")
        self.assertIsNone(expected(RHEL9_PQ_GROUPS))
        self.assertIsNone(expected("ffdhe2048"))

    def test_minimal_image_without_the_command(self):
        policy = tls_library.CryptoPolicy("DEFAULT", "*X25519:secp256r1", command=False)
        hint = tls_library.interop_hint(replace(RHEL9_OPENSSL, crypto_policy=policy))
        self.assertIn("RUN dnf install -y crypto-policies-scripts && update-crypto-policies "
                      "--set DEFAULT:PQ", hint)

    def test_pq_subpolicy(self):
        policy = self.policy("DEFAULT:PQ\n", f"Groups = {RHEL9_PQ_GROUPS}\n")
        found = replace(RHEL9_OPENSSL, crypto_policy=policy)
        self.assertIs(policy.has_pq, True)
        self.assertFalse(found.policy_blocks_pq)
        self.assertEqual(tls_library.interop_hint(found), "")
        self.assertTrue(found.describe().endswith("crypto policy DEFAULT:PQ with ML-KEM"))

    def test_old_openssl_keeps_the_version_hint(self):
        policy = self.policy("DEFAULT\n", RHEL9_DEFAULT_OPENSSLCNF)
        old = tls_library.SystemOpenSSL("openssl-libs", "1:3.0.7-24.el9", "rpm", policy)
        self.assertFalse(old.policy_blocks_pq)
        self.assertIn("needs OpenSSL 3.5 or later", tls_library.interop_hint(old))

    def test_missing_or_unreadable_files(self):
        self.assertIsNone(self.policy(None, RHEL9_DEFAULT_OPENSSLCNF))
        policy = self.policy("DEFAULT\n", None)
        self.assertEqual((policy.name, policy.groups, policy.has_pq), ("DEFAULT", None, None))
        found = replace(RHEL9_OPENSSL, crypto_policy=policy)
        self.assertFalse(found.policy_blocks_pq)
        self.assertEqual(found.describe(), "OpenSSL 3.5.9 (rpm package openssl-libs "
                         "1:3.5.9-1.el9_9), crypto policy DEFAULT")
        hostile = self.policy("<b>x</b>\n", "Groups = X25519:<img src=x>`[a](javascript:x)`\n")
        self.assertEqual(hostile.name, "?b?x??b?")
        self.assertNotRegex(hostile.groups, r"[<>`\[\]() ]")

    def test_linked_config_is_not_followed_on_this_machine(self):
        with tempfile.TemporaryDirectory() as d, tempfile.TemporaryDirectory() as outside:
            (Path(outside) / "config").write_text("DEFAULT\n")
            (Path(d) / "etc/crypto-policies").mkdir(parents=True)
            (Path(d) / "etc/crypto-policies/config").symlink_to(Path(outside) / "config")
            self.assertIsNone(tls_library.parse_crypto_policy(Path(d)))


class HintTest(unittest.TestCase):
    def test_hint_only_for_openssl_before_3_5(self):
        old = tls_library.SystemOpenSSL("libssl3", "3.0.22-1~deb12u2", "dpkg")
        hint = tls_library.interop_hint(old)
        self.assertIn("ships OpenSSL 3.0.22", hint)
        self.assertIn("needs OpenSSL 3.5 or later", hint)
        self.assertIn("bundle their own TLS library", hint)
        new = tls_library.SystemOpenSSL("libssl3t64", "3.5.0-1", "dpkg")
        self.assertEqual(tls_library.interop_hint(new), "")

    def test_failed_interop_gets_the_hint(self):
        cfg = pqassay.Config(server=pqassay.RoleConfig(dockerfile=Path("D"), context=Path(".")),
                             client=None)
        failed = pqassay.CheckResult("server.interop", "t", "fail", "s", "Handshake failed.",
                                     {})
        passed = pqassay.CheckResult("server.fallback", "t", "pass", "s", "", {})
        checks, environment = [failed, passed], {}
        old = tls_library.SystemOpenSSL("libssl3", "3.0.22-1~deb12u2", "dpkg")
        with unittest.mock.patch.object(tls_library, "system_libraries", return_value=(old, None, None)):
            pqassay.explain_old_openssl(cfg, {"server": "app"}, checks, environment)
        self.assertEqual(environment["server_app_openssl"],
                         "OpenSSL 3.0.22 (dpkg package libssl3 3.0.22-1~deb12u2)")
        self.assertTrue(checks[0].details.startswith("Handshake failed.\n\nRoot cause"))
        self.assertEqual(checks[1].details, "")

    def test_no_package_database_changes_nothing(self):
        cfg = pqassay.Config(server=pqassay.RoleConfig(dockerfile=Path("D"), context=Path(".")),
                             client=None)
        failed = pqassay.CheckResult("server.interop", "t", "fail", "s", "x", {})
        checks, environment = [failed], {}
        with unittest.mock.patch.object(tls_library, "system_libraries",
                                        return_value=(None, None, None)):
            pqassay.explain_old_openssl(cfg, {"server": "app"}, checks, environment)
        self.assertEqual((checks[0].details, environment), ("x", {}))

    def test_gnutls_without_mlkem(self):
        # GNU wget on Ubuntu 26.04 (recorded 2026-12-22): OpenSSL 3.5.5 is
        # installed too, but wget uses GnuTLS 3.8.12, built without ML-KEM.
        cfg = pqassay.Config(server=None, client=pqassay.RoleConfig(dockerfile=Path("D"),
                                                                    context=Path(".")))
        failed = pqassay.CheckResult("client.interop", "t", "fail", "s", "x", {})
        checks, environment = [failed], {}
        openssl = tls_library.SystemOpenSSL("libssl3t64", "3.5.5-1ubuntu3.7", "dpkg")
        gnutls = tls_library.SystemGnuTLS("libgnutls30t64", "3.8.12-2ubuntu1.1", "dpkg", False,
                                          ("wget",))
        with unittest.mock.patch.object(tls_library, "system_libraries",
                                        return_value=(openssl, gnutls, None)):
            pqassay.explain_old_openssl(cfg, {"client": "app"}, checks, environment)
        self.assertEqual(environment["client_app_gnutls"], "GnuTLS 3.8.12 (dpkg package "
                         "libgnutls30t64 3.8.12-2ubuntu1.1), built without ML-KEM; used by wget")
        self.assertTrue(checks[0].details.startswith(
            "x\n\nThe application image also ships GnuTLS 3.8.12"), checks[0].details)
        self.assertIn("if the application is wget or otherwise uses GnuTLS, no setting can "
                      "add it", checks[0].details)
        # nginx:1.29 (Debian 13, recorded 2026-12-22) ships GnuTLS only for
        # librtmp1: no program uses it, so no note. Unknown users (rpm): no
        # note either.
        for users in ((), None):
            self.assertEqual(tls_library.gnutls_hint(tls_library.SystemGnuTLS(
                "libgnutls30t64", "3.8.9-3+deb13u2", "dpkg", False, users)), "")
        # A GnuTLS with ML-KEM, or one whose library was not found: no note.
        for has_pq in (True, None):
            self.assertEqual(tls_library.gnutls_hint(
                tls_library.SystemGnuTLS("gnutls", "3.8.13-1.fc43", "rpm", has_pq)), "")

    def test_gnutls_package_and_library(self):
        import tempfile
        with tempfile.TemporaryDirectory() as d:
            root = Path(d)
            (root / "var/lib/dpkg").mkdir(parents=True)
            (root / "var/lib/dpkg/status").write_text(
                "Package: libssl3t64\nStatus: install ok installed\nVersion: 3.5.5-1\n\n"
                "Package: libgnutls30t64\nStatus: install ok installed\n"
                "Version: 3.8.12-2ubuntu1.1\n")
            self.assertEqual(tls_library.parse_gnutls(root),
                             tls_library.SystemGnuTLS("libgnutls30t64", "3.8.12-2ubuntu1.1",
                                                      "dpkg", None, ()))
            self.assertEqual([f.package for f in tls_library.parse_databases(root)],
                             ["libssl3t64"])
            library = root / "usr/lib64/libgnutls.so.30"
            library.parent.mkdir(parents=True)
            library.write_bytes(b"\0GROUP-X25519\0X25519\0")
            self.assertIs(tls_library.parse_gnutls(root).has_pq, False)
            library.write_bytes(b"\0X25519-MLKEM768\0SECP256R1-MLKEM768\0")
            self.assertIs(tls_library.parse_gnutls(root).has_pq, True)
            self.assertEqual(tls_library.parse_gnutls(root).users, ())
            # A link is not followed outside the copy.
            library.unlink()
            library.symlink_to("/etc/hostname")
            self.assertIsNone(tls_library.parse_gnutls(root).has_pq)


    def test_gnutls_users(self):
        import tempfile
        with tempfile.TemporaryDirectory() as d:
            root = Path(d)
            self.assertIsNone(tls_library.gnutls_users(root))
            (root / "var/lib/dpkg").mkdir(parents=True)
            status = root / "var/lib/dpkg/status"
            # nginx:1.29 (Debian 13): only a library depends on GnuTLS.
            status.write_text(
                "Package: librtmp1\nStatus: install ok installed\n"
                "Depends: libc6 (>= 2.14), libgnutls30t64 (>= 3.8.1), libgmp10\n\n"
                "Package: nginx\nStatus: install ok installed\nDepends: libc6, libssl3t64\n")
            self.assertEqual(tls_library.gnutls_users(root), ())
            # Ubuntu 26.04 with wget; a removed package does not count.
            status.write_text(
                "Package: wget\nStatus: install ok installed\n"
                "Depends: libc6 (>= 2.38), libgnutls30t64 (>= 3.8.1), libidn2-0\n\n"
                "Package: gnutls-bin\nStatus: deinstall ok config-files\n"
                "Depends: libgnutls30t64\n")
            self.assertEqual(tls_library.gnutls_users(root), ("wget",))
            status.unlink()
            (root / "lib/apk/db").mkdir(parents=True)
            (root / "lib/apk/db/installed").write_text(
                "P:curl\nV:8.0\nD:so:libc.musl-x86_64.so.1 so:libgnutls.so.30\n\n"
                "P:libcurl\nV:8.0\nD:so:libgnutls.so.30\n")
            self.assertEqual(tls_library.gnutls_users(root), ("curl",))



class ErlangRuntimeTest(unittest.TestCase):
    def tree(self, files: dict[str, str]) -> Path:
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        root = Path(tmp.name)
        for name, text in files.items():
            (root / name).parent.mkdir(parents=True, exist_ok=True)
            (root / name).write_text(text)
        return root

    def test_versions_where_the_images_keep_them(self):
        # Ubuntu 26.04 erlang-base, the elixir image and rabbitmq:4.1, as
        # read on 2026-12-24.
        for files, expected in (
                ({"usr/lib/erlang/releases/27/OTP_VERSION": "27.3.4.6\n"}, ("27.3.4.6", False)),
                ({"usr/local/lib/erlang/releases/29/OTP_VERSION": "29.2\n"}, ("29.2", True)),
                ({"opt/erlang/lib/erlang/releases/27/OTP_VERSION": "27.3.4.20\n"},
                 ("27.3.4.20", False)),
                ({"usr/lib/erlang/releases/28/OTP_VERSION": "28.3\n"}, ("28.3", True)),
                ({"usr/lib/erlang/releases/28/OTP_VERSION": "28.2.1\n"}, ("28.2.1", False))):
            found = tls_library.parse_erlang(self.tree(files))
            with self.subTest(files=files):
                self.assertEqual((found.version, found.has_pq), expected)
        self.assertIsNone(tls_library.parse_erlang(self.tree({"etc/os-release": "x"})))
        self.assertIsNone(tls_library.parse_erlang(self.tree(
            {"usr/lib/erlang/releases/27/OTP_VERSION": "not a version"})))

    def test_erlang_note(self):
        old = tls_library.ErlangRuntime("27.3.4.6", "/usr/lib/erlang/releases/27/OTP_VERSION")
        hint = tls_library.erlang_hint(old)
        self.assertIn("Erlang/OTP 27.3.4.6", hint)
        self.assertIn("added X25519MLKEM768 in ssl 11.5 (Erlang/OTP 28.3)", hint)
        self.assertIn("Move the application to Erlang/OTP 29", hint)
        self.assertEqual(tls_library.erlang_hint(tls_library.ErlangRuntime("29.2", "x")), "")
        self.assertEqual(tls_library.erlang_hint(None), "")

    def test_erlang_note_comes_first(self):
        cfg = pqassay.Config(server=None, client=pqassay.RoleConfig(dockerfile=Path("D"),
                                                                    context=Path(".")))
        failed = pqassay.CheckResult("client.interop", "t", "fail", "s", "x", {})
        checks, environment = [failed], {}
        openssl = tls_library.SystemOpenSSL("libssl3t64", "3.0.13-0ubuntu3.18", "dpkg")
        old = tls_library.ErlangRuntime("27.3.4.6", "/usr/lib/erlang/releases/27/OTP_VERSION")
        with unittest.mock.patch.object(tls_library, "system_libraries",
                                        return_value=(openssl, None, None)), \
                unittest.mock.patch.object(tls_library, "erlang_runtime", return_value=old):
            pqassay.explain_old_openssl(cfg, {"client": "app"}, checks, environment)
        self.assertIn("Erlang/OTP 27.3.4.6", environment["client_app_erlang"])
        details = checks[0].details
        self.assertTrue(details.startswith("x\n\nRoot cause to check first if the application "
                                           "runs on Erlang or Elixir"), details)
        self.assertLess(details.index("Erlang/OTP 29"), details.index("ships OpenSSL 3.0.13"))


    def test_no_erlang_note_when_the_container_starts_a_go_program(self):
        """An image that has Erlang/OTP but starts a Go program: the Go
        program is the TLS stack, so the Erlang note would mislead."""
        cfg = pqassay.Config(server=None, client=pqassay.RoleConfig(dockerfile=Path("D"),
                                                                    context=Path(".")))
        old = tls_library.ErlangRuntime("27.3.4.6", "/usr/lib/erlang/releases/27/OTP_VERSION")
        for go in (tls_library.GoProgram("/app", "go1.26.0", "tlsmlkem=0", None),
                   tls_library.GoProgram("/app", "go1.26.0", "", None)):
            checks = [pqassay.CheckResult("client.interop", "t", "fail", "s", "x", {})]
            environment = {}
            with unittest.mock.patch.object(tls_library, "system_libraries",
                                            return_value=(None, None, None)), \
                    unittest.mock.patch.object(tls_library, "erlang_runtime", return_value=old), \
                    unittest.mock.patch.object(tls_library, "go_program", return_value=go):
                pqassay.explain_old_openssl(cfg, {"client": "app"}, checks, environment)
            with self.subTest(go=go):
                self.assertIn("Erlang/OTP 27.3.4.6", environment["client_app_erlang"])
                self.assertNotIn("runs on Erlang or Elixir", checks[0].details)


class GnuTlsPskModesTest(unittest.TestCase):
    def run_explain(self, gnutls):
        cfg = pqassay.Config(server=None, client=pqassay.RoleConfig(dockerfile=Path("D"),
                                                                    context=Path(".")))
        psk = pqassay.CheckResult("client.psk-modes", "t", "warn", "s", "advice.", {})
        checks = [psk]
        with unittest.mock.patch.object(tls_library, "system_libraries",
                                        return_value=(None, gnutls, None)):
            pqassay.explain_old_openssl(cfg, {"client": "app"}, checks, {})
        return checks[0].details

    def test_a_program_that_uses_gnutls_is_pointed_at_its_priority_string(self):
        # lftp on Ubuntu 26.04 (2026-12-24): GnuTLS 3.8.12, offers psk_ke.
        lftp = tls_library.SystemGnuTLS("libgnutls30t64", "3.8.12-2ubuntu1.1", "dpkg",
                                        has_pq=False, users=("lftp",))
        details = self.run_explain(lftp)
        self.assertTrue(details.startswith("advice. The application image ships GnuTLS 3.8.12"))
        self.assertIn("used by lftp", details)
        self.assertIn("the GnuTLS priority string is the setting to change", details)

    def test_gnutls_that_no_program_uses_adds_nothing(self):
        # nginx:1.29 ships GnuTLS only through librtmp1.
        for users in (None, ()):
            unused = tls_library.SystemGnuTLS("libgnutls30t64", "3.8.9-3", "dpkg",
                                              has_pq=False, users=users)
            self.assertEqual(self.run_explain(unused), "advice.")
        self.assertEqual(self.run_explain(None), "advice.")


class JavaRuntimeTest(unittest.TestCase):
    """Java's TLS stack (JSSE) does not use the system OpenSSL: a Java 21
    server on Ubuntu 24.04 got the advice to move to OpenSSL 3.5 (Ubuntu
    26.04), which cannot help, since 26.04 installs the same Java 21."""

    def test_versions(self):
        cases = {"21.0.13.1+2-1~24.04.1": False, "25.0.4+7-1": False,
                 "25.0.5.1+2-1~24.04.1": True, "25.0.5": True, "27.0.1": True,
                 "17.0.17+10-1": False, "26.0.2": None, "21.0.5_p11-r0": False}
        for version, has_pq in cases.items():
            with self.subTest(version=version):
                self.assertEqual(tls_library.JavaRuntime(version, "x").has_pq, has_pq)

    def test_packages_and_release_files(self):
        with tempfile.TemporaryDirectory() as d:
            root = Path(d)
            (root / "var/lib/dpkg").mkdir(parents=True)
            (root / "var/lib/dpkg/status").write_text(
                "Package: openjdk-21-jre-headless\nStatus: install ok installed\n"
                "Version: 21.0.13.1+2-1~24.04.1\n\n"
                "Package: openjdk-21-jdk-headless\nStatus: install ok installed\n"
                "Version: 21.0.13.1+2-1~24.04.1\n\n"
                "Package: libssl3t64\nStatus: install ok installed\nVersion: 3.0.13-0ubuntu3.18\n")
            java = tls_library.parse_java(root)
            self.assertEqual(java.describe(), "Java 21.0.13 (dpkg package openjdk-21-jre-headless "
                             "21.0.13.1+2-1~24.04.1), no post-quantum key exchange")
        with tempfile.TemporaryDirectory() as d:
            root = Path(d)
            (root / "lib/apk/db").mkdir(parents=True)
            (root / "lib/apk/db/installed").write_text("P:openjdk25-jre-headless\nV:25.0.5_p11-r0\n")
            self.assertTrue(tls_library.parse_java(root).has_pq)
        with tempfile.TemporaryDirectory() as d:
            root = Path(d)
            (root / "opt/java/openjdk").mkdir(parents=True)
            (root / "opt/java/openjdk/release").write_text(
                'IMPLEMENTOR="Eclipse Adoptium"\nJAVA_VERSION="21.0.9"\n')
            self.assertEqual(tls_library.parse_java(root).describe(), "Java 21.0.9 (release file "
                             "/opt/java/openjdk/release: 21.0.9), no post-quantum key exchange")
        with tempfile.TemporaryDirectory() as d:
            self.assertIsNone(tls_library.parse_java(Path(d)))

    def test_java_note_comes_first(self):
        cfg = pqassay.Config(server=pqassay.RoleConfig(dockerfile=Path("D"), context=Path(".")),
                             client=None)
        failed = pqassay.CheckResult("server.interop", "t", "fail", "s", "x", {})
        checks, environment = [failed], {}
        openssl = tls_library.SystemOpenSSL("libssl3t64", "3.0.13-0ubuntu3.18", "dpkg")
        java = tls_library.JavaRuntime("21.0.13.1+2-1~24.04.1",
                                       "dpkg package openjdk-21-jre-headless")
        with unittest.mock.patch.object(tls_library, "system_libraries",
                                        return_value=(openssl, None, java)):
            pqassay.explain_old_openssl(cfg, {"server": "app"}, checks, environment)
        self.assertIn("Java 21.0.13", environment["server_app_java"])
        details = checks[0].details
        self.assertTrue(details.startswith("x\n\nRoot cause to check first if the application "
                                           "runs on Java"), details)
        self.assertIn("Move the application to JDK 25.0.5 or later", details)
        self.assertLess(details.index("JDK 25.0.5"), details.index("ships OpenSSL 3.0.13"))
        # A Java runtime with post-quantum key exchange adds no note.
        self.assertEqual(tls_library.java_hint(tls_library.JavaRuntime("25.0.5", "x")), "")


class ErlangKeyshareAdviceTest(unittest.TestCase):
    """An Erlang server that takes a classical key share is not told to use
    OpenSSL's group tuples (RabbitMQ 4 on Erlang/OTP 29.2, 2026-12-24)."""

    def run_explain(self, erlang, go=None, started=True):
        cfg = pqassay.Config(server=pqassay.RoleConfig(dockerfile=Path("D"), context=Path(".")),
                             client=None)
        probe = pqassay.Probe(peer="ref", peer_args="-groups X25519:X25519MLKEM768",
                              handshake_ok=True, group="X25519")
        check = pqassay.check_keyshare_preference(probe)
        self.assertIn(pqassay.KEYSHARE_OPENSSL_ADVICE, check.details)
        checks = [check]
        openssl = tls_library.SystemOpenSSL("libssl3t64", "3.5.5-1ubuntu3.7", "dpkg")
        with unittest.mock.patch.object(tls_library, "system_libraries",
                                        return_value=(openssl, None, None)), \
                unittest.mock.patch.object(tls_library, "erlang_runtime", return_value=erlang), \
                unittest.mock.patch.object(tls_library, "go_program", return_value=go), \
                unittest.mock.patch.object(tls_library, "erlang_started", return_value=started):
            pqassay.explain_old_openssl(cfg, {"server": "app"}, checks, {})
        return checks[0]

    def test_erlang_server_gets_its_own_advice(self):
        erlang = tls_library.ErlangRuntime("29.2", "/opt/erlang/lib/erlang/releases/29/OTP_VERSION")
        check = self.run_explain(erlang)
        self.assertEqual(check.status, "warn")
        self.assertNotIn("own tuple", check.details)
        self.assertIn("The application image has Erlang/OTP 29.2. Erlang's ssl server took a "
                      "client's X25519 key share even with x25519mlkem768 first in "
                      "supported_groups and honor_ecc_order set to true", check.details)
        # Only what was tried is claimed.
        self.assertNotIn("no ssl option", check.details)

    def test_erlang_behind_another_server_keeps_both(self):
        # nginx or HAProxy in front of RabbitMQ, or a supervisor starting
        # both: the TLS server may not be Erlang, so the OpenSSL advice stays
        # and the Erlang note follows as an alternative.
        erlang = tls_library.ErlangRuntime("29.2", "/opt/erlang/lib/erlang/releases/29/OTP_VERSION")
        check = self.run_explain(erlang, started=False)
        self.assertEqual(check.status, "warn")
        self.assertIn(pqassay.KEYSHARE_OPENSSL_ADVICE, check.details)
        self.assertIn("If the TLS server is Erlang's ssl application instead, it took a "
                      "client's X25519 key share", check.details)
        self.assertLess(check.details.index("own tuple"), check.details.index("Erlang/OTP 29.2"))

    def test_erlang_started_reads_the_start_command(self):
        import json
        import subprocess
        def started(config, command=()):
            out = json.dumps(config)
            fake = lambda *a, **k: subprocess.CompletedProcess(a, 0, out + "\n", "")
            with unittest.mock.patch.object(tls_library.dockerops, "docker", fake):
                return tls_library.erlang_started("img", command)
        # The official RabbitMQ image (checked 2026-12-24).
        rabbit = {"Entrypoint": ["docker-entrypoint.sh"], "Cmd": ["rabbitmq-server"]}
        self.assertTrue(started(rabbit))
        self.assertTrue(started({"Entrypoint": ["tini", "--"], "Cmd": ["/app/bin/erl"]}))
        self.assertFalse(started({"Cmd": ["nginx", "-g", "daemon off;"]}))
        self.assertFalse(started({"Cmd": ["sh", "-c", "rabbitmq-server & exec nginx"]}))
        self.assertFalse(started({"Cmd": ["supervisord", "-n"]}))
        self.assertFalse(started({"Entrypoint": ["/start.sh"]}))
        # pqassay.yml's command replaces CMD.
        self.assertFalse(started(rabbit, ("haproxy", "-f", "/etc/haproxy.cfg")))
        fail = lambda *a, **k: subprocess.CompletedProcess(a, 1, "", "no such image")
        with unittest.mock.patch.object(tls_library.dockerops, "docker", fail):
            self.assertFalse(tls_library.erlang_started("img"))

    def test_other_stacks_keep_the_openssl_advice(self):
        self.assertIn("own tuple", self.run_explain(None).details)
        go = tls_library.GoProgram("/srv", "go1.27.5", "", None)
        erlang = tls_library.ErlangRuntime("29.2", "/opt/erlang/lib/erlang/releases/29/OTP_VERSION")
        self.assertIn("own tuple", self.run_explain(erlang, go).details)
        # An Erlang without the hybrid fails interop; this note is not for it.
        old = tls_library.ErlangRuntime("27.3.4.6", "/usr/lib/erlang/releases/27/OTP_VERSION")
        self.assertIn("own tuple", self.run_explain(old).details)
        self.assertNotIn("Erlang/OTP 27", self.run_explain(old).details)


if __name__ == "__main__":
    unittest.main()
