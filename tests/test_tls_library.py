"""Tests for checks/tls_library.py (system OpenSSL of the application image)."""

import sys
import tempfile
import unittest
import unittest.mock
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
        with unittest.mock.patch.object(tls_library, "system_openssl", return_value=old):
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
        with unittest.mock.patch.object(tls_library, "system_openssl", return_value=None):
            pqassay.explain_old_openssl(cfg, {"server": "app"}, checks, environment)
        self.assertEqual((checks[0].details, environment), ("x", {}))


if __name__ == "__main__":
    unittest.main()
