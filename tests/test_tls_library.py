"""Tests for checks/tls_library.py (system OpenSSL of the application image)."""

import sqlite3
import struct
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
