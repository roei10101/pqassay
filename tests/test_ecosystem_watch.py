"""Tests for tools/ecosystem_watch.py with canned release feeds (no network)."""

import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "tools"))
import ecosystem_watch as ew  # noqa: E402

PINS = {"go": "1.27.5", "x-crypto": "0.62.0", "rustls": "0.23.49", "java27": "27.0.1.1_4",
        "java21": "21.0.13.1_2", "libssh": "0.12.2", "boringssl": "a" * 40,
        "openssl": "3.5.6", "openssl-newest": "3.6.1"}


def feeds(go="1.27.5", crypto="0.62.0", rustls="0.23.49", boring="a" * 40, openssl35="3.5.6"):
    def get(url):
        if url.endswith("toolchain/@v/list"):
            return (f"v0.0.1-go1.27.4.linux-amd64\nv0.0.1-go{go}.linux-amd64\n"
                    f"v0.0.1-go{go}.windows-amd64\nv0.0.1-go1.28rc1.linux-amd64\n")
        if "x/crypto" in url:
            return {"Version": f"v{crypto}"}
        if "crates.io" in url:
            return {"crate": {"max_stable_version": rustls}}
        if "adoptium" in url and "%5B27" in url:
            return {"versions": [{"major": 27, "minor": 0, "security": 1, "patch": 1, "build": 4},
                                 {"major": 27, "minor": 0, "security": 1, "build": 5}]}
        if "adoptium" in url:
            return {"versions": [{"major": 21, "minor": 0, "security": 14, "build": 7}]}
        if "gitlab.com" in url:
            return [{"name": "libssh-0.12.2"}, {"name": "libssh-0.11.5"}, {"name": "stable-0.12"}]
        if "openssl/openssl" in url:
            return [{"tag_name": "openssl-4.0.0-alpha1", "prerelease": True},
                    {"tag_name": "openssl-3.6.1"}, {"tag_name": f"openssl-{openssl35}"},
                    {"tag_name": "openssl-3.5.5"}]
        if "openssh-portable" in url:
            return [{"name": "V_10_2_P1"}, {"name": "V_9_9_P2"}, {"name": "V_10_3"}]
        if "mkj/dropbear" in url:
            return [{"name": "DROPBEAR_2025.89"}, {"name": "DROPBEAR_2024.86"}]
        if "boringssl" in url:
            return {"sha": boring}
        raise AssertionError(url)
    return get


class EcosystemWatchTest(unittest.TestCase):
    def rows(self, **kw):
        return {r.component: r for r in ew.collect(feeds(**kw), PINS)}

    def test_reads_the_real_pins(self):
        pins = ew.pinned()
        self.assertRegex(pins["go"], r"^\d+\.\d+\.\d+$")
        self.assertRegex(pins["java27"], r"^27\.")
        self.assertRegex(pins["boringssl"], r"^[0-9a-f]{40}$")
        self.assertEqual(set(pins), set(PINS))

    def test_current(self):
        rows = self.rows()
        self.assertEqual(rows["Go (crypto/tls, ssh-relay)"].status, "current")
        self.assertEqual(rows["Java 27 (Temurin)"].status, "current")  # 27.0.1.1_4 > 27.0.1_5
        self.assertEqual(rows["BoringSSL"].status, "current")
        self.assertEqual(rows["OpenSSL 3.5 LTS"].status, "current")  # 3.6.1 is another series
        self.assertEqual(rows["OpenSSL (newest series)"].latest, "3.6.1")
        self.assertEqual(rows["OpenSSL (newest series)"].status, "current")
        self.assertEqual(rows["OpenSSH (upstream)"].latest, "10.2.1")
        self.assertEqual(rows["Dropbear (upstream)"].latest, "2025.89")

    def test_updates(self):
        rows = self.rows(go="1.28.0", rustls="0.23.50", boring="b" * 40, openssl35="3.5.10")
        self.assertEqual(rows["Go (crypto/tls, ssh-relay)"].latest, "1.28.0")
        self.assertEqual(rows["Go (crypto/tls, ssh-relay)"].status, "update")
        self.assertEqual(rows["rustls"].status, "update")
        self.assertEqual(rows["BoringSSL"].status, "update")
        self.assertEqual(rows["Java 21 LTS (Temurin)"].status, "update")  # 21.0.14_7
        self.assertEqual(rows["libssh"].status, "current")
        text = ew.render(list(rows.values()))
        self.assertEqual(rows["OpenSSL 3.5 LTS"].latest, "3.5.10")
        self.assertEqual(rows["OpenSSL 3.5 LTS"].status, "update")
        self.assertIn("5 update(s) available.", text)
        self.assertIn("| BoringSSL | aaaaaaaaaaaa | bbbbbbbbbbbb |", text)

    def test_new_openssl_series(self):
        def get(url):
            if "openssl/openssl" in url:
                return [{"tag_name": "openssl-4.0.0"}, {"tag_name": "openssl-3.6.1"},
                        {"tag_name": "openssl-3.5.6"}]
            return feeds()(url)
        rows = {r.component: r for r in ew.collect(get, PINS)}
        self.assertEqual(rows["OpenSSL (newest series)"].latest, "4.0.0")
        self.assertEqual(rows["OpenSSL (newest series)"].status, "update")
        self.assertEqual(rows["OpenSSL 3.5 LTS"].status, "current")

    def test_one_failing_feed_does_not_hide_the_others(self):
        def get(url):
            if "crates.io" in url:
                raise OSError("HTTP 503")
            return feeds()(url)
        rows = {r.component: r for r in ew.collect(get, PINS)}
        self.assertEqual(rows["rustls"].status, "error")
        self.assertIn("HTTP 503", rows["rustls"].error)
        self.assertEqual(rows["libssh"].status, "current")

    def test_a_failing_feed_does_not_hide_updates(self):
        def get(url):
            if "crates.io" in url:
                raise OSError("HTTP 503")
            return feeds(go="1.28.0")(url)
        rows = ew.collect(get, PINS)
        text = ew.render(rows)
        # Go and Java 21 (the canned Temurin feed is one release ahead).
        self.assertIn("2 update(s) available. 1 release feed(s) could not be read", text)
        self.assertNotIn("All pinned reference peers are current", text)
        self.assertEqual(ew.exit_code(rows), 12)

    def test_exit_codes(self):
        pins = dict(PINS, java21="21.0.14_7")
        self.assertEqual(ew.exit_code(ew.collect(feeds(), pins)), 0)
        self.assertEqual(ew.exit_code(ew.collect(feeds(go="1.28.0"), pins)), 10)

        def down(url):
            if "crates.io" in url:
                raise OSError("HTTP 503")
            return feeds()(url)
        rows = ew.collect(down, pins)
        self.assertEqual(ew.exit_code(rows), 2)
        self.assertIn("1 release feed(s) could not be read", ew.render(rows))

    def test_version_order(self):
        key = ew.version_key
        self.assertLess(key("1.27.5"), key("1.27.10"))
        self.assertLess(key("27.0.1_5"), key("27.0.1.1_4"))
        self.assertLess(key("27.0.1.1_4"), key("27.0.2_1"))


if __name__ == "__main__":
    unittest.main()
