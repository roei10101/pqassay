"""Unit tests for tools/bump_peers.py (no network, no Docker).

Each test copies reference/ to a temporary directory and checks that a bump
rewrites exactly the pins it should, with the checksum, commit or digest
from the (fake) official source.
Run with: python3 -m unittest discover -s tests
"""

import shutil
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "tools"))

import bump_peers  # noqa: E402
import ecosystem_watch as watch  # noqa: E402

SHA = "ab" * 32
DIGEST = "sha256:" + "cd" * 32
COMMIT = "ef" * 20


class BumpTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.root = Path(self.tmp.name) / "reference"
        shutil.copytree(watch.REF, self.root)
        self.pins = watch.pinned(self.root)

    def tearDown(self):
        self.tmp.cleanup()

    def read(self, rel):
        return (self.root / rel).read_text(encoding="utf-8")

    def test_openssl_same_series(self):
        old = self.pins["openssl"]
        new = old.rsplit(".", 1)[0] + ".99"
        files = bump_peers.bump_openssl("openssl-3.5", old, new, self.root, sha=lambda v: SHA)
        text = self.read("openssl-3.5/Dockerfile")
        self.assertIn(f"ARG OPENSSL_VERSION={new}\n", text)
        self.assertIn(f"ARG OPENSSL_SHA256={SHA}\n", text)
        self.assertEqual(files, [self.root / "openssl-3.5" / "Dockerfile"])
        self.assertEqual(watch.pinned(self.root)["openssl"], new)

    def test_openssl_new_series_is_left_for_a_person(self):
        with self.assertRaises(ValueError):
            bump_peers.bump_openssl("openssl-3.5", "3.5.10", "3.6.0", self.root,
                                    sha=lambda v: SHA)

    def test_boringssl(self):
        bump_peers.bump_boringssl(self.pins["boringssl"], COMMIT, self.root)
        self.assertEqual(watch.pinned(self.root)["boringssl"], COMMIT)
        with self.assertRaises(ValueError):
            bump_peers.bump_boringssl(COMMIT, "main", self.root)

    def test_libssh(self):
        old = self.pins["libssh"]
        bump_peers.bump_libssh(old, "0.12.9", self.root, commit=lambda v: COMMIT)
        text = self.read("libssh/Dockerfile")
        self.assertIn("ARG LIBSSH_TAG=libssh-0.12.9\n", text)
        self.assertIn(f"ARG LIBSSH_COMMIT={COMMIT}\n", text)
        self.assertNotIn(f"libssh {old}", text)

    def test_go_everywhere_it_is_pinned(self):
        old = self.pins["go"]
        files = bump_peers.bump_go(old, "1.27.9", self.root, digest=lambda i, t: DIGEST)
        names = {str(p.relative_to(self.root)) for p in files}
        self.assertLessEqual({"go-tls/Dockerfile", "go-ssh/Dockerfile", "ssh-relay/Dockerfile",
                              "go-ssh/go.mod"}, names)
        for p in files:
            self.assertNotIn(old, p.read_text(encoding="utf-8"), p)
        self.assertIn(f"golang:1.27.9@{DIGEST}", self.read("go-tls/Dockerfile"))
        self.assertEqual(watch.pinned(self.root)["go"], "1.27.9")

    def test_temurin_only_its_own_major(self):
        java21 = self.pins["java21"]
        bump_peers.bump_temurin(self.pins["java27"], "27.0.2_7", self.root,
                                digest=lambda i, t: DIGEST)
        pins = watch.pinned(self.root)
        self.assertEqual(pins["java27"], "27.0.2_7")
        self.assertEqual(pins["java21"], java21)
        self.assertIn(f"eclipse-temurin:27.0.2_7-jdk@{DIGEST}", self.read("java/Dockerfile"))

    def test_apply_bumps_known_and_lists_the_rest(self):
        rows = [watch.Row("BoringSSL", self.pins["boringssl"], COMMIT),
                watch.Row("rustls", "0.23.49", "0.23.60", note="reference/rustls/Cargo.toml"),
                watch.Row("Go (crypto/tls, ssh-relay)", "1.27.5", "1.27.5"),
                watch.Row("libssh", self.pins["libssh"], "0.12.9")]

        def failing(old, new, root):
            raise ValueError("feed down")
        updaters = dict(bump_peers.UPDATERS, libssh=failing)
        bumped, manual, files = bump_peers.apply(rows, self.root, updaters)
        self.assertEqual(len(bumped), 1)
        self.assertIn("BoringSSL", bumped[0])
        self.assertEqual(files, [self.root / "boringssl" / "Dockerfile"])
        self.assertEqual(len(manual), 2)
        self.assertIn("rustls: 0.23.49 -> 0.23.60", manual[0])
        self.assertIn("feed down", manual[1])

    def test_apply_keeps_the_docs_in_step(self):
        old_commit = self.pins["boringssl"]
        docs = self.root.parent / "docs"
        docs.mkdir()
        (docs / "checks.md").write_text(
            f"| BoringSSL | commit `{old_commit[:12]}` |\n"
            "| Go | Go 1.27.5 |\nVerified with Go 1.27.5.\n", encoding="utf-8")
        rows = [watch.Row("BoringSSL", old_commit, COMMIT),
                watch.Row("Go (crypto/tls, ssh-relay)", "1.27.5", "1.27.6")]

        def go(old, new, root):
            return []
        updaters = dict(bump_peers.UPDATERS, **{"Go (crypto/tls, ssh-relay)": go})
        bumped, manual, files = bump_peers.apply(rows, self.root, updaters)
        text = (docs / "checks.md").read_text(encoding="utf-8")
        # A commit hash can only be the pin: rewritten, and the file is part
        # of the bump.
        self.assertIn(f"commit `{COMMIT[:12]}`", text)
        self.assertIn(docs / "checks.md", files)
        self.assertIn("docs/checks.md", bumped[0])
        # A version number may be a past observation: listed, not rewritten.
        self.assertEqual(text.count("Go 1.27.5"), 2)
        self.assertEqual(len(manual), 1)
        self.assertIn("the docs still name 1.27.5 (docs/checks.md:2, docs/checks.md:3)",
                      manual[0])

    def test_replace_refuses_a_missing_pin(self):
        with self.assertRaises(ValueError):
            bump_peers.replace(self.root / "boringssl" / "Dockerfile", r"^ARG NOPE=.*$", "x")

    def test_summary_lists_both(self):
        text = bump_peers.summary(["- a"], ["- b"], "table")
        self.assertIn("Bumped in this pull request", text)
        self.assertIn("Not bumped here, for a person", text)
        self.assertIn("table", text)


class SourceTest(unittest.TestCase):
    def test_openssl_checksum_file(self):
        def get(url, accept="*/*"):
            self.assertTrue(url.endswith("/openssl-3.5.11/openssl-3.5.11.tar.gz.sha256"))
            return f"{SHA} *openssl-3.5.11.tar.gz\n", {}
        self.assertEqual(bump_peers.openssl_sha256("3.5.11", get), SHA)

    def test_image_digest_from_header(self):
        def get(url, accept="*/*"):
            self.assertEqual(url, "https://mirror.gcr.io/v2/library/golang/manifests/1.27.9")
            self.assertIn("image.index", accept)
            return "", {"Docker-Content-Digest": DIGEST}
        self.assertEqual(bump_peers.image_digest("golang", "1.27.9", get), DIGEST)
        with self.assertRaises(ValueError):
            bump_peers.image_digest("golang", "x", lambda u, a: ("", {}))

    def test_libssh_commit(self):
        self.assertEqual(bump_peers.libssh_commit(
            "0.12.9", lambda url: {"commit": {"id": COMMIT}}), COMMIT)


if __name__ == "__main__":
    unittest.main()
