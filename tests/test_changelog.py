"""tools/changelog.py: changelog fragments and their assembly at release."""

import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "tools"))

import changelog  # noqa: E402

HEAD = "# Changelog\n\nIntro.\n\n## [Unreleased]\n\n"
OLD = "## [0.1.0] - 2026-12-01\n\n### Added\n\n- First release.\n"


class ChangelogTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.root = Path(self.tmp.name)
        (self.root / "changelog.d").mkdir()
        (self.root / "changelog.d" / "README.md").write_text("how to\n")
        (self.root / "CHANGELOG.md").write_text(HEAD + OLD)

    def tearDown(self):
        self.tmp.cleanup()

    def add(self, name, text):
        (self.root / "changelog.d" / name).write_text(text)

    def test_repository_fragments_are_valid(self):
        self.assertEqual(changelog.check(ROOT), [])

    def test_release_assembles_by_category_and_removes_fragments(self):
        self.add("b-fix.fixed.md", "A fix.\n")
        self.add("a-new.added.md", "A feature that needs\ntwo lines.\n")
        self.add("c-new.added.md", "Another feature.\n")
        self.assertEqual(changelog.check(self.root), [])
        changelog.release("0.2.0", "2026-12-20", self.root)
        self.assertEqual((self.root / "CHANGELOG.md").read_text(), HEAD +
                         "## [0.2.0] - 2026-12-20\n\n"
                         "### Added\n\n"
                         "- A feature that needs\n  two lines.\n"
                         "- Another feature.\n\n"
                         "### Fixed\n\n- A fix.\n\n" + OLD)
        self.assertEqual([p.name for p in (self.root / "changelog.d").iterdir()], ["README.md"])
        self.assertEqual(changelog.check(self.root, released=True), [])

    def test_entries_in_unreleased_are_rejected(self):
        (self.root / "CHANGELOG.md").write_text(HEAD + "### Added\n\n- Direct edit.\n\n" + OLD)
        errors = changelog.check(self.root)
        self.assertEqual(len(errors), 1)
        self.assertIn("must stay empty", errors[0])

    def test_invalid_fragments(self):
        for name, text, error in (("x.added.txt", "Entry.", "name must be"),
                                  ("x.new.md", "Entry.", "unknown category"),
                                  ("X.added.md", "Entry.", "name must be"),
                                  ("x.fixed.md", "  \n", "empty"),
                                  ("x.changed.md", "- Entry.", "list marker")):
            with self.subTest(name=name):
                self.add(name, text)
                errors = changelog.check(self.root)
                self.assertEqual(len(errors), 1)
                self.assertIn(error, errors[0])
                (self.root / "changelog.d" / name).unlink()

    def test_released_check_needs_no_fragments_left(self):
        self.add("x.added.md", "Entry.\n")
        self.assertEqual(changelog.check(self.root), [])
        self.assertIn("still has fragments", changelog.check(self.root, released=True)[0])

    def test_release_refusals(self):
        with self.assertRaisesRegex(changelog.FragmentError, "nothing to release"):
            changelog.release("0.2.0", "2026-12-20", self.root)
        self.add("x.added.md", "Entry.\n")
        with self.assertRaisesRegex(changelog.FragmentError, "MAJOR.MINOR.PATCH"):
            changelog.release("v0.2", "2026-12-20", self.root)
        with self.assertRaisesRegex(changelog.FragmentError, "already has a section"):
            changelog.release("0.1.0", "2026-12-20", self.root)


if __name__ == "__main__":
    unittest.main()
