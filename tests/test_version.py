"""Every place that names the pqassay version must agree (tools/check_version.py)."""

import shutil
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "tools"))
import check_version  # noqa: E402


class VersionTest(unittest.TestCase):
    def test_the_repository_agrees_with_itself(self):
        self.assertEqual(check_version.problems(), [])
        self.assertEqual(len(check_version.versions()), len(check_version.PLACES))

    def test_a_forgotten_place_is_reported(self):
        with tempfile.TemporaryDirectory() as d:
            root = Path(d)
            for name, _, _ in check_version.PLACES:
                (root / name).parent.mkdir(parents=True, exist_ok=True)
                shutil.copy(ROOT / name, root / name)
            readme = root / "README.md"
            current = check_version.versions()[0][1]
            text = readme.read_text(encoding="utf-8")
            readme.write_text(text.replace(f"--branch v{current} ", "--branch v9.9.9 ", 1),
                              encoding="utf-8")
            issues = check_version.problems(root=root)
            self.assertEqual(len(issues), 1, issues)
            self.assertIn("README.md (clone command) says 9.9.9", issues[0])

    def test_a_release_checks_the_tagged_version(self):
        self.assertEqual(len(check_version.problems("9.9.9")), len(check_version.PLACES))


if __name__ == "__main__":
    unittest.main()
