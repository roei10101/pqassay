"""Tests for checks/annotate.py (workflow annotations for config lines)."""

import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "checks"))
import annotate  # noqa: E402


def result(overall="fail", hints=(), statuses=("fail",)):
    checks = [{"id": f"server.c{i}", "title": f"Check {i}", "status": s}
              for i, s in enumerate(statuses)]
    return {"overall": overall, "checks": checks, "config_hints": list(hints)}


class AnnotateTest(unittest.TestCase):
    def test_one_warning_per_hint_line(self):
        out = annotate.annotations(result(hints=[
            'server.c:29: #define TLS_GROUPS "X25519:P-256"',
            "conf/nginx.conf:12: ssl_ecdh_curve X25519;"]))
        self.assertEqual(len(out), 2)
        self.assertTrue(out[0].startswith("::warning file=server.c,line=29,title=pqlitmus::"))
        self.assertIn("1 check(s) failed (Check 0)", out[0])
        self.assertTrue(out[1].startswith("::warning file=conf/nginx.conf,line=12,"))

    def test_nothing_unless_failed(self):
        hints = ["a.c:1: x"]
        self.assertEqual(annotate.annotations(result("pass", hints, ("pass",))), [])
        self.assertEqual(annotate.annotations(result("error", hints)), [])
        self.assertEqual(annotate.annotations(result("fail", [])), [])

    def test_hostile_file_names_cannot_inject_commands(self):
        out = annotate.annotations(result(hints=[
            "x,line=1::evil%0A::add-mask::y::set-env name=A::b.c:7: z",
            "multi\nline.c:3: a newline in a file name is skipped"]))
        self.assertEqual(len(out), 1)
        line = out[0]
        self.assertNotIn("\n", line)
        # The only "::" are the two that frame the command name and message.
        self.assertEqual(line.count("::"), 2)
        self.assertIn("file=x%2Cline=1%3A%3Aevil%250A", line)

    def test_paths_outside_the_repository_are_skipped(self):
        out = annotate.annotations(result(hints=["/etc/passwd:1: x", "../a.c:2: y", "b.c:3: z"]))
        self.assertEqual(len(out), 1)
        self.assertIn("file=b.c,", out[0])

    def test_at_most_ten(self):
        out = annotate.annotations(result(hints=[f"f{i}.c:{i}: x" for i in range(15)],
                                          statuses=("fail", "fail", "pass")))
        self.assertEqual(len(out), 10)
        self.assertIn("2 check(s) failed (Check 0 and 1 more)", out[0])


if __name__ == "__main__":
    unittest.main()
