"""Tests for checks/fork_comment.py: nothing from the artifact is trusted."""

import io
import json
import sys
import unittest
import zipfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "checks"))
import fork_comment as fc  # noqa: E402


def make_zip(members):
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as zf:
        for name, data in members.items():
            zf.writestr(name, data if isinstance(data, (bytes, str)) else json.dumps(data))
    return buf.getvalue()


RESULT = {"overall": "fail", "checks": [
    {"id": "server.interop", "status": "pass", "title": "x", "summary": "y"},
    {"id": "server.fallback", "status": "fail", "title": "x", "summary": "y"},
    {"id": "server.peer.go-default", "status": "warn", "title": "x", "summary": "y"}]}


class ArtifactTest(unittest.TestCase):
    def test_reads_a_valid_artifact(self):
        result, pr = fc.read_artifact_zip(make_zip({"result.json": RESULT,
                                                    "pr.json": {"number": 7}}))
        self.assertEqual(fc.pr_number(pr), 7)
        self.assertEqual(fc.checked_values(result)[0], "fail")

    def test_rejects_missing_members_and_bad_json(self):
        with self.assertRaises(fc.Rejected):
            fc.read_artifact_zip(make_zip({"result.json": RESULT}))
        with self.assertRaises(fc.Rejected):
            fc.read_artifact_zip(make_zip({"result.json": "{", "pr.json": {"number": 7}}))
        with self.assertRaises(fc.Rejected):
            fc.read_artifact_zip(b"not a zip")

    def test_rejects_oversized_members(self):
        big = {"overall": "pass", "checks": [], "pad": "a" * (fc.MAX_MEMBER_BYTES + 10)}
        with self.assertRaises(fc.Rejected):
            fc.read_artifact_zip(make_zip({"result.json": big, "pr.json": {"number": 7}}))

    def test_pick_artifact(self):
        good = {"name": fc.ARTIFACT_NAME, "id": 1, "size_in_bytes": 300, "expired": False}
        self.assertEqual(fc.pick_artifact([{"name": "other"}, good]), good)
        with self.assertRaises(fc.Rejected):
            fc.pick_artifact([good, dict(good, id=2)])
        with self.assertRaises(fc.Rejected):
            fc.pick_artifact([dict(good, size_in_bytes=fc.MAX_ARTIFACT_BYTES + 1)])

    def test_pr_number(self):
        for bad in ({}, {"number": "7"}, {"number": True}, {"number": -1}, {"number": 1.5}):
            with self.assertRaises(fc.Rejected):
                fc.pr_number(bad)


class ValuesTest(unittest.TestCase):
    def test_rejects_free_text_in_ids_and_statuses(self):
        for check in ({"id": "server.interop](https://evil)", "status": "pass"},
                      {"id": "server.interop\n## hi", "status": "pass"},
                      {"id": "a" * 81 + ".b", "status": "pass"},
                      {"id": "server.interop", "status": "passed"},
                      {"id": "server.interop", "status": "<img src=x>"}):
            with self.assertRaises(fc.Rejected, msg=check):
                fc.checked_values({"overall": "fail", "checks": [check]})

    def test_overall_must_agree_with_the_checks(self):
        with self.assertRaises(fc.Rejected):
            fc.checked_values({"overall": "pass",
                               "checks": [{"id": "server.interop", "status": "fail"}]})
        with self.assertRaises(fc.Rejected):
            fc.checked_values({"overall": "fail",
                               "checks": [{"id": "server.interop", "status": "pass"}]})
        with self.assertRaises(fc.Rejected):
            fc.checked_values({"overall": "great", "checks": []})

    def test_comment_has_no_text_from_the_artifact(self):
        overall, pairs = fc.checked_values(RESULT)
        body = fc.render(overall, pairs, "https://github.com/o/r/actions/runs/1")
        self.assertTrue(body.startswith(fc.comment.MARKER))
        self.assertIn("| `server.fallback` | ❌ Fail |", body)
        self.assertIn("(https://github.com/o/r/actions/runs/1)", body)
        self.assertNotIn("title", body)
        self.assertNotIn("| x |", body)


class MainTest(unittest.TestCase):
    SHA = "a" * 40

    def setUp(self):
        import os
        self.env = {"GITHUB_TOKEN": "t", "GITHUB_REPOSITORY": "o/r", "RUN_ID": "5",
                    "RUN_HEAD_SHA": self.SHA, "RUN_URL": "https://github.com/o/r/actions/runs/5",
                    "RUN_EVENT": "pull_request"}
        self.saved_env = dict(os.environ)
        os.environ.update(self.env)
        self.saved = (fc.comment.api, fc.download_zip, fc.comment.upsert_comment)
        self.posted = []
        self.pull = {"head": {"sha": self.SHA}, "state": "open"}
        self.zip = make_zip({"result.json": RESULT, "pr.json": {"number": 7}})

        def api(method, url, token, body=None):
            if url.endswith("/artifacts?per_page=100"):
                return {"artifacts": [{"name": fc.ARTIFACT_NAME, "id": 9,
                                       "size_in_bytes": len(self.zip), "expired": False}]}
            if url.endswith("/pulls/7"):
                return self.pull
            raise AssertionError(url)
        fc.comment.api = api
        fc.download_zip = lambda *a: self.zip
        fc.comment.upsert_comment = lambda base, repo, pr, token, body: self.posted.append((pr, body))

    def tearDown(self):
        import os
        os.environ.clear()
        os.environ.update(self.saved_env)
        fc.comment.api, fc.download_zip, fc.comment.upsert_comment = self.saved

    def test_posts_for_the_tested_commit(self):
        self.assertEqual(fc.main(), 0)
        self.assertEqual([pr for pr, _ in self.posted], [7])

    def test_refuses_a_pr_at_another_commit(self):
        self.pull = {"head": {"sha": "b" * 40}, "state": "open"}
        self.assertEqual(fc.main(), 0)
        self.assertEqual(self.posted, [])

    def test_ignores_runs_that_are_not_pull_requests(self):
        import os
        os.environ["RUN_EVENT"] = "push"
        self.assertEqual(fc.main(), 0)
        self.assertEqual(self.posted, [])


class ActionTest(unittest.TestCase):
    def test_fork_comment_action_never_checks_out_code(self):
        text = (ROOT / "fork-comment" / "action.yml").read_text()
        self.assertNotIn("actions/checkout", text)
        self.assertNotIn("uses:", text)


if __name__ == "__main__":
    unittest.main()
