"""Tests for checks/comment.py: finding, editing and shortening the PR comment."""

import sys
import unittest
import urllib.error
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "checks"))
import comment  # noqa: E402


def marked(cid, login, kind, text="old"):
    return {"id": cid, "body": f"{comment.MARKER}\n{text}", "user": {"login": login, "type": kind},
            "html_url": f"https://example.invalid/c/{cid}"}


class FakeGitHub:
    """issues/{pr}/comments with one page of comments; PATCH on the ids in
    `forbidden` answers 403, like a token that may not edit them."""

    def __init__(self, comments, forbidden=()):
        self.comments = comments
        self.forbidden = set(forbidden)
        self.calls = []

    def api(self, method, url, token, body=None):
        self.calls.append((method, url, body))
        if method == "GET":
            return self.comments if url.endswith("page=1") else []
        if method == "PATCH":
            cid = int(url.rsplit("/", 1)[1])
            if cid in self.forbidden:
                raise urllib.error.HTTPError(url, 403, "Forbidden", {}, None)
            return {}
        return {"html_url": "https://example.invalid/c/new"}


class UpsertTest(unittest.TestCase):
    def setUp(self):
        self.saved = comment.api

    def tearDown(self):
        comment.api = self.saved

    def run_upsert(self, gh):
        comment.api = gh.api
        return comment.upsert_comment("https://api", "o/r", "7", "t", f"{comment.MARKER}\nnew")

    def test_prefers_the_bot_comment_over_a_planted_one(self):
        gh = FakeGitHub([marked(1, "mallory", "User"), marked(2, "github-actions[bot]", "Bot")])
        self.assertEqual(self.run_upsert(gh), "https://example.invalid/c/2")
        self.assertEqual([c[1] for c in gh.calls if c[0] == "PATCH"],
                         ["https://api/repos/o/r/issues/comments/2"])

    def test_a_comment_it_cannot_edit_does_not_block_the_report(self):
        gh = FakeGitHub([marked(1, "mallory", "User")], forbidden={1})
        self.assertEqual(self.run_upsert(gh), "https://example.invalid/c/new")
        self.assertEqual(gh.calls[-1][0], "POST")

    def test_creates_a_comment_when_there_is_none(self):
        gh = FakeGitHub([{"id": 3, "body": "LGTM", "user": {"type": "User"}}])
        self.assertEqual(self.run_upsert(gh), "https://example.invalid/c/new")

    def test_other_errors_are_not_swallowed(self):
        gh = FakeGitHub([marked(1, "github-actions[bot]", "Bot")])

        def api(method, url, token, body=None):
            if method == "PATCH":
                raise urllib.error.HTTPError(url, 500, "Server Error", {}, None)
            return FakeGitHub.api(gh, method, url, token, body)
        comment.api = api
        with self.assertRaises(urllib.error.HTTPError):
            comment.upsert_comment("https://api", "o/r", "7", "t", "x")

    def test_long_bodies_are_shortened_before_posting(self):
        gh = FakeGitHub([])
        comment.api = gh.api
        comment.upsert_comment("https://api", "o/r", "7", "t", "line\n" * 30000)
        posted = gh.calls[-1][2]["body"]
        self.assertLessEqual(len(posted), comment.MAX_BODY)
        self.assertIn(comment.SHORTENED_NOTE, posted)


class ShortenTest(unittest.TestCase):
    def test_short_bodies_are_unchanged(self):
        self.assertEqual(comment.shorten("abc\n"), "abc\n")

    def test_closes_an_open_code_fence_and_details(self):
        body = "head\n<details><summary>out</summary>\n\n```\n" + "log line\n" * 20000
        text = comment.shorten(body, limit=5000)
        self.assertLessEqual(len(text), 5000)
        self.assertTrue(text.startswith("head\n"))
        lines = text.splitlines()
        self.assertEqual(sum(1 for line in lines if line.startswith("```")) % 2, 0)
        self.assertEqual(text.count("<details"), text.count("</details>"))
        self.assertTrue(text.rstrip().endswith(comment.SHORTENED_NOTE))
        # The note comes after the closed blocks, so it is not inside code.
        self.assertLess(text.rindex("```"), text.index(comment.SHORTENED_NOTE))

    def test_cuts_at_a_line_break(self):
        text = comment.shorten("a" * 10 + "\n" + "b" * 10000, limit=600)
        self.assertNotIn("b", text.split(comment.SHORTENED_NOTE)[0])


if __name__ == "__main__":
    unittest.main()
