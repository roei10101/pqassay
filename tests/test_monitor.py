"""Tests for monitor mode: endpoint configuration and the monitoring issue."""

import os
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "checks"))
import monitor_issue  # noqa: E402
import pqassay  # noqa: E402


def load(text):
    with tempfile.TemporaryDirectory() as d:
        path = Path(d) / "pqassay.yml"
        path.write_text(text)
        return pqassay.load_config(path)


def error(text):
    with self_raises() as ctx:
        load(text)
    return str(ctx.exception)


class self_raises:
    def __enter__(self):
        self.exception = None
        return self

    def __exit__(self, kind, exc, tb):
        if not isinstance(exc, pqassay.ConfigError):
            raise AssertionError(f"expected ConfigError, got {exc!r}")
        self.exception = exc
        return True


class EndpointConfigTest(unittest.TestCase):
    def test_section(self):
        cfg = load("version: 0\nstrict: true\nendpoint:\n  host: example.com\n"
                   "  require-group: SecP384r1MLKEM1024\n  max-handshake-bytes: 14000\n")
        self.assertEqual(cfg.endpoint.address, "example.com:443")
        self.assertEqual(cfg.endpoint.require_group, "SecP384r1MLKEM1024")
        self.assertEqual(cfg.endpoint.max_handshake_bytes, 14000)
        self.assertIsNone(cfg.endpoint.require_signature)
        self.assertTrue(cfg.strict)
        self.assertIsNone(cfg.server)
        self.assertIn("reference", pqassay.required_reference_images(cfg))
        self.assertIn("go-tls", pqassay.required_reference_images(cfg))

    def test_signature_policy(self):
        cfg = load("version: 0\nendpoint:\n  host: example.com\n  require-signature: mldsa65\n")
        self.assertEqual(cfg.endpoint.require_signature, "mldsa65")
        self.assertIn("did you mean 'mldsa65'",
                      error("version: 0\nendpoint:\n  host: a\n  require-signature: ML-DSA-65\n"))

    def test_quic_port(self):
        cfg = load("version: 0\nendpoint:\n  host: example.com\n  quic-port: 443\n")
        self.assertEqual(cfg.endpoint.quic_port, 443)
        self.assertIn("quic-go", pqassay.required_reference_images(cfg))
        self.assertIn("'endpoint.quic-port' must be a UDP port",
                      error("version: 0\nendpoint:\n  host: a\n  quic-port: 70000\n"))

    def test_errors(self):
        self.assertIn("'endpoint.host' is required", error("version: 0\nendpoint:\n  port: 1\n"))
        self.assertIn("host name or IPv4", error("version: 0\nendpoint:\n  host: a b\n"))
        self.assertIn("cannot be combined with server",
                      error("version: 0\nendpoint:\n  host: a\nserver:\n  port: 1\n"))
        self.assertIn("unknown keys in 'endpoint'",
                      error("version: 0\nendpoint:\n  host: a\n  dockerfile: x\n"))

    def test_command_line(self):
        self.assertEqual(pqassay.parse_endpoint("example.com").address, "example.com:443")
        self.assertEqual(pqassay.parse_endpoint("10.0.0.1:8443").address, "10.0.0.1:8443")
        self.assertEqual(pqassay.parse_endpoint("example.com.:443").host, "example.com")
        for bad in ("-o:1", "a b:443", "example.com:0", "example.com:x", "a;b", "[::1]:443"):
            with self.assertRaises(pqassay.ConfigError, msg=bad):
                pqassay.parse_endpoint(bad)

    def test_reproduce_command_uses_the_endpoint(self):
        with mock.patch.dict(os.environ, {"GITHUB_ACTION_REPOSITORY": "",
                                          "GITHUB_ACTION_REF": "", "GITHUB_ACTION_PATH": ""}):
            cmd = pqassay.reproduce_command(Path("pqassay.yml"), "example.com")
        self.assertTrue(cmd.endswith("--endpoint example.com:443"), cmd)

    def test_report_names_the_endpoint(self):
        result = {"overall": "fail", "scope": "x", "endpoint": "example.com:443",
                  "checks": [], "environment": {}}
        report = pqassay.render_markdown(result)
        self.assertIn("## pqassay: post-quantum check of example.com:443", report)
        self.assertIn("the endpoint does not pass", report)
        self.assertIn("connected to the live endpoint example.com:443", report)
        self.assertNotIn("internal Docker network", report)


class FakeGitHub:
    """Just enough of the issues API for monitor_issue."""

    def __init__(self, issues=()):
        self.issues = {i["number"]: dict(i) for i in issues}
        self.comments = []

    def __call__(self, method, url, token, body=None):
        path = url.split("/repos/o/r", 1)[1]
        if method == "GET" and path.startswith("/issues?"):
            page = int(path.rsplit("page=", 1)[1])
            return [i for i in self.issues.values() if i["state"] == "open"] if page == 1 else []
        if method == "POST" and path == "/issues":
            n = max(self.issues, default=0) + 1
            self.issues[n] = {"number": n, "state": "open", **body}
            return self.issues[n]
        if method == "PATCH":
            self.issues[int(path.rsplit("/", 1)[1])].update(body)
            return {}
        if method == "POST" and path.endswith("/comments"):
            self.comments.append((int(path.split("/")[2]), body["body"]))
            return {}
        raise AssertionError((method, url))


def result(overall, failing=()):
    checks = [{"id": "server.interop", "status": "pass"}] + \
        [{"id": c, "status": "fail"} for c in failing]
    return {"overall": overall, "endpoint": "example.com:443", "checks": checks}


class MonitorIssueTest(unittest.TestCase):
    def sync(self, gh, res):
        with mock.patch.object(monitor_issue, "api", gh):
            return monitor_issue.sync("https://api", "o/r", "t", res, "REPORT", "https://run/1")

    def test_lifecycle(self):
        gh = FakeGitHub([{"number": 7, "state": "open", "body": "unrelated",
                          "pull_request": {}}])
        self.assertEqual(self.sync(gh, result("pass")), "passing, no open issue")
        self.assertEqual(self.sync(gh, result("fail", ["server.fallback"])), "opened issue #8")
        issue = gh.issues[8]
        self.assertEqual(issue["title"], "pqassay: example.com:443 fails post-quantum checks")
        self.assertTrue(issue["body"].startswith(monitor_issue.marker("example.com:443")))
        self.assertIn("REPORT", issue["body"])
        # Same failure again: body refreshed, no comment.
        self.assertEqual(self.sync(gh, result("fail", ["server.fallback"])), "updated issue #8")
        self.assertEqual(gh.comments, [])
        # Different failure: one comment.
        self.assertIn("commented", self.sync(gh, result("fail", ["server.downgrade"])))
        self.assertIn("`server.downgrade`", gh.comments[-1][1])
        self.assertIn("commented", self.sync(gh, result("error")))
        self.assertEqual(gh.issues[8]["title"], "pqassay: cannot check example.com:443")
        # Passing again: comment and close.
        self.assertEqual(self.sync(gh, result("pass")), "closed issue #8")
        self.assertEqual(gh.issues[8]["state"], "closed")
        self.assertIn("pass again", gh.comments[-1][1])

    def test_one_issue_per_endpoint(self):
        gh = FakeGitHub()
        self.sync(gh, result("fail", ["server.fallback"]))
        other = dict(result("fail", ["server.fallback"]), endpoint="other.example:443")
        self.sync(gh, other)
        self.assertEqual(len(gh.issues), 2)

    def test_long_reports_are_shortened(self):
        text = monitor_issue.body("e:443", "error", "x" * 100000, "")
        self.assertLess(len(text), 65536)

    def test_main_skips_without_an_endpoint(self):
        with tempfile.TemporaryDirectory() as d:
            (Path(d) / "r.json").write_text('{"overall": "fail", "checks": []}')
            (Path(d) / "r.md").write_text("x")
            self.assertEqual(monitor_issue.main(["m", f"{d}/r.json", f"{d}/r.md"]), 0)


if __name__ == "__main__":
    unittest.main()
