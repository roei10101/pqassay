"""Tests for the MCP server (mcp-server/pqassay_mcp.py).

The workspace logic needs only the standard library. The protocol tests need
the MCP SDK (mcp-server/requirements.txt) and are skipped without it, unless
PQASSAY_REQUIRE_MCP is set (CI installs it).
"""

import asyncio
import json
import os
import sys
import tempfile
import textwrap
import unittest
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "mcp-server"))
import pqassay_mcp as m  # noqa: E402

try:
    import mcp  # noqa: F401
    HAVE_SDK = True
except ImportError:
    if os.environ.get("PQASSAY_REQUIRE_MCP"):
        raise
    HAVE_SDK = False

RESULT = {
    "overall": "fail", "scope": "TLS 1.3", "config_hints": ["nginx.conf:3: ssl_ecdh_curve X;"],
    "checks": [
        {"id": "server.interop", "status": "pass", "title": "Interop", "summary": "ok",
         "details": "", "probe": {"peer": "reference"}},
        {"id": "server.fallback", "status": "fail", "title": "Fallback", "summary": "No.",
         "details": "Keep a classical group.",
         "probe": {"peer": "legacy", "peer_desc": "OpenSSL 3.0", "protocol": "TLSv1.3",
                   "errors": ["alert handshake failure"]}},
        {"id": "server.keyshare-preference", "status": "warn", "title": "Pref",
         "summary": "Warn.", "details": "", "probe": {"peer": "reference"}},
    ],
}

# Stands in for checks/pqassay.py: records its arguments and writes RESULT.
FAKE = textwrap.dedent("""
    import json, os, sys
    args = sys.argv[1:]
    open("args.json", "w").write(json.dumps(args))
    out = args[args.index("--json-out") + 1]
    md = args[args.index("--markdown-out") + 1]
    result = json.loads(%r)
    if os.path.exists("fixes.json"):
        result["fixes"] = json.load(open("fixes.json"))
    json.dump(result, open(out, "w"))
    open(md, "w").write("report")
""") % json.dumps(RESULT)


class WorkspaceTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.root = Path(self.tmp.name)
        (self.root / "pqassay.yml").write_text("version: 0\n")
        fake = self.root / "fake_pqassay.py"
        fake.write_text(FAKE)
        patcher = mock.patch.object(m, "PQASSAY", fake)
        patcher.start()
        self.addCleanup(patcher.stop)
        self.addCleanup(self.tmp.cleanup)
        self.ws = m.Workspace(self.root)

    def test_check_summarizes_the_result(self):
        out = self.ws.check("pqassay.yml", 5)
        self.assertEqual(out["overall"], "fail")
        self.assertEqual((out["checks_run"], out["failed"], out["warnings"]), (3, 1, 1))
        self.assertEqual([p["id"] for p in out["problems"]],
                         ["server.fallback", "server.keyshare-preference"])
        self.assertEqual(out["where_to_look"], ["nginx.conf:3: ssl_ecdh_curve X;"])
        self.assertIn("Do not edit pqassay.yml", out["next_step"])
        args = json.loads((self.root / "args.json").read_text())
        self.assertEqual(args[:3], ["--config", "pqassay.yml", "--suggest-fixes"])
        self.assertIn("--timeout-minutes", args)

    PATCH = ("--- a/nginx.conf\n+++ b/nginx.conf\n@@ -3 +3 @@\n"
             "-ssl_ecdh_curve X25519:P-256;\n+ssl_ecdh_curve X25519MLKEM768:X25519:P-256;\n")
    CHANGE = {"path": "nginx.conf", "start_line": 3, "end_line": 3,
              "old": ["ssl_ecdh_curve X25519:P-256;"],
              "new": ["ssl_ecdh_curve X25519MLKEM768:X25519:P-256;"],
              "template": "nginx-ssl-ecdh-curve", "explanation": "Add the hybrid group."}

    def write_fixes(self, fixes):
        (self.root / "fixes.json").write_text(json.dumps(fixes))

    def test_verified_fix_comes_with_a_patch_file(self):
        self.write_fixes({"status": "verified", "message": "All checks pass with it.",
                          "attempt": 1, "patch": self.PATCH, "changes": [self.CHANGE]})
        out = self.ws.check("pqassay.yml", 5)
        fix = out["fix"]
        self.assertEqual((fix["status"], fix["message"]), ("verified", "All checks pass with it."))
        self.assertEqual(fix["patch"], self.PATCH)
        self.assertEqual(Path(fix["patch_path"]).read_text(), self.PATCH)
        self.assertEqual(fix["changes"], [{"path": "nginx.conf", "lines": "3-3",
                                           "new": self.CHANGE["new"],
                                           "explanation": "Add the hybrid group."}])
        self.assertIn("verified fix", out["next_step"])
        self.assertIn("git apply", out["next_step"])

    def test_unverified_fix_has_no_patch(self):
        self.write_fixes({"status": "verified", "message": "ok", "patch": self.PATCH,
                          "changes": [self.CHANGE]})
        self.ws.check("pqassay.yml", 5)
        self.write_fixes({"status": "not-verified", "message": "Still fails.",
                          "patch": self.PATCH, "changes": [self.CHANGE]})
        out = self.ws.check("pqassay.yml", 5)
        self.assertEqual(out["fix"], {"status": "not-verified", "message": "Still fails."})
        self.assertIn("Fix the failed checks", out["next_step"])
        # A patch file from an earlier run must not survive into this one.
        self.assertFalse((self.ws.out_dir / "fix.patch").exists())

    def test_fixes_can_be_turned_off(self):
        self.ws.check("pqassay.yml", 5, suggest_fixes=False)
        args = json.loads((self.root / "args.json").read_text())
        self.assertNotIn("--suggest-fixes", args)

    def test_oversized_patch_stays_in_the_report(self):
        self.write_fixes({"status": "verified", "message": "ok",
                          "patch": "x" * (m.MAX_PATCH + 1), "changes": [self.CHANGE]})
        fix = self.ws.check("pqassay.yml", 5)["fix"]
        self.assertNotIn("patch", fix)
        self.assertTrue(Path(fix["patch_path"]).is_file())

    def test_explain_uses_the_last_run(self):
        with self.assertRaises(m.ToolError):
            self.ws.explain("server.fallback")
        self.ws.check("pqassay.yml", 5)
        out = self.ws.explain("server.fallback")
        self.assertEqual(out["peer"], "OpenSSL 3.0")
        self.assertEqual(out["negotiated"], {"protocol": "TLSv1.3"})
        self.assertEqual(out["errors"], ["alert handshake failure"])
        with self.assertRaises(m.ToolError) as ctx:
            self.ws.explain("server.nope")
        self.assertIn("server.fallback", str(ctx.exception))

    def test_paths_stay_inside_the_workspace(self):
        for bad in ("../pqassay.yml", "/etc/passwd", "missing.yml"):
            with self.assertRaises(m.ToolError, msg=bad):
                self.ws.check(bad, 5)
        with self.assertRaises(m.ToolError):
            self.ws.check("pqassay.yml", 0)

    def test_endpoint_arguments(self):
        self.ws.check_endpoint("example.com:8443", 5)
        args = json.loads((self.root / "args.json").read_text())
        self.assertEqual(args[:2], ["--endpoint", "example.com:8443"])
        for bad in ("-x", "a b", "example.com; rm", "--config=x"):
            with self.assertRaises(m.ToolError, msg=bad):
                self.ws.check_endpoint(bad, 5)

    def test_missing_result_is_reported(self):
        (self.root / "fake_pqassay.py").write_text("import sys; sys.exit(3)\n")
        with self.assertRaises(m.ToolError) as ctx:
            self.ws.check("pqassay.yml", 5)
        self.assertIn("exit 3", str(ctx.exception))

    def test_version_comes_from_pqassay(self):
        with mock.patch.object(m, "PQASSAY", ROOT / "checks" / "pqassay.py"):
            self.assertRegex(m.tool_version(), r"^\d+\.\d+\.\d+$")


@unittest.skipUnless(HAVE_SDK, "the MCP SDK is not installed (mcp-server/requirements.txt)")
class ProtocolTest(unittest.TestCase):
    def test_tools_over_mcp(self):
        from mcp import Client

        with tempfile.TemporaryDirectory() as d:
            root = Path(d)
            (root / "pqassay.yml").write_text("version: 0\n")
            fake = root / "fake_pqassay.py"
            fake.write_text(FAKE)

            async def run():
                with mock.patch.object(m, "PQASSAY", fake):
                    async with Client(m.build_server(m.Workspace(root))) as client:
                        names = [t.name for t in (await client.list_tools()).tools]
                        ok = await client.call_tool("pqassay_check", {})
                        bad = await client.call_tool("pqassay_check", {"config": "../x"})
                        return names, ok, bad

            names, ok, bad = asyncio.run(run())
        self.assertEqual(names, ["pqassay_check", "pqassay_explain", "pqassay_check_endpoint"])
        self.assertFalse(ok.is_error)
        self.assertEqual(json.loads(ok.content[0].text)["failed"], 1)
        self.assertTrue(bad.is_error)
        self.assertIn("inside the workspace", bad.content[0].text)


if __name__ == "__main__":
    unittest.main()
