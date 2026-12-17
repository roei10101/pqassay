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
    import json, sys
    args = sys.argv[1:]
    open("args.json", "w").write(json.dumps(args))
    out = args[args.index("--json-out") + 1]
    md = args[args.index("--markdown-out") + 1]
    json.dump(json.loads(%r), open(out, "w"))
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
        self.assertEqual(args[:2], ["--config", "pqassay.yml"])
        self.assertIn("--timeout-minutes", args)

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
