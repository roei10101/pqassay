#!/usr/bin/env python3
"""MCP server: let a coding agent run pqassay before it opens a pull request.

Tools:

- pqassay_check: build the application of a pqassay.yml in the workspace and
  run the full check matrix against it (the same sandbox and peers as the
  GitHub Action). Returns the result, each failed or warned check with what
  happened and what to change, and the configuration lines to look at. When
  checks fail, pqassay also tries a configuration fix and returns it as a
  patch only if every check passed with it applied (a verified fix).
- pqassay_explain: what one check from the last run tested and found.
- pqassay_check_endpoint: the TLS server checks against a live endpoint
  (monitor mode).

The server runs pqassay as a subprocess of this repository's
checks/pqassay.py, so it needs Docker and the same Python as pqassay. Paths
an agent passes must stay inside the workspace root (--root, default: the
current directory). Usage and client setup: docs/mcp.md.
"""

from __future__ import annotations

import argparse
import json
import os
import re
import subprocess
import sys
import tempfile
from pathlib import Path

PQASSAY = Path(__file__).resolve().parent.parent / "checks" / "pqassay.py"
DOCS = "https://github.com/roei10101/pqassay/blob/main/docs/checks.md"
# A full run takes 2 to 6 minutes; the first one also pulls the peer images.
DEFAULT_TIMEOUT_MINUTES = 15
MAX_TEXT = 3000
# A verified fix changes at most a few lines (autofix.MAX_CHANGES); a patch
# larger than this is left in the report instead of the tool result.
MAX_PATCH = 20000


class ToolError(Exception):
    """A problem with the arguments, reported to the agent as text."""


class Workspace:
    """Runs pqassay inside one workspace and keeps the last result."""

    def __init__(self, root: Path, python: str = sys.executable):
        self.root = root.resolve()
        self.python = python
        self.out_dir = Path(tempfile.mkdtemp(prefix="pqassay-mcp-"))
        self.last: dict | None = None

    def config_path(self, config: str) -> Path:
        path = (self.root / config).resolve()
        if path != self.root and self.root not in path.parents:
            raise ToolError(f"config must be inside the workspace {self.root}, got {config!r}")
        if not path.is_file():
            raise ToolError(f"no such file in the workspace: {config!r}")
        return path

    def run(self, target_args: list[str], timeout_minutes: float) -> dict:
        if not 1 <= timeout_minutes <= 60:
            raise ToolError("timeout_minutes must be between 1 and 60")
        json_out, md_out = self.out_dir / "result.json", self.out_dir / "report.md"
        patch_out = self.out_dir / "fix.patch"
        for f in (json_out, md_out, patch_out):
            f.unlink(missing_ok=True)
        cmd = [self.python, str(PQASSAY), *target_args,
               "--timeout-minutes", f"{timeout_minutes:g}",
               "--json-out", str(json_out), "--markdown-out", str(md_out)]
        proc = subprocess.run(cmd, cwd=self.root, capture_output=True, text=True,
                              timeout=timeout_minutes * 60 + 60)
        if not json_out.is_file():
            tail = "\n".join((proc.stderr or proc.stdout).strip().splitlines()[-15:])
            raise ToolError(f"pqassay did not produce a result (exit {proc.returncode}):\n{tail}")
        result = json.loads(json_out.read_text(encoding="utf-8"))
        result["_report_path"] = str(md_out)
        fix = result.get("fixes") or {}
        if fix.get("status") == "verified" and fix.get("patch"):
            # A file the agent can hand to `git apply` as it is.
            patch_out.write_text(fix["patch"], encoding="utf-8")
            result["_patch_path"] = str(patch_out)
        self.last = result
        return summarize(result)

    def check(self, config: str, timeout_minutes: float, suggest_fixes: bool = True) -> dict:
        path = self.config_path(config)
        return self.run(["--config", str(path.relative_to(self.root)),
                         *(["--suggest-fixes"] if suggest_fixes else [])], timeout_minutes)

    def check_endpoint(self, endpoint: str, timeout_minutes: float) -> dict:
        if not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9.-]*(:\d{1,5})?", endpoint):
            raise ToolError("endpoint must be HOST or HOST:PORT")
        return self.run(["--endpoint", endpoint], timeout_minutes)

    def explain(self, check_id: str) -> dict:
        if self.last is None:
            raise ToolError("no run yet: call pqassay_check first")
        for c in self.last.get("checks", []):
            if c.get("id") == check_id:
                probe = c.get("probe", {})
                return {
                    "id": c["id"], "title": c.get("title", ""), "status": c.get("status"),
                    "summary": c.get("summary", ""), "details": c.get("details", ""),
                    "peer": probe.get("peer_desc") or probe.get("peer", ""),
                    "negotiated": {k: probe.get(k) for k in ("protocol", "group", "cipher")
                                   if probe.get(k)},
                    "errors": probe.get("errors", [])[:10],
                    "docs": DOCS,
                }
        ids = ", ".join(c.get("id", "?") for c in self.last.get("checks", []))
        raise ToolError(f"no check {check_id!r} in the last run; checks: {ids}")


def _clip(text: str, limit: int = MAX_TEXT) -> str:
    text = str(text).strip()
    return text if len(text) <= limit else text[:limit] + " [...]"


def summarize(result: dict) -> dict:
    """What an agent needs to act on a result, without the raw probes."""
    checks = result.get("checks", [])
    problems = [{"id": c["id"], "status": c["status"], "title": c.get("title", ""),
                 "summary": c.get("summary", ""), "details": _clip(c.get("details", ""))}
                for c in checks if c.get("status") in ("fail", "warn")]
    out = {
        "overall": result.get("overall"),
        "scope": result.get("scope", ""),
        "checks_run": len(checks),
        "failed": sum(1 for c in checks if c.get("status") == "fail"),
        "warnings": sum(1 for c in checks if c.get("status") == "warn"),
        "problems": problems,
        "where_to_look": result.get("config_hints", []),
        "report_path": result.get("_report_path", ""),
    }
    if result.get("overall") == "error":
        out["error"] = _clip(result.get("error", "unknown error"))
    if result.get("endpoint"):
        out["endpoint"] = result["endpoint"]
    if result.get("fixes"):
        out["fix"] = summarize_fix(result["fixes"], result.get("_patch_path"))
    out["next_step"] = next_step(out)
    return out


def summarize_fix(fixes: dict, patch_path: str | None) -> dict:
    """The fix pqassay proposed (autofix.py). Only a verified fix carries a
    patch: one that made every check pass when pqassay applied it, rebuilt
    the application and ran all checks again."""
    out = {"status": fixes.get("status")}
    if fixes.get("message"):
        out["message"] = _clip(fixes["message"])
    if fixes.get("status") != "verified":
        return out
    out["changes"] = [{"path": c["path"], "lines": f"{c['start_line']}-{c['end_line']}",
                       "new": c["new"], "explanation": _clip(c.get("explanation", ""))}
                      for c in fixes.get("changes", [])]
    patch = fixes.get("patch", "")
    if patch and len(patch) <= MAX_PATCH:
        out["patch"] = patch
    if patch_path:
        out["patch_path"] = patch_path
    return out


def next_step(summary: dict) -> str:
    if summary["overall"] == "error":
        return ("pqassay could not run the checks (see error). Fix the build or the "
                "configuration, then run pqassay_check again.")
    fix = summary.get("fix") or {}
    if summary["failed"] and fix.get("status") == "verified":
        return ("pqassay found a verified fix: with the change in fix.patch applied, every "
                "check passed. Review it, apply it (git apply fix.patch_path), and run "
                "pqassay_check again before opening the pull request.")
    if summary["failed"]:
        return ("Fix the failed checks (details say what to change; where_to_look lists "
                "the key exchange configuration lines), rebuild, and run pqassay_check "
                "again before opening the pull request. Do not edit pqassay.yml to make "
                "checks pass.")
    if summary["warnings"]:
        return ("All required checks pass. Warnings are listed in problems; fix them if the "
                "project uses strict: true.")
    return "All checks pass."


def tool_version() -> str:
    m = re.search(r'^TOOL_VERSION = "([^"]+)"', PQASSAY.read_text(encoding="utf-8"), re.M)
    return m.group(1) if m else ""


def build_server(ws: Workspace):
    from mcp.server.mcpserver import MCPServer  # optional dependency, see requirements.txt

    server = MCPServer(
        name="pqassay",
        version=tool_version(),
        instructions=(
            "pqassay tests post-quantum TLS and SSH key exchange of the application built "
            "from this repository against real client and server stacks, in Docker. Run "
            "pqassay_check after changing TLS or SSH configuration or dependencies and "
            "before opening a pull request; a run takes 2 to 6 minutes."),
    )

    @server.tool(description=(
        "Build the application described by a pqassay.yml in the workspace and run all "
        "post-quantum checks against it (interop, classic fallback, no downgrade, peer "
        "matrix, ...). Returns the overall result, every failed or warned check with what "
        "to change, and the configuration lines to look at. When checks fail and "
        "suggest_fixes is true, pqassay also tries a configuration fix and returns it as a "
        "patch only if all checks passed with it (a verified fix). Takes 2 to 6 minutes, "
        "about twice that when it verifies a fix."))
    def pqassay_check(config: str = "pqassay.yml",
                      timeout_minutes: float = DEFAULT_TIMEOUT_MINUTES,
                      suggest_fixes: bool = True) -> dict:
        return _call(lambda: ws.check(config, timeout_minutes, suggest_fixes))

    @server.tool(description=(
        "Explain one check of the last pqassay_check run: what it tested, against which "
        "peer, what was negotiated and the errors seen."))
    def pqassay_explain(check_id: str) -> dict:
        return _call(lambda: ws.explain(check_id))

    @server.tool(description=(
        "Run the TLS server checks against a live endpoint, HOST or HOST:PORT (port 443 by "
        "default), for example a staging deployment. Sends only ordinary handshakes."))
    def pqassay_check_endpoint(endpoint: str,
                               timeout_minutes: float = DEFAULT_TIMEOUT_MINUTES) -> dict:
        return _call(lambda: ws.check_endpoint(endpoint, timeout_minutes))

    return server


def _call(fn):
    """Run a tool; argument problems become MCP tool errors (isError) with a
    message the agent can act on."""
    from mcp.server.mcpserver.exceptions import ToolError as McpToolError
    try:
        return fn()
    except ToolError as exc:
        raise McpToolError(str(exc)) from None
    except subprocess.TimeoutExpired:
        raise McpToolError("pqassay did not finish in time") from None


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--root", type=Path, default=Path(os.getcwd()),
                    help="workspace the agent works in (default: current directory)")
    args = ap.parse_args(argv)
    if not args.root.is_dir():
        ap.error(f"--root is not a directory: {args.root}")
    build_server(Workspace(args.root)).run("stdio")
    return 0


if __name__ == "__main__":
    sys.exit(main())
