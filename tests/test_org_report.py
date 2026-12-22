"""Tests for checks/org_report.py: evidence packs of many repositories in one report."""

import contextlib
import copy
import io
import json
import sys
import tempfile
import unittest
from datetime import datetime, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "checks"))
import evidence  # noqa: E402
import org_report  # noqa: E402

PASSING = json.loads((ROOT / "tests" / "fixtures" / "result-policy-cnsa-good.json")
                     .read_text(encoding="utf-8"))
NOW = datetime(2026, 12, 20, 12, 0, tzinfo=timezone.utc)


def failing(check_id="server.interop"):
    result = copy.deepcopy(PASSING)
    result["overall"] = "fail"
    for c in result["checks"]:
        if c["id"] in (check_id, "server.downgrade"):
            c["status"] = "fail"
            c["probe"]["handshake_ok"] = c["id"] == "server.downgrade"
            if c["id"] == "server.downgrade":
                c["probe"]["group"] = "X25519"
    return result


def env(repo, run_id="7", sha="0123abcd" * 5):
    return {"GITHUB_REPOSITORY": repo, "GITHUB_SHA": sha, "GITHUB_SERVER_URL": "https://github.com",
            "GITHUB_RUN_ID": run_id}


class OrgReportTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.root = Path(self.tmp.name)

    def tearDown(self):
        self.tmp.cleanup()

    def pack(self, name, result, repo, when=NOW, run_id="7"):
        directory = self.root / "packs" / name
        evidence.write_pack(directory, result, "# report\n", None, env(repo, run_id), when)
        return directory

    def run_report(self, *args, check=False):
        out = self.root / "out"
        argv = [str(self.root / "packs"), "--out", str(out), *args]
        if check:
            argv.append("--check")
        stdout, stderr = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(stdout), contextlib.redirect_stderr(stderr):
            code = org_report.main(argv, now=NOW)
        report = (json.loads((out / "org-report.json").read_text())
                  if (out / "org-report.json").exists() else None)
        md = (out / "org-report.md").read_text() if (out / "org-report.md").exists() else ""
        return code, report, md, stderr.getvalue()

    def test_newest_run_per_repository_with_totals(self):
        self.pack("web-old", failing(), "acme/web", datetime(2026, 12, 10, tzinfo=timezone.utc),
                  run_id="1")
        self.pack("web-new", PASSING, "acme/web", run_id="2")
        self.pack("api", failing(), "acme/api")
        code, report, md, _ = self.run_report()
        self.assertEqual(code, 0)
        self.assertEqual(report["totals"]["results"], 2)
        self.assertEqual((report["totals"]["pass"], report["totals"]["fail"]), (1, 1))
        self.assertEqual(report["totals"]["post_quantum_key_exchange"], 1)
        api, web = report["results"]  # failures first
        self.assertEqual((api["repository"], api["overall"]), ("acme/api", "fail"))
        self.assertEqual(api["failed"], ["server.downgrade", "server.interop"])
        self.assertEqual(api["key_exchange"], "X25519")
        self.assertEqual((web["overall"], web["older_runs"]), ("pass", 1))
        self.assertEqual(web["key_exchange"], "X25519MLKEM768")
        self.assertEqual(web["run_url"], "https://github.com/acme/web/actions/runs/2")
        self.assertEqual(web["integrity"], "verified")
        self.assertEqual(report["most_failed_checks"][0], {"id": "server.downgrade", "results": 1})
        self.assertIn("| acme/api | MVP 0: TLS 1.3, X25519MLKEM768, application as server | "
                      "**Fail** | X25519 | `server.downgrade`, `server.interop` |", md)
        self.assertIn("[run](https://github.com/acme/web/actions/runs/2), 1 older", md)

    def test_check_fails_on_failed_stale_and_altered_results(self):
        self.pack("web", PASSING, "acme/web")
        self.assertEqual(self.run_report(check=True)[0], 0)
        self.pack("old", PASSING, "acme/old", datetime(2026, 10, 1, tzinfo=timezone.utc))
        code, report, _, err = self.run_report(check=True)
        self.assertEqual(code, 1)
        self.assertIn("acme/old (", err)
        self.assertIn("older than 30 days", err)
        self.assertEqual(self.run_report("--max-age-days", "90", check=True)[0], 0)
        web = self.root / "packs" / "web" / "result.json"
        web.write_text(web.read_text().replace('"pass"', '"fail"', 1))
        code, report, md, err = self.run_report("--max-age-days", "90", check=True)
        self.assertEqual(code, 1)
        self.assertEqual(report["results"][0]["integrity"], "altered")
        self.assertIn("ALTERED: hash mismatch", md)
        self.assertIn("altered pack", err)

    def test_checksums_must_cover_the_files_read(self):
        # Dropping result.json's line from SHA256SUMS after editing it must
        # not leave a "verified" pack.
        directory = self.pack("web", PASSING, "acme/web")
        result = directory / "result.json"
        result.write_text(result.read_text().replace('"pass"', '"fail"', 1))
        sums = directory / "SHA256SUMS"
        sums.write_text("".join(line + "\n" for line in sums.read_text().splitlines()
                                if not line.endswith("  result.json")))
        code, report, md, err = self.run_report(check=True)
        self.assertEqual(code, 1)
        self.assertEqual(report["results"][0]["integrity"], "altered")
        self.assertIn("altered pack", err)
        sums.write_text("")
        self.assertEqual(self.run_report()[1]["results"][0]["integrity"], "altered")

    def test_a_date_in_the_future_does_not_hide_newer_runs(self):
        self.pack("forged", PASSING, "acme/web", datetime(2099, 1, 1, tzinfo=timezone.utc))
        self.pack("real", failing(), "acme/web", NOW, run_id="8")
        code, report, md, err = self.run_report(check=True)
        self.assertEqual(code, 1)
        [row] = report["results"]
        self.assertEqual((row["overall"], row["older_runs"]), ("fail", 1))
        # Alone, the forged run is shown as undated, so stale.
        self.tmp.cleanup()
        self.tmp = tempfile.TemporaryDirectory()
        self.root = Path(self.tmp.name)
        self.pack("forged", PASSING, "acme/web", datetime(2099, 1, 1, tzinfo=timezone.utc))
        code, report, md, err = self.run_report(check=True)
        self.assertEqual(code, 1)
        self.assertTrue(report["results"][0]["stale"])
        self.assertIn("in the future", md)

    def test_bare_result_without_run_json(self):
        bare = self.root / "packs" / "svc"
        bare.mkdir(parents=True)
        (bare / "result.json").write_text(json.dumps(PASSING))
        code, report, md, _ = self.run_report()
        [e] = report["results"]
        self.assertEqual((e["label"], e["integrity"], e["stale"]), ("svc (no run.json)", "none", True))
        self.assertIn("undated (stale)", md)

    def test_text_from_packs_is_escaped(self):
        result = copy.deepcopy(PASSING)
        result["scope"] = "a | b <script>alert(1)</script> [x](javascript:y)"
        directory = self.pack("evil", result, "acme/evil")
        run = json.loads((directory / "run.json").read_text())
        run["repository"] = "acme/evil|`x`"
        run["run_url"] = "javascript:alert(1)"
        (directory / "run.json").write_text(json.dumps(run))
        _, report, md, _ = self.run_report()
        self.assertIsNone(report["results"][0]["run_url"])
        self.assertNotIn("<script>", md)
        self.assertNotIn("[x](javascript", md)
        self.assertIn("\\[x\\](javascript:y)", md)
        self.assertIn("acme/evil\\|\\`x\\`", md)
        # run.json was edited after SHA256SUMS was written.
        self.assertEqual(report["results"][0]["integrity"], "altered")

    def test_errors(self):
        (self.root / "packs").mkdir()
        self.assertEqual(self.run_report()[0], 2)
        (self.root / "packs" / "result.json").write_text('{"tool": "other"}')
        code, _, _, err = self.run_report()
        self.assertEqual(code, 2)
        self.assertIn("not a pqassay result", err)


if __name__ == "__main__":
    unittest.main()
