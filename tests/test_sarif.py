"""Tests for checks/sarif.py: SARIF 2.1.0 validity and code scanning rules."""

import json
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "checks"))
sys.path.insert(0, str(ROOT / "tests"))
import sarif  # noqa: E402
import sarif_check  # noqa: E402


def check(cid, status, title="A check", role="server"):
    return {"id": cid, "title": title, "status": status, "summary": "Summary.",
            "details": "Details\nover lines.",
            "probe": {"peer": "legacy", "peer_desc": "OpenSSL 3.0.2 `s_client`", "role": role, "handshake_ok": status == "pass"}}


FAILED = {
    "overall": "fail",
    "checks": [check("server.interop", "pass", "Interop"),
               check("server.fallback", "fail", "Classic fallback"),
               check("server.keyshare-preference", "warn", "Key share preference"),
               check("server.peer.go-default", "fail", "Go 1.27")],
    "config_hints": ["server/nginx.conf:25: ssl_ecdh_curve X25519MLKEM768;",
                     "server/other.conf:3: ssl_ecdh_curve X25519;",
                     "/etc/passwd:1: root",
                     "../outside.conf:2: x",
                     "not a hint"],
}


def run(result, config="pqassay.yml"):
    return sarif.build_sarif(result, config, "0.1.1")["runs"][0]


class SarifContentTest(unittest.TestCase):
    def test_rules_for_every_check_results_only_for_problems(self):
        r = run(FAILED)
        self.assertEqual([x["id"] for x in r["tool"]["driver"]["rules"]],
                         ["server.interop", "server.fallback", "server.keyshare-preference",
                          "server.peer.go-default"])
        self.assertEqual([(x["ruleId"], x["level"]) for x in r["results"]],
                         [("server.fallback", "error"), ("server.keyshare-preference", "warning"),
                          ("server.peer.go-default", "error")])
        self.assertEqual(r["tool"]["driver"]["semanticVersion"], "0.1.1")
        self.assertTrue(r["invocations"][0]["executionSuccessful"])

    def test_points_at_hint_lines_inside_the_repository(self):
        res = run(FAILED)["results"][0]
        phys = res["locations"][0]["physicalLocation"]
        self.assertEqual(phys["artifactLocation"]["uri"], "server/nginx.conf")
        self.assertEqual(phys["region"]["startLine"], 25)
        self.assertEqual([x["physicalLocation"]["artifactLocation"]["uri"]
                          for x in res["relatedLocations"]], ["server/other.conf"])

    def test_without_hints_points_at_the_config_file(self):
        res = run(dict(FAILED, config_hints=[]), "./ci/pqassay.yml")["results"][0]
        phys = res["locations"][0]["physicalLocation"]
        self.assertEqual(phys["artifactLocation"]["uri"], "ci/pqassay.yml")
        self.assertEqual(phys["region"]["startLine"], 1)
        self.assertNotIn("relatedLocations", res)
        res = run(dict(FAILED, config_hints=[]), "/abs/pqassay.yml")["results"][0]
        self.assertEqual(res["locations"][0]["physicalLocation"]["artifactLocation"]["uri"],
                         "pqassay.yml")

    def test_message_and_stable_fingerprint(self):
        a = run(FAILED)["results"][0]
        self.assertIn("Classic fallback: Summary. Details over lines.", a["message"]["text"])
        self.assertIn("Tested against: OpenSSL 3.0.2 s_client.", a["message"]["text"])
        moved = dict(FAILED, config_hints=["server/nginx.conf:40: ssl_ecdh_curve X;"])
        b = run(moved)["results"][0]
        self.assertEqual(a["partialFingerprints"], b["partialFingerprints"])
        long = dict(FAILED, checks=[dict(check("server.fallback", "fail"), details="x" * 9000)])
        self.assertLessEqual(len(run(long)["results"][0]["message"]["text"]), sarif.MAX_MESSAGE)

    def test_passing_run_has_no_results(self):
        r = run({"overall": "pass", "checks": [check("server.interop", "pass")]})
        self.assertEqual(r["results"], [])
        self.assertEqual(len(r["tool"]["driver"]["rules"]), 1)

    def test_error_run_records_a_failed_execution(self):
        r = run({"overall": "error", "checks": [], "error": "docker build failed"})
        inv = r["invocations"][0]
        self.assertFalse(inv["executionSuccessful"])
        self.assertIn("docker build failed", inv["toolExecutionNotifications"][0]["message"]["text"])
        self.assertEqual(r["results"], [])

    def test_bad_version_is_left_out(self):
        log = sarif.build_sarif(FAILED, "pqassay.yml", "main")
        self.assertNotIn("semanticVersion", log["runs"][0]["tool"]["driver"])

    def test_github_rules_catch_mistakes(self):
        log = sarif.build_sarif(FAILED, "pqassay.yml")
        log["runs"][0]["results"][0]["locations"] = []
        log["runs"][0]["results"][1]["ruleIndex"] = 0
        errors = sarif_check.github_rules(log)
        self.assertTrue(any("no location" in e for e in errors), errors)
        self.assertTrue(any("ruleIndex" in e for e in errors), errors)


class SarifSchemaTest(unittest.TestCase):
    def setUp(self):
        if not sarif_check.full_validation_available():
            self.skipTest("jsonschema is not installed (see tests/requirements-schema.txt)")

    def test_logs_are_valid(self):
        for result in (FAILED, dict(FAILED, config_hints=[]),
                       {"overall": "pass", "checks": [check("kat.x25519", "pass", role="kat")]},
                       {"overall": "error", "checks": [], "error": "boom"}):
            self.assertEqual(sarif_check.validate(json.loads(json.dumps(
                sarif.build_sarif(result, "pqassay.yml", "0.1.1")))), [])

    def test_invalid_logs_are_caught(self):
        log = sarif.build_sarif(FAILED, "pqassay.yml")
        log["runs"][0]["results"][0]["level"] = "fatal"
        self.assertTrue(sarif_check.validate(log))


class SarifCliTest(unittest.TestCase):
    def test_error_run_writes_sarif(self):
        # A missing config file ends the run with an error report; the SARIF
        # log must still be written.
        with tempfile.TemporaryDirectory() as tmp:
            out = Path(tmp) / "r.sarif"
            subprocess.run([sys.executable, str(ROOT / "checks" / "pqassay.py"),
                            "--config", str(Path(tmp) / "missing.yml"), "--no-pull",
                            "--sarif-out", str(out)],
                           capture_output=True, text=True, timeout=60)
            log = json.loads(out.read_text())
            self.assertFalse(log["runs"][0]["invocations"][0]["executionSuccessful"])
            self.assertEqual(sarif_check.validate(log), [])


@unittest.skipUnless(os.environ.get("PQASSAY_REQUIRE_JSONSCHEMA"), "only where CI requires it")
class SarifCiTest(unittest.TestCase):
    def test_full_validation_runs_in_ci(self):
        self.assertTrue(sarif_check.full_validation_available())


if __name__ == "__main__":
    unittest.main()
