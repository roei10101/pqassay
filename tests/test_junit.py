"""Tests for checks/junit.py: JUnit XML reports for CI systems."""

import json
import subprocess
import sys
import tempfile
import unittest
import xml.etree.ElementTree as ET
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "checks"))
import junit  # noqa: E402


def check(cid, status, summary="Summary.", details="Details\nover lines."):
    return {"id": cid, "title": "A check", "status": status, "summary": summary,
            "details": details, "probe": {}}


def parse(result):
    text = junit.build_junit(result)
    return text, ET.fromstring(text)


class BuildJunitTest(unittest.TestCase):
    def test_one_case_per_check_grouped_by_role(self):
        result = {"overall": "fail", "scope": "nginx-good", "checks": [
            check("server.interop", "pass"),
            check("server.fallback", "warn"),
            check("client.downgrade", "fail", summary="Downgraded to X25519."),
            check("load-balancer.tls-policy", "pass"),
        ]}
        text, root = parse(result)
        self.assertTrue(text.startswith('<?xml version="1.0" encoding="UTF-8"?>'))
        self.assertEqual(root.tag, "testsuites")
        suite = root.find("testsuite")
        self.assertEqual(suite.get("name"), "nginx-good")
        for element in (root, suite):
            self.assertEqual((element.get("tests"), element.get("failures"),
                              element.get("errors")), ("4", "1", "0"))
        cases = {c.get("name"): c for c in suite.iter("testcase")}
        self.assertEqual(list(cases), ["server.interop", "server.fallback",
                                       "client.downgrade", "load-balancer.tls-policy"])
        self.assertEqual(cases["client.downgrade"].get("classname"), "client")
        self.assertEqual(cases["load-balancer.tls-policy"].get("classname"), "load-balancer")

    def test_failure_carries_summary_and_details(self):
        _, root = parse({"overall": "fail", "checks": [
            check("server.interop", "fail", summary="No hybrid.", details="Line 1\nLine 2")]})
        failure = root.find(".//testcase/failure")
        self.assertEqual(failure.get("message"), "No hybrid.")
        self.assertEqual(failure.get("type"), "fail")
        self.assertIn("No hybrid.", failure.text)
        self.assertIn("Line 1\nLine 2", failure.text)

    def test_warning_passes_with_marked_output(self):
        _, root = parse({"overall": "pass", "checks": [check("server.fallback", "warn")]})
        case = root.find(".//testcase")
        self.assertIsNone(case.find("failure"))
        self.assertTrue(case.find("system-out").text.startswith("Warning: A check: "))
        self.assertEqual(root.get("failures"), "0")

    def test_pass_has_output_and_no_failure(self):
        _, root = parse({"overall": "pass", "checks": [check("server.interop", "pass")]})
        case = root.find(".//testcase")
        self.assertIsNone(case.find("failure"))
        self.assertEqual(case.find("system-out").text, "A check: Summary.")

    def test_error_run_is_not_an_empty_green_report(self):
        _, root = parse({"overall": "error", "error": "The application did not start.",
                         "checks": []})
        cases = list(root.iter("testcase"))
        self.assertEqual([c.get("name") for c in cases], ["pqassay.run"])
        error = cases[0].find("error")
        self.assertEqual(error.get("message"), "The application did not start.")
        self.assertEqual((root.get("tests"), root.get("errors")), ("1", "1"))

    def test_hostile_text_is_escaped_and_cleaned(self):
        hostile = 'a</failure><testcase name="x"/>&\x00\x1b[31m"\ud800 end'
        text, root = parse({"overall": "fail", "checks": [
            check("server.interop", "fail", summary=hostile, details=hostile)]})
        self.assertEqual(len(list(root.iter("testcase"))), 1)
        failure = root.find(".//failure")
        self.assertIn('</failure><testcase name="x"/>&', failure.get("message"))
        self.assertNotIn("\x00", text)
        self.assertNotIn("\x1b", text)
        self.assertIn("\ufffd", failure.text)
        text.encode("utf-8")  # no lone surrogates left

    def test_long_text_is_capped(self):
        _, root = parse({"overall": "fail", "checks": [
            check("server.interop", "fail", summary="s" * 5000, details="d" * 200_000)]})
        failure = root.find(".//failure")
        self.assertEqual(len(failure.get("message")), 1000)
        self.assertLess(len(failure.text), 3 * junit.MAX_TEXT)

    def test_scope_defaults(self):
        _, root = parse({"overall": "pass", "checks": []})
        self.assertEqual(root.find("testsuite").get("name"), "pqassay")
        self.assertEqual(root.get("tests"), "0")


class CommandLineTest(unittest.TestCase):
    def test_junit_out_from_a_load_balancer_only_config(self):
        example = ROOT / "examples" / "lb-aws-broken-default" / "pqassay.yml"
        with tempfile.TemporaryDirectory() as tmp:
            out = Path(tmp) / "report.xml"
            js = Path(tmp) / "result.json"
            proc = subprocess.run(
                [sys.executable, str(ROOT / "checks" / "pqassay.py"), "--config", str(example),
                 "--json-out", str(js), "--junit-out", str(out)],
                capture_output=True, text=True)
            self.assertEqual(proc.returncode, 1, proc.stderr)
            result = json.loads(js.read_text())
            root = ET.fromstring(out.read_text())
            names = [c.get("name") for c in root.iter("testcase")]
            self.assertEqual(names, [c["id"] for c in result["checks"]])
            self.assertEqual(int(root.get("failures")),
                             sum(c["status"] == "fail" for c in result["checks"]))


if __name__ == "__main__":
    unittest.main()
