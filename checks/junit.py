"""JUnit XML test report from a pqassay result, for CI systems other than
GitHub Actions.

GitLab (merge request test report widget, `artifacts:reports:junit`),
Jenkins, Azure Pipelines, CircleCI and Buildkite all read JUnit XML. Every
check becomes a test case named by its id; the role (server, client,
ssh-server, ssh-client, kat, load-balancer) is the class name, so reports
group the checks by role.

    pass  a passing test case; its summary is the system-out
    warn  a passing test case whose system-out starts with "Warning:", because
          JUnit has no warning state and a warning does not fail the run
          (with strict: true pqassay already reports it as fail)
    fail  a test case with a <failure>: the summary is the message, the
          details are the text

A run that ended in an error (the application did not build or start) has
no checks; the report then holds one test case, pqassay.run, with an
<error> carrying the error message, so the CI shows a broken run rather than
an empty, green one.

Text comes from the run, including output of the application under test:
the XML writer escapes it, and characters XML 1.0 cannot carry are replaced.
"""

from __future__ import annotations

import re
import xml.etree.ElementTree as ET

# Characters XML 1.0 does not allow, even escaped.
INVALID_XML_RE = re.compile("[\x00-\x08\x0b\x0c\x0e-\x1f\ud800-\udfff\ufffe\uffff]")
MAX_TEXT = 64 * 1024


def _text(value: object) -> str:
    return INVALID_XML_RE.sub("\ufffd", str(value or ""))[:MAX_TEXT]


def build_junit(result: dict) -> str:
    """The JUnit XML document (UTF-8 text with an XML declaration)."""
    checks = [c for c in result.get("checks", []) if isinstance(c, dict)]
    suites = ET.Element("testsuites", name="pqassay")
    suite = ET.SubElement(suites, "testsuite", name=_text(result.get("scope") or "pqassay"))
    failures = errors = 0
    if result.get("overall") == "error":
        case = ET.SubElement(suite, "testcase", classname="pqassay", name="pqassay.run")
        error = ET.SubElement(case, "error", message=_text(result.get("error"))[:1000],
                              type="error")
        error.text = _text(result.get("error"))
        errors = 1
    for c in checks:
        cid = str(c.get("id", ""))
        case = ET.SubElement(suite, "testcase", classname=_text(cid.split(".", 1)[0]),
                             name=_text(cid))
        status = c.get("status")
        title = _text(c.get("title"))
        summary = _text(c.get("summary"))
        if status == "fail":
            failure = ET.SubElement(case, "failure", message=summary[:1000], type="fail")
            failure.text = f"{title}\n{summary}\n\n{_text(c.get('details'))}".strip()
            failures += 1
        else:
            out = ET.SubElement(case, "system-out")
            prefix = "Warning: " if status == "warn" else ""
            out.text = f"{prefix}{title}: {summary}"
    tests = len(checks) + errors
    for element in (suites, suite):
        element.set("tests", str(tests))
        element.set("failures", str(failures))
        element.set("errors", str(errors))
    ET.indent(suites)
    return ('<?xml version="1.0" encoding="UTF-8"?>\n'
            + ET.tostring(suites, encoding="unicode") + "\n")
