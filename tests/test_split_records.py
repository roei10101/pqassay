"""server.split-records: a ClientHello split across several TLS records must
get the hybrid group as one sent in a single record does."""

import sys
import unittest
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "checks"))

import autofix  # noqa: E402
import pq_probes  # noqa: E402
import pq_split_records  # noqa: E402
import pqassay  # noqa: E402


def probe(ok: bool, group: str | None, errors=None) -> pq_probes.Probe:
    return pq_probes.Probe(peer="reference", peer_args=[], handshake_ok=ok, group=group,
                           protocol="TLSv1.3" if ok else None, errors=errors or [])


HYBRID = probe(True, "X25519MLKEM768")
# What Tomcat 10.1.63 does with a ClientHello in three records.
CLOSED = probe(False, None, ["unexpected eof while reading"])


class SplitRecordsCheckTest(unittest.TestCase):

    def test_a_dropped_split_clienthello_warns(self):
        c = pqassay.check_split_records(CLOSED, HYBRID, strict=False)
        self.assertEqual((c.id, c.status), ("server.split-records", "warn"))
        self.assertEqual(c.summary, "A ClientHello sent in 512-byte TLS records did not "
                                    "complete a handshake; in one record it got "
                                    "X25519MLKEM768.")
        self.assertIn("Tomcat up to 10.1.63, 11.0.30 and 9.0.125", c.details)
        self.assertTrue(c.details.endswith(" The client saw: unexpected eof while reading"))
        self.assertIn("changelog lists the fix for 10.1.64", c.details)
        self.assertIn("It is a warning", c.details)
        self.assertNotIn("It is a warning",
                         pqassay.check_split_records(CLOSED, HYBRID, strict=True).details)
        self.assertEqual(pqassay.check_split_records(CLOSED, HYBRID, strict=True).status,
                         "fail")
        # A different group for the split ClientHello is a finding too.
        c = pqassay.check_split_records(probe(True, "X25519"), HYBRID, strict=False)
        self.assertEqual(c.status, "warn")
        self.assertIn("negotiated X25519;", c.summary)

    def test_outcomes_other_than_a_finding(self):
        same = pqassay.check_split_records(HYBRID, HYBRID, strict=False)
        self.assertEqual((same.status, same.summary), ("pass", pqassay.SPLIT_SAME))
        # Without the hybrid group in one record, interop or downgrade
        # already fails; this check would only repeat it.
        for plain in (probe(True, "X25519"), probe(False, None)):
            with self.subTest(plain=plain.group):
                self.assertEqual(pqassay.check_split_records(CLOSED, plain, False).status,
                                 "skip")
        self.assertIn("server.split-records", pqassay.REPORTED_ONLY_ON_FAILURE)

    def test_a_finding_must_repeat(self):
        c = pqassay.judge_split_records(CLOSED, HYBRID, False, lambda: (CLOSED, HYBRID))
        self.assertEqual(c.status, "warn")
        c = pqassay.judge_split_records(CLOSED, HYBRID, False, lambda: (HYBRID, HYBRID))
        self.assertEqual(c.status, "skip")
        self.assertIn("then got the hybrid group when the probes were repeated", c.summary)
        c = pqassay.judge_split_records(CLOSED, HYBRID, False, lambda: (CLOSED, CLOSED))
        self.assertEqual(c.status, "skip")

        def never():
            raise AssertionError("repeated")
        self.assertEqual(pqassay.judge_split_records(HYBRID, HYBRID, False, never).status,
                         "pass")

    def test_only_a_finding_stays_in_the_checks(self):
        other = pqassay.CheckResult("server.interop", "t", "pass", "s", "d", {})
        same = pqassay.check_split_records(HYBRID, HYBRID, False)
        self.assertEqual(pqassay.split_reported([other, same], "server.split-records"),
                         ([other], pqassay.SPLIT_SAME))
        warned = pqassay.check_split_records(CLOSED, HYBRID, False)
        self.assertEqual(pqassay.split_reported([other, warned], "server.split-records")[0],
                         [other, warned])
        report = pqassay.render_markdown({"overall": "pass", "checks": [], "scope": "x",
                                          "environment": {"server_split_records": "not judged: x"}})
        self.assertIn("- Client with the ClientHello in several TLS records: not judged: x",
                      report)

    def test_the_probe_writes_small_records(self):
        with mock.patch.object(pq_probes, "run_probe", return_value=HYBRID) as run:
            self.assertIs(pq_split_records.run_split_probe("net", "ref", "app", 8443,
                                                           ["-starttls", "smtp"]), HYBRID)
        run.assert_called_once_with("net", "ref", "reference", "app", 8443,
                                    ["-starttls", "smtp", "-max_send_frag", "512"])


class SplitRecordsResultReadersTest(unittest.TestCase):
    """Fix verification and compare-base read the check's absence."""

    @staticmethod
    def result(overall, statuses, split=None):
        return {"overall": overall,
                "checks": [{"id": i, "status": s} for i, s in statuses.items()],
                "environment": {"server_split_records": split} if split else {}}

    def test_a_fix_that_makes_the_check_disappear_is_verified(self):
        before = self.result("fail", {"server.interop": "pass", "server.split-records": "fail"})
        after = self.result("pass", {"server.interop": "pass"}, pqassay.SPLIT_SAME)
        verified, outcome = autofix.judge(before, after)
        self.assertTrue(verified)
        self.assertIn({"id": "server.split-records", "before": "fail", "after": "pass"},
                      outcome)
        unjudged = self.result("pass", {"server.interop": "pass"}, "not judged: x")
        self.assertFalse(autofix.judge(before, unjudged)[0])

    def test_compare_base(self):
        head = self.result("fail", {"server.interop": "pass", "server.split-records": "fail"})
        judged = self.result("pass", {"server.interop": "pass"}, pqassay.SPLIT_SAME)
        c = pqassay.compare_results(head, judged)
        self.assertEqual(c["changes"]["server.split-records"],
                         {"base": "pass", "change": "new-failure"})
        c = pqassay.compare_results(judged, head)
        self.assertEqual(c["changes"]["server.split-records"],
                         {"base": "fail", "change": "fixed"})

    def test_compare_base_warnings(self):
        warned = self.result("pass", {"server.interop": "pass", "server.split-records": "warn"})
        judged = self.result("pass", {"server.interop": "pass"}, pqassay.SPLIT_SAME)
        # A new warning: absent and judged on the base, warning now.
        c = pqassay.compare_results(warned, judged)
        self.assertEqual(c["changes"]["server.split-records"]["warning_change"], "new-warning")
        # A warning that clears (say, a Tomcat upgrade): warning on the base,
        # absent and judged now.
        c = pqassay.compare_results(judged, warned)
        self.assertEqual(c["changes"]["server.split-records"],
                         {"base": "warn", "change": "unchanged",
                          "warning_change": "warning-cleared"})
        self.assertEqual(c["counts"]["warning-cleared"], 1)
        # Absent but not judged now: not a cleared warning.
        unjudged = self.result("pass", {"server.interop": "pass"}, "not judged: x")
        self.assertNotIn("server.split-records",
                         pqassay.compare_results(unjudged, warned)["changes"])


if __name__ == "__main__":
    unittest.main()
