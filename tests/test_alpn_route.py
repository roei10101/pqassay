"""server.alpn-route: clients that send ALPN, as browsers and HTTP
libraries do, must get the hybrid group as the probes without ALPN do."""

import sys
import unittest
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "checks"))

import autofix  # noqa: E402
import pq_alpn  # noqa: E402
import pq_probes  # noqa: E402
import pqassay  # noqa: E402


def probe(ok: bool, group: str | None) -> pq_probes.Probe:
    return pq_probes.Probe(peer="reference", peer_args=[], handshake_ok=ok, group=group,
                           protocol="TLSv1.3" if ok else None)


HYBRID = probe(True, "X25519MLKEM768")


class AlpnRouteCheckTest(unittest.TestCase):

    def test_an_alpn_client_on_a_classical_group_fails(self):
        c = pqassay.check_alpn_route(probe(True, "X25519"), HYBRID)
        self.assertEqual((c.id, c.status), ("server.alpn-route", "fail"))
        self.assertEqual(c.summary, "With ALPN h2,http/1.1 the connection used X25519; "
                                    "without ALPN it used X25519MLKEM768.")
        self.assertIn("$ssl_preread_alpn_protocols", c.details)
        self.assertEqual(c.probe["group"], "X25519")

    def test_outcomes_other_than_a_failure(self):
        same = pqassay.check_alpn_route(HYBRID, HYBRID)
        self.assertEqual((same.status, same.summary), ("pass", pqassay.ALPN_SAME))
        # A server without HTTP refuses h2 and http/1.1 (no_application_protocol):
        # that says nothing about its key exchange.
        refused = probe(False, None)
        refused.errors = ["error:0A000460:SSL routines::reason(1120): ssl3 alert "
                          "no application protocol"]
        c = pqassay.check_alpn_route(refused, HYBRID)
        self.assertEqual(c.status, "skip")
        self.assertIn("no_application_protocol", c.summary)
        # A reset or a timeout is not the same: it is said, not judged.
        c = pqassay.check_alpn_route(probe(False, None), HYBRID)
        self.assertEqual((c.status, c.summary),
                         ("skip", "not judged: the handshake with ALPN did not complete"))
        # Without the hybrid group even without ALPN, server.downgrade
        # already fails; this check would only repeat it.
        self.assertEqual(pqassay.check_alpn_route(probe(True, "X25519"),
                                                  probe(True, "X25519")).status, "skip")
        self.assertIn("server.alpn-route", pqassay.REPORTED_ONLY_ON_FAILURE)

    def test_a_failure_must_repeat(self):
        classical = probe(True, "X25519")
        c = pqassay.judge_alpn_route(classical, HYBRID, lambda: (classical, HYBRID))
        self.assertEqual(c.status, "fail")
        # A load balancer with an old and a new backend: one odd handshake.
        c = pqassay.judge_alpn_route(classical, HYBRID, lambda: (HYBRID, HYBRID))
        self.assertEqual(c.status, "skip")
        self.assertIn("then the hybrid group when the probes were repeated", c.summary)
        c = pqassay.judge_alpn_route(classical, HYBRID, lambda: (classical, classical))
        self.assertEqual(c.status, "skip")
        # No repeat unless the first answer is a failure.
        def never():
            raise AssertionError("repeated")
        self.assertEqual(pqassay.judge_alpn_route(HYBRID, HYBRID, never).status, "pass")

    def test_only_a_failure_stays_in_the_checks(self):
        other = pqassay.CheckResult("server.interop", "t", "pass", "s", "d", {})
        same = pqassay.check_alpn_route(HYBRID, HYBRID)
        self.assertEqual(pqassay.split_alpn_route([other, same]), ([other], pqassay.ALPN_SAME))
        failed = pqassay.check_alpn_route(probe(True, "X25519"), HYBRID)
        self.assertEqual(pqassay.split_alpn_route([other, failed])[0], [other, failed])
        self.assertEqual(pqassay.split_alpn_route([other]), ([other], None))
        report = pqassay.render_markdown({"overall": "pass", "checks": [], "scope": "x",
                                          "environment": {"server_alpn": "not judged: x"}})
        self.assertIn("- Client with ALPN (as browsers send it): not judged: x", report)

    def test_the_probe_offers_the_alpn_of_an_http_client(self):
        with mock.patch.object(pq_probes, "run_probe", return_value=HYBRID) as run:
            self.assertIs(pq_alpn.run_alpn_probe("net", "ref", "app-under-test", 8443), HYBRID)
        run.assert_called_once_with("net", "ref", "reference", "app-under-test", 8443,
                                    ["-alpn", "h2,http/1.1"])


class AlpnRouteFixTest(unittest.TestCase):

    @staticmethod
    def result(overall, statuses):
        return {"overall": overall,
                "checks": [{"id": i, "status": s} for i, s in statuses.items()]}

    def test_a_fix_that_makes_the_check_disappear_is_verified(self):
        before = self.result("fail", {"server.interop": "pass", "server.alpn-route": "fail"})
        after = self.result("pass", {"server.interop": "pass"})
        after["environment"] = {"server_alpn": pqassay.ALPN_SAME}
        verified, outcome = autofix.judge(before, after)
        self.assertTrue(verified)
        self.assertIn({"id": "server.alpn-route", "before": "fail", "after": "pass"}, outcome)
        # Other checks that vanish after failing still count against the fix.
        before2 = self.result("fail", {"server.interop": "pass", "server.downgrade": "fail"})
        self.assertFalse(autofix.judge(before2, after)[0])

    def test_an_unjudged_route_is_not_a_fix(self):
        # The change broke the ALPN listener (reset, timeout), or the answers
        # were inconsistent: the check is absent but did not pass.
        before = self.result("fail", {"server.interop": "pass", "server.alpn-route": "fail"})
        for env in ({"server_alpn": "not judged: the handshake with ALPN did not complete"},
                    {}):
            after = self.result("pass", {"server.interop": "pass"})
            after["environment"] = env
            with self.subTest(env=env):
                verified, outcome = autofix.judge(before, after)
                self.assertFalse(verified)
                self.assertIn({"id": "server.alpn-route", "before": "fail", "after": None},
                              outcome)


class AlpnRouteCompareTest(unittest.TestCase):
    """compare-base: the check is absent from a run where it passed."""

    @staticmethod
    def result(statuses, alpn=None):
        return {"overall": "fail" if "fail" in statuses.values() else "pass",
                "checks": [{"id": i, "status": s} for i, s in statuses.items()],
                "environment": {"server_alpn": alpn} if alpn else {}}

    def test_a_new_alpn_failure_is_a_new_failure(self):
        head = self.result({"server.interop": "pass", "server.alpn-route": "fail"})
        judged = self.result({"server.interop": "pass"}, pqassay.ALPN_SAME)
        c = pqassay.compare_results(head, judged)
        self.assertEqual(c["changes"]["server.alpn-route"], {"base": "pass",
                                                              "change": "new-failure"})
        # A base run from before the check, or one that did not judge it.
        for base in (self.result({"server.interop": "pass"}),
                     self.result({"server.interop": "pass"}, "not judged: x")):
            self.assertEqual(pqassay.compare_results(head, base)["changes"]
                             ["server.alpn-route"]["change"], "new-check")

    def test_a_fixed_alpn_route_counts_as_fixed(self):
        base = self.result({"server.interop": "pass", "server.alpn-route": "fail"})
        head = self.result({"server.interop": "pass"}, pqassay.ALPN_SAME)
        c = pqassay.compare_results(head, base)
        self.assertEqual(c["changes"]["server.alpn-route"], {"base": "fail", "change": "fixed"})
        self.assertEqual(c["counts"]["fixed"], 1)
        self.assertIn("fixes 1 failure(s)", pqassay._comparison_headline(c))
        unjudged = self.result({"server.interop": "pass"}, "not judged: x")
        self.assertNotIn("server.alpn-route", pqassay.compare_results(unjudged, base)["changes"])


if __name__ == "__main__":
    unittest.main()
