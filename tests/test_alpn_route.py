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

    def test_reported_only_when_the_two_differ(self):
        self.assertIsNone(pqassay.check_alpn_route(HYBRID, HYBRID))
        # A server without HTTP refuses h2 and http/1.1 (no_application_protocol):
        # that says nothing about its key exchange.
        self.assertIsNone(pqassay.check_alpn_route(probe(False, None), HYBRID))
        # Without the hybrid group even without ALPN, server.downgrade
        # already fails; this check would only repeat it.
        self.assertIsNone(pqassay.check_alpn_route(probe(True, "X25519"),
                                                   probe(True, "X25519")))
        self.assertIn("server.alpn-route", pqassay.REPORTED_ONLY_ON_FAILURE)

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
        verified, outcome = autofix.judge(before, self.result("pass", {"server.interop": "pass"}))
        self.assertTrue(verified)
        self.assertIn({"id": "server.alpn-route", "before": "fail", "after": "pass"}, outcome)
        # Other checks that vanish after failing still count against the fix.
        before = self.result("fail", {"server.interop": "pass", "server.downgrade": "fail"})
        self.assertFalse(autofix.judge(before,
                                       self.result("pass", {"server.interop": "pass"}))[0])


if __name__ == "__main__":
    unittest.main()
