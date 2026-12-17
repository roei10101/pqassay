"""Tests for tools/field_study.py (no Docker): settings and classification."""

import json
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "tools"))
import field_study as fs  # noqa: E402

DATA = ROOT / "tools" / "field-study" / "nginx-ssl-ecdh-curve.json"


def result(**statuses):
    return {"overall": "fail" if "fail" in statuses.values() else "pass",
            "checks": [{"id": k.replace("_", "."), "status": v} for k, v in statuses.items()]}


class FieldStudyTest(unittest.TestCase):
    def test_data_file_has_no_repository_names(self):
        data = json.loads(DATA.read_text())
        for cfg in data["configs"]:
            self.assertEqual(set(cfg), {"groups", "prefer_server", "protocols", "count"})
            self.assertIn(cfg["protocols"], fs.PROTOCOLS)
        self.assertEqual(sum(c["count"] for c in data["configs"]), 669)

    def test_build_args(self):
        self.assertEqual(fs.build_args({"groups": "X25519MLKEM768/X25519", "prefer_server": True,
                                        "protocols": "no-tls1.3"}),
                         {"TLS_GROUPS": "X25519MLKEM768/X25519", "SERVER_PREFERENCE": "1",
                          "MIN_PROTO": "TLS1_2_VERSION", "MAX_PROTO": "TLS1_2_VERSION"})

    def test_classify(self):
        verdict, _, findings = fs.classify(result(server_fallback="fail",
                                                  **{"server_peer_go-nist-only": "fail"}))
        self.assertEqual(verdict, "fail")
        self.assertEqual(findings, ["no-fallback", "nist-only", "peer-failure"])
        verdict, _, findings = fs.classify(result(server_interop="pass",
                                                  **{"server_keyshare-preference": "warn"}))
        self.assertEqual((verdict, findings), ("pass", ["keyshare"]))
        self.assertEqual(fs.classify({"overall": "error", "checks": []}), ("error", {}, []))

    def test_summary_counts_configurations_not_settings(self):
        rows = [{"groups": "X25519MLKEM768", "prefer_server": False, "protocols": "tls1.3-only",
                 "count": 3, "verdict": "fail", "statuses": {"server.fallback": "fail"},
                 "findings": ["no-fallback"]},
                {"groups": "X25519MLKEM768/X25519:P-256", "prefer_server": False,
                 "protocols": "tls1.2+", "count": 1, "verdict": "pass", "statuses": {},
                 "findings": []}]
        text = fs.summarize({"source": "nginx", "collected": "today"}, rows, ["x"], 1)
        self.assertIn("| fail | 3 (75%) |", text)
        self.assertIn("| pass | 1 (25%) |", text)


if __name__ == "__main__":
    unittest.main()
