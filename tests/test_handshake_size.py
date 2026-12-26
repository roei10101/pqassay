"""Tests for the handshake size section of the Markdown report."""

import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "checks"))
import pqassay  # noqa: E402


def check(check_id, group, written, read, title=None):
    return {"id": check_id, "title": title or check_id, "status": "pass",
            "probe": {"group": group, "handshake_bytes_written": written,
                      "handshake_bytes_read": read}}


# Byte counts of a real run of examples/nginx-good-migration (OpenSSL 3.5.10
# reference client, OpenSSL 3.0.2 legacy client).
INTEROP = check("server.interop", "X25519MLKEM768", 1569, 1857)
FALLBACK = check("server.fallback", "X25519", 396, 782)


class HandshakeSizeTest(unittest.TestCase):
    def test_table_and_difference(self):
        out = "\n".join(pqassay._handshake_size_section([INTEROP, FALLBACK]))
        self.assertIn("| server.interop | `X25519MLKEM768` | 1,569 | 1,857 |", out)
        self.assertIn("| server.fallback | `X25519` | 396 | 782 |", out)
        self.assertIn("+1,173 bytes from the client and +1,075 bytes from the server", out)
        self.assertIn("OpenSSL 3.0 client", out)
        self.assertTrue(out.startswith("<details><summary>Handshake size</summary>"))

    def test_no_counts_no_section(self):
        no_bytes = {"id": "client.interop", "title": "t", "status": "pass",
                    "probe": {"group": "X25519MLKEM768"}}
        self.assertEqual(pqassay._handshake_size_section([no_bytes]), [])

    def test_no_difference_without_a_hybrid_and_a_classical_handshake(self):
        # Only another post-quantum group was negotiated: no like-for-like pair.
        other = check("server.interop", "SecP384r1MLKEM1024", 1800, 2100)
        out = "\n".join(pqassay._handshake_size_section([other, FALLBACK]))
        self.assertIn("| server.interop | `SecP384r1MLKEM1024` | 1,800 | 2,100 |", out)
        self.assertNotIn("bytes from the client", out)

    def test_other_ports_are_left_out(self):
        other = check("server.other-ports", "prime256v1", 300, 900, title="Server: Other TLS ports")
        out = "\n".join(pqassay._handshake_size_section([INTEROP, FALLBACK, other]))
        self.assertNotIn("Other TLS ports", out)
        self.assertNotIn("prime256v1", out)
        self.assertEqual(pqassay._handshake_size_section([other]), [])

    def test_in_the_report(self):
        result = {"overall": "pass", "scope": "x", "checks": [INTEROP, FALLBACK],
                  "environment": {}}
        for c in result["checks"]:
            c["summary"] = c["details"] = ""
        report = pqassay.render_markdown(result)
        self.assertLess(report.index("Handshake size"), report.index("How this was tested"))


if __name__ == "__main__":
    unittest.main()
