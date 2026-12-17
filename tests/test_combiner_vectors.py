"""Consistency tests for kat/vectors/combiner (no Docker needed).

These do not compute expected values; they check that the vendored files
are intact and agree with each other and with the specifications' sizes.
Run with: python3 -m unittest discover -s tests
"""

import hashlib
import json
import unittest
from pathlib import Path

DIR = Path(__file__).resolve().parent.parent / "kat" / "vectors" / "combiner"
TLS = "x25519mlkem768_test.json"
SSH = "mlkem768x25519_sha256_test.json"


def load(name):
    return json.loads((DIR / name).read_text())


def group_tests(data, group):
    return next(g["tests"] for g in data["testGroups"] if g["type"] == group)


class CombinerVectorTest(unittest.TestCase):
    def test_checksums(self):
        for line in (DIR / "SHA256SUMS").read_text().splitlines():
            digest, name = line.split(maxsplit=1)
            self.assertEqual(hashlib.sha256((DIR / name).read_bytes()).hexdigest(), digest, name)

    def test_same_inputs_in_both_files(self):
        tls, ssh = load(TLS), load(SSH)
        for group in ("HybridDecaps", "HybridEncaps"):
            for a, b in zip(group_tests(tls, group), group_tests(ssh, group), strict=True):
                self.assertEqual({k: v for k, v in a.items() if k != "k"},
                                 {k: v for k, v in b.items() if k != "k"})

    def test_ssh_secret_is_sha256_of_tls_secret(self):
        tls, ssh = load(TLS), load(SSH)
        for group in ("HybridDecaps", "HybridEncaps"):
            for a, b in zip(group_tests(tls, group), group_tests(ssh, group)):
                want = hashlib.sha256(bytes.fromhex(a["k"])).hexdigest() if a["k"] else ""
                self.assertEqual(b["k"], want, b["tcId"])

    def test_sizes(self):
        data = load(TLS)
        for t in group_tests(data, "HybridDecaps"):
            self.assertEqual(len(t["seed"]), 128)
            if t["result"] == "valid":
                self.assertEqual(len(t["share"]), 2 * (1088 + 32))
                self.assertEqual(len(t["k"]), 128)
        for t in group_tests(data, "HybridEncaps"):
            if t["result"] == "valid":
                self.assertEqual(len(t["client_share"]), 2 * (1184 + 32))
                self.assertEqual(len(t["server_share"]), 2 * (1088 + 32))
                self.assertEqual(len(t["k"]), 128)
        for t in group_tests(load(SSH), "HybridDecaps"):
            if t["result"] == "valid":
                self.assertEqual(len(t["k"]), 64)

    def test_every_kind_of_invalid_input_is_there(self):
        flags = {f for g in load(TLS)["testGroups"] for t in g["tests"]
                 if t["result"] == "invalid" for f in t["flags"]}
        self.assertEqual(flags, {"LowOrderPublic", "ShortShare", "LongShare", "ModulusOverflow"})
        rejections = [t for t in group_tests(load(TLS), "HybridDecaps")
                      if "ImplicitRejection" in t["flags"]]
        self.assertEqual(len(rejections), 4)
        self.assertTrue(all(t["result"] == "valid" for t in rejections))


if __name__ == "__main__":
    unittest.main()
