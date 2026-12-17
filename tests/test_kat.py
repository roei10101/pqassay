"""Unit tests for checks/kat.py (no Docker needed).

Run with: python3 -m unittest discover -s tests
"""

import json
import shutil
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "checks"))

import pqassay  # noqa: E402,F401  (registers the core module for kat)
import kat  # noqa: E402

VECTORS = kat.load_vectors()
CASES = kat.build_cases(VECTORS)
SUITES = {s.id: s for s in kat.SUITES}


def answer(case, **override):
    """The correct response for a case (from the vectors), with overrides."""
    if case.result == "invalid":
        resp = {"id": case.request["id"], "error": "rejected"}
    else:
        resp = {"id": case.request["id"], **case.expected}
    resp.update(override)
    return resp


def evaluate(suite_id, responses):
    return kat.evaluate(SUITES[suite_id], CASES, responses, 0, "")


class VectorTest(unittest.TestCase):
    def test_counts(self):
        counts = {s: sum(c.suite.id == s for c in CASES) for s in SUITES}
        self.assertEqual(counts, {"mlkem768-keygen": 100, "mlkem768-encaps": 265,
                                  "mlkem768-decaps": 201,
                                  "mlkem1024-keygen": 100, "mlkem1024-encaps": 269,
                                  "mlkem1024-decaps": 202,
                                  "mlkem512-keygen": 100, "mlkem512-encaps": 261,
                                  "mlkem512-decaps": 200, "x25519": 518,
                                  "x25519mlkem768-decaps": 24, "x25519mlkem768-encaps": 23,
                                  "mlkem768x25519-sha256-decaps": 24,
                                  "mlkem768x25519-sha256-encaps": 23})

    def test_every_size_has_its_own_operations(self):
        ops = {c.request["op"] for c in CASES}
        for size in (512, 768, 1024):
            self.assertLessEqual({f"mlkem{size}.{o}" for o in ("keygen", "encaps", "decaps")},
                                 ops)

    def test_unsupported_size_is_left_out(self):
        # A harness without ML-KEM-512 answers "unsupported": no check, no failure.
        responses = {c.request["id"]: {"id": c.request["id"], "unsupported": True}
                     for c in CASES if c.suite.id == "mlkem512-encaps"}
        self.assertIsNone(evaluate("mlkem512-encaps", responses))

    def test_requests_carry_the_vector_inputs(self):
        case = next(c for c in CASES if c.suite.id == "mlkem768-encaps" and c.tc_id == 2)
        self.assertEqual(set(case.request), {"id", "op", "ek", "m"})
        self.assertEqual(case.request["op"], "mlkem768.encaps")
        self.assertEqual(case.result, "invalid")
        self.assertIn("ModulusOverflow", case.flags)

    def test_modified_vector_file_is_refused(self):
        with tempfile.TemporaryDirectory() as tmp:
            copy = Path(tmp) / "v"
            shutil.copytree(kat.VECTOR_DIR, copy)
            path = copy / "x25519_test.json"
            data = json.loads(path.read_text())
            data["testGroups"][0]["tests"][0]["shared"] = "00" * 32
            path.write_text(json.dumps(data))
            with self.assertRaises(kat.VectorError):
                kat.load_vectors(copy)


class CombinerTest(unittest.TestCase):
    """The hybrid combiner suites (kat/vectors/combiner)."""

    def responses(self, suite_id, transform=None):
        out = {}
        for c in CASES:
            if c.suite.id != suite_id:
                continue
            resp = answer(c)
            if transform and "k" in resp:
                resp["k"] = transform(resp["k"])
            out[c.request["id"]] = resp
        return out

    def test_requests(self):
        decaps = next(c for c in CASES if c.suite.id == "x25519mlkem768-decaps")
        self.assertEqual(set(decaps.request), {"id", "op", "seed", "x25519_private", "share"})
        self.assertEqual(decaps.request["op"], "x25519mlkem768.decaps")
        encaps = next(c for c in CASES if c.suite.id == "mlkem768x25519-sha256-encaps")
        self.assertEqual(set(encaps.request),
                         {"id", "op", "client_share", "m", "x25519_private"})
        self.assertEqual(set(encaps.expected), {"server_share", "k"})

    def test_right_answers_pass(self):
        for suite in ("x25519mlkem768-decaps", "x25519mlkem768-encaps",
                      "mlkem768x25519-sha256-decaps", "mlkem768x25519-sha256-encaps"):
            result = evaluate(suite, self.responses(suite))
            self.assertEqual(result.status, "pass", suite)
            self.assertEqual(result.probe["peer"], "combiner")
            self.assertIn("OpenSSL 3.5", result.probe["peer_desc"])

    def test_swapped_order_fails(self):
        # X25519 secret first: the mistake the TLS combiner check exists for.
        def swap(k):
            return k[64:] + k[:64]
        result = evaluate("x25519mlkem768-decaps",
                          self.responses("x25519mlkem768-decaps", swap))
        self.assertEqual(result.status, "fail")
        self.assertIn("20 of 24 test vectors failed", result.summary)
        self.assertIn("wrong k", result.probe["errors"][0])

    def test_low_order_key_must_be_refused(self):
        responses = self.responses("mlkem768x25519-sha256-decaps")
        for c in CASES:
            if c.suite.id == "mlkem768x25519-sha256-decaps" and "LowOrderPublic" in c.flags:
                responses[c.request["id"]] = {"id": c.request["id"], "k": "00" * 32}
        result = evaluate("mlkem768x25519-sha256-decaps", responses)
        self.assertEqual(result.status, "fail")
        self.assertIn("2 invalid inputs accepted", result.summary)

    def test_label_names_combiner_vectors_only_when_used(self):
        wy = evaluate("x25519", {c.request["id"]: answer(c) for c in CASES
                                 if c.suite.id == "x25519"})
        comb = evaluate("x25519mlkem768-decaps", self.responses("x25519mlkem768-decaps"))
        self.assertNotIn("combiner", kat.vectors_label([wy]))
        self.assertIn("combiner", kat.vectors_label([wy, comb]))

    def test_modified_combiner_file_is_refused(self):
        with tempfile.TemporaryDirectory() as tmp:
            copy = Path(tmp) / "c"
            shutil.copytree(kat.COMBINER_DIR, copy)
            path = copy / "x25519mlkem768_test.json"
            data = json.loads(path.read_text())
            data["testGroups"][0]["tests"][0]["k"] = "00" * 64
            path.write_text(json.dumps(data))
            with self.assertRaises(kat.VectorError):
                kat.load_vectors(combiner_directory=copy)


class JudgeTest(unittest.TestCase):
    def setUp(self):
        x = [c for c in CASES if c.suite.id == "x25519"]
        self.valid = next(c for c in x if c.result == "valid")
        self.acceptable = next(c for c in x if c.result == "acceptable")
        self.invalid = next(c for c in CASES if c.result == "invalid")

    def test_right_answers(self):
        for case in (self.valid, self.acceptable, self.invalid):
            self.assertIsNone(kat.judge(case, answer(case)))

    def test_acceptable_may_be_rejected(self):
        self.assertIsNone(kat.judge(self.acceptable, {"error": "low order"}))

    def test_wrong_value(self):
        self.assertEqual(kat.judge(self.valid, answer(self.valid, shared="00" * 32)),
                         "wrong shared")

    def test_hex_case_does_not_matter(self):
        self.assertIsNone(kat.judge(self.valid, answer(
            self.valid, shared=self.valid.expected["shared"].upper())))

    def test_valid_input_rejected(self):
        self.assertTrue(kat.judge(self.valid, {"error": "nope"}).startswith("rejected a valid"))

    def test_invalid_input_accepted(self):
        self.assertTrue(kat.judge(self.invalid, {"k": "00"}).startswith("accepted"))

    def test_missing_and_unsupported(self):
        self.assertEqual(kat.judge(self.valid, None), "no response")
        self.assertEqual(kat.judge(self.valid, {"unsupported": True}), "unsupported")


class EvaluateTest(unittest.TestCase):
    def responses(self, suite_id, **override_by_tc):
        return {c.request["id"]: answer(c, **override_by_tc.get(c.tc_id, {}))
                for c in CASES if c.suite.id == suite_id}

    def test_all_right(self):
        result = evaluate("x25519", self.responses("x25519"))
        self.assertEqual((result.id, result.status), ("kat.x25519", "pass"))
        self.assertEqual(result.probe["passed"], 518)
        self.assertEqual(result.probe["role"], "kat")

    def test_failure_lists_test_ids(self):
        responses = self.responses("mlkem768-encaps")
        for c in CASES:
            if c.suite.id == "mlkem768-encaps" and "ModulusOverflow" in c.flags:
                responses[c.request["id"]] = {"id": c.request["id"], "c": "00", "k": "00"}
        result = evaluate("mlkem768-encaps", responses)
        self.assertEqual(result.status, "fail")
        self.assertIn("12 invalid inputs accepted", result.summary)
        self.assertTrue(result.probe["errors"][0].startswith("tcId 2 (invalid; ModulusOverflow)"))

    def test_unsupported_operation_is_not_reported(self):
        responses = {c.request["id"]: {"id": c.request["id"], "unsupported": True}
                     for c in CASES}
        self.assertIsNone(evaluate("x25519", responses))

    def test_partly_unsupported_fails(self):
        responses = self.responses("x25519")
        first = next(iter(responses))
        responses[first] = {"id": first, "unsupported": True}
        result = evaluate("x25519", responses)
        self.assertEqual(result.status, "fail")
        self.assertIn("supported for every input or for none", result.details)

    def test_missing_responses_fail(self):
        responses = self.responses("x25519")
        responses.pop(next(iter(responses)))
        result = evaluate("x25519", responses)
        self.assertEqual(result.status, "fail")
        self.assertIn("one JSON line per request", result.details)


if __name__ == "__main__":
    unittest.main()
