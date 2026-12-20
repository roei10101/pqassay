"""Sharding of the end-to-end examples (tests/run_examples.py --shard)."""

import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "tests"))
import run_examples  # noqa: E402
import select_examples  # noqa: E402


class ShardTest(unittest.TestCase):
    def setUp(self):
        self.configs = sorted((ROOT / "examples").glob("*/pqassay*.yml"))
        self.server = [c for c in self.configs
                       if "server" in run_examples.config_sections(c)]

    def test_shards_cover_every_config_exactly_once(self):
        for count in (1, 2, 4, 7):
            shards = [run_examples.select_shard(self.server, i, count)
                      for i in range(1, count + 1)]
            flat = [c for shard in shards for c in shard]
            self.assertEqual(sorted(flat), sorted(self.server), count)
            self.assertEqual(len(flat), len(set(flat)), count)

    def test_an_example_stays_in_one_shard(self):
        shards = [run_examples.select_shard(self.configs, i, 4) for i in range(1, 5)]
        owners = {}
        for i, shard in enumerate(shards):
            for c in shard:
                owners.setdefault(c.parent.name, set()).add(i)
        self.assertTrue(all(len(o) == 1 for o in owners.values()))

    def test_shards_are_balanced_by_example(self):
        counts = [len({c.parent.name for c in run_examples.select_shard(self.server, i, 4)})
                  for i in range(1, 5)]
        self.assertLessEqual(max(counts) - min(counts), 1, counts)

    def test_the_full_run_has_every_shard_of_every_group(self):
        by_group = {}
        for entry in select_examples.FULL_MATRIX:
            index, count = entry["shard"].split("/")
            by_group.setdefault(entry["group"], set()).add((int(index), int(count)))
            self.assertEqual(entry["only"], "")
        self.assertEqual(set(by_group), set(run_examples.GROUPS))
        for group, shards in by_group.items():
            counts = {count for _, count in shards}
            self.assertEqual(len(counts), 1, group)
            count = counts.pop()
            self.assertEqual({i for i, _ in shards}, set(range(1, count + 1)), group)

    def test_mismatch_details_explain_only_the_differing_checks(self):
        result = {"checks": [
            {"id": "client.interop", "status": "pass", "summary": "fine", "details": ""},
            {"id": "client.peer.java27-default", "status": "fail",
             "summary": "The application could not connect.",
             "details": "TLS connection failed: timed out\n" + "x" * 5000},
        ]}
        lines = run_examples.mismatch_details(
            result, {"client.interop": "pass", "client.peer.java27-default": "pass"})
        text = "\n".join(lines)
        self.assertIn("client.peer.java27-default is fail, expected pass:", text)
        self.assertIn("TLS connection failed: timed out", text)
        self.assertNotIn("client.interop", text)
        self.assertLess(len(text), run_examples.MISMATCH_DETAIL_CHARS + 200)

    def test_mismatch_details_include_the_probe_evidence(self):
        result = {"checks": [
            {"id": "client.interop", "status": "fail",
             "summary": "The application did not start a TLS handshake.", "details": "",
             "probe": {"errors": ["the server never received a ClientHello from the application"],
                       "app_exit": -1,
                       "app_output": "\n".join(f"line {i}" for i in range(30))}},
        ]}
        text = "\n".join(run_examples.mismatch_details(result, {"client.interop": "pass"}))
        self.assertIn("errors: the server never received a ClientHello", text)
        self.assertIn("application exit code: -1", text)
        self.assertIn("line 29", text)
        self.assertNotIn("line 19\n", text)

    def test_duplicate_check_ids_are_reported_once_each(self):
        result = {"checks": [{"id": "server.interop"}, {"id": "server.policy-signature"},
                             {"id": "server.policy-signature"}, {"id": "server.interop"},
                             {"id": "server.policy-signature"}]}
        self.assertEqual(run_examples.duplicate_check_ids(result),
                         ["server.policy-signature", "server.interop"])
        self.assertEqual(run_examples.duplicate_check_ids({"checks": [{"id": "a"}]}), [])

    def test_parse_shard(self):
        self.assertEqual(run_examples.parse_shard("2/4"), (2, 4))
        for bad in ("0/4", "5/4", "x", "1/0", "1"):
            with self.assertRaises(ValueError, msg=bad):
                run_examples.parse_shard(bad)


class NoResultTest(unittest.TestCase):
    def test_tail_lines(self):
        text = "".join(f"line {i}\n" for i in range(100))
        self.assertEqual(run_examples.tail_lines(text, 2), ["line 98", "line 99"])
        self.assertEqual(run_examples.tail_lines("", 5), [])
        self.assertEqual(run_examples.tail_lines(None, 5), [])

    def test_a_missing_result_is_reported_not_raised(self):
        source = (Path(run_examples.__file__)).read_text()
        reading = source.index("result = json.loads(out.read_text())")
        self.assertIn("if not out.is_file():", source[reading - 800:reading])


if __name__ == "__main__":
    unittest.main()
