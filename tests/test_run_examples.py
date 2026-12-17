"""Sharding of the end-to-end examples (tests/run_examples.py --shard)."""

import re
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "tests"))
import run_examples  # noqa: E402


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

    def test_the_workflow_runs_every_shard_of_every_group(self):
        text = (ROOT / ".github" / "workflows" / "self-test.yml").read_text()
        entries = re.findall(r"\{group: ([a-z-]+), shard: (\d+)/(\d+)\}", text)
        by_group = {}
        for group, index, count in entries:
            by_group.setdefault(group, set()).add((int(index), int(count)))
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

    def test_no_cache_without_a_builder(self):
        from unittest import mock
        with mock.patch.object(run_examples, "BUILDER", ""):
            self.assertEqual(run_examples.cache_args("pqassay-example/x"), [])

    def test_cache_is_scoped_per_example_and_never_fails_a_build(self):
        from unittest import mock
        with mock.patch.object(run_examples, "BUILDER", "builder-1"), \
                mock.patch.object(run_examples, "CACHE", "gha"):
            args = run_examples.cache_args("pqassay-example/kotlin-spring-boot-good")
        self.assertEqual(args[:3], ["--builder", "builder-1", "--load"])
        self.assertIn("type=gha,scope=example-kotlin-spring-boot-good", args)
        cache_to = args[args.index("--cache-to") + 1]
        self.assertIn("mode=max", cache_to)
        self.assertIn("ignore-error=true", cache_to)

    def test_parse_shard(self):
        self.assertEqual(run_examples.parse_shard("2/4"), (2, 4))
        for bad in ("0/4", "5/4", "x", "1/0", "1"):
            with self.assertRaises(ValueError, msg=bad):
                run_examples.parse_shard(bad)


if __name__ == "__main__":
    unittest.main()
