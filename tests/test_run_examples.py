"""Sharding of the end-to-end examples (tests/run_examples.py --shard)."""

import sys
import threading
import time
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

    def test_fix_details_say_why_a_fix_was_not_verified(self):
        # Found in CI: deno-broken-2.4.1 ended with fix=not-verified on a
        # slow runner and the log did not say why.
        fixes = {"status": "not-verified",
                 "message": "the changed application could not be checked: the application "
                            "did not accept TCP connections on port 8443 within 60 seconds",
                 "verification": {"overall": "error", "seconds": 64, "checks": [
                     {"id": "server.interop", "before": "fail", "after": "pass"},
                     {"id": "server.downgrade", "before": "fail", "after": "warn"}]},
                 "error_output": [f"line {i}" for i in range(15)]}
        text = "\n".join(run_examples.fix_details(fixes))
        self.assertIn("fix message: the changed application could not be checked", text)
        self.assertIn("fix verification: overall error after 64s", text)
        self.assertIn("server.downgrade: fail -> warn", text)
        self.assertNotIn("server.interop", text)
        self.assertIn("line 14", text)
        self.assertNotIn("line 4\n", text)
        self.assertEqual(run_examples.fix_details({"status": "verified"}), [])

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


class BuildThenRunTest(unittest.TestCase):
    def test_a_run_starts_while_a_slower_build_is_still_going(self):
        slow_build_may_end = threading.Event()
        order = []

        def slow():
            # Ends only after the fast example has run, so this deadlocks
            # (and times out) if runs wait for every build.
            if not slow_build_may_end.wait(10):
                return "the fast example never ran during the slow build"
            order.append("slow built")
            return None

        def run_fast():
            order.append("fast ran")
            slow_build_may_end.set()
            return True

        errors, results = run_examples.build_then_run(
            {"slow": slow, "fast": lambda: None},
            [({"slow"}, lambda: order.append("slow ran") or True), ({"fast"}, run_fast)],
            workers=2)
        self.assertEqual(errors, {})
        self.assertEqual(results, [True, True])
        self.assertEqual(order, ["fast ran", "slow built", "slow ran"])

    def test_runs_wait_for_every_build_they_need(self):
        built = set()

        def build(key):
            def fn():
                time.sleep(0.05 if key == "upstream" else 0)
                built.add(key)
            return fn

        seen = []
        errors, results = run_examples.build_then_run(
            {"app": build("app"), "upstream": build("upstream")},
            [({"app", "upstream"}, lambda: seen.append(set(built)) or "done")], workers=4)
        self.assertEqual((errors, results), ({}, ["done"]))
        self.assertEqual(seen, [{"app", "upstream"}])

    def test_a_failed_build_skips_only_its_runs(self):
        ran = []
        errors, results = run_examples.build_then_run(
            {"bad": lambda: "docker build failed for bad", "good": lambda: None},
            [({"bad"}, lambda: ran.append("bad")), ({"good"}, lambda: ran.append("good") or True),
             (set(), lambda: "no image")],
            workers=1)
        self.assertEqual(errors, {"bad": "docker build failed for bad"})
        self.assertEqual(results, [None, True, "no image"])
        self.assertEqual(ran, ["good"])

    def test_never_more_than_workers_at_once(self):
        lock = threading.Lock()
        active = [0]
        peak = [0]

        def busy(value=None):
            with lock:
                active[0] += 1
                peak[0] = max(peak[0], active[0])
            time.sleep(0.02)
            with lock:
                active[0] -= 1
            return value

        builds = {f"b{i}": busy for i in range(6)}
        runs = [({f"b{i % 6}"}, lambda: busy(True)) for i in range(12)]
        errors, results = run_examples.build_then_run(builds, runs, workers=3)
        self.assertEqual((errors, results), ({}, [True] * 12))
        self.assertLessEqual(peak[0], 3)

    def test_builds_done_is_reported_once_after_the_last_build(self):
        calls = []
        run_examples.build_then_run(
            {"a": lambda: calls.append("a"), "b": lambda: calls.append("b")},
            [({"a"}, lambda: True)], workers=1, on_builds_done=lambda: calls.append("done"))
        self.assertEqual(calls.count("done"), 1)
        self.assertGreater(calls.index("done"), max(calls.index("a"), calls.index("b")))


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


class ExampleImageTest(unittest.TestCase):
    def test_each_stage_gets_its_own_image(self):
        # The configs of one example share its Dockerfile; a config with
        # target: builds and runs that stage.
        example = run_examples.ROOT / "examples" / "openssl-server-target"
        self.assertEqual(run_examples.example_image(example / "pqassay.yml"),
                         "pqassay-example/openssl-server-target:release")
        self.assertEqual(run_examples.example_image(example / "pqassay.broken.yml"),
                         "pqassay-example/openssl-server-target:noble")
        self.assertEqual(run_examples.example_image(
            run_examples.ROOT / "examples" / "baseline" / "pqassay.yml"),
            "pqassay-example/baseline")


class ExampleBaseImageTest(unittest.TestCase):
    """CI builds every example and reference image. Docker Hub refuses or
    challenges runners at times (a 403 Cloudflare page from auth.docker.io
    on 2026-12-24), so no FROM line may pull from it without a fallback:
    Docker official images go through ARG PQASSAY_BASE_REGISTRY, which
    dockerops.build_image switches to another registry on such errors, and
    other Docker Hub images through mirror.gcr.io."""

    DIRECTORIES = ("examples", "reference", "demo", "tests/mutants")

    def test_no_base_image_comes_straight_from_docker_hub(self):
        sys.path.insert(0, str(ROOT / "checks"))
        import pq_dockerfile
        offenders = []
        for directory in self.DIRECTORIES:
            for path in sorted((ROOT / directory).rglob("*")):
                if not path.is_file() or not (path.name.startswith("Dockerfile")
                                              or path.name.endswith(".Dockerfile")):
                    continue
                names = set()
                for stage in pq_dockerfile.stages(path.read_text(encoding="utf-8")):
                    if self.from_docker_hub(stage.base, names):
                        offenders.append(f"{path.relative_to(ROOT)}: FROM {stage.base}")
                    if stage.name:
                        names.add(stage.name)
        self.assertEqual(offenders, [])

    @staticmethod
    def from_docker_hub(base: str, stages: set[str]) -> bool:
        """Whether a FROM reference pulls from Docker Hub: no registry host
        in its first path component (or docker.io itself), and not an
        earlier stage, scratch or a variable."""
        if base.lower() in stages or base == "scratch" or base.startswith("$"):
            return False
        first, _, rest = base.partition("/")
        if rest and ("." in first or ":" in first or first == "localhost"):
            return first in ("docker.io", "index.docker.io", "registry-1.docker.io")
        return True

    def test_the_check_tells_registries_apart(self):
        for base, expected in (("nginx:1.29", True), ("openresty/openresty:1.31", True),
                               ("docker.io/library/nginx", True),
                               ("mirror.gcr.io/openresty/openresty:1.31", False),
                               ("${PQASSAY_BASE_REGISTRY}/nginx:1.29", False),
                               ("localhost:5000/app", False), ("build", False),
                               ("scratch", False)):
            with self.subTest(base=base):
                self.assertEqual(self.from_docker_hub(base, {"build"}), expected)
