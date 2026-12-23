"""Which end-to-end jobs a self-test run needs (tests/select_examples.py)."""

import json
import re
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "tests"))
import select_examples as se  # noqa: E402

EXPECTED = "tests/expected.json"
AUTOFIX = "tests/autofix_expected.json"


def expected_text(**entries):
    return json.dumps({"_comment": "c", **entries})


class SelectTest(unittest.TestCase):
    def select(self, changed, expected_changes=None, event="pull_request"):
        return se.select(event, changed, expected_changes or {})

    def test_other_events_always_run_everything(self):
        for event in ("push", "merge_group", "workflow_call", "workflow_dispatch"):
            with self.subTest(event=event):
                self.assertEqual(self.select(["docs/usage.md"], event=event),
                                 ("full", se.FULL_MATRIX, True))

    def test_documentation_only_runs_no_end_to_end_job(self):
        scope, matrix, core = self.select(["docs/usage.md", "README.md", "LICENSE",
                                           "changelog.d/x.added.md"])
        self.assertEqual((scope, core), ("none", False))
        self.assertTrue(matrix, "an empty matrix is an error even for a skipped job")

    def test_code_and_infrastructure_run_everything(self):
        # Every module in checks/, not only the entry point: a change to
        # dockerops.py or pq_probes.py can change any example's result.
        for path in ("checks/pqassay.py", "checks/dockerops.py", "checks/pq_probes.py",
                     "reference/Dockerfile", "action.yml",
                     "tests/run_examples.py", "tests/select_examples.py",
                     ".github/workflows/self-test.yml", "schema/pqassay.schema.json",
                     "examples/README.md", "docs/../checks/x.py"):
            with self.subTest(path=path):
                self.assertEqual(self.select([path, "examples/kat-good/main.go"])[0], "full")

    def test_an_example_runs_alone_in_its_group(self):
        scope, matrix, core = self.select(["examples/nginx-good-migration/nginx.conf",
                                           "docs/languages.md"])
        self.assertEqual(scope, "subset")
        self.assertEqual(matrix, [{"group": "tls-server", "shard": "1/1",
                                   "only": "nginx-good-migration"}])
        self.assertFalse(core)

    def test_examples_of_several_groups(self):
        _, matrix, _ = self.select(["examples/kat-good/main.go",
                                    "examples/client-good-migration/client.c",
                                    "examples/nginx-good-migration/nginx.conf",
                                    "examples/haproxy-good/haproxy.cfg"])
        self.assertEqual(sorted(matrix, key=lambda e: e["group"]), [
            {"group": "kat", "shard": "1/1", "only": "kat-good"},
            {"group": "tls-client", "shard": "1/1", "only": "client-good-migration"},
            {"group": "tls-server", "shard": "1/1", "only": "haproxy-good,nginx-good-migration"},
        ])

    def test_an_example_used_by_an_action_job_runs_the_action_jobs(self):
        for name in ("kat-good", "client-hostile-output", "nginx-weak-flat-list",
                     "policy-cnsa-good", "good-migration", "broken-no-fallback"):
            with self.subTest(example=name):
                scope, _, core = self.select([f"examples/{name}/pqassay.yml"])
                self.assertEqual((scope, core), ("subset", True))

    def test_changed_expectations_select_their_examples(self):
        old = expected_text(**{"haproxy-good": {"exit": 0}, "good-migration/pqassay.strict.yml":
                               {"exit": 0}, "kat-good": {"exit": 0}})
        new = expected_text(**{"haproxy-good": {"exit": 1}, "good-migration/pqassay.strict.yml":
                               {"exit": 1}, "kat-good": {"exit": 0}})
        scope, matrix, _ = self.select([EXPECTED], {EXPECTED: (old, new)})
        self.assertEqual(scope, "subset")
        self.assertEqual(matrix, [{"group": "tls-server", "shard": "1/1",
                                   "only": "good-migration,haproxy-good"}])

    def test_only_an_expectation_comment_changed_runs_everything(self):
        old, new = expected_text(a={"exit": 0}), json.dumps({"_comment": "d", "a": {"exit": 0}})
        self.assertEqual(self.select([EXPECTED], {EXPECTED: (old, new)})[0], "full")

    def test_verified_fix_expectations_select_their_examples(self):
        old = json.dumps({"_comment": "c", "verify": ["haproxy-good"],
                          "changes": {"kat-good": {"a": 1}}})
        new = json.dumps({"_comment": "c", "verify": ["haproxy-good", "caddy-good"],
                          "changes": {"kat-good": {"a": 2}}})
        _, matrix, _ = self.select([AUTOFIX], {AUTOFIX: (old, new)})
        self.assertEqual(sorted(e["only"] for e in matrix), ["caddy-good", "kat-good"])

    def test_a_removed_or_unknown_example_runs_everything(self):
        self.assertEqual(self.select(["examples/no-such-example/pqassay.yml"])[0], "full")
        old = expected_text(**{"gone-example": {"exit": 0}})
        self.assertEqual(self.select([EXPECTED], {EXPECTED: (old, expected_text())})[0], "full")

    def test_every_example_has_a_group(self):
        for config in sorted((ROOT / "examples").glob("*/pqassay*.yml")):
            with self.subTest(example=config.parent.name):
                self.assertTrue(se.example_groups(config.parent.name))


class WorkflowTest(unittest.TestCase):
    def setUp(self):
        self.text = (ROOT / ".github" / "workflows" / "self-test.yml").read_text()

    def job(self, name):
        start = self.text.index(f"\n  {name}:\n")
        end = re.search(r"\n  [a-z][a-z0-9-]*:\n", self.text[start + 1:])
        return self.text[start:start + 1 + end.start()] if end else self.text[start:]

    def test_examples_group_uses_the_selected_matrix(self):
        job = self.job("examples-group")
        self.assertIn("matrix: ${{ fromJSON(needs.changes.outputs.matrix) }}", job)
        self.assertIn('--only "$ONLY"', job)

    def test_the_required_check_knows_every_skippable_job(self):
        required = self.job("required")
        gated = [name for name in re.findall(r"(?m)^  ([a-z][a-z0-9-]*):$", self.text)
                 if "needs.changes.outputs.core == 'true'" in self.job(name)]
        self.assertGreater(len(gated), 4)
        for name in gated:
            with self.subTest(job=name):
                self.assertIn(f'"{name}"', required)

    def test_the_workflows_examples_exist(self):
        names = se.workflow_examples()
        self.assertGreater(len(names), 4)
        for name in names:
            with self.subTest(example=name):
                self.assertTrue((ROOT / "examples" / name).is_dir())


if __name__ == "__main__":
    unittest.main()
