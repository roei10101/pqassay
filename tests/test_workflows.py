"""Supply-chain rules for this repository's workflows and actions.

Every third-party action must be pinned to a full commit SHA: a tag can be
moved to other code, and action.yml runs inside users' workflows.
Dependabot (.github/dependabot.yml) keeps the pins current.
"""

import re
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
USES_RE = re.compile(r"^\s*(?:-\s+)?uses:\s*([^\s#]+)", re.M)
PINNED_RE = re.compile(r"^[\w.-]+/[\w./-]+@[0-9a-f]{40}$")


def action_files():
    files = sorted((ROOT / ".github" / "workflows").glob("*.yml"))
    files += sorted(ROOT.glob("**/action.yml"))
    return [f for f in files if "examples" not in f.parts]


class PinnedActionsTest(unittest.TestCase):
    def test_every_third_party_action_is_pinned_by_sha(self):
        files = action_files()
        self.assertGreater(len(files), 4)
        for path in files:
            for ref in USES_RE.findall(path.read_text()):
                if ref.startswith("./"):
                    continue  # this repository's own code at the same commit
                with self.subTest(file=str(path.relative_to(ROOT)), uses=ref):
                    self.assertRegex(ref, PINNED_RE)

    def test_workflows_default_to_read_only_tokens(self):
        for path in sorted((ROOT / ".github" / "workflows").glob("*.yml")):
            text = path.read_text()
            with self.subTest(file=path.name):
                self.assertRegex(text, r"(?m)^permissions:", "no top-level permissions block")
                self.assertNotRegex(text, r"(?m)^permissions:\s*write-all")


if __name__ == "__main__":
    unittest.main()


class RequiredCheckTest(unittest.TestCase):
    """The "required checks" job of self-test.yml is the check that branch
    protection and the merge queue require, so it must wait for every other
    job; a job missing from its needs could fail without blocking a merge."""

    def setUp(self):
        self.text = (ROOT / ".github" / "workflows" / "self-test.yml").read_text()

    def test_required_job_needs_every_other_job(self):
        jobs_section = self.text[self.text.index("\njobs:\n"):]
        jobs = re.findall(r"(?m)^  ([a-z][a-z0-9-]*):$", jobs_section)
        required = jobs_section[jobs_section.index("\n  required:\n"):]
        needs_block = re.search(r"(?ms)^    needs:\n((?:      - [a-z0-9-]+\n)+)", required)
        self.assertIsNotNone(needs_block, "required job has no needs list")
        needs = re.findall(r"- ([a-z0-9-]+)", needs_block.group(1))
        self.assertEqual(sorted(needs), sorted(j for j in jobs if j != "required"))

    def test_merge_queue_runs_the_self_test(self):
        on_section = self.text[self.text.index("\non:\n"):self.text.index("\njobs:\n")]
        self.assertRegex(on_section, r"(?m)^  merge_group:")


class ConcurrencyTest(unittest.TestCase):
    """Superseded pull request runs are cancelled; runs of main, the merge
    queue and releases never are, not even while pending."""

    def test_self_test_cancels_only_pull_request_runs(self):
        text = (ROOT / ".github" / "workflows" / "self-test.yml").read_text()
        block = re.search(r"(?ms)^concurrency:\n(.*?)\n(?=\S)", text)
        self.assertIsNotNone(block, "no top-level concurrency block")
        body = " ".join(block.group(1).split())
        self.assertIn("cancel-in-progress: ${{ github.event_name == 'pull_request' }}", body)
        # Outside pull requests every run has a group of its own.
        self.assertIn("format('pr-{0}', github.event.pull_request.number) || github.run_id",
                      body)


class ExampleJobTimeoutTest(unittest.TestCase):
    """A docker build that stalls must fail with its own error (which shows
    the end of its build log) before the job's timeout cancels the job and
    discards both."""

    def test_example_jobs_outlast_one_stalled_build(self):
        import sys
        sys.path.insert(0, str(ROOT / "checks"))
        import pqassay
        text = (ROOT / ".github" / "workflows" / "self-test.yml").read_text()
        start = text.index("\n  examples-group:\n") + len("\n  examples-group:\n")
        end = re.compile(r"(?m)^  [a-z][a-z0-9-]*:$").search(text, start).start()
        job = text[start:end]
        minutes = int(re.search(r"(?m)^    timeout-minutes: (\d+)$", job).group(1))
        # Images are built before any example runs, so a build can stall at
        # most a few minutes into the job; leave room for those and for
        # reporting the error.
        self.assertGreaterEqual(minutes * 60, pqassay.BUILD_TIMEOUT_S + 5 * 60)
