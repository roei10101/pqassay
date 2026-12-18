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
            if re.search(r"(?m)^on:\n  workflow_call:\n(?!  \S)", text) and \
                    not re.search(r"(?m)^  (push|pull_request\w*|schedule|workflow_dispatch|release):", text):
                # Called only by other workflows: it inherits the caller's
                # token, and a permissions block asking for more than the
                # caller grants would fail the caller's workflow.
                with self.subTest(file=path.name):
                    self.assertNotRegex(text, r"(?m)^permissions:")
                continue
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


class ReusableWorkflowPermissionsTest(unittest.TestCase):
    """A job that calls one of this repository's workflows must grant every
    permission that workflow asks for: GitHub refuses to start the whole run
    otherwise (startup_failure), even when the job that asks is skipped."""

    PERM_RE = re.compile(r"(?m)^(\s*)permissions:\n((?:\1  [a-z-]+: (?:read|write)\n)+)")

    @classmethod
    def granted(cls, block):
        return {k for k, v in re.findall(r"([a-z-]+): (read|write)", block) if v == "write"}

    def test_callers_grant_what_called_workflows_ask_for(self):
        workflows = ROOT / ".github" / "workflows"
        checked = 0
        for path in sorted(workflows.glob("*.yml")):
            text = path.read_text()
            jobs = text[text.index("\njobs:\n"):]
            top = re.search(r"(?m)^permissions:\n((?:  [a-z-]+: (?:read|write)\n)+)", text)
            top_writes = self.granted(top.group(1)) if top else set()
            for job, body in re.findall(r"(?ms)^  ([a-z][a-z0-9-]*):\n(.*?)(?=^  [a-z][a-z0-9-]*:\n|\Z)", jobs):
                called = re.search(r"(?m)^    uses: \./\.github/workflows/([\w.-]+)", body)
                if not called:
                    continue
                checked += 1
                own = re.search(r"(?m)^    permissions:\n((?:      [a-z-]+: (?:read|write)\n)+)", body)
                grants = self.granted(own.group(1)) if own else top_writes
                callee = (workflows / called.group(1)).read_text()
                asks = set()
                for _, block in self.PERM_RE.findall(callee):
                    asks |= self.granted(block)
                with self.subTest(caller=f"{path.name}:{job}", callee=called.group(1)):
                    self.assertEqual(asks - grants, set())
        self.assertGreater(checked, 0)
