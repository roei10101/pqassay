#!/usr/bin/env python3
"""Choose which end-to-end jobs of the self-test a run needs.

Pushes to main, merge queue runs and the release workflow always run every
example and every end-to-end job: nothing lands on main without the full
set passing. A pull request runs only what its change can affect:

- documentation only (docs/, top-level *.md, LICENSE): no end-to-end job;
- only files of examples (examples/<name>/...) and their entries in
  tests/expected.json or tests/autofix_expected.json: those examples, in
  one job per role, and the action-* jobs only if one of them uses a
  changed example;
- anything else (the checks, the reference images, the action, the tests,
  the workflows, ...): everything, as on main.

The unit tests run on every event. Writes "scope" (full, subset or none),
"matrix" (the examples-group matrix as JSON) and "core" (true when the
mutation corpora and action-* jobs must run) to $GITHUB_OUTPUT, or prints
them when it is not set.
"""

import argparse
import json
import os
import re
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "tests"))
import run_examples  # noqa: E402

# Jobs per group in the full example run (tests/run_examples.py --shard).
# The TLS server and client roles have by far the most examples, so they
# are split. Sized from the job logs of main 529ed96 with examples running
# as soon as their images are built: about 470 s for the slowest TLS
# server shard at 6 (650 s at 4) and 310 s for a TLS client shard at 2
# (570 s at 1).
SHARDS = {"tls-server": 6, "tls-client": 2, "ssh-server": 1, "ssh-client": 1, "kat": 1,
          "load-balancers": 1}
# Every job of the full example run.
FULL_MATRIX = [{"group": group, "shard": f"{index}/{count}", "only": ""}
               for group, count in SHARDS.items() for index in range(1, count + 1)]
DOCS_RE = re.compile(r"^(docs/.+|changelog\.d/.+\.md|[^/]+\.md|LICENSE)$")
EXAMPLE_RE = re.compile(r"^examples/([^/]+)/.+$")
EXPECTED_FILES = ("tests/expected.json", "tests/autofix_expected.json")
# How workflows name the examples they use directly.
WORKFLOW_EXAMPLE_RE = re.compile(r"examples/([a-z0-9][a-z0-9-]*)|\bexample: ([a-z0-9][a-z0-9-]*)")


def example_of(key):
    """The example directory of a tests/expected.json key ('<example>' or
    '<example>/<file>')."""
    return key.split("/", 1)[0]


def expectation_entries(path, text):
    """{key: entry} of an expectation file, keyed by example key.

    tests/expected.json maps each key to its expected result;
    tests/autofix_expected.json lists the examples whose fix is verified
    end to end ("verify") and maps examples to their expected change
    ("changes").
    """
    if text is None:
        return {}
    data = json.loads(text)
    if path == "tests/expected.json":
        return {key: entry for key, entry in data.items() if not key.startswith("_")}
    entries = {}
    for key in data.get("verify", []):
        entries[("verify", key)] = True
    for key, entry in data.get("changes", {}).items():
        entries[("changes", key)] = entry
    return entries


def changed_examples(path, old, new):
    """Examples whose entries differ between two texts of an expectation file."""
    a, b = expectation_entries(path, old), expectation_entries(path, new)
    keys = {item for item in set(a) | set(b) if a.get(item) != b.get(item)}
    return {example_of(key[1] if isinstance(key, tuple) else key) for key in keys}


def example_groups(name):
    """The run_examples groups that run the configs of an example."""
    sections = set()
    for config in sorted((ROOT / "examples" / name).glob("pqassay*.yml")):
        sections |= run_examples.config_sections(config)
    return [group for group, section in run_examples.GROUPS.items() if section in sections]


def workflow_examples():
    """Examples that the workflows use directly (the action-* jobs)."""
    names = set()
    for path in (ROOT / ".github" / "workflows").glob("*.yml"):
        for a, b in WORKFLOW_EXAMPLE_RE.findall(path.read_text()):
            names.add(a or b)
    return names


def select(event, changed, expected_changes):
    """(scope, matrix, core) for a run.

    changed: the paths the pull request changes; expected_changes: for each
    file of EXPECTED_FILES that changed, the (old text, new text) pair.
    """
    full = ("full", FULL_MATRIX, True)
    # git prints normalized paths; anything else is not trusted to be what
    # it looks like.
    if event != "pull_request" or not changed or any(".." in path.split("/") for path in changed):
        return full
    if all(DOCS_RE.match(path) for path in changed):
        # The matrix is unused (the job is skipped) but must not be empty.
        return ("none", FULL_MATRIX, False)
    examples = set()
    for path in changed:
        match = EXAMPLE_RE.match(path)
        if match:
            examples.add(match.group(1))
        elif path in EXPECTED_FILES:
            examples |= changed_examples(path, *expected_changes[path])
        elif not DOCS_RE.match(path):
            return full
    if not examples:
        return full  # e.g. only an expectation file's comment changed
    by_group = {}
    for name in sorted(examples):
        groups = example_groups(name)
        if not groups:
            # A removed or renamed example, or one without a config: the
            # full run checks that examples and expectations still agree.
            return full
        for group in groups:
            by_group.setdefault(group, []).append(name)
    matrix = [{"group": group, "shard": "1/1", "only": ",".join(names)}
              for group, names in by_group.items()]
    core = bool(examples & workflow_examples())
    return ("subset", matrix, core)


def git(*args):
    return subprocess.run(["git", *args], cwd=ROOT, check=True, capture_output=True,
                          text=True).stdout


def show(rev, path):
    """A file's text at a revision, None if it does not exist there."""
    try:
        return git("show", f"{rev}:{path}")
    except subprocess.CalledProcessError:
        return None


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--event", default=os.environ.get("GITHUB_EVENT_NAME", ""),
                    help="the workflow event (default: $GITHUB_EVENT_NAME)")
    ap.add_argument("--base", default="HEAD^1",
                    help="the revision to compare with; on a pull request the "
                         "checked-out merge commit's first parent is the base (default: HEAD^1)")
    args = ap.parse_args(argv)
    changed, expected_changes = [], {}
    if args.event == "pull_request":
        changed = git("diff", "--name-only", "--no-renames", args.base, "HEAD").split()
        for path in EXPECTED_FILES:
            if path in changed:
                expected_changes[path] = (show(args.base, path), show("HEAD", path))
    scope, matrix, core = select(args.event, changed, expected_changes)
    lines = [f"scope={scope}", f"matrix={json.dumps({'include': matrix})}",
             f"core={'true' if core else 'false'}"]
    out = os.environ.get("GITHUB_OUTPUT")
    if out:
        with open(out, "a", encoding="utf-8") as fh:
            fh.write("\n".join(lines) + "\n")
    print("\n".join(lines))
    if scope == "subset":
        print("pull request changes examples only: "
              + "; ".join(f"{e['group']}: {e['only']}" for e in matrix))
    return 0


if __name__ == "__main__":
    sys.exit(main())
