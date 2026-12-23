"""Regenerate the "changes" map of tests/autofix_expected.json.

Every failing example in tests/expected.json must list the exact change
pqassay proposes for it (ExampleChangesTest compares them). When you add or
change a failing example, run:

    python3 tests/update_autofix_expected.py

and review the diff: it is the fix pqassay will suggest to users. The
"verify" map (examples run end to end with --suggest-fixes) is kept as is.
With --check the file is left untouched and the exit status is 1 if it is
out of date.
"""

import argparse
import json
import os
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "checks"))

import pqassay  # noqa: E402
import autofix  # noqa: E402

EXPECTED_FILE = ROOT / "tests" / "autofix_expected.json"
EXAMPLES_FILE = ROOT / "tests" / "expected.json"


def failed_result(checks: dict, root_causes: dict | None = None) -> dict:
    """A result with these check statuses; the role is the id's prefix.
    root_causes ({check id: cause}, from an expected.json row) sets
    probe.root_cause, which run_examples.py checks against real runs."""
    root_causes = root_causes or {}

    def probe(cid: str) -> dict:
        found = {"role": cid.split(".")[0]}
        if cid in root_causes:
            found["root_cause"] = root_causes[cid]
        return found
    return {"overall": "fail" if "fail" in checks.values() else "pass",
            "checks": [{"id": cid, "status": status, "probe": probe(cid)}
                       for cid, status in checks.items()]}


def example_config(key: str) -> "pqassay.Config":
    """The config of an expected.json key ("example" or "example/file.yml"),
    with paths relative to the repository root."""
    example, _, name = key.partition("/")
    return pqassay.load_config(Path("examples") / example / (name or "pqassay.yml"))


def examples() -> dict:
    return {k: v for k, v in json.loads(EXAMPLES_FILE.read_text()).items()
            if not k.startswith("_")}


def changes_for(key: str, checks: dict, root_causes: dict | None = None) -> list:
    return [{"path": c.path, "line": c.start_line, "template": c.template, "new": c.new}
            for c in autofix.find_changes(example_config(key),
                                          failed_result(checks, root_causes))]


def expected_changes() -> dict:
    """The change proposed for every failing example that gets one, in the
    order of tests/expected.json. Must run from the repository root."""
    out = {}
    for key, want in examples().items():
        if want["exit"] == 1:
            changes = changes_for(key, want["checks"], want.get("root_causes"))
            if changes:
                out[key] = changes
    return out


def render(data: dict) -> str:
    return json.dumps(data, indent=2, ensure_ascii=False) + "\n"


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--check", action="store_true",
                        help="do not write; exit 1 if the file is out of date")
    args = parser.parse_args(argv)
    os.chdir(ROOT)
    current = EXPECTED_FILE.read_text()
    data = json.loads(current)
    data["changes"] = expected_changes()
    updated = render(data)
    if updated == current:
        print("tests/autofix_expected.json is up to date")
        return 0
    if args.check:
        print("tests/autofix_expected.json is out of date; run "
              "python3 tests/update_autofix_expected.py and review the diff")
        return 1
    EXPECTED_FILE.write_text(updated)
    print("updated tests/autofix_expected.json; review the diff before committing")
    return 0


if __name__ == "__main__":
    sys.exit(main())
