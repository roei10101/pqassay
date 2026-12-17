#!/usr/bin/env python3
"""Print GitHub workflow annotations for a failed pqlitmus result.

Reads the JSON result of checks/pqlitmus.py and, if the migration failed,
prints one ::warning annotation per configuration line the report lists
under "Where to look", so the lines show up in the pull request's
"Files changed" view.

The action runs pqlitmus itself with workflow commands turned off, because
its output contains text from the pull request. This script runs after
that, prints only pqlitmus's own message, and escapes everything taken from
the result (file names come from the pull request) as workflow command
data, so nothing in it can end or inject a command.
"""

import json
import re
import sys
from pathlib import Path

# GitHub shows at most 10 warning annotations per step.
MAX_ANNOTATIONS = 10
HINT_RE = re.compile(r"^(?P<path>[^\r\n]+?):(?P<line>\d+): ")


def escape_data(text: str) -> str:
    return text.replace("%", "%25").replace("\r", "%0D").replace("\n", "%0A")


def escape_property(text: str) -> str:
    return escape_data(text).replace(":", "%3A").replace(",", "%2C")


def annotations(result: dict) -> list[str]:
    if result.get("overall") != "fail":
        return []
    failed = [c.get("title", c.get("id", "?")) for c in result.get("checks", [])
              if c.get("status") == "fail"]
    if not failed:
        return []
    what = failed[0] if len(failed) == 1 else f"{failed[0]} and {len(failed) - 1} more"
    message = (f"pqlitmus: {len(failed)} check(s) failed ({what}). This line looks like key "
               "exchange configuration; see the pqlitmus report in the job summary.")
    out = []
    for hint in result.get("config_hints", []):
        m = HINT_RE.match(str(hint))
        if not m:
            continue
        path = m.group("path")
        if path.startswith("/") or ".." in Path(path).parts:
            continue  # only paths inside the repository can be annotated
        out.append(f"::warning file={escape_property(path)},line={int(m.group('line'))},"
                   f"title=pqlitmus::{escape_data(message)}")
        if len(out) >= MAX_ANNOTATIONS:
            break
    return out


def main(argv: list[str]) -> int:
    if len(argv) != 2:
        print("usage: annotate.py RESULT_JSON", file=sys.stderr)
        return 2
    try:
        result = json.loads(Path(argv[1]).read_text(encoding="utf-8"))
    except (OSError, ValueError) as exc:
        print(f"pqlitmus annotations skipped: {exc}", file=sys.stderr)
        return 0
    for line in annotations(result if isinstance(result, dict) else {}):
        print(line)
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
