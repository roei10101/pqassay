#!/usr/bin/env python3
"""Check that every place that names the pqassay version agrees.

The version lives in checks/pqassay.py (TOOL_VERSION) and is repeated where
users copy it from: the README's status line and clone command, the quick
start's clone command, and the pinning example in docs/usage.md. A release
that bumps one and forgets another tells users to run an older version.

    python3 tools/check_version.py            # all places agree
    python3 tools/check_version.py 0.2.0      # ... and say 0.2.0 (release)

Exit code 0 when they agree, 1 otherwise.
"""

from __future__ import annotations

import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent

# (file, what it is, pattern with one group capturing the version)
PLACES = [
    ("checks/pqassay.py", "TOOL_VERSION", r'^TOOL_VERSION = "(\d+\.\d+\.\d+)"$'),
    ("README.md", "status line", r"\*\*Status: [a-z]+ \(v(\d+\.\d+\.\d+)\)\.\*\*"),
    ("README.md", "clone command", r"git clone --depth 1 --branch v(\d+\.\d+\.\d+) "),
    ("docs/quickstart.md", "clone command", r"git clone --depth 1 --branch v(\d+\.\d+\.\d+) "),
    ("docs/usage.md", "pinning example",
     r"roei10101/pqassay@<full commit SHA> +# v(\d+\.\d+\.\d+)"),
]


def versions(root: Path = ROOT) -> list[tuple[str, str | None]]:
    """(place, version found or None) for every entry of PLACES."""
    found = []
    for name, what, pattern in PLACES:
        text = (root / name).read_text(encoding="utf-8")
        matches = re.findall(pattern, text, re.M)
        if not matches:
            found.append((f"{name} ({what})", None))
        found += [(f"{name} ({what})", v) for v in matches]
    return found


def problems(expected: str | None = None, root: Path = ROOT) -> list[str]:
    found = versions(root)
    want = expected or next((v for _, v in found if v), None)
    out = []
    for place, version in found:
        if version is None:
            out.append(f"no version found in {place}")
        elif version != want:
            out.append(f"{place} says {version}, expected {want}")
    return out


def main(argv: list[str]) -> int:
    expected = argv[1] if len(argv) > 1 else None
    issues = problems(expected)
    for issue in issues:
        print(f"::error::{issue}")
    if not issues:
        print(f"version {expected or versions()[0][1]} is consistent")
    return 1 if issues else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
