"""The README's tables of action inputs and outputs must match action.yml.

Users copy input names and defaults from the README; an input added to,
renamed in or removed from action.yml without the README is a silent
documentation bug. action.yml is read with regular expressions because the
standard library has no YAML parser and its layout is fixed (two-space keys
under `inputs:` and `outputs:`).
"""

from __future__ import annotations

import re
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent


def action_section(name: str) -> dict[str, str | None]:
    """Keys of a top-level section of action.yml, with their `default:` value."""
    text = (ROOT / "action.yml").read_text(encoding="utf-8")
    block = re.search(rf"(?ms)^{name}:\n(.*?)(?=^\S)", text).group(1)
    keys: dict[str, str | None] = {}
    current = None
    for line in block.splitlines():
        if m := re.match(r"^  ([a-z][a-z0-9-]*):\s*$", line):
            current = m.group(1)
            keys[current] = None
        elif current and (m := re.match(r"^    default:\s*(.*)$", line)):
            keys[current] = m.group(1).strip().strip('"')
    return keys


def readme_table(summary: str) -> dict[str, list[str]]:
    """Rows of the README table inside <details><summary>{summary}</summary>."""
    text = (ROOT / "README.md").read_text(encoding="utf-8")
    m = re.search(rf"(?s)<summary>{summary}</summary>(.*?)</details>", text)
    if m is None:
        raise AssertionError(f"README has no '{summary}' table")
    rows = {}
    for line in m.group(1).splitlines():
        cells = [c.strip() for c in line.strip().strip("|").split("|")]
        if len(cells) >= 2 and (name := re.fullmatch(r"`([a-z0-9-]+)`", cells[0])):
            rows[name.group(1)] = cells[1:]
    return rows


class ReadmeActionTablesTest(unittest.TestCase):
    def test_inputs_match_action_yml(self):
        inputs = action_section("inputs")
        rows = readme_table("Inputs")
        self.assertGreater(len(inputs), 10)
        self.assertEqual(sorted(rows), sorted(inputs))
        for name, default in inputs.items():
            with self.subTest(input=name):
                shown = rows[name][0].strip("`")
                if default and default.startswith("${{"):
                    # an expression such as ${{ github.token }} is shown bare
                    default = default.removeprefix("${{").removesuffix("}}").strip()
                self.assertEqual(shown, default or "")

    def test_outputs_match_action_yml(self):
        self.assertEqual(sorted(readme_table("Outputs")), sorted(action_section("outputs")))


if __name__ == "__main__":
    unittest.main()
