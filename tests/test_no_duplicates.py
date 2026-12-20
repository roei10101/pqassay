"""No definition, key or block may appear twice in the source tree.

Conflict resolutions that keep both sides of a hunk can leave a second copy
of code that already arrived from the other side. Python and JSON accept
most of these silently (the last definition or key wins), and a copied
statement block runs twice: a probe and its check were once doubled this
way. These checks catch such copies before they reach main.
"""

from __future__ import annotations

import ast
import collections
import json
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
PY_DIRS = ("checks", "tests", "tools", "mcp-server")
JSON_DIRS = ("schema", "tests")


def python_files() -> list[Path]:
    return sorted(p for d in PY_DIRS for p in (ROOT / d).glob("*.py"))


def duplicates(names) -> list[str]:
    return sorted(k for k, n in collections.Counter(names).items() if n > 1)


def repeated_blocks(lines: list[str], min_lines: int = 2, max_lines: int = 15) -> list[int]:
    """1-based line numbers where a block of lines is immediately followed by
    an identical copy of itself. Blocks need two or more lines with real
    content, so blank lines, closing brackets and table rules do not count."""
    found = []
    for n in range(min_lines, max_lines + 1):
        for i in range(len(lines) - 2 * n + 1):
            block = lines[i:i + n]
            if block == lines[i + n:i + 2 * n] and \
                    sum(len(line.strip()) > 12 for line in block) >= 2:
                found.append(i + 1)
    return found


class PythonTest(unittest.TestCase):
    def test_no_duplicate_definitions(self):
        for path in python_files():
            tree = ast.parse(path.read_text(encoding="utf-8"))
            scopes = [tree] + [n for n in ast.walk(tree) if isinstance(n, ast.ClassDef)]
            for scope in scopes:
                defs = [n.name for n in scope.body if isinstance(
                    n, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef))]
                fields = [n.target.id for n in scope.body
                          if isinstance(n, ast.AnnAssign) and isinstance(n.target, ast.Name)]
                with self.subTest(path=path.name, scope=getattr(scope, "name", "<module>")):
                    self.assertEqual(duplicates(defs), [])
                    self.assertEqual(duplicates(fields), [])

    def test_no_duplicate_literal_keys(self):
        for path in python_files():
            tree = ast.parse(path.read_text(encoding="utf-8"))
            for node in ast.walk(tree):
                if isinstance(node, ast.Set):
                    keys = node.elts
                elif isinstance(node, ast.Dict):
                    keys = [k for k in node.keys if k is not None]
                else:
                    continue
                values = [k.value for k in keys if isinstance(k, ast.Constant)]
                with self.subTest(path=path.name, line=node.lineno):
                    self.assertEqual(duplicates(values), [])

    def test_no_repeated_statement_blocks(self):
        for path in python_files():
            lines = path.read_text(encoding="utf-8").splitlines()
            with self.subTest(path=path.name):
                self.assertEqual(repeated_blocks(lines), [])


class JsonTest(unittest.TestCase):
    def test_no_duplicate_keys(self):
        def check(pairs):
            self.assertEqual(duplicates(k for k, _ in pairs), [], path.name)
            return dict(pairs)

        for path in sorted(p for d in JSON_DIRS for p in (ROOT / d).glob("*.json")):
            json.loads(path.read_text(encoding="utf-8"), object_pairs_hook=check)


class DocsTest(unittest.TestCase):
    def test_no_repeated_paragraphs(self):
        paths = [ROOT / "README.md", ROOT / "action.yml", *sorted((ROOT / "docs").glob("*.md"))]
        for path in paths:
            lines = path.read_text(encoding="utf-8").splitlines()
            with self.subTest(path=path.name):
                self.assertEqual(repeated_blocks(lines), [])


class RepeatedBlocksTest(unittest.TestCase):
    def test_detects_a_doubled_block(self):
        lines = ["if policy is not None:", "    checks.append(check(policy))"] * 2
        self.assertEqual(repeated_blocks(lines), [1])

    def test_ignores_short_or_empty_repeats(self):
        self.assertEqual(repeated_blocks(["", ")", "", ")"]), [])
        self.assertEqual(repeated_blocks(["| --- | --- |", "| --- | --- |"]), [])


if __name__ == "__main__":
    unittest.main()
