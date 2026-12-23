"""Tests may only patch names that checks/pqassay.py defines itself.

mock.patch.object(pqassay, "docker") and `pqassay.docker = fake` replace the
attribute of the pqassay module, which reaches the code that looks the name
up in that module. If the name moves to another module and pqassay.py only
re-exports it (`from dockerops import docker`), the code that calls it looks
it up in the new module, so the patch replaces nothing it calls: the test
then talks to Docker or passes without testing anything, and nothing says so.

This test fails as soon as a test patches a name that pqassay.py does not
define with def, class or an assignment, so that such a move must also move
the patch to the module that defines the name. Once a patched name has
moved (dockerops.docker), PatchedNameCallersTest checks the other half: that
no code still calls it through pqassay's re-exported binding.
"""

import ast
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
MODULE = "pqassay"
SOURCE = ROOT / "checks" / f"{MODULE}.py"


def _bound_names(stmts: list[ast.stmt]) -> tuple[set[str], set[str]]:
    """(names a module defines itself, names it imports with from-import),
    from its top-level statements, including those inside if/try/with."""
    defined: set[str] = set()
    imported: set[str] = set()
    for node in stmts:
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
            defined.add(node.name)
        elif isinstance(node, (ast.Assign, ast.AnnAssign, ast.AugAssign)):
            targets = node.targets if isinstance(node, ast.Assign) else [node.target]
            for target in targets:
                for name in ast.walk(target):
                    if isinstance(name, ast.Name):
                        defined.add(name.id)
        elif isinstance(node, ast.Import):
            # `import os` binds a module: patching it is not a re-export.
            defined.update((a.asname or a.name).split(".")[0] for a in node.names)
        elif isinstance(node, ast.ImportFrom):
            for alias in node.names:
                if alias.name == "*":
                    # `from pq_constants import *`: the names in its __all__.
                    imported.update(star_names(node.module or ""))
                else:
                    imported.add(alias.asname or alias.name)
        for block in ("body", "orelse", "finalbody"):
            if isinstance(node, (ast.If, ast.Try, ast.With)) and getattr(node, block, None):
                d, i = _bound_names(getattr(node, block))
                defined |= d
                imported |= i
        if isinstance(node, ast.Try):
            for handler in node.handlers:
                d, i = _bound_names(handler.body)
                defined |= d
                imported |= i
    return defined, imported - defined


def star_names(module: str) -> set[str]:
    """The names `from <module> import *` binds, for a sibling module in
    checks/ that lists them in a literal __all__ (all of pqassay's do)."""
    path = SOURCE.parent / f"{module}.py"
    if not path.exists():
        raise AssertionError(f"{MODULE}.py star-imports {module}, which is not in checks/")
    for node in ast.parse(path.read_text(encoding="utf-8")).body:
        if (isinstance(node, ast.Assign) and any(isinstance(t, ast.Name) and t.id == "__all__"
                                                  for t in node.targets)):
            return set(ast.literal_eval(node.value))
    raise AssertionError(f"checks/{module}.py has no literal __all__ for its star import")


def patched_names(tree: ast.AST, module: str = MODULE) -> list[tuple[int, str]]:
    """(line, name) for every attribute of the module a test patches:
    mock.patch.object(pqassay, "name"), mock.patch("pqassay.name") and
    assignments to pqassay.name (for module "pqassay")."""
    found = []
    for node in ast.walk(tree):
        if isinstance(node, ast.Call):
            func = node.func
            attr = func.attr if isinstance(func, ast.Attribute) else getattr(func, "id", "")
            args = node.args
            if (attr == "object" and len(args) >= 2 and isinstance(args[0], ast.Name)
                    and args[0].id == module and isinstance(args[1], ast.Constant)
                    and isinstance(args[1].value, str)):
                found.append((node.lineno, args[1].value))
            elif (attr == "patch" and args and isinstance(args[0], ast.Constant)
                  and isinstance(args[0].value, str)
                  and args[0].value.startswith(module + ".")
                  and args[0].value.count(".") == 1):
                found.append((node.lineno, args[0].value.split(".", 1)[1]))
        elif isinstance(node, (ast.Assign, ast.AugAssign, ast.AnnAssign)):
            targets = node.targets if isinstance(node, ast.Assign) else [node.target]
            for target in targets:
                # `a, b = ...` assigns each element; `pqassay.time.sleep = f`
                # patches the time module, not pqassay.
                elements = target.elts if isinstance(target, (ast.Tuple, ast.List)) else [target]
                for t in elements:
                    if (isinstance(t, ast.Attribute) and isinstance(t.value, ast.Name)
                            and t.value.id == module):
                        found.append((node.lineno, t.attr))
    return sorted(found)


class PatchTargetTest(unittest.TestCase):
    def test_tests_patch_only_names_pqassay_defines(self):
        defined, reexported = _bound_names(ast.parse(SOURCE.read_text(encoding="utf-8")).body)
        problems = []
        for path in sorted(Path(__file__).parent.glob("test_*.py")):
            tree = ast.parse(path.read_text(encoding="utf-8"))
            for line, name in patched_names(tree):
                if name in reexported:
                    problems.append(f"{path.name}:{line}: {MODULE}.{name} is imported into "
                                    f"{MODULE}.py, not defined there: patch it in the module "
                                    "that defines it")
                elif name not in defined:
                    problems.append(f"{path.name}:{line}: {MODULE}.py defines no {name}")
        self.assertEqual(problems, [])

    def test_finds_every_kind_of_patch(self):
        tree = ast.parse(
            "mock.patch.object(pqassay, 'docker')\n"
            "unittest.mock.patch.object(pqassay, 'run_probe', side_effect=x)\n"
            "mock.patch('pqassay.log')\n"
            "mock.patch('pqassay.time.sleep')\n"       # a stdlib module's attribute
            "mock.patch.object(pqassay.subprocess, 'run')\n"
            "pqassay.MIRROR_SYNC_WAIT_S = 0\n"
            "pqassay.docker, pqassay.time.sleep = saved\n"
            "other.docker = 1\n")
        self.assertEqual(patched_names(tree), [
            (1, "docker"), (2, "run_probe"), (3, "log"), (6, "MIRROR_SYNC_WAIT_S"),
            (7, "docker")])

    def test_tells_definitions_from_reexports(self):
        defined, reexported = _bound_names(ast.parse(
            "import os\n"
            "from dataclasses import dataclass\n"
            "from dockerops import docker\n"
            "X = 1\n"
            "def run_probe(): pass\n"
            "try:\n    import yaml\nexcept ImportError:\n    yaml = None\n"
            "if True:\n    from probes import run_probe as rp\n"
            "from pq_constants import *\n").body)
        self.assertLessEqual({"os", "X", "run_probe", "yaml"}, defined)
        self.assertLessEqual({"dataclass", "docker", "rp", "HYBRID_GROUP", "PROBE_TIMEOUT_S"},
                             reexported)
        self.assertNotIn("run_probe", reexported)


def module_names(module: str) -> set[str]:
    """Every top-level name a split module binds, exported or not."""
    defined, _ = _bound_names(ast.parse((SOURCE.parent / f"{module}.py")
                                        .read_text(encoding="utf-8")).body)
    return defined


def split_modules() -> list[str]:
    """The modules pqassay.py star-imports: the parts split out of it."""
    return [node.module for node in ast.parse(SOURCE.read_text(encoding="utf-8")).body
            if isinstance(node, ast.ImportFrom) and any(a.name == "*" for a in node.names)]


class PatchedNameCallersTest(unittest.TestCase):
    """A test that patches dockerops.docker only replaces what code looks up
    as dockerops.docker. pqassay.py also binds docker (it re-exports it), so
    a call to the bare name there, or to q.docker in a check module, would
    reach the real function and miss the patch. Code must call the names
    that tests patch in a split module through that module."""

    def test_patched_names_are_called_through_their_module(self):
        tests = [ast.parse(p.read_text(encoding="utf-8"))
                 for p in sorted(Path(__file__).parent.glob("test_*.py"))]
        problems = []
        for module in split_modules():
            patched = {name for tree in tests for _, name in patched_names(tree, module)}
            for path in sorted(SOURCE.parent.glob("*.py")):
                if path.stem == module:
                    continue
                tree = ast.parse(path.read_text(encoding="utf-8"))
                aliases = {a.asname or a.name for n in ast.walk(tree) if isinstance(n, ast.Import)
                           for a in n.names if a.name == MODULE}
                for node in ast.walk(tree):
                    name = None
                    if path == SOURCE and isinstance(node, ast.Name):
                        name = node.id
                    elif (isinstance(node, ast.Attribute) and isinstance(node.value, ast.Name)
                          and node.value.id in aliases):
                        name = node.attr
                    elif isinstance(node, ast.ImportFrom) and node.module in (MODULE, module):
                        name = next((a.name for a in node.names if a.name in patched), None)
                    if name in patched:
                        problems.append(f"{path.name}:{node.lineno}: {name} is patched as "
                                        f"{module}.{name} in tests: call it as {module}.{name}")
        self.assertEqual(problems, [])

    def test_pqassay_never_rebinds_a_split_module_name(self):
        # `global MTLS_CLIENT_DIR; MTLS_CLIENT_DIR = d` in pqassay.py would
        # change pqassay's copy only; the code in pq_probes reads its own.
        moved = {name for module in split_modules() for name in module_names(module)}
        problems = []
        for node in ast.walk(ast.parse(SOURCE.read_text(encoding="utf-8"))):
            if isinstance(node, ast.Global):
                problems += [f"pqassay.py:{node.lineno}: global {name}"
                             for name in node.names if name in moved]
        self.assertEqual(problems, [])

    def test_finds_patches_of_any_module(self):
        tree = ast.parse("mock.patch.object(dockerops, 'docker')\n"
                         "mock.patch('dockerops.log')\n"
                         "dockerops.MIRROR_SYNC_WAIT_S = 0\n"
                         "mock.patch.object(pqassay, 'run_probe')\n")
        self.assertEqual(patched_names(tree, "dockerops"),
                         [(1, "docker"), (2, "log"), (3, "MIRROR_SYNC_WAIT_S")])


class NoImportOfPqassayTest(unittest.TestCase):
    """pqassay.py is the entry point: it imports every other module in
    checks/, so none of them may import it back. Such an import would be a
    cycle (and, with pqassay.py run as a script, a second copy of it)."""

    def test_no_module_in_checks_imports_pqassay(self):
        problems = []
        for path in sorted(SOURCE.parent.glob("*.py")):
            if path == SOURCE:
                continue
            for node in ast.walk(ast.parse(path.read_text(encoding="utf-8"))):
                if ((isinstance(node, ast.Import) and any(a.name == MODULE for a in node.names))
                        or (isinstance(node, ast.ImportFrom) and node.module == MODULE)):
                    problems.append(f"{path.name}:{node.lineno}")
        self.assertEqual(problems, [])


class ReexportTest(unittest.TestCase):
    """Modules split out of pqassay.py stay reachable as pqassay.<name>: the
    check modules (autofix, ssh_kex, ...) and the tests use that name."""

    def test_split_modules_are_reexported_unchanged(self):
        import sys
        sys.path.insert(0, str(SOURCE.parent))
        import pqassay
        for name in split_modules():
            module = __import__(name)
            for attr in star_names(name):
                with self.subTest(module=name, name=attr):
                    self.assertIs(getattr(pqassay, attr), getattr(module, attr))


if __name__ == "__main__":
    unittest.main()
