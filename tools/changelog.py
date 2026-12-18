#!/usr/bin/env python3
"""Changelog fragments: one file per change, assembled into CHANGELOG.md at
release time.

Pull requests do not edit CHANGELOG.md. Each one adds a file to changelog.d/
instead, so two pull requests never touch the same lines:

    changelog.d/<name>.<category>.md

<name> is free (the branch name is a good choice) and <category> is one of
the Keep a Changelog headings: added, changed, deprecated, removed, fixed,
security. The file holds one entry in Markdown, as it should read in the
changelog, without the leading "- ". A change that belongs under two
headings gets two files.

    python3 tools/changelog.py check            # fragments are valid, and
                                                # CHANGELOG.md's Unreleased
                                                # section is empty
    python3 tools/changelog.py check --released # ... and no fragment is left
                                                # (the release workflow)
    python3 tools/changelog.py preview          # the notes the next release
                                                # would get
    python3 tools/changelog.py release 0.2.0    # move every fragment into a
                                                # new 0.2.0 section (today's
                                                # date) and delete them

Exit code 0 on success, 1 when a check fails.
"""

from __future__ import annotations

import argparse
import datetime
import re
import sys
import textwrap
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
FRAGMENT_DIR = "changelog.d"
# Keep a Changelog's headings, in the order a section lists them.
CATEGORIES = ("added", "changed", "deprecated", "removed", "fixed", "security")
FRAGMENT_RE = re.compile(r"^(?P<name>[a-z0-9][a-z0-9._-]*)\.(?P<category>[a-z]+)\.md$")
UNRELEASED = "## [Unreleased]"
VERSION_RE = re.compile(r"^\d+\.\d+\.\d+$")


class FragmentError(Exception):
    pass


def fragment_files(root: Path = ROOT) -> list[Path]:
    """The fragment files, in a stable order (README.md is not one)."""
    directory = root / FRAGMENT_DIR
    if not directory.is_dir():
        return []
    return sorted(p for p in directory.iterdir() if p.is_file() and p.name != "README.md")


def read_fragment(path: Path) -> tuple[str, str]:
    """(category, entry text) of one fragment; FragmentError if invalid."""
    m = FRAGMENT_RE.match(path.name)
    if not m:
        raise FragmentError(f"{path.name}: name must be <name>.<category>.md "
                            f"(lower case), category one of {', '.join(CATEGORIES)}")
    category = m.group("category")
    if category not in CATEGORIES:
        raise FragmentError(f"{path.name}: unknown category {category!r}; "
                            f"use one of {', '.join(CATEGORIES)}")
    text = path.read_text().strip()
    if not text:
        raise FragmentError(f"{path.name}: empty")
    if text.startswith(("- ", "* ", "#")):
        raise FragmentError(f"{path.name}: write the entry itself, without a leading "
                            "list marker or heading")
    return category, text


def render(fragments: list[tuple[str, str]]) -> str:
    """The body of a changelog section: one heading per category that has
    entries, each entry a list item."""
    blocks = []
    for category in CATEGORIES:
        entries = [text for cat, text in fragments if cat == category]
        if not entries:
            continue
        items = []
        for text in entries:
            lines = text.splitlines()
            items.append("\n".join(["- " + lines[0], *(textwrap.indent(line, "  ") if line
                                                       else "" for line in lines[1:])]))
        blocks.append(f"### {category.capitalize()}\n\n" + "\n".join(items))
    return "\n\n".join(blocks)


def unreleased_body(changelog: str) -> str:
    """The text between '## [Unreleased]' and the next version heading."""
    start = changelog.index(UNRELEASED) + len(UNRELEASED)
    nxt = re.search(r"(?m)^## \[", changelog[start:])
    return changelog[start:start + nxt.start()] if nxt else changelog[start:]


def collect(root: Path) -> tuple[list[tuple[str, str]], list[str]]:
    fragments, errors = [], []
    for path in fragment_files(root):
        try:
            fragments.append(read_fragment(path))
        except FragmentError as exc:
            errors.append(str(exc))
    return fragments, errors


def check(root: Path = ROOT, released: bool = False) -> list[str]:
    """Problems with the fragments and the Unreleased section. released:
    also require that no fragment is left (a tagged release)."""
    fragments, errors = collect(root)
    if released and (fragments or errors):
        errors.append(f"{FRAGMENT_DIR}/ still has fragments: run "
                      "'python3 tools/changelog.py release X.Y.Z' before tagging")
    changelog = (root / "CHANGELOG.md").read_text()
    if UNRELEASED not in changelog:
        errors.append(f"CHANGELOG.md has no '{UNRELEASED}' heading")
    elif unreleased_body(changelog).strip():
        errors.append(f"CHANGELOG.md: the {UNRELEASED} section must stay empty; add a file "
                      f"to {FRAGMENT_DIR}/ instead (see {FRAGMENT_DIR}/README.md)")
    return errors


def release(version: str, date: str, root: Path = ROOT) -> str:
    """Write the fragments into a new section of CHANGELOG.md, delete them,
    and return the new section's body."""
    if not VERSION_RE.match(version):
        raise FragmentError(f"version must be MAJOR.MINOR.PATCH, got {version!r}")
    errors = check(root)
    if errors:
        raise FragmentError("\n".join(errors))
    fragments, _ = collect(root)
    if not fragments:
        raise FragmentError(f"no fragments in {FRAGMENT_DIR}/: nothing to release")
    path = root / "CHANGELOG.md"
    changelog = path.read_text()
    if re.search(rf"(?m)^## \[{re.escape(version)}\]", changelog):
        raise FragmentError(f"CHANGELOG.md already has a section for {version}")
    body = render(fragments)
    start = changelog.index(UNRELEASED) + len(UNRELEASED)
    rest = changelog[start:].lstrip("\n")
    path.write_text(changelog[:start] + f"\n\n## [{version}] - {date}\n\n{body}\n\n" + rest)
    for fragment in fragment_files(root):
        fragment.unlink()
    return body


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    sub = ap.add_subparsers(dest="command", required=True)
    chk = sub.add_parser("check", help="validate the fragments and the empty Unreleased section")
    chk.add_argument("--released", action="store_true",
                     help="also fail if any fragment is left (for a tagged release)")
    sub.add_parser("preview", help="print the notes the next release would get")
    rel = sub.add_parser("release", help="assemble the fragments into a version section")
    rel.add_argument("version")
    rel.add_argument("--date", default=datetime.date.today().isoformat(),
                     help="release date, YYYY-MM-DD (default: today)")
    args = ap.parse_args(argv)
    if args.command == "check":
        errors = check(released=args.released)
        for error in errors:
            print(f"error: {error}")
        if not errors:
            print(f"{len(fragment_files())} changelog fragment(s), all valid")
        return 1 if errors else 0
    if args.command == "preview":
        fragments, errors = collect(ROOT)
        for error in errors:
            print(f"error: {error}", file=sys.stderr)
        print(render(fragments) or "(no fragments)")
        return 1 if errors else 0
    try:
        release(args.version, args.date)
    except FragmentError as exc:
        print(f"error: {exc}")
        return 1
    print(f"CHANGELOG.md: added section {args.version}; fragments removed")
    return 0


if __name__ == "__main__":
    sys.exit(main())
