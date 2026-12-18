#!/usr/bin/env python3
"""Post pqassay's verified fix as GitHub suggested changes on a pull request.

Reads the JSON result of checks/pqassay.py. If it holds a verified fix
(autofix.py), posts one review comment with a ```suggestion block per
changed line range, so a reviewer can apply it with one click. Nothing is
committed by pqassay.

GitHub accepts review comments only on lines that are part of the pull
request's diff. A fix for a line the pull request did not touch cannot be a
suggestion; it is still in the report as a patch, and this script says so.

Each comment carries a hidden marker derived from the change, so a re-run
does not post the same suggestion twice.

Environment: GITHUB_TOKEN (pull-requests: write), GITHUB_REPOSITORY,
PR_NUMBER, HEAD_SHA (the pull request's head commit), GITHUB_API_URL
(optional). Never fails the job.
"""

from __future__ import annotations

import hashlib
import json
import os
import re
import sys
import urllib.error
from pathlib import PurePosixPath

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import comment  # noqa: E402

MARKER_PREFIX = "<!-- pqassay-fix "
MAX_SUGGESTIONS = 8
# Files a tool writes, not people: a fix that changes them is applied with
# the patch from the report (or by re-running the tool), never suggested
# hunk by hunk.
GENERATED_FILES = {"Cargo.lock"}
SHA_RE = re.compile(r"[0-9a-f]{40}")
_CONTROL_RE = re.compile(r"[\x00-\x08\x0b-\x1f\x7f]")


def valid_changes(result: dict) -> list[dict]:
    """The verified changes of the result, each checked for shape."""
    fixes = result.get("fixes")
    if not isinstance(fixes, dict) or fixes.get("status") != "verified":
        return []
    out = []
    for c in fixes.get("changes", []):
        if len(out) == MAX_SUGGESTIONS:
            break
        if not isinstance(c, dict) or is_generated(c):
            continue
        path, start, end, new = c.get("path"), c.get("start_line"), c.get("end_line"), c.get("new")
        if not (isinstance(path, str) and path and not path.startswith("/")
                and ".." not in PurePosixPath(path).parts and "\\" not in path):
            continue
        if not (isinstance(start, int) and isinstance(end, int) and 0 < start <= end):
            continue
        if not (isinstance(new, list) and all(isinstance(line, str) for line in new)):
            continue
        out.append(c)
    return out


def is_generated(change: dict) -> bool:
    path = change.get("path")
    return isinstance(path, str) and PurePosixPath(path).name in GENERATED_FILES


def generated_files(result: dict) -> list[str]:
    """Names of the generated files a verified fix changes."""
    fixes = result.get("fixes")
    if not isinstance(fixes, dict) or fixes.get("status") != "verified":
        return []
    names = {PurePosixPath(c["path"]).name for c in fixes.get("changes", [])
             if isinstance(c, dict) and is_generated(c)}
    return sorted(names)


def marker(change: dict) -> str:
    key = json.dumps([change["path"], change["start_line"], change["end_line"],
                      change.get("old"), change["new"]], sort_keys=True)
    return f"{MARKER_PREFIX}{hashlib.sha256(key.encode()).hexdigest()[:20]} -->"


def suggestion_body(change: dict) -> str:
    lines = [_CONTROL_RE.sub("", line) for line in change["new"]]
    longest = max((len(run) for line in lines for run in re.findall(r"`+", line)), default=0)
    fence = "`" * max(3, longest + 1)
    explanation = _CONTROL_RE.sub("", str(change.get("explanation", "")))[:600]
    return "\n".join([
        marker(change),
        "**pqassay: verified fix.** " + explanation,
        "",
        "pqassay applied this change to a copy of the pull request, rebuilt the application "
        "and ran every check again: all required checks passed. See the pqassay report for "
        "details.",
        "",
        fence + "suggestion",
        *lines,
        fence,
    ]) + "\n"


def existing_markers(base: str, repo: str, pr: str, token: str) -> set[str]:
    found = set()
    page = 1
    while True:
        comments = comment.api("GET", f"{base}/repos/{repo}/pulls/{pr}/comments"
                                      f"?per_page=100&page={page}", token)
        if not comments:
            return found
        for c in comments:
            first = (c.get("body") or "").split("\n", 1)[0]
            if first.startswith(MARKER_PREFIX):
                found.add(first)
        page += 1


def post(base: str, repo: str, pr: str, token: str, head_sha: str, change: dict) -> None:
    body = {"body": suggestion_body(change), "commit_id": head_sha, "path": change["path"],
            "line": change["end_line"], "side": "RIGHT"}
    if change["start_line"] != change["end_line"]:
        body.update(start_line=change["start_line"], start_side="RIGHT")
    comment.api("POST", f"{base}/repos/{repo}/pulls/{pr}/comments", token, body)


def main(argv: list[str]) -> int:
    if len(argv) != 2:
        print("usage: suggest.py RESULT_JSON", file=sys.stderr)
        return 2
    env = os.environ
    token, repo, pr = env.get("GITHUB_TOKEN", ""), env.get("GITHUB_REPOSITORY", ""), \
        env.get("PR_NUMBER", "")
    head_sha = env.get("HEAD_SHA", "")
    base = env.get("GITHUB_API_URL", "https://api.github.com").rstrip("/")
    try:
        with open(argv[1], encoding="utf-8") as fh:
            result = json.load(fh)
    except (OSError, ValueError) as exc:
        print(f"pqassay suggestions skipped: {exc}")
        return 0
    result = result if isinstance(result, dict) else {}
    changes = valid_changes(result)
    generated = generated_files(result)
    if generated:
        print(f"::notice::pqassay: the verified fix also regenerates {', '.join(generated)}; "
              "that part is not posted as suggestions. Apply the whole patch from the report.")
    if not changes:
        return 0
    if not (token and repo and pr.isdigit() and SHA_RE.fullmatch(head_sha)):
        print("::notice::pqassay: not a pull request run; the verified fix is in the report")
        return 0
    try:
        seen = existing_markers(base, repo, pr, token)
    except urllib.error.URLError as exc:
        print(f"::warning::pqassay could not read the review comments ({exc}); "
              "the verified fix is in the report")
        return 0
    for change in changes:
        # Printed with workflow commands on: keep only harmless characters of
        # the path, which comes from the pull request.
        safe_path = re.sub(r"[^A-Za-z0-9._/@+-]", "?", change["path"])[:200]
        where = f"{safe_path}:{change['start_line']}"
        if marker(change) in seen:
            print(f"pqassay: suggestion for {where} already posted")
            continue
        try:
            post(base, repo, pr, token, head_sha, change)
            print(f"pqassay: suggested a verified fix on {where}")
        except urllib.error.HTTPError as exc:
            if exc.code == 422:
                print(f"::notice::pqassay: {where} is not part of this pull request's diff, so "
                      "GitHub does not allow a suggestion there; the patch is in the report")
            else:
                print(f"::warning::pqassay could not post the suggestion for {where} "
                      f"(HTTP {exc.code}); the patch is in the report. Pull requests from "
                      "forks get a read-only token.")
        except urllib.error.URLError as exc:
            print(f"::warning::pqassay could not reach the GitHub API: {exc.reason}")
            return 0
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
