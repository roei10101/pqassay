#!/usr/bin/env python3
"""Post the pqassay verdict on a pull request from a fork.

A pull_request run for a fork gets a read-only token, so the action cannot
comment there. With `comment: artifact` the action instead uploads the JSON
result as the artifact "pqassay-result". A second workflow, triggered by
workflow_run in the base repository with a write token, runs this script.

Everything in the artifact comes from a run that the pull request controls,
so this script trusts none of it:

- it never checks out or runs code from the pull request;
- the pull request number in the artifact is accepted only if that pull
  request's head commit is the commit the triggering run tested
  (workflow_run.head_sha, which comes from GitHub, not from the artifact);
- the comment is built only from values that are checked against fixed
  lists or a strict pattern (the overall result, check ids and statuses).
  No free text from the artifact reaches the comment: titles, summaries and
  details stay in the triggering run's job summary, which the comment links.

Environment: GITHUB_TOKEN (pull-requests: write, actions: read),
GITHUB_REPOSITORY, GITHUB_API_URL (optional), RUN_ID, RUN_HEAD_SHA,
RUN_URL, RUN_EVENT (all from github.event.workflow_run).
"""

from __future__ import annotations

import io
import json
import os
import re
import sys
import urllib.error
import urllib.request
import zipfile
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import comment  # noqa: E402

ARTIFACT_NAME = "pqassay-result"
MAX_ARTIFACT_BYTES = 1_000_000
MAX_MEMBER_BYTES = 512_000
MAX_CHECKS = 100
CHECK_ID_RE = re.compile(r"[a-z][a-z0-9-]*(\.[a-z0-9][a-z0-9-]*){1,3}")
SHA_RE = re.compile(r"[0-9a-f]{40}")
OVERALL = {"pass": "✅ all required checks passed",
           "fail": "❌ the migration does not work as required",
           "error": "⛔ pqassay could not run the checks; nothing was verified"}
STATUS = {"pass": "✅ Pass", "fail": "❌ Fail", "warn": "⚠️ Warning"}
# Fix status (autofix.py) worth a line in the comment; the patch itself is
# text from the pull request and stays in the job summary.
FIX_NOTES = {"verified": "🔧 The run found a configuration fix and verified it by rebuilding "
                         "the application and re-running every check. The patch is in the "
                         "job summary."}


class Rejected(Exception):
    """The artifact or the run does not qualify for a comment."""


def pick_artifact(artifacts: list[dict]) -> dict:
    matches = [a for a in artifacts if a.get("name") == ARTIFACT_NAME and not a.get("expired")]
    if len(matches) != 1:
        raise Rejected(f"expected one artifact named {ARTIFACT_NAME}, found {len(matches)}")
    artifact = matches[0]
    if not isinstance(artifact.get("size_in_bytes"), int) or \
            artifact["size_in_bytes"] > MAX_ARTIFACT_BYTES:
        raise Rejected("the artifact is too large")
    return artifact


def read_artifact_zip(data: bytes) -> tuple[dict, dict]:
    """result.json and pr.json from the artifact zip, size-checked."""
    if len(data) > MAX_ARTIFACT_BYTES:
        raise Rejected("the artifact is too large")
    try:
        with zipfile.ZipFile(io.BytesIO(data)) as zf:
            members = {}
            for info in zf.infolist():
                if info.filename not in ("result.json", "pr.json"):
                    continue
                if info.file_size > MAX_MEMBER_BYTES:
                    raise Rejected(f"{info.filename} is too large")
                with zf.open(info) as fh:
                    members[info.filename] = fh.read(MAX_MEMBER_BYTES + 1)
    except zipfile.BadZipFile:
        raise Rejected("the artifact is not a zip file") from None
    if set(members) != {"result.json", "pr.json"}:
        raise Rejected("the artifact must contain result.json and pr.json")
    try:
        result = json.loads(members["result.json"])
        pr = json.loads(members["pr.json"])
    except (ValueError, UnicodeDecodeError):
        raise Rejected("the artifact holds invalid JSON") from None
    if not isinstance(result, dict) or not isinstance(pr, dict):
        raise Rejected("the artifact holds unexpected JSON")
    return result, pr


def pr_number(pr: dict) -> int:
    number = pr.get("number")
    if not isinstance(number, int) or isinstance(number, bool) or not 0 < number < 10**9:
        raise Rejected("pr.json has no valid pull request number")
    return number


def fix_status(result: dict) -> str | None:
    """The fix status if it is one the comment mentions, else None."""
    fixes = result.get("fixes")
    status = fixes.get("status") if isinstance(fixes, dict) else None
    if result.get("overall") == "fail" and status in FIX_NOTES:
        return status
    return None


def checked_values(result: dict) -> tuple[str, list[tuple[str, str]]]:
    """The overall result and (check id, status) pairs, all validated."""
    overall = result.get("overall")
    if overall not in OVERALL:
        raise Rejected("result.json has no valid overall result")
    checks = result.get("checks")
    if not isinstance(checks, list) or len(checks) > MAX_CHECKS:
        raise Rejected("result.json has no valid list of checks")
    pairs = []
    for check in checks:
        if not isinstance(check, dict):
            raise Rejected("result.json has an invalid check")
        cid, status = check.get("id"), check.get("status")
        if not isinstance(cid, str) or not CHECK_ID_RE.fullmatch(cid) or len(cid) > 80:
            raise Rejected("result.json has an invalid check id")
        if status not in STATUS:
            raise Rejected("result.json has an invalid check status")
        pairs.append((cid, status))
    if overall == "fail" and not any(s == "fail" for _, s in pairs):
        raise Rejected("result.json says fail but no check failed")
    if overall == "pass" and any(s == "fail" for _, s in pairs):
        raise Rejected("result.json says pass but a check failed")
    return overall, pairs


def render(overall: str, pairs: list[tuple[str, str]], run_url: str,
           fix: str | None = None) -> str:
    out = [comment.MARKER, "## pqassay: post-quantum migration check", "",
           f"**Result: {OVERALL[overall]}.**", ""]
    if pairs:
        out += ["| Check | Result |", "| --- | --- |"]
        out += [f"| `{cid}` | {STATUS[status]} |" for cid, status in pairs]
        out.append("")
    if fix in FIX_NOTES:
        out += [FIX_NOTES[fix], ""]
    out.append(f"This pull request comes from a fork, so this comment shows only the "
               f"results. The full report, with explanations, is in the "
               f"[job summary of the run]({run_url}).")
    return "\n".join(out) + "\n"


def _no_redirect_opener():
    class NoRedirect(urllib.request.HTTPRedirectHandler):
        def redirect_request(self, *args, **kwargs):
            return None
    return urllib.request.build_opener(NoRedirect)


def download_zip(base: str, repo: str, artifact_id: int, token: str) -> bytes:
    """Download an artifact. GitHub answers with a redirect to a signed URL,
    which must be fetched without the token."""
    req = urllib.request.Request(
        f"{base}/repos/{repo}/actions/artifacts/{artifact_id}/zip",
        headers={"Authorization": f"Bearer {token}", "User-Agent": "pqassay-action",
                 "Accept": "application/vnd.github+json"})
    try:
        with _no_redirect_opener().open(req, timeout=30) as resp:
            return resp.read(MAX_ARTIFACT_BYTES + 1)
    except urllib.error.HTTPError as exc:
        if exc.code not in (301, 302, 303, 307, 308) or "Location" not in exc.headers:
            raise
        location = exc.headers["Location"]
    if not location.startswith("https://"):
        raise Rejected("unexpected artifact download location")
    with urllib.request.urlopen(urllib.request.Request(
            location, headers={"User-Agent": "pqassay-action"}), timeout=60) as resp:
        return resp.read(MAX_ARTIFACT_BYTES + 1)


def main() -> int:
    env = os.environ
    token, repo = env.get("GITHUB_TOKEN", ""), env.get("GITHUB_REPOSITORY", "")
    base = env.get("GITHUB_API_URL", "https://api.github.com").rstrip("/")
    run_id, head_sha = env.get("RUN_ID", ""), env.get("RUN_HEAD_SHA", "")
    run_url, event = env.get("RUN_URL", ""), env.get("RUN_EVENT", "")
    if event != "pull_request":
        print(f"pqassay: the triggering run was a {event or 'unknown'} event, not a "
              "pull request; nothing to post")
        return 0
    if not (token and repo and run_id.isdigit() and SHA_RE.fullmatch(head_sha)
            and run_url.startswith("https://")):
        print("::error::pqassay fork comment: missing or invalid workflow_run context")
        return 2
    try:
        artifacts = comment.api(
            "GET", f"{base}/repos/{repo}/actions/runs/{run_id}/artifacts?per_page=100",
            token)["artifacts"]
        artifact = pick_artifact(artifacts)
        result, pr = read_artifact_zip(download_zip(base, repo, artifact["id"], token))
        number = pr_number(pr)
        pull = comment.api("GET", f"{base}/repos/{repo}/pulls/{number}", token)
        if pull.get("head", {}).get("sha") != head_sha:
            raise Rejected(f"pull request #{number} is not at the commit the run tested "
                           f"({head_sha[:12]}); not posting")
        if pull.get("state") != "open":
            raise Rejected(f"pull request #{number} is not open")
        overall, pairs = checked_values(result)
        comment.upsert_comment(base, repo, number, token,
                               render(overall, pairs, run_url, fix_status(result)))
    except Rejected as exc:
        print(f"::warning::pqassay fork comment not posted: {exc}")
        return 0
    except urllib.error.HTTPError as exc:
        print(f"::error::pqassay fork comment: GitHub API error HTTP {exc.code}")
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
