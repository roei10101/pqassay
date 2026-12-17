#!/usr/bin/env python3
"""Create or update the pqassay report comment on a pull request.

Reads the Markdown report, finds an earlier comment by this tool (by the
hidden marker on its first line) and edits it, or creates a new comment.
One comment per pull request, kept up to date across runs.

Environment: GITHUB_TOKEN, GITHUB_REPOSITORY, GITHUB_API_URL (optional),
PR_NUMBER. Never fails the job: if the token cannot write (for example on
pull requests from forks), it prints a warning and exits 0, because the
report is still in the job summary.
"""

import json
import os
import sys
import urllib.error
import urllib.request

MARKER = "<!-- pqassay-report -->"
# Comments written before the project was renamed (from pqproof, then from
# pqlitmus) are updated in place instead of leaving a stale report next to a
# new one.
LEGACY_MARKERS = ("<!-- pqproof-report -->", "<!-- pqlitmus-report -->")


def api(method, url, token, body=None):
    data = json.dumps(body).encode() if body is not None else None
    req = urllib.request.Request(url, data=data, method=method, headers={
        "Authorization": f"Bearer {token}",
        "Accept": "application/vnd.github+json",
        "X-GitHub-Api-Version": "2022-11-28",
        "User-Agent": "pqassay-action",
    })
    with urllib.request.urlopen(req, timeout=30) as resp:
        return json.loads(resp.read() or b"null")


# GitHub rejects comment and issue bodies over 65,536 characters. A report
# with many peers, a base comparison and long application output can get
# there; it is shortened with room to spare.
MAX_BODY = 60000
SHORTENED_NOTE = ("_The report was too long for a comment and was shortened. The full "
                  "report is in the run's job summary._")


def shorten(body, limit=MAX_BODY, note=SHORTENED_NOTE):
    """body cut at a line break to fit limit, with note appended. Code fences
    and <details> blocks left open by the cut are closed, so the rest of the
    comment does not render as code or stay folded."""
    if len(body) <= limit:
        return body
    cut = body[:max(0, limit - len(note) - 200)]
    if "\n" in cut:
        cut = cut[:cut.rindex("\n")]
    lines = cut.split("\n")
    closing = []
    if sum(1 for line in lines if line.lstrip().startswith("```")) % 2:
        closing.append("```")
    open_details = sum(line.count("<details") for line in lines) - sum(
        line.count("</details>") for line in lines)
    closing += ["</details>"] * max(0, open_details)
    return "\n".join(lines + closing + ["", note, ""])


def find_comments(base, repo, pr, token):
    """Earlier pqassay comments on the pull request, oldest first, those
    written by a bot (github-actions[bot] for the default token) before
    those written by people. Anyone can start a comment with the marker; a
    person's comment is only used if no bot comment can be edited."""
    found = []
    page = 1
    while True:
        comments = api("GET", f"{base}/repos/{repo}/issues/{pr}/comments"
                              f"?per_page=100&page={page}", token)
        if not comments:
            break
        found += [c for c in comments
                  if c.get("body", "").startswith((MARKER, *LEGACY_MARKERS))]
        page += 1
    return sorted(found, key=lambda c: (c.get("user") or {}).get("type") != "Bot")


def find_comment(base, repo, pr, token):
    """The earlier pqassay comment to update, or None."""
    comments = find_comments(base, repo, pr, token)
    return comments[0] if comments else None


def upsert_comment(base, repo, pr, token, body):
    """Edit the pull request's pqassay comment, or create it. Returns its URL.

    A marked comment this token may not edit (another user's, with a token
    that cannot edit it) is skipped, so it cannot keep the report off the
    pull request."""
    body = shorten(body)
    for existing in find_comments(base, repo, pr, token):
        try:
            api("PATCH", f"{base}/repos/{repo}/issues/comments/{existing['id']}",
                token, {"body": body})
        except urllib.error.HTTPError as exc:
            if exc.code in (403, 404):
                continue
            raise
        print(f"pqassay: updated comment {existing['html_url']}")
        return existing["html_url"]
    created = api("POST", f"{base}/repos/{repo}/issues/{pr}/comments", token, {"body": body})
    print(f"pqassay: created comment {created['html_url']}")
    return created["html_url"]


def main():
    if len(sys.argv) != 2:
        print("usage: comment.py REPORT.md", file=sys.stderr)
        return 2
    body = open(sys.argv[1], encoding="utf-8").read()
    token = os.environ.get("GITHUB_TOKEN", "")
    repo = os.environ.get("GITHUB_REPOSITORY", "")
    pr = os.environ.get("PR_NUMBER", "")
    base = os.environ.get("GITHUB_API_URL", "https://api.github.com").rstrip("/")
    if not (token and repo and pr.isdigit()):
        print("::notice::pqassay: not a pull request run, skipping the PR comment")
        return 0

    try:
        upsert_comment(base, repo, pr, token, body)
    except urllib.error.HTTPError as exc:
        print(f"::warning::pqassay could not write the PR comment (HTTP {exc.code}). "
              "Pull requests from forks get a read-only token; the report is in the "
              "job summary instead. To comment on them, see the fork comment "
              "workflow in docs/usage.md.")
    except urllib.error.URLError as exc:
        print(f"::warning::pqassay could not reach the GitHub API: {exc.reason}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
