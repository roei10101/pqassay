#!/usr/bin/env python3
"""Open, update or close the monitoring issue of a live endpoint.

Used in monitor mode (scheduled runs with the action's endpoint input, see
docs/monitoring.md). One issue per endpoint, found by a hidden marker in its
body:

- the checks fail or cannot run: open the issue, or update its body with the
  latest report; a comment is added only when the outcome changed (other
  checks failing, or failing instead of not running), so a daily schedule
  does not add a comment a day;
- the checks pass again: comment with the run link and close the issue.

Environment: GITHUB_TOKEN (issues: write), GITHUB_REPOSITORY, GITHUB_API_URL,
GITHUB_SERVER_URL and GITHUB_RUN_ID (for links; optional). Never fails the
job: problems with the API are printed as warnings, the report is still in
the job summary.
"""

from __future__ import annotations

import json
import os
import re
import sys
import urllib.error
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from comment import api  # noqa: E402

# GitHub rejects issue bodies over 65,536 characters.
MAX_BODY = 60000
STATE_RE = re.compile(r"<!-- pqassay-monitor-state (\S+) -->")


def marker(endpoint: str) -> str:
    return f"<!-- pqassay-monitor endpoint={endpoint} -->"


def outcome(result: dict) -> str:
    """A short, stable description of what is wrong; "" when all passes."""
    overall = result.get("overall")
    if overall == "error":
        return "error"
    if overall != "fail":
        return ""
    failing = sorted(c["id"] for c in result.get("checks", []) if c.get("status") == "fail")
    return "fail:" + ",".join(failing)


def title(endpoint: str, state: str) -> str:
    if state == "error":
        return f"pqassay: cannot check {endpoint}"
    return f"pqassay: {endpoint} fails post-quantum checks"


def body(endpoint: str, state: str, report: str, run_url: str) -> str:
    head = [marker(endpoint), f"<!-- pqassay-monitor-state {state} -->"]
    if run_url:
        head.append(f"Latest run: {run_url}")
    head.append("")
    text = "\n".join(head) + "\n" + report
    if len(text) > MAX_BODY:
        text = text[:MAX_BODY] + "\n\n(report shortened; the full report is in the run's job summary)\n"
    return text


def find_issue(base: str, repo: str, token: str, endpoint: str) -> dict | None:
    page = 1
    while page <= 10:
        issues = api("GET", f"{base}/repos/{repo}/issues?state=open&per_page=100&page={page}",
                     token)
        if not issues:
            return None
        for issue in issues:
            if "pull_request" not in issue and \
                    (issue.get("body") or "").startswith(marker(endpoint)):
                return issue
        page += 1
    return None


def sync(base: str, repo: str, token: str, result: dict, report: str, run_url: str) -> str:
    """Bring the endpoint's issue in line with the result. Returns what it did."""
    endpoint = result["endpoint"]
    state = outcome(result)
    issue = find_issue(base, repo, token, endpoint)
    link = f" ({run_url})" if run_url else ""
    if not state:
        if issue is None:
            return "passing, no open issue"
        api("POST", f"{base}/repos/{repo}/issues/{issue['number']}/comments", token,
            {"body": f"All required pqassay checks pass again{link}. Closing."})
        api("PATCH", f"{base}/repos/{repo}/issues/{issue['number']}", token,
            {"state": "closed", "state_reason": "completed"})
        return f"closed issue #{issue['number']}"
    new_body = body(endpoint, state, report, run_url)
    if issue is None:
        created = api("POST", f"{base}/repos/{repo}/issues", token,
                      {"title": title(endpoint, state), "body": new_body})
        return f"opened issue #{created['number']}"
    m = STATE_RE.search(issue.get("body") or "")
    previous = m.group(1) if m else ""
    api("PATCH", f"{base}/repos/{repo}/issues/{issue['number']}", token,
        {"title": title(endpoint, state), "body": new_body})
    if previous != state:
        what = ("pqassay could not run the checks" if state == "error" else
                "Failing now: " + ", ".join(f"`{c}`" for c in state[5:].split(",") if c))
        api("POST", f"{base}/repos/{repo}/issues/{issue['number']}/comments", token,
            {"body": f"The result changed{link}. {what}."})
        return f"updated issue #{issue['number']} and commented (result changed)"
    return f"updated issue #{issue['number']}"


def main(argv: list[str]) -> int:
    if len(argv) != 3:
        print("usage: monitor_issue.py RESULT_JSON REPORT_MD", file=sys.stderr)
        return 2
    try:
        result = json.loads(Path(argv[1]).read_text(encoding="utf-8"))
        report = Path(argv[2]).read_text(encoding="utf-8")
    except (OSError, ValueError) as exc:
        print(f"::warning::pqassay monitor issue skipped: {exc}")
        return 0
    if not isinstance(result, dict) or not result.get("endpoint"):
        print("::notice::pqassay: no endpoint in the result (not monitor mode); "
              "skipping the monitoring issue")
        return 0
    token = os.environ.get("GITHUB_TOKEN", "")
    repo = os.environ.get("GITHUB_REPOSITORY", "")
    base = os.environ.get("GITHUB_API_URL", "https://api.github.com").rstrip("/")
    server, run_id = os.environ.get("GITHUB_SERVER_URL", ""), os.environ.get("GITHUB_RUN_ID", "")
    run_url = f"{server}/{repo}/actions/runs/{run_id}" if server and repo and run_id else ""
    if not (token and repo):
        print("::warning::pqassay monitor issue skipped: no token or repository")
        return 0
    try:
        print("pqassay:", sync(base, repo, token, result, report, run_url))
    except urllib.error.HTTPError as exc:
        print(f"::warning::pqassay could not update the monitoring issue (HTTP {exc.code}). "
              "The job needs 'issues: write' permission.")
    except urllib.error.URLError as exc:
        print(f"::warning::pqassay could not reach the GitHub API: {exc.reason}")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
