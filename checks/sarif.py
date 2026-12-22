"""SARIF 2.1.0 log from a pqassay result, for GitHub code scanning.

Every check of the run becomes a rule (its id, e.g. server.fallback or
server.peer.go-default), so a later run in which the check passes closes
the alert. Failed checks are results with level "error", warnings are
results with level "warning"; passing checks produce no result.

Code scanning needs a file location for every result. A result points at
the configuration lines pqassay found under "Where to look" (key exchange
settings such as ssl_ecdh_curve or KexAlgorithms) when there are any, and
at line 1 of the pqassay configuration file otherwise. Paths are relative
to the repository root, as they appear in the pull request diff; paths
that leave the repository are skipped.

A run that ended in an error (the application did not build or start)
has no check results; the log then records a failed tool execution with
the error message. The action does not upload such a log, because an
analysis without results would close every open alert.

Format: https://docs.oasis-open.org/sarif/sarif/v2.1.0/sarif-v2.1.0.html
GitHub's subset: https://docs.github.com/en/code-security/code-scanning/
integrating-with-code-scanning/sarif-support-for-code-scanning
"""

from __future__ import annotations

import hashlib
import re
from pathlib import PurePosixPath

SARIF_SCHEMA = "https://json.schemastore.org/sarif-2.1.0.json"
INFORMATION_URI = "https://github.com/roei10101/pqassay"
DOCS_URI = INFORMATION_URI + "/blob/main/docs/checks.md"

LEVELS = {"fail": "error", "warn": "warning"}
HINT_RE = re.compile(r"^(?P<path>[^\r\n]+?):(?P<line>\d+): ")
# GitHub accepts at most 1000 characters in a rule's short description and
# truncates long messages; keep both well below.
MAX_SHORT = 200
MAX_MESSAGE = 4000
MAX_LOCATIONS = 10

ROLE_TAGS = {"server": "tls", "client": "tls", "ssh-server": "ssh",
             "ssh-client": "ssh", "kat": "known-answer-test"}


def _clip(text: str, limit: int) -> str:
    text = " ".join(str(text).split())
    return text if len(text) <= limit else text[:limit - 1].rstrip() + "\u2026"


def _repo_path(path: str) -> str | None:
    """A repository-relative POSIX path, or None for one that leaves it."""
    p = PurePosixPath(path.replace("\\", "/"))
    if p.is_absolute() or ".." in p.parts or not p.parts or str(p) == ".":
        return None
    return str(p)


def _hint_locations(result: dict) -> list[tuple[str, int]]:
    out: list[tuple[str, int]] = []
    for hint in result.get("config_hints") or []:
        m = HINT_RE.match(str(hint))
        if not m:
            continue
        path = _repo_path(m.group("path"))
        line = int(m.group("line"))
        if path and line >= 1 and (path, line) not in out:
            out.append((path, line))
        if len(out) >= MAX_LOCATIONS:
            break
    return out


def _listener_locations(check: dict) -> list[tuple[str, int]]:
    """Listeners of load-balancer.tls-policy without a post-quantum policy."""
    out: list[tuple[str, int]] = []
    for listener in check.get("probe", {}).get("listeners") or []:
        if not isinstance(listener, dict) or listener.get("status") == "pq":
            continue
        path = _repo_path(str(listener.get("path", "")))
        line = listener.get("line")
        if path and isinstance(line, int) and line >= 1 and (path, line) not in out:
            out.append((path, line))
        if len(out) >= MAX_LOCATIONS:
            break
    return out


def _location(path: str, line: int, message: str | None = None) -> dict:
    loc = {"physicalLocation": {"artifactLocation": {"uri": path, "uriBaseId": "%SRCROOT%"},
                                "region": {"startLine": line}}}
    if message:
        loc["message"] = {"text": message}
    return loc


def _rule(check: dict) -> dict:
    role = check.get("probe", {}).get("role") or check["id"].split(".", 1)[0]
    tags = ["post-quantum", ROLE_TAGS.get(role, role)]
    return {
        "id": check["id"],
        "name": "".join(part.capitalize() for part in re.split(r"[.\-]", check["id"])),
        "shortDescription": {"text": _clip(check.get("title", check["id"]), MAX_SHORT)},
        "helpUri": DOCS_URI,
        "help": {"text": "See the pqassay report in the workflow run's job summary for the "
                         "handshake behind this check, and docs/checks.md for what it tests."},
        "defaultConfiguration": {"level": "error"},
        "properties": {"tags": tags},
    }


def _message(check: dict) -> str:
    parts = [check.get("title", check["id"]) + ": " + str(check.get("summary", "")).strip()]
    details = str(check.get("details", "")).strip()
    if details:
        parts.append(details)
    probe = check.get("probe", {})
    peer = str(probe.get("peer_desc") or probe.get("peer") or "").replace("`", "")
    if peer:
        parts.append(f"Tested against: {peer}.")
    return _clip(" ".join(parts), MAX_MESSAGE)


def _fingerprint(rule_id: str, path: str) -> str:
    # Stable across runs and line moves: one alert per check and file.
    return hashlib.sha256(f"{rule_id}\0{path}".encode()).hexdigest()


def build_sarif(result: dict, config_path: str, tool_version: str | None = None) -> dict:
    """The SARIF log for one pqassay result.

    config_path: the pqassay configuration file, relative to the
    repository root; results without a configuration hint point at it.
    """
    config_uri = _repo_path(config_path) or "pqassay.yml"
    checks = [c for c in result.get("checks", []) if isinstance(c, dict) and c.get("id")]
    rules, index = [], {}
    for c in checks:
        if c["id"] not in index:
            index[c["id"]] = len(rules)
            rules.append(_rule(c))

    hints = _hint_locations(result)
    results = []
    for c in checks:
        level = LEVELS.get(c.get("status"))
        if level is None:
            continue
        listeners = _listener_locations(c)
        if listeners:
            # load-balancer.tls-policy: the listeners themselves.
            locations = [_location(*listeners[0])]
            related = [dict(_location(p, ln, "Load balancer listener"), id=i)
                       for i, (p, ln) in enumerate(listeners[1:], start=1)]
        elif hints:
            locations = [_location(*hints[0])]
            related = [dict(_location(p, ln, "Key exchange configuration"), id=i)
                       for i, (p, ln) in enumerate(hints[1:], start=1)]
        else:
            locations = [_location(config_uri, 1)]
            related = []
        primary = locations[0]["physicalLocation"]["artifactLocation"]["uri"]
        entry = {
            "ruleId": c["id"],
            "ruleIndex": index[c["id"]],
            "level": level,
            "message": {"text": _message(c)},
            "locations": locations,
            "partialFingerprints": {"pqassayCheck/v1": _fingerprint(c["id"], primary)},
        }
        if related:
            entry["relatedLocations"] = related
        results.append(entry)

    driver = {"name": "pqassay", "informationUri": INFORMATION_URI, "rules": rules}
    if tool_version and re.fullmatch(r"\d+\.\d+\.\d+", tool_version):
        driver["semanticVersion"] = tool_version
    invocation: dict = {"executionSuccessful": result.get("overall") != "error"}
    if result.get("overall") == "error":
        invocation["toolExecutionNotifications"] = [{
            "level": "error",
            "message": {"text": _clip("pqassay could not complete the checks: "
                                      + str(result.get("error") or "unknown error"),
                                      MAX_MESSAGE)},
        }]
    run = {
        "tool": {"driver": driver},
        "invocations": [invocation],
        "results": results,
        "originalUriBaseIds": {"%SRCROOT%": {"description": {
            "text": "The root of the repository under test."}}},
    }
    return {"$schema": SARIF_SCHEMA, "version": "2.1.0", "runs": [run]}
