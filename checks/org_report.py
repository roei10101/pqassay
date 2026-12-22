"""Organisation report: the latest pqassay result of many repositories in one
place.

One pqassay run answers for one repository. A security team that owns many
asks which of them have migrated, which fail, and which have not been
checked lately. This report reads the evidence packs (or bare result.json
files) the action left in each repository and puts the newest result of
each next to the others:

    python3 checks/org_report.py packs/ --out org-report/ [--max-age-days 30]
        [--check]

PATH arguments are evidence pack directories, result.json files, or
directories searched (to a depth of MAX_DEPTH) for either. For each pack:

    result.json   the checks (required)
    run.json      repository, commit, time and run URL (optional; without
                  it the repository is not known and the directory name is
                  shown instead)
    SHA256SUMS    checked when present: a file that does not match its
                  hash marks the pack as altered

Results are grouped by repository and scope (one repository can run
pqassay for several roles, for example a server and an SSH client); the
newest run of each group is shown, older ones are counted. Output:
org-report.md and org-report.json in --out. With --check the exit code is 1
when any shown result failed, could not run, is older than --max-age-days,
or comes from an altered pack.

Everything shown comes from the packs, which the runs of other
repositories wrote: text is escaped for Markdown, and only https links are
kept.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import re
import sys
from collections import Counter
from datetime import datetime, timedelta, timezone
from pathlib import Path

REPORT_FILES = ("org-report.md", "org-report.json")
MAX_DEPTH = 6
MAX_PACKS = 5000
MAX_RESULT_BYTES = 16 * 1024 * 1024
DEFAULT_MAX_AGE_DAYS = 30
TOP_FAILURES = 10
# Clock difference allowed between the runner that wrote a pack and the
# machine that builds the report.
FUTURE_TOLERANCE_HOURS = 1
# The checks whose negotiated group is what a default, post-quantum capable
# peer ends up with, in order of preference.
KEY_EXCHANGE_CHECKS = ("server.downgrade", "client.downgrade", "ssh-server.downgrade",
                       "ssh-client.downgrade", "server.interop", "client.interop",
                       "ssh-server.interop", "ssh-client.interop")
OVERALL_WORDS = {"pass": "Pass", "fail": "Fail", "error": "Error"}
INTEGRITY_WORDS = {"verified": "SHA256SUMS verified",
                   "altered": "ALTERED: hash mismatch or a file not listed",
                   "none": "no SHA256SUMS"}


class ReportError(ValueError):
    pass


def _cell(text: object) -> str:
    """Text for one Markdown table cell, from a file another run wrote."""
    text = re.sub(r"\s+", " ", str(text)).strip()
    return re.sub(r"([\\|`*_\[\]<>])", r"\\\1", text)


def _check_id(text: object) -> str:
    """A check id for a code span: ids are [a-z0-9.-]; anything else becomes ?."""
    return re.sub(r"[^a-z0-9.-]", "?", str(text))[:80]


def _https(url: object) -> str | None:
    if isinstance(url, str) and re.fullmatch(r"https://[A-Za-z0-9.-]+/[^\s<>()\[\]|]*", url):
        return url
    return None


def _parse_time(value: object) -> datetime | None:
    if not isinstance(value, str):
        return None
    try:
        return datetime.strptime(value, "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=timezone.utc)
    except ValueError:
        return None


# --------------------------------------------------------------------------
# Finding and reading packs
# --------------------------------------------------------------------------

def find_results(paths: list[Path]) -> list[Path]:
    """Every result.json under the given paths (files or directories)."""
    found: list[Path] = []
    for path in paths:
        if path.is_file():
            found.append(path)
            continue
        if not path.is_dir():
            raise ReportError(f"not a file or directory: {path}")
        stack = [(path, 0)]
        while stack:
            directory, depth = stack.pop()
            try:
                entries = sorted(directory.iterdir())
            except OSError:
                continue
            for entry in entries:
                if entry.is_symlink():
                    continue
                if entry.is_dir() and depth < MAX_DEPTH and entry.name != ".git":
                    stack.append((entry, depth + 1))
                elif entry.is_file() and entry.name == "result.json":
                    found.append(entry)
        if len(found) > MAX_PACKS:
            raise ReportError(f"more than {MAX_PACKS} results found; narrow the paths")
    return sorted(set(found))


def _integrity(directory: Path, read: tuple[str, ...]) -> str:
    """verified, altered or none, from the pack's SHA256SUMS. The files the
    report reads (read) must be listed too: an evidence pack always lists
    them, so a SHA256SUMS without them was edited, and matching hashes of
    the other files would vouch for nothing."""
    sums = directory / "SHA256SUMS"
    if not sums.is_file():
        return "none"
    listed = set()
    for line in sums.read_text(encoding="utf-8", errors="replace").splitlines():
        m = re.fullmatch(r"([0-9a-f]{64})  ([A-Za-z0-9._-]+)", line.strip())
        if not m:
            return "altered"
        target = directory / m.group(2)
        if not target.is_file() or target.is_symlink():
            return "altered"
        if hashlib.sha256(target.read_bytes()).hexdigest() != m.group(1):
            return "altered"
        listed.add(m.group(2))
    return "verified" if set(read) <= listed else "altered"


def _key_exchange(checks: list[dict]) -> str | None:
    by_id = {c.get("id"): c for c in checks if isinstance(c, dict)}
    for cid in KEY_EXCHANGE_CHECKS:
        probe = (by_id.get(cid) or {}).get("probe") or {}
        if probe.get("handshake_ok") and isinstance(probe.get("group"), str):
            return probe["group"]
    return None


def read_pack(result_path: Path) -> dict:
    """One entry of the report from a result.json and the files beside it."""
    if result_path.stat().st_size > MAX_RESULT_BYTES:
        raise ReportError(f"{result_path}: larger than {MAX_RESULT_BYTES} bytes")
    try:
        result = json.loads(result_path.read_text(encoding="utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise ReportError(f"{result_path}: not a pqassay result ({exc})") from None
    if (not isinstance(result, dict) or result.get("tool") != "pqassay"
            or result.get("overall") not in OVERALL_WORDS
            or not isinstance(result.get("checks"), list)):
        raise ReportError(f"{result_path}: not a pqassay result")
    directory = result_path.parent
    run: dict = {}
    run_path = directory / "run.json"
    if run_path.is_file():
        try:
            loaded = json.loads(run_path.read_text(encoding="utf-8"))
            run = loaded if isinstance(loaded, dict) else {}
        except (UnicodeDecodeError, json.JSONDecodeError):
            run = {}
    checks = [c for c in result["checks"] if isinstance(c, dict)]
    repository = run.get("repository") if isinstance(run.get("repository"), str) else None
    return {
        "repository": repository,
        "label": repository or f"{directory.name} (no run.json)",
        "scope": str(result.get("scope", "")),
        "overall": result["overall"],
        "error": str(result.get("error", "")) if result["overall"] == "error" else "",
        "failed": sorted(str(c.get("id")) for c in checks if c.get("status") == "fail"),
        "warned": sorted(str(c.get("id")) for c in checks if c.get("status") == "warn"),
        "key_exchange": _key_exchange(checks),
        "commit": run.get("commit") if isinstance(run.get("commit"), str) else None,
        "generated_at": run.get("generated_at") if _parse_time(run.get("generated_at")) else None,
        "run_url": _https(run.get("run_url")),
        "integrity": _integrity(directory, (result_path.name,
                                            *(["run.json"] if run_path.is_file() else []))),
        "source": str(result_path),
    }


# --------------------------------------------------------------------------
# Building the report
# --------------------------------------------------------------------------

def build(entries: list[dict], now: datetime, max_age_days: int) -> dict:
    """Newest entry per repository and scope, with totals."""
    groups: dict[tuple[str, str], list[dict]] = {}
    latest_allowed = now + timedelta(hours=FUTURE_TOLERANCE_HOURS)
    for e in entries:
        when = _parse_time(e["generated_at"])
        if when is not None and when > latest_allowed:
            # A run cannot be newer than the report: a date in the future
            # would otherwise hide every real run of the repository behind it.
            e = {**e, "generated_at": None, "future_date": e["generated_at"]}
        groups.setdefault((e["label"], e["scope"]), []).append(e)
    shown = []
    oldest_allowed = now - timedelta(days=max_age_days)
    for runs in groups.values():
        runs.sort(key=lambda e: e["generated_at"] or "", reverse=True)
        latest = dict(runs[0])
        latest["older_runs"] = len(runs) - 1
        when = _parse_time(latest["generated_at"])
        latest["stale"] = when is None or when < oldest_allowed
        shown.append(latest)
    order = {"error": 0, "fail": 1, "pass": 2}
    shown.sort(key=lambda e: (e["integrity"] != "altered", order[e["overall"]],
                              not e["stale"], e["label"].lower(), e["scope"]))
    failures = Counter(cid for e in shown for cid in e["failed"])
    return {
        "schema_version": 1,
        "generated_at": now.strftime("%Y-%m-%dT%H:%M:%SZ"),
        "max_age_days": max_age_days,
        "totals": {
            "results": len(shown),
            "pass": sum(e["overall"] == "pass" for e in shown),
            "fail": sum(e["overall"] == "fail" for e in shown),
            "error": sum(e["overall"] == "error" for e in shown),
            "post_quantum_key_exchange": sum(_is_pq(e["key_exchange"]) for e in shown),
            "stale": sum(e["stale"] for e in shown),
            "altered": sum(e["integrity"] == "altered" for e in shown),
            "without_checksums": sum(e["integrity"] == "none" for e in shown),
        },
        "most_failed_checks": [{"id": cid, "results": n}
                               for cid, n in failures.most_common(TOP_FAILURES)],
        "results": shown,
    }


def _is_pq(group: str | None) -> bool:
    return bool(group) and "mlkem" in group.lower()


def problems(report: dict) -> list[str]:
    """What --check fails on, one line per result."""
    out = []
    for e in report["results"]:
        why = []
        if e["integrity"] == "altered":
            why.append("altered pack")
        if e["overall"] != "pass":
            why.append(e["overall"])
        if e["stale"]:
            why.append(f"older than {report['max_age_days']} days or undated")
        if why:
            out.append(f"{e['label']} ({e['scope']}): {', '.join(why)}")
    return out


def render_markdown(report: dict) -> str:
    t = report["totals"]
    out = ["# pqassay organisation report", "",
           f"Generated {report['generated_at']} from {t['results']} result(s): the newest run "
           "of each repository and scope.", "",
           "| Pass | Fail | Error | Post-quantum key exchange | Older than "
           f"{report['max_age_days']} days | Altered | No checksums |",
           "| --- | --- | --- | --- | --- | --- | --- |",
           f"| {t['pass']} | {t['fail']} | {t['error']} | {t['post_quantum_key_exchange']} | "
           f"{t['stale']} | {t['altered']} | {t['without_checksums']} |", ""]
    if report["most_failed_checks"]:
        out += ["## Most failed checks", "", "| Check | Results |", "| --- | --- |"]
        out += [f"| `{_check_id(f['id'])}` | {f['results']} |"
                for f in report["most_failed_checks"]]
        out.append("")
    out += ["## Results", "",
            "| Repository | Scope | Result | Key exchange | Failed checks | Warnings | Run | "
            "Integrity |", "| --- | --- | --- | --- | --- | --- | --- | --- |"]
    for e in report["results"]:
        result = f"**{OVERALL_WORDS[e['overall']]}**"
        if e["error"]:
            result += f": {_cell(e['error'][:200])}"
        when = e["generated_at"] or (f"undated (run.json says {e['future_date']}, in the "
                                     "future)" if e.get("future_date") else "undated")
        if e["stale"]:
            when += " (stale)"
        run = _cell(when)
        if e["commit"]:
            run += f", commit {_cell(e['commit'][:12])}"
        if e["run_url"]:
            run += f", [run]({e['run_url']})"
        if e["older_runs"]:
            run += f", {e['older_runs']} older"
        out.append("| " + " | ".join([
            _cell(e["label"]), _cell(e["scope"]), result,
            _cell(e["key_exchange"] or "none completed"),
            ", ".join(f"`{_check_id(c)}`" for c in e["failed"]) or "-",
            ", ".join(f"`{_check_id(c)}`" for c in e["warned"]) or "-",
            run, INTEGRITY_WORDS[e["integrity"]]]) + " |")
    out += ["", "Each row is what that repository's newest pqassay run recorded; see its "
            "evidence pack for the details. A verified SHA256SUMS shows the files match each "
            "other, not who wrote them: check a signed pack with "
            "`python3 checks/attestation.py verify`.", ""]
    return "\n".join(out)


def write_reports(out_dir: Path, report: dict) -> None:
    out_dir.mkdir(parents=True, exist_ok=True)
    (out_dir / "org-report.json").write_text(json.dumps(report, indent=2) + "\n",
                                             encoding="utf-8")
    (out_dir / "org-report.md").write_text(render_markdown(report), encoding="utf-8")


def main(argv: list[str] | None = None, now: datetime | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("paths", nargs="+", type=Path,
                    help="evidence pack directories, result.json files, or directories "
                         "that contain them")
    ap.add_argument("--out", type=Path, required=True, help="directory for the report")
    ap.add_argument("--max-age-days", type=int, default=DEFAULT_MAX_AGE_DAYS,
                    help="results older than this are marked stale (default "
                         f"{DEFAULT_MAX_AGE_DAYS})")
    ap.add_argument("--check", action="store_true",
                    help="exit 1 when a result failed, errored, is stale or comes from an "
                         "altered pack")
    args = ap.parse_args(argv)
    if args.max_age_days < 1:
        ap.error("--max-age-days must be at least 1")
    try:
        results = find_results(args.paths)
        if not results:
            raise ReportError("no result.json found under the given paths")
        entries = [read_pack(p) for p in results]
    except ReportError as exc:
        print(f"org_report: {exc}", file=sys.stderr)
        return 2
    report = build(entries, now or datetime.now(timezone.utc), args.max_age_days)
    write_reports(args.out, report)
    t = report["totals"]
    print(f"org_report: {t['results']} result(s): {t['pass']} pass, {t['fail']} fail, "
          f"{t['error']} error, {t['stale']} stale, {t['altered']} altered; "
          f"written to {args.out}")
    if args.check:
        found = problems(report)
        for line in found:
            print(f"org_report: {line}", file=sys.stderr)
        return 1 if found else 0
    return 0


if __name__ == "__main__":
    sys.exit(main())
