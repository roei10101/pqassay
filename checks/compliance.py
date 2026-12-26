"""Compliance report: which requirements of published PQC guidance a pqassay
run evidences, which it shows failing, and which it does not cover.

The mapping in compliance/frameworks.json ties check ids to requirements
of CNSA 2.0, OMB M-26-15, NIST (FIPS 203, SP 800-227, IR 8547), the IETF
hybrid specifications (RFC 10024, RFC 10042), the EU PQC roadmap and the UK
NCSC timelines. Each requirement lists its evidence:

    check        the status of the named checks is the evidence: a failed
                 check fails the requirement
    observation  a value pqassay observed in a completed handshake (the
                 negotiated group, protocol, cipher suite or signature)
    artifact     a file of the evidence pack (the CBOM)
    context      results shown next to the requirement without a verdict

Requirements pqassay cannot speak to say so (not_covered), so that the
report never suggests more than the run showed. The report is engineering
evidence for an assessor, not a certification.

Output: compliance.json (machine-readable), compliance.md, compliance.html
(self-contained, printable) and, when a Chrome or Chromium binary is
available, compliance.pdf printed from the HTML.

Also usable on its own, to render the report again from a result.json:

    python3 checks/compliance.py --result result.json --frameworks cnsa2,omb \\
        --out DIR [--run run.json] [--cbom] [--pdf]
"""

from __future__ import annotations

import argparse
import difflib
import fnmatch
import html
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

MAPPING_PATH = Path(__file__).resolve().parent.parent / "compliance" / "frameworks.json"
REPORT_FILES = ("compliance.json", "compliance.md", "compliance.html")

# Requirement statuses, from worst to best for the application. The order
# decides the status when several pieces of evidence apply.
FAILED, ATTENTION, EVIDENCED, PARTIAL, CONTEXT, NOT_SHOWN, NOT_COVERED = (
    "failed", "attention", "evidenced", "partial", "context", "not-shown", "not-covered")
STATUS_LABELS = {
    FAILED: "Failed",
    ATTENTION: "Needs attention",
    EVIDENCED: "Evidenced",
    PARTIAL: "Partly evidenced",
    CONTEXT: "Context only",
    NOT_SHOWN: "Not shown by this run",
    NOT_COVERED: "Not covered by pqassay",
}
STATUS_MEANINGS = {
    FAILED: "a check that evidences this requirement failed",
    ATTENTION: "a check that evidences this requirement gave a warning",
    EVIDENCED: "checks or observations of this run directly support the requirement",
    PARTIAL: "this run supports part of the requirement; the notes say which part",
    CONTEXT: "results relevant to the requirement, without a verdict",
    NOT_SHOWN: "pqassay can test this, but this run did not (see how to test)",
    NOT_COVERED: "outside what pqassay can test; another kind of evidence is needed",
}
CHECK_WORDS = {"pass": "pass", "warn": "warning", "fail": "fail"}

# What no compliance report from pqassay establishes. Shown in every report.
DOES_NOT_PROVE = [
    "This report is not a certification, attestation or authorisation. It maps "
    "the results of one automated test run to published requirements; deciding "
    "whether a system complies is the job of the responsible assessor or "
    "authorising official.",
    "The mapping is pqassay's reading of the cited documents, checked against "
    "the primary sources on the date given under Sources. Requirement texts are "
    "paraphrases; the cited section is authoritative. Guidance changes: check "
    "the current version before relying on a mapping.",
    "Statuses describe the application as built from the recorded commit, in "
    "the roles configured for this run, against the listed reference peers. "
    "Other builds, deployments, configurations and peers were not tested.",
    "Organisational requirements (inventories of the whole estate, migration "
    "plans, risk assessments, procurement, timelines) are outside one "
    "application's test run, even where a check supports them.",
]


class MappingError(ValueError):
    pass


def load_mapping(path: Path | None = None) -> dict:
    return json.loads((path or MAPPING_PATH).read_text(encoding="utf-8"))


def resolve_frameworks(spec: str | list[str] | None, mapping: dict) -> list[str]:
    """Framework ids from a comma-separated list of ids or aliases; "all"
    selects every framework. Order follows the mapping file."""
    if spec is None:
        return []
    names = spec if isinstance(spec, list) else re.split(r"[,\s]+", spec)
    names = [n.strip().lower() for n in names if n.strip()]
    lookup = {}
    for fw in mapping["frameworks"]:
        for name in [fw["id"], *fw.get("aliases", [])]:
            lookup[name.lower()] = fw["id"]
    chosen: set[str] = set()
    for name in names:
        if name == "all":
            chosen.update(fw["id"] for fw in mapping["frameworks"])
        elif name in lookup:
            chosen.add(lookup[name])
        else:
            close = difflib.get_close_matches(name, list(lookup) + ["all"], n=1, cutoff=0.6)
            hint = f" Did you mean {close[0]!r}?" if close else ""
            raise MappingError(f"unknown compliance framework {name!r}.{hint} Known: "
                               + ", ".join(["all"] + [fw["id"] for fw in mapping["frameworks"]]))
    return [fw["id"] for fw in mapping["frameworks"] if fw["id"] in chosen]


# --------------------------------------------------------------------------
# Evaluation
# --------------------------------------------------------------------------

def _matching_checks(patterns: list[str], checks: list[dict]) -> list[dict]:
    return [c for c in checks if any(fnmatch.fnmatchcase(c["id"], p) for p in patterns)]


def policy_group(result: dict, role: str) -> str | None:
    """The require-group of a TLS role in this run. Results written before
    the policy field existed carry it in the policy probe's -groups."""
    group = result.get("policy", {}).get(role, {}).get("require_group")
    if group:
        return group
    for c in result.get("checks", []):
        if c["id"] == f"{role}.policy-group":
            args = c.get("probe", {}).get("peer_args") or []
            if "-groups" in args and args.index("-groups") + 1 < len(args):
                return args[args.index("-groups") + 1].split(":")[0]
    return None


def policy_signature(result: dict, role: str) -> str | None:
    """The require-signature of a TLS role in this run (set in pqassay.yml or
    by a profile), or None."""
    return result.get("policy", {}).get(role, {}).get("require_signature")


def _safe(value: object) -> str:
    """An observed value (a group, protocol, cipher suite or signature name)
    as plain text: anything but name characters is dropped."""
    return re.sub(r"[^A-Za-z0-9._-]", "", str(value))[:64]


def _value_matches(value: object, entry: dict) -> bool:
    if value is None:
        return False
    if "values" in entry and value not in entry["values"]:
        return False
    if "regex" in entry and not re.search(entry["regex"], str(value)):
        return False
    return True


def _evidence_rows(entry: dict, result: dict, has_cbom: bool) -> list[dict]:
    """The pieces of this run that an evidence entry points to."""
    checks = result.get("checks", [])
    kind = entry["type"]
    if kind == "artifact":
        if entry["artifact"] == "cbom" and has_cbom:
            return [{"source": "cbom.json", "status": "pass",
                     "summary": "CycloneDX 1.7 CBOM of the cryptography observed in this run."}]
        return []
    rows = []
    for c in _matching_checks(entry["checks"], checks):
        probe = c.get("probe", {})
        if kind == "check":
            if "policy_group" in entry:
                role = c["id"].split(".", 1)[0]
                if policy_group(result, role) not in entry["policy_group"]:
                    continue
            if "policy_signature" in entry:
                role = c["id"].split(".", 1)[0]
                if policy_signature(result, role) not in entry["policy_signature"]:
                    continue
            if "match" in entry and not _value_matches(probe.get(entry["match"]["field"]),
                                                       entry["match"]):
                continue
            status = c["status"]
            if status == "pass" and probe.get("classical_on_purpose"):
                # classical-ports: the check does not warn, but a port kept
                # classical on purpose is not compliant evidence.
                status = "warn"
            rows.append({"source": c["id"], "status": status, "summary": c["summary"]})
        elif kind == "observation":
            value = probe.get(entry["field"])
            if probe.get("handshake_ok") and _value_matches(value, entry):
                rows.append({"source": c["id"], "status": "pass",
                             "observed": f"{entry['field']} {_safe(value)}",
                             "summary": f"Observed {entry['field']} {_safe(value)}."})
        elif kind == "context":
            rows.append({"source": c["id"], "status": c["status"], "summary": c["summary"]})
    return rows


def evaluate_requirement(req: dict, result: dict, has_cbom: bool) -> dict:
    out = {k: req[k] for k in ("id", "document", "citation", "requirement") if k in req}
    if req.get("deadline"):
        out["deadline"] = req["deadline"]
    evidence = []
    status = None
    ran = result.get("overall") in ("pass", "fail")
    for entry in req.get("evidence", []):
        rows = _evidence_rows(entry, result, has_cbom) if ran else []
        if not rows:
            continue
        evidence.append({"type": entry["type"], "strength": entry.get("strength"),
                         "note": entry["note"], "results": rows})
    if not req.get("evidence"):
        status = NOT_COVERED
        out["not_covered"] = req["not_covered"]
    elif not evidence:
        status = NOT_SHOWN
    else:
        graded = [e for e in evidence if e["type"] != "context"]
        statuses = {r["status"] for e in graded for r in e["results"]}
        if "fail" in statuses:
            status = FAILED
        elif "warn" in statuses:
            status = ATTENTION
        elif any(e["strength"] == "direct" for e in graded):
            status = EVIDENCED
        elif graded:
            status = PARTIAL
        elif any(e["type"] != "context" for e in req["evidence"]):
            # Only context was found, but the requirement can be evidenced
            # by other results that this run did not produce.
            status = NOT_SHOWN
        else:
            status = CONTEXT
    if status in (NOT_SHOWN, PARTIAL) and req.get("how_to_test"):
        out["how_to_test"] = req["how_to_test"]
    out["status"] = status
    out["evidence"] = evidence
    return out


def evaluate(result: dict, mapping: dict, frameworks: list[str], has_cbom: bool) -> dict:
    docs = {}
    out_frameworks = []
    for fw in mapping["frameworks"]:
        if fw["id"] not in frameworks:
            continue
        for doc in fw["documents"]:
            docs[doc["id"]] = doc
        reqs = [evaluate_requirement(r, result, has_cbom)
                for r in mapping["requirements"] if r["framework"] == fw["id"]]
        counts = {s: sum(r["status"] == s for r in reqs) for s in STATUS_LABELS}
        out_frameworks.append({"id": fw["id"], "title": fw["title"],
                               "applies_to": fw["applies_to"],
                               "documents": [d["id"] for d in fw["documents"]],
                               "counts": {k: v for k, v in counts.items() if v},
                               "requirements": reqs})
    return {
        "schema_version": 1,
        "mapping_version": mapping["mapping_version"],
        "mapping_verified": mapping["verified"],
        "run_overall": result.get("overall", "error"),
        "run_scope": result.get("scope", ""),
        **({"run_profile": _safe(result["profile"])} if result.get("profile") else {}),
        "frameworks": out_frameworks,
        "documents": docs,
        "statuses": STATUS_LABELS,
        "does_not_prove": DOES_NOT_PROVE,
    }


# --------------------------------------------------------------------------
# Rendering
# --------------------------------------------------------------------------

def _cell(text: object) -> str:
    return re.sub(r"\s+", " ", str(text)).replace("|", "\\|").strip()


def _profile_fact(report: dict) -> str | None:
    """The pqassay.yml "profile" of the run, or None without one."""
    profile = report.get("run_profile")
    if not profile:
        return None
    return (f"profile: {profile} in pqassay.yml; the policy group checks show the key "
            "establishment it required")


def _run_facts(report: dict, run: dict) -> list[tuple[str, str]]:
    overall = {"pass": "All required checks passed", "fail": "At least one check failed",
               "error": "The checks could not run; nothing was verified"}
    facts = [("Run result", overall.get(report["run_overall"], report["run_overall"])),
             ("Scope", report["run_scope"]),
             ("Profile", _profile_fact(report)),
             ("Repository", run.get("repository")), ("Commit", run.get("commit")),
             ("Ref", run.get("ref")), ("Workflow run", run.get("run_url")),
             ("Generated (UTC)", run.get("generated_at")),
             ("pqassay version", " @ ".join(filter(None, [run.get("tool_repository"),
                                                         run.get("tool_ref")]))),
             ("Mapping", f"version {report['mapping_version']}, sources verified "
                         f"{', '.join(_verified_dates(report))}")]
    return [(k, v) for k, v in facts if v]


def _checked(doc: dict) -> str:
    """A document checked on another date than the mapping says so."""
    return f" Citations checked on {doc['verified']}." if doc.get("verified") else ""


def _verified_dates(report: dict) -> list[str]:
    """The dates the cited documents of this report were checked."""
    return sorted({doc.get("verified", report["mapping_verified"])
                   for doc in report["documents"].values()} or {report["mapping_verified"]})


def _verified_line(report: dict) -> str:
    dates = _verified_dates(report)
    if len(dates) == 1:
        return f"Citations verified against these documents on {dates[0]}."
    return (f"Citations verified against these documents on {report['mapping_verified']}, "
            f"or on the date given with the source.")


def _evidence_text(e: dict) -> str:
    results = ", ".join(
        f"{r['source']} ({r['observed'] if 'observed' in r else CHECK_WORDS.get(r['status'], r['status'])})"
        for r in e["results"])
    strength = {"direct": "", "partial": " [partial]"}.get(e.get("strength") or "", "")
    return f"{results}{strength}: {e['note']}"


def render_markdown(report: dict, run: dict) -> str:
    out = ["# pqassay compliance report", ""]
    out += ["| | |", "| --- | --- |"]
    out += [f"| {k} | {_cell(v)} |" for k, v in _run_facts(report, run)]
    out.append("")
    if report["run_overall"] == "error":
        out += ["**The run stopped before the checks completed. No requirement is "
                "evidenced by it.**", ""]
    out += ["## Summary", "", "| Framework | " + " | ".join(
        STATUS_LABELS[s] for s in STATUS_LABELS) + " |",
        "| --- |" + " --- |" * len(STATUS_LABELS)]
    for fw in report["frameworks"]:
        out.append(f"| {_cell(fw['title'])} | " + " | ".join(
            str(fw["counts"].get(s, 0)) for s in STATUS_LABELS) + " |")
    out += ["", "Statuses: " + "; ".join(f"**{STATUS_LABELS[s]}**: {m}"
                                        for s, m in STATUS_MEANINGS.items()) + ".", ""]
    for fw in report["frameworks"]:
        out += [f"## {fw['title']}", "", f"Applies to: {fw['applies_to']}", ""]
        out += ["| Requirement | Source | Status | Evidence from this run |",
                "| --- | --- | --- | --- |"]
        for r in fw["requirements"]:
            doc = report["documents"][r["document"]]
            req = r["requirement"] + (f" Deadline: {r['deadline']}." if r.get("deadline") else "")
            if r["evidence"]:
                ev = "<br>".join(_cell(_evidence_text(e)) for e in r["evidence"])
            else:
                ev = ""
            extra = r.get("not_covered") or (f"How to test: {r['how_to_test']}"
                                             if r.get("how_to_test") else "")
            if extra:
                ev = "<br>".join(filter(None, [ev, _cell(extra)]))
            out.append(f"| `{r['id']}` {_cell(req)} | {_cell(doc['short'])}, "
                       f"{_cell(r['citation'])} | **{STATUS_LABELS[r['status']]}** | "
                       f"{ev or '-'} |")
        out.append("")
    out += ["## What this report does not prove", ""]
    out += [f"- {line}" for line in report["does_not_prove"]]
    out += ["", "## Sources", ""]
    for doc in report["documents"].values():
        out.append(f"- {doc['title']} ({doc['publisher']}, {doc['date']}). "
                   f"{doc['status']}{_checked(doc)} <{doc['url']}>")
    out += ["", _verified_line(report), ""]
    return "\n".join(out)


CSS = """
body{font-family:-apple-system,"Segoe UI",Roboto,Helvetica,Arial,sans-serif;color:#1b1f24;
margin:2rem auto;max-width:72rem;padding:0 1.5rem;line-height:1.45;font-size:14px}
h1{font-size:1.7rem;margin-bottom:.2rem}h2{font-size:1.25rem;margin-top:2rem;
border-bottom:1px solid #d0d7de;padding-bottom:.3rem;break-after:avoid}
table{border-collapse:collapse;width:100%;margin:.6rem 0}
th,td{border:1px solid #d0d7de;padding:.35rem .5rem;text-align:left;vertical-align:top}
th{background:#f6f8fa}tr{break-inside:avoid}
code{font-family:ui-monospace,SFMono-Regular,Menlo,Consolas,monospace;font-size:.92em}
.facts td:first-child{width:12rem;color:#57606a}
.st{display:inline-block;padding:.1rem .45rem;border-radius:.8rem;font-weight:600;
font-size:.85em;white-space:nowrap;border:1px solid}
.failed{background:#ffebe9;color:#a40e26;border-color:#ff8182}
.attention{background:#fff8c5;color:#7d4e00;border-color:#d4a72c}
.evidenced{background:#dafbe1;color:#116329;border-color:#4ac26b}
.partial{background:#ddf4ff;color:#0a3069;border-color:#54aeff}
.context,.not-shown,.not-covered{background:#f6f8fa;color:#57606a;border-color:#d0d7de}
.ev{margin:.15rem 0}.muted{color:#57606a}.banner{background:#ffebe9;border:1px solid #ff8182;
padding:.6rem .8rem;border-radius:.4rem}
@media print{body{margin:0;max-width:none;font-size:10.5px}a{color:inherit}
@page{size:A4 landscape;margin:12mm}}
"""


def _e(text: object) -> str:
    return html.escape(str(text), quote=True)


def _link(url: str) -> str:
    if re.match(r"^https://[^\s\"'<>]+$", url or ""):
        return f'<a href="{_e(url)}">{_e(url)}</a>'
    return _e(url)


def render_html(report: dict, run: dict) -> str:
    p = ['<!DOCTYPE html>', '<html lang="en"><head><meta charset="utf-8">',
         '<meta name="viewport" content="width=device-width, initial-scale=1">',
         # Text from the run is escaped; the policy also stops any script or
         # outside request in whichever browser opens the report.
         '<meta http-equiv="Content-Security-Policy" content="default-src \'none\'; '
         'style-src \'unsafe-inline\'">',
         '<title>pqassay compliance report</title>', f'<style>{CSS}</style></head><body>',
         '<h1>pqassay compliance report</h1>',
         '<p class="muted">Post-quantum migration evidence mapped to published '
         'requirements</p>', '<table class="facts">']
    for k, v in _run_facts(report, run):
        val = _link(v) if k == "Workflow run" else (f"<code>{_e(v)}</code>"
                                                     if k == "Commit" else _e(v))
        p.append(f"<tr><td>{_e(k)}</td><td>{val}</td></tr>")
    p.append("</table>")
    if report["run_overall"] == "error":
        p.append('<p class="banner">The run stopped before the checks completed. No '
                 'requirement is evidenced by it.</p>')
    p += ["<h2>Summary</h2>", "<table><tr><th>Framework</th>"]
    p += [f'<th><span class="st {s}">{_e(label)}</span></th>' for s, label in STATUS_LABELS.items()]
    p.append("</tr>")
    for fw in report["frameworks"]:
        p.append(f'<tr><td><a href="#{_e(fw["id"])}">{_e(fw["title"])}</a></td>'
                 + "".join(f"<td>{fw['counts'].get(s, 0)}</td>" for s in STATUS_LABELS)
                 + "</tr>")
    p.append("</table><ul>")
    p += [f'<li><span class="st {s}">{_e(STATUS_LABELS[s])}</span> {_e(m)}</li>'
          for s, m in STATUS_MEANINGS.items()]
    p.append("</ul>")
    for fw in report["frameworks"]:
        p += [f'<h2 id="{_e(fw["id"])}">{_e(fw["title"])}</h2>',
              f'<p class="muted">Applies to: {_e(fw["applies_to"])}</p>',
              '<table><tr><th style="width:30%">Requirement</th><th style="width:16%">Source'
              '</th><th style="width:10%">Status</th><th>Evidence from this run</th></tr>']
        for r in fw["requirements"]:
            doc = report["documents"][r["document"]]
            deadline = (f'<br><span class="muted">Deadline: {_e(r["deadline"])}</span>'
                        if r.get("deadline") else "")
            ev = "".join(f'<div class="ev">{_e(_evidence_text(e))}</div>' for e in r["evidence"])
            if r.get("not_covered"):
                ev += f'<div class="ev muted">{_e(r["not_covered"])}</div>'
            elif r.get("how_to_test"):
                ev += f'<div class="ev muted">How to test: {_e(r["how_to_test"])}</div>'
            p.append(f'<tr><td><code>{_e(r["id"])}</code><br>{_e(r["requirement"])}{deadline}'
                     f'</td><td>{_e(doc["short"])}, {_e(r["citation"])}</td>'
                     f'<td><span class="st {_e(r["status"])}">{_e(STATUS_LABELS[r["status"]])}'
                     f'</span></td><td>{ev or "-"}</td></tr>')
        p.append("</table>")
    p += ["<h2>What this report does not prove</h2>", "<ul>"]
    p += [f"<li>{_e(line)}</li>" for line in report["does_not_prove"]]
    p += ["</ul>", "<h2>Sources</h2>", "<ul>"]
    for doc in report["documents"].values():
        p.append(f"<li>{_e(doc['title'])} ({_e(doc['publisher'])}, {_e(doc['date'])}). "
                 f"{_e(doc['status'] + _checked(doc))} {_link(doc['url'])}</li>")
    p += ["</ul>", f'<p class="muted">{_e(_verified_line(report))}</p>', "</body></html>", ""]
    return "\n".join(p)


CHROME_NAMES = ("google-chrome", "google-chrome-stable", "chromium", "chromium-browser")


def find_chrome() -> str | None:
    for name in CHROME_NAMES:
        path = shutil.which(name)
        if path:
            return path
    return None


def render_pdf(html_path: Path, pdf_path: Path, chrome: str | None = None,
               timeout: int = 90) -> tuple[bool, str]:
    """Print the HTML report to PDF with headless Chrome, if one is installed
    (GitHub's Ubuntu runners have it). The page is pqassay's own escaped HTML
    without scripts or external resources, its Content-Security-Policy
    forbids both, and name resolution is off. Returns (ok, message)."""
    chrome = chrome or find_chrome()
    if not chrome:
        return False, "no Chrome or Chromium found; the HTML report prints to PDF from any browser"
    with tempfile.TemporaryDirectory(prefix="pqassay-chrome-") as profile:
        base = [chrome, "--headless", "--disable-gpu", "--no-first-run",
                "--disable-extensions", "--disable-background-networking",
                "--host-resolver-rules=MAP * ~NOTFOUND", f"--user-data-dir={profile}",
                "--no-pdf-header-footer", f"--print-to-pdf={pdf_path}"]
        target = html_path.resolve().as_uri()
        last = ""
        # Unprivileged user namespaces, which Chrome's sandbox needs, are
        # disabled on some hosts (Ubuntu 24.04 runners); retry without it
        # for this static page only.
        for extra in ([], ["--no-sandbox"]):
            if pdf_path.exists():
                pdf_path.unlink()
            try:
                proc = subprocess.run(base + extra + [target], capture_output=True,
                                      text=True, timeout=timeout)
            except subprocess.TimeoutExpired:
                last = f"Chrome did not finish within {timeout} s"
                continue
            except OSError as exc:
                return False, f"PDF not written: {exc}"
            if pdf_path.exists() and pdf_path.read_bytes()[:5] == b"%PDF-":
                return True, "compliance.pdf printed with " + os.path.basename(chrome)
            last = (proc.stderr or proc.stdout or f"exit {proc.returncode}").strip()[-300:]
    return False, f"PDF not written: {last}"


def write_reports(directory: Path, result: dict, frameworks: list[str], run: dict,
                  has_cbom: bool, pdf: bool = False, mapping: dict | None = None) -> list[str]:
    """Write compliance.json/.md/.html (and .pdf) into directory; returns the
    file names written."""
    mapping = mapping or load_mapping()
    report = evaluate(result, mapping, frameworks, has_cbom)
    directory.mkdir(parents=True, exist_ok=True)
    files = {"compliance.json": json.dumps(report, indent=2) + "\n",
             "compliance.md": render_markdown(report, run),
             "compliance.html": render_html(report, run)}
    for name, text in files.items():
        (directory / name).write_text(text, encoding="utf-8")
    written = list(files)
    if pdf:
        ok, message = render_pdf(directory / "compliance.html", directory / "compliance.pdf")
        print(f"pqassay: {message}", file=sys.stderr)
        if ok:
            written.append("compliance.pdf")
    return written


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    ap.add_argument("--result", type=Path, required=True, help="result.json of a pqassay run")
    ap.add_argument("--frameworks", default="all",
                    help="comma-separated framework ids or aliases, or all (default)")
    ap.add_argument("--out", type=Path, required=True, help="output directory")
    ap.add_argument("--run", type=Path, help="run.json of the evidence pack, for run details")
    ap.add_argument("--cbom", action="store_true", help="a CBOM was produced for this run")
    ap.add_argument("--pdf", action="store_true", help="also print compliance.pdf with Chrome")
    ap.add_argument("--mapping", type=Path, help=argparse.SUPPRESS)
    args = ap.parse_args(argv)
    mapping = load_mapping(args.mapping)
    try:
        frameworks = resolve_frameworks(args.frameworks, mapping)
    except MappingError as exc:
        print(f"pqassay: {exc}", file=sys.stderr)
        return 2
    result = json.loads(args.result.read_text(encoding="utf-8"))
    run = json.loads(args.run.read_text(encoding="utf-8")) if args.run else {}
    for name in write_reports(args.out, result, frameworks, run, args.cbom, args.pdf, mapping):
        print(args.out / name)
    return 0


if __name__ == "__main__":
    sys.exit(main())
