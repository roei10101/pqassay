"""Evidence pack for auditors: what one pqassay run tested, how, and when.

The PR comment answers "does this pull request break the migration?". An
auditor asks different questions: which requirement was checked, against
which independent implementations and versions, on which commit, when, by
which tool version, and what the run did not show. The evidence pack
answers them from the same run, and makes the files tamper-evident:

    result.json   the full machine-readable result (schema/result.schema.json)
    report.md     the report posted on the pull request
    cbom.json     CycloneDX 1.7 CBOM of the cryptography observed (cbom.py)
    run.json      when and where the run happened (CI metadata)
    evidence.md   the human-readable evidence record built from the above
    compliance.*  with --compliance: the requirements of the chosen frameworks
                  that this run evidences (compliance.py; .json, .md, .html,
                  and .pdf where Chrome is available)
    SHA256SUMS    SHA-256 of every file above, for `sha256sum -c SHA256SUMS`

evidence.md quotes only text pqassay wrote itself (check titles,
summaries, peer versions); output of the application under test stays in
result.json and report.md.
"""

from __future__ import annotations

import hashlib
import json
import re
from datetime import datetime, timezone
from pathlib import Path

PACK_FILES = ("result.json", "report.md", "cbom.json", "run.json", "evidence.md")

ROLE_TITLES = {"server": "Application as TLS server", "client": "Application as TLS client",
               "ssh-server": "Application as SSH server",
               "ssh-client": "Application as SSH client", "kat": "Known-answer tests"}
STATUS_WORDS = {"pass": "Pass", "warn": "Warning", "fail": "Fail"}
OVERALL_WORDS = {"pass": "All required checks passed",
                 "fail": "At least one required check failed",
                 "error": "The checks could not run; nothing was verified"}

# What a pqassay run does not establish. Stated in every record so that a
# pass is not read as more than it is.
LIMITATIONS = [
    "The checks observe handshakes between the application, as built from this "
    "commit, and the reference peers listed under Test environment. Other "
    "peers, versions and configurations were not tested.",
    "The downgrade checks look at which key exchange honest peers end up with. "
    "They are not an active man-in-the-middle test.",
    "pqassay does not review source code, key management, certificate "
    "issuance or the deployment environment, and does not establish FIPS 140-3 "
    "validation of any cryptographic module.",
    "The cryptographic inventory lists only what was observed in these "
    "handshakes and known-answer tests, not everything the application can do.",
]


def run_metadata(env: dict, now: datetime | None = None) -> dict:
    """When and where the run happened, from the GitHub Actions environment.

    Outside Actions only the time is known; the other fields are left out
    rather than guessed.
    """
    now = now or datetime.now(timezone.utc)
    meta = {"generated_at": now.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")}
    fields = {"repository": "GITHUB_REPOSITORY", "commit": "GITHUB_SHA",
              "ref": "GITHUB_REF", "event": "GITHUB_EVENT_NAME",
              "workflow": "GITHUB_WORKFLOW", "runner_os": "RUNNER_OS",
              "tool_ref": "PQASSAY_TOOL_REF", "tool_repository": "PQASSAY_TOOL_REPOSITORY"}
    for key, var in fields.items():
        if env.get(var):
            meta[key] = env[var]
    server, repo, run_id = (env.get(v) for v in
                            ("GITHUB_SERVER_URL", "GITHUB_REPOSITORY", "GITHUB_RUN_ID"))
    if server and repo and run_id:
        url = f"{server}/{repo}/actions/runs/{run_id}"
        if env.get("GITHUB_RUN_ATTEMPT"):
            url += f"/attempts/{env['GITHUB_RUN_ATTEMPT']}"
        meta["run_url"] = url
    return meta


def _cell(text: object) -> str:
    """Text for one Markdown table cell."""
    return re.sub(r"\s+", " ", str(text)).replace("|", "\\|").strip()


def _inventory_rows(cbom_doc: dict) -> list[str]:
    rows = []
    for comp in cbom_doc.get("components", []):
        crypto = comp.get("cryptoProperties", {})
        if crypto.get("assetType") != "algorithm":
            continue
        props = crypto.get("algorithmProperties", {})
        level = props.get("nistQuantumSecurityLevel")
        if level is None:
            quantum = "unknown"
        elif level == 0:
            quantum = "No (classical only)"
        else:
            quantum = f"Yes (NIST category {level})"
        seen = sorted({p["value"].split(" ", 1)[0] for p in comp.get("properties", [])
                       if p.get("name", "").startswith("pqassay:")})
        rows.append(f"| {_cell(comp['name'])} | {_cell(props.get('primitive', ''))} | "
                    f"{quantum} | {_cell(', '.join(seen))} |")
    return rows


def render_evidence(result: dict, cbom_doc: dict | None, run: dict,
                    hashes: dict[str, str], compliance_files: list[str] | None = None) -> str:
    out = ["# pqassay evidence record", ""]
    overall = result.get("overall", "error")
    facts = [("Result", OVERALL_WORDS.get(overall, overall)),
             ("Scope", result.get("scope", "")),
             ("Strict mode", "on" if result.get("strict") else "off"),
             ("Generated (UTC)", run.get("generated_at", "")),
             ("Repository", run.get("repository")),
             ("Commit", run.get("commit")),
             ("Ref", run.get("ref")),
             ("Trigger", run.get("event")),
             ("Workflow run", run.get("run_url")),
             ("pqassay version", " @ ".join(filter(None, [run.get("tool_repository"),
                                                         run.get("tool_ref")]))),
             ("Result format", f"schema version {result.get('schema_version', '?')}")]
    out += ["| | |", "| --- | --- |"]
    out += [f"| {name} | {_cell(value)} |" for name, value in facts if value]
    out.append("")

    if overall == "error":
        out += ["## Error", "",
                "The run stopped before the checks completed, so this record shows no "
                "evidence about the application. The error is in result.json.", ""]
    else:
        out += ["## Checks", "",
                "Each check is a requirement the application must meet; the observation is "
                "what the reference peer saw in the handshake.", ""]
        by_role: dict[str, list[dict]] = {}
        for check in result.get("checks", []):
            by_role.setdefault(check["id"].split(".", 1)[0], []).append(check)
        for role, checks in by_role.items():
            out += [f"### {ROLE_TITLES.get(role, role)}", "",
                    "| Check | Requirement | Result | Observation |",
                    "| --- | --- | --- | --- |"]
            for c in checks:
                out.append(f"| `{c['id']}` | {_cell(c['title'])} | "
                           f"{STATUS_WORDS.get(c['status'], c['status'])} | "
                           f"{_cell(c['summary'])} |")
            out.append("")
        counts = {s: sum(c["status"] == s for c in result.get("checks", []))
                  for s in ("pass", "warn", "fail")}
        out += [f"{len(result.get('checks', []))} checks: {counts['pass']} passed, "
                f"{counts['warn']} warnings, {counts['fail']} failed.", ""]

    env = result.get("environment", {})
    if env:
        out += ["## Test environment", "",
                "The application ran in an isolated container on an internal Docker network "
                "with no outside network access and no secrets. Reference peers:", ""]
        for key in ("reference", "legacy", "openssh-10", "openssh-9.6", "openssh-8.9",
                    "kat_vectors"):
            if env.get(key):
                out.append(f"- `{key}`: {_cell(env[key])}")
        for key, who in (("server_sandbox", "the server"),
                         ("ssh_server_sandbox", "the SSH server")):
            if env.get(key):
                out.append(f"- Restrictions lifted for {who} by its configuration: "
                           f"{_cell(env[key])}")
        if env.get("server_env"):
            out.append(f"- Environment variables set for the server by pqassay.yml: "
                       f"{_cell(env['server_env'])}")
        if env.get("server_command"):
            out.append(f"- Server command set by pqassay.yml: {_cell(env['server_command'])}")
        if env.get("client_key_shares"):
            out.append(f"- Client key shares: {_cell(env['client_key_shares'])}")
        peers = {**env.get("peers", {}), **env.get("ssh_peers", {})}
        for check_id, version in sorted(peers.items()):
            out.append(f"- `{check_id}`: {_cell(version)}")
        images = env.get("reference_images", {})
        if images:
            out += ["", "Reference images (verify a pulled one with `gh attestation verify "
                    "oci://<image>@sha256:<digest> --owner <owner>`):", ""]
            out += [f"- {name}: `{_cell(source)}`" for name, source in sorted(images.items())]
        apps = env.get("app_images", {})
        if apps:
            out += ["", "Prebuilt application images that were tested (a "
                    "repository@sha256 digest identifies the image content and, for an "
                    "image pulled from a registry, is the reference to pull it by; an image "
                    "ID identifies it only on the runner that had it):", ""]
            out += [f"- {role}: `{_cell(source)}`" for role, source in sorted(apps.items())]
        out.append("")

    if cbom_doc is not None:
        rows = _inventory_rows(cbom_doc)
        if rows:
            out += ["## Cryptographic inventory (observed)", "",
                    "From cbom.json. Quantum-safe means the algorithm has a NIST post-quantum "
                    "security category above 0; a hybrid counts as quantum-safe.", "",
                    "| Algorithm | Primitive | Quantum-safe | Observed in |",
                    "| --- | --- | --- | --- |", *rows, ""]

    if compliance_files:
        out += ["## Compliance report", "",
                "The checks above mapped to published requirements, with what they do and do "
                "not evidence: " + ", ".join(f"`{n}`" for n in compliance_files) + ".", ""]

    out += ["## What this record does not show", ""]
    out += [f"- {line}" for line in LIMITATIONS]
    out.append("")
    if hashes:
        out += ["## File integrity", "",
                "SHA-256 of the other files in this evidence pack (also in SHA256SUMS):", ""]
        out += [f"- `{name}`: `{digest}`" for name, digest in sorted(hashes.items())]
        out.append("")
    return "\n".join(out)


def _sha256(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def write_pack(directory: Path, result: dict, report_markdown: str, cbom_doc: dict | None,
               env: dict, now: datetime | None = None,
               compliance_frameworks: list[str] | None = None,
               compliance_pdf: bool = False) -> Path:
    """Write the evidence pack into directory; returns the path of evidence.md.

    compliance_frameworks (framework ids, see compliance.py) adds the
    compliance report; compliance_pdf also prints it to PDF where possible."""
    directory.mkdir(parents=True, exist_ok=True)
    run = run_metadata(env, now)
    files = {"result.json": json.dumps(result, indent=2) + "\n",
             "report.md": report_markdown,
             "run.json": json.dumps(run, indent=2) + "\n"}
    if cbom_doc is not None:
        files["cbom.json"] = json.dumps(cbom_doc, indent=2) + "\n"
    for name, text in files.items():
        (directory / name).write_text(text, encoding="utf-8")
    names = list(files)
    compliance_files: list[str] = []
    if compliance_frameworks:
        import compliance  # checks/ is on sys.path when run as a script
        compliance_files = compliance.write_reports(
            directory, result, compliance_frameworks, run, cbom_doc is not None,
            pdf=compliance_pdf)
        names += compliance_files
    hashes = {name: _sha256(directory / name) for name in names}
    evidence = directory / "evidence.md"
    evidence.write_text(render_evidence(result, cbom_doc, run, hashes, compliance_files),
                        encoding="utf-8")
    hashes["evidence.md"] = _sha256(evidence)
    (directory / "SHA256SUMS").write_text(
        "".join(f"{digest}  {name}\n" for name, digest in sorted(hashes.items())),
        encoding="utf-8")
    return evidence
