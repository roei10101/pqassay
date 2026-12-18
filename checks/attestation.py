"""Signed evidence packs: the attestation predicate and offline verification.

The action can sign an evidence pack with a GitHub artifact attestation
(actions/attest, Sigstore). The signed statement is an in-toto Statement
whose subjects are exactly the files listed in the pack's SHA256SUMS
(name and SHA-256), and whose predicate summarises the run (this module's
`predicate` command). The Sigstore bundle is stored in the pack as
attestation.sigstore.json.

`verify` checks a pack in three layers and says which ones it could do:

1. integrity: every file in SHA256SUMS is present and matches, and no
   other file is in the pack (stdlib only);
2. statement: the bundle's signed subjects are exactly the SHA256SUMS
   entries, and its predicate agrees with result.json and run.json
   (stdlib only, but this alone proves nothing: anyone can write a bundle);
3. signature: `gh attestation verify` checks the Sigstore signature, the
   certificate chain and transparency log entry against a trusted root,
   and that the signing certificate belongs to the expected repository.
   With --trusted-root it runs offline. The certificate's commit and
   workflow run must then match run.json.

Exit codes: 0 all three layers passed; 1 a check failed; 2 usage error;
3 integrity and statement passed but the signature was not verified (no
bundle, or no gh). A pack is only signature-verified with exit code 0.

    python3 checks/attestation.py verify PACK_DIR --repo OWNER/REPO \\
        [--trusted-root trusted_root.jsonl] [--signer-workflow OWNER/REPO/PATH]
    python3 checks/attestation.py predicate PACK_DIR > predicate.json
"""

from __future__ import annotations

import argparse
import base64
import hashlib
import json
import re
import shutil
import subprocess
import sys
from pathlib import Path

PREDICATE_TYPE = "https://github.com/roei10101/pqassay/blob/main/docs/signed-evidence.md#predicate-v1"
BUNDLE_NAME = "attestation.sigstore.json"
SUMS_NAME = "SHA256SUMS"
STATEMENT_TYPES = ("https://in-toto.io/Statement/v1", "https://in-toto.io/Statement/v0.1")

EXIT_OK, EXIT_FAIL, EXIT_USAGE, EXIT_UNSIGNED = 0, 1, 2, 3


# --------------------------------------------------------------------------
# Predicate
# --------------------------------------------------------------------------

def _load_json(path: Path) -> dict:
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return {}
    return data if isinstance(data, dict) else {}


def build_predicate(pack: Path) -> dict:
    """What the signature vouches for, besides the file digests: the
    result of the run and where it ran, so that a verifier can see the
    outcome without trusting the unsigned text of the pack."""
    result = _load_json(pack / "result.json")
    run = _load_json(pack / "run.json")
    checks = {c["id"]: c["status"] for c in result.get("checks", [])
              if isinstance(c, dict) and "id" in c and "status" in c}
    predicate = {
        "tool": "pqassay",
        "tool_repository": run.get("tool_repository", ""),
        "tool_ref": run.get("tool_ref", ""),
        "result": result.get("overall", "error"),
        "scope": result.get("scope", ""),
        "strict": bool(result.get("strict", False)),
        "checks": checks,
        "repository": run.get("repository", ""),
        "commit": run.get("commit", ""),
        "ref": run.get("ref", ""),
        "run_url": run.get("run_url", ""),
        "generated_at": run.get("generated_at", ""),
    }
    return predicate


# --------------------------------------------------------------------------
# Verification
# --------------------------------------------------------------------------

class Report:
    """Collects the outcome of each layer for the summary."""

    def __init__(self) -> None:
        self.lines: list[str] = []
        self.failed = False

    def ok(self, text: str) -> None:
        self.lines.append(f"ok    {text}")

    def fail(self, text: str) -> None:
        self.lines.append(f"FAIL  {text}")
        self.failed = True

    def note(self, text: str) -> None:
        self.lines.append(f"note  {text}")


def read_sums(pack: Path) -> dict[str, str]:
    """name -> sha256 from SHA256SUMS; raises ValueError on a bad line."""
    sums: dict[str, str] = {}
    for n, line in enumerate((pack / SUMS_NAME).read_text(encoding="utf-8").splitlines(), 1):
        m = re.fullmatch(r"([0-9a-f]{64}) [ *]([^/\\]+)", line)
        if not m or m.group(2) in (".", ".."):
            raise ValueError(f"{SUMS_NAME} line {n} is not '<sha256>  <file name>'")
        if m.group(2) in sums:
            raise ValueError(f"{SUMS_NAME} lists {m.group(2)} twice")
        sums[m.group(2)] = m.group(1)
    if not sums:
        raise ValueError(f"{SUMS_NAME} is empty")
    return sums


def check_integrity(pack: Path, report: Report) -> dict[str, str] | None:
    if not (pack / SUMS_NAME).is_file():
        report.fail(f"{SUMS_NAME} is missing")
        return None
    try:
        sums = read_sums(pack)
    except ValueError as exc:
        report.fail(str(exc))
        return None
    bad = []
    for name, digest in sorted(sums.items()):
        path = pack / name
        if not path.is_file():
            bad.append(f"{name} is missing")
        elif hashlib.sha256(path.read_bytes()).hexdigest() != digest:
            bad.append(f"{name} was changed after the run (SHA-256 differs)")
    extra = sorted(p.name for p in pack.iterdir()
                   if p.name not in sums and p.name not in (SUMS_NAME, BUNDLE_NAME))
    bad += [f"{name} is in the pack but not in {SUMS_NAME}" for name in extra]
    for line in bad:
        report.fail(line)
    if not bad:
        report.ok(f"{len(sums)} files match {SUMS_NAME}, and the pack has no other files")
    return sums


def read_statement(bundle_path: Path) -> dict:
    """The in-toto Statement inside a Sigstore bundle (DSSE envelope).
    Raises ValueError if the bundle has no readable statement."""
    try:
        text = bundle_path.read_text(encoding="utf-8")
        lines = [line for line in text.splitlines() if line.strip()]
        # actions/attest may write JSON Lines; the pack holds one attestation.
        bundle = json.loads(lines[0] if len(lines) > 1 else text)
    except (OSError, ValueError, IndexError) as exc:
        raise ValueError(f"{BUNDLE_NAME} is not JSON: {exc}") from None
    envelope = bundle.get("dsseEnvelope") if isinstance(bundle, dict) else None
    if not isinstance(envelope, dict):
        raise ValueError(f"{BUNDLE_NAME} has no DSSE envelope")
    if envelope.get("payloadType") != "application/vnd.in-toto+json":
        raise ValueError(f"{BUNDLE_NAME} does not hold an in-toto statement")
    try:
        statement = json.loads(base64.b64decode(envelope.get("payload", ""), validate=True))
    except (ValueError, TypeError):
        raise ValueError(f"{BUNDLE_NAME} payload is not base64 JSON") from None
    if not isinstance(statement, dict) or statement.get("_type") not in STATEMENT_TYPES:
        raise ValueError(f"{BUNDLE_NAME} payload is not an in-toto statement")
    return statement


def check_statement(pack: Path, sums: dict[str, str], report: Report) -> dict | None:
    """The signed subjects must be the pack's files, and the predicate must
    describe this pack. Returns the predicate."""
    try:
        statement = read_statement(pack / BUNDLE_NAME)
    except ValueError as exc:
        report.fail(str(exc))
        return None
    if statement.get("predicateType") != PREDICATE_TYPE:
        report.fail(f"the attestation is not a pqassay evidence attestation "
                    f"(predicate type {statement.get('predicateType')!r})")
        return None
    subjects = {}
    for s in statement.get("subject", []):
        if isinstance(s, dict) and isinstance(s.get("digest"), dict):
            subjects[s.get("name")] = s["digest"].get("sha256")
    if subjects == sums:
        report.ok(f"the signed statement names exactly these {len(sums)} files and digests")
    else:
        for name in sorted(set(sums) | set(subjects)):
            if name not in subjects:
                report.fail(f"{name} is not covered by the signature")
            elif name not in sums:
                report.fail(f"the signature covers {name}, which is not in {SUMS_NAME}")
            elif subjects[name] != sums[name]:
                report.fail(f"{name}: signed digest differs from {SUMS_NAME}")
    predicate = statement.get("predicate") or {}
    expected = build_predicate(pack)
    mismatched = [k for k in ("result", "commit", "repository", "run_url", "checks")
                  if predicate.get(k) != expected.get(k)]
    if mismatched:
        report.fail("the signed predicate disagrees with result.json/run.json on "
                    + ", ".join(mismatched))
    else:
        report.ok(f"the signed predicate matches result.json and run.json "
                  f"(result: {predicate.get('result')})")
    return predicate


def gh_verify(pack: Path, subject: str, repo: str, trusted_root: Path | None,
              signer_workflow: str | None, gh: str) -> tuple[bool, str, list]:
    cmd = [gh, "attestation", "verify", str(pack / subject),
           "--bundle", str(pack / BUNDLE_NAME), "--repo", repo,
           "--predicate-type", PREDICATE_TYPE, "--format", "json"]
    if trusted_root:
        cmd += ["--custom-trusted-root", str(trusted_root)]
    if signer_workflow:
        cmd += ["--signer-workflow", signer_workflow]
    try:
        proc = subprocess.run(cmd, capture_output=True, text=True, timeout=180)
    except (OSError, subprocess.TimeoutExpired) as exc:
        return False, f"gh could not run: {exc}", []
    if proc.returncode != 0:
        return False, (proc.stderr or proc.stdout).strip()[-600:], []
    try:
        results = json.loads(proc.stdout)
    except ValueError:
        return False, "gh printed no JSON result", []
    return True, "", results if isinstance(results, list) else [results]


def _cert(result: dict) -> dict:
    return (result.get("verificationResult", {}).get("signature", {})
            .get("certificate", {})) if isinstance(result, dict) else {}


def check_certificate(results: list, run: dict, report: Report) -> None:
    """The signing certificate must name the commit and workflow run the
    pack claims; otherwise a genuine signature could vouch for another run."""
    certs = [_cert(r) for r in results]
    if not certs or not any(certs):
        report.fail("gh returned no certificate details")
        return
    cert = certs[0]
    commit, run_url = run.get("commit"), run.get("run_url", "")
    if commit and cert.get("sourceRepositoryDigest") != commit:
        report.fail(f"signed at commit {cert.get('sourceRepositoryDigest')}, "
                    f"but run.json names {commit}")
    run_id = re.match(r"(.*/actions/runs/\d+)(/attempts/(\d+))?$", run_url or "")
    invocation = cert.get("runInvocationURI", "")
    if run_id and not invocation.startswith(run_id.group(1)):
        report.fail(f"signed in workflow run {invocation or 'unknown'}, "
                    f"but run.json names {run_url}")
    report.note(f"signed by {cert.get('buildSignerURI') or 'an unknown workflow'} "
                f"in {cert.get('sourceRepositoryURI') or 'an unknown repository'} "
                f"at {cert.get('sourceRepositoryDigest') or 'an unknown commit'}, "
                f"run {invocation or 'unknown'}")


def verify(pack: Path, repo: str | None, trusted_root: Path | None,
           signer_workflow: str | None, gh: str | None = None) -> tuple[int, list[str]]:
    report = Report()
    if not pack.is_dir():
        return EXIT_USAGE, [f"{pack} is not a directory"]
    sums = check_integrity(pack, report)
    if sums is None:
        return EXIT_FAIL, report.lines
    if not (pack / BUNDLE_NAME).is_file():
        report.note(f"no {BUNDLE_NAME}: the pack is not signed, so only its internal "
                    "consistency was checked (anyone could have written it)")
        return (EXIT_FAIL if report.failed else EXIT_UNSIGNED), report.lines
    predicate = check_statement(pack, sums, report)
    if predicate is None or report.failed:
        return EXIT_FAIL, report.lines
    run = _load_json(pack / "run.json")
    if not repo:
        repo = run.get("repository", "")
        if not repo:
            report.fail("no --repo given and run.json names no repository")
            return EXIT_FAIL, report.lines
        report.note(f"expected signer repository taken from the pack itself ({repo}); "
                    "pass --repo to check against the repository you expect")
    gh = gh if gh is not None else shutil.which("gh")
    if not gh:
        report.note("GitHub CLI (gh) not found: the signature was NOT verified. Install gh "
                    "2.49 or later and run this again")
        return EXIT_UNSIGNED, report.lines
    subject = sorted(sums)[0]
    ok, error, results = gh_verify(pack, subject, repo, trusted_root, signer_workflow, gh)
    if not ok:
        report.fail(f"signature verification failed: {error}")
        return EXIT_FAIL, report.lines
    report.ok("Sigstore signature, certificate and transparency log verified by gh"
              + (" offline against the given trusted root" if trusted_root else " (online)")
              + f", signer repository {repo}")
    check_certificate(results, run, report)
    return (EXIT_FAIL if report.failed else EXIT_OK), report.lines


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description="Signed pqassay evidence packs.")
    sub = ap.add_subparsers(dest="command", required=True)
    p = sub.add_parser("predicate", help="print the attestation predicate for a pack")
    p.add_argument("pack", type=Path)
    v = sub.add_parser("verify", help="verify an evidence pack and its signature")
    v.add_argument("pack", type=Path, help="directory of the evidence pack")
    v.add_argument("--repo", help="repository that must have signed it, OWNER/REPO")
    v.add_argument("--trusted-root", type=Path,
                   help="Sigstore trusted root from 'gh attestation trusted-root', for "
                        "verification without network access")
    v.add_argument("--signer-workflow",
                   help="workflow that must have signed it, e.g. acme/web/.github/workflows/"
                        "pqassay.yml (see gh attestation verify --signer-workflow)")
    args = ap.parse_args(argv)
    if args.command == "predicate":
        if not args.pack.is_dir():
            print(f"{args.pack} is not a directory", file=sys.stderr)
            return EXIT_USAGE
        print(json.dumps(build_predicate(args.pack), indent=2))
        return EXIT_OK
    if args.trusted_root and not args.trusted_root.is_file():
        print(f"{args.trusted_root} does not exist", file=sys.stderr)
        return EXIT_USAGE
    code, lines = verify(args.pack, args.repo, args.trusted_root, args.signer_workflow)
    print("\n".join(lines))
    print({EXIT_OK: "VERIFIED: the pack is complete, unchanged and signed by the expected "
                    "repository's workflow run.",
           EXIT_FAIL: "NOT VERIFIED: see the failures above.",
           EXIT_USAGE: "NOT VERIFIED: usage error.",
           EXIT_UNSIGNED: "INTEGRITY ONLY: the files match SHA256SUMS, but no signature "
                          "was verified."}[code])
    return code


if __name__ == "__main__":
    sys.exit(main())
