"""Tests for checks/attestation.py: predicate and verification of signed packs.

The Sigstore signature itself is checked by gh; here a stand-in gh prints
what the real one prints, so the layers around it are tested without
network access. The self-test workflow signs and verifies a real pack.
"""

import base64
import hashlib
import json
import os
import stat
import sys
import tempfile
import unittest
from datetime import datetime, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "checks"))
import attestation  # noqa: E402
import evidence  # noqa: E402

NOW = datetime(2026, 12, 17, 15, 0, 0, tzinfo=timezone.utc)
COMMIT = "0123abcd" * 5
ENV = {"GITHUB_REPOSITORY": "acme/web", "GITHUB_SHA": COMMIT, "GITHUB_REF": "refs/heads/main",
       "GITHUB_SERVER_URL": "https://github.com", "GITHUB_RUN_ID": "42",
       "GITHUB_RUN_ATTEMPT": "1", "PQASSAY_TOOL_REPOSITORY": "roei10101/pqassay",
       "PQASSAY_TOOL_REF": "v0.2.0"}
RESULT = {"schema_version": 1, "tool": "pqassay", "scope": "TLS 1.3", "overall": "pass",
          "strict": False,
          "checks": [{"id": "server.interop", "title": "Interop", "status": "pass",
                      "summary": "ok", "details": "", "probe": {}},
                     {"id": "server.keyshare-preference", "title": "Pref", "status": "warn",
                      "summary": "x", "details": "", "probe": {}}]}
CERT = {"sourceRepositoryURI": "https://github.com/acme/web",
        "sourceRepositoryDigest": COMMIT,
        "buildSignerURI": "https://github.com/acme/web/.github/workflows/pqassay.yml@refs/heads/main",
        "runInvocationURI": "https://github.com/acme/web/actions/runs/42/attempts/1"}


def make_pack(d: Path) -> Path:
    pack = d / "evidence"
    evidence.write_pack(pack, RESULT, "# report\n", None, ENV, NOW)
    return pack


def sign(pack: Path, subjects=None, predicate=None, predicate_type=attestation.PREDICATE_TYPE,
         jsonl=False) -> None:
    """A bundle shaped like the one actions/attest writes (unsigned here)."""
    sums = attestation.read_sums(pack)
    statement = {"_type": "https://in-toto.io/Statement/v1",
                 "subject": subjects if subjects is not None else
                 [{"name": n, "digest": {"sha256": h}} for n, h in sums.items()],
                 "predicateType": predicate_type,
                 "predicate": predicate if predicate is not None else
                 attestation.build_predicate(pack)}
    bundle = {"mediaType": "application/vnd.dev.sigstore.bundle.v0.3+json",
              "verificationMaterial": {},
              "dsseEnvelope": {"payloadType": "application/vnd.in-toto+json",
                               "payload": base64.b64encode(json.dumps(statement).encode()).decode(),
                               "signatures": [{"sig": "AA=="}]}}
    text = json.dumps(bundle) + ("\n" if jsonl else "")
    (pack / attestation.BUNDLE_NAME).write_text(text, encoding="utf-8")


def fake_gh(d: Path, exit_code=0, cert=CERT) -> str:
    """A gh that records its arguments and answers like gh attestation verify."""
    path = d / "gh"
    out = json.dumps([{"verificationResult": {"signature": {"certificate": cert}}}])
    path.write_text("#!/bin/sh\n"
                    f"printf '%s\\n' \"$@\" > '{d}/gh-args'\n"
                    + (f"printf '%s' '{out}'\n" if exit_code == 0 else
                       "echo 'Error: verifying with issuer \"sigstore.dev\"' >&2\n")
                    + f"exit {exit_code}\n")
    path.chmod(path.stat().st_mode | stat.S_IEXEC)
    return str(path)


class PredicateTest(unittest.TestCase):
    def test_predicate_summarises_the_run(self):
        with tempfile.TemporaryDirectory() as d:
            pred = attestation.build_predicate(make_pack(Path(d)))
        self.assertEqual(pred["result"], "pass")
        self.assertEqual(pred["checks"], {"server.interop": "pass",
                                          "server.keyshare-preference": "warn"})
        self.assertEqual(pred["commit"], COMMIT)
        self.assertEqual(pred["run_url"], "https://github.com/acme/web/actions/runs/42/attempts/1")
        self.assertEqual((pred["tool_repository"], pred["tool_ref"]),
                         ("roei10101/pqassay", "v0.2.0"))


class VerifyTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.d = Path(self.tmp.name)
        self.pack = make_pack(self.d)

    def tearDown(self):
        self.tmp.cleanup()

    def verify(self, gh=None, repo="acme/web", trusted_root=None, signer=None):
        return attestation.verify(self.pack, repo, trusted_root, signer,
                                  gh=gh if gh is not None else fake_gh(self.d))

    def test_signed_pack_verifies_offline(self):
        sign(self.pack)
        root = self.d / "trusted_root.jsonl"
        root.write_text("{}\n")
        code, lines = self.verify(trusted_root=root, signer="acme/web/.github/workflows/pqassay.yml")
        self.assertEqual(code, attestation.EXIT_OK, lines)
        args = (self.d / "gh-args").read_text().splitlines()
        self.assertEqual(args[:2], ["attestation", "verify"])
        self.assertIn(Path(args[2]).name, attestation.read_sums(self.pack))
        for flag, value in (("--bundle", str(self.pack / attestation.BUNDLE_NAME)),
                            ("--repo", "acme/web"),
                            ("--predicate-type", attestation.PREDICATE_TYPE),
                            ("--custom-trusted-root", str(root)),
                            ("--signer-workflow", "acme/web/.github/workflows/pqassay.yml")):
            self.assertEqual(args[args.index(flag) + 1], value)
        self.assertTrue(any("offline" in line for line in lines))

    def test_jsonl_bundle(self):
        sign(self.pack, jsonl=True)
        self.assertEqual(self.verify()[0], attestation.EXIT_OK)

    def test_changed_file_fails_before_gh(self):
        sign(self.pack)
        (self.pack / "result.json").write_text('{"overall": "pass"}')
        code, lines = self.verify(gh="/nonexistent/gh")
        self.assertEqual(code, attestation.EXIT_FAIL)
        self.assertIn("result.json was changed after the run", "\n".join(lines))

    def test_missing_and_extra_files_fail(self):
        (self.pack / "report.md").unlink()
        (self.pack / "notes.txt").write_text("added later")
        code, lines = self.verify()
        text = "\n".join(lines)
        self.assertEqual(code, attestation.EXIT_FAIL)
        self.assertIn("report.md is missing", text)
        self.assertIn("notes.txt is in the pack but not in SHA256SUMS", text)

    def test_resigned_sums_do_not_match_the_signature(self):
        # Someone edits a file and rewrites SHA256SUMS to match: the
        # signed subjects no longer agree.
        sign(self.pack)
        (self.pack / "report.md").write_text("# a better report\n")
        evidence_sums = attestation.read_sums(self.pack)
        evidence_sums["report.md"] = hashlib.sha256(b"# a better report\n").hexdigest()
        (self.pack / "SHA256SUMS").write_text(
            "".join(f"{h}  {n}\n" for n, h in sorted(evidence_sums.items())))
        code, lines = self.verify()
        self.assertEqual(code, attestation.EXIT_FAIL)
        self.assertIn("report.md: signed digest differs", "\n".join(lines))

    def test_signature_must_cover_every_file(self):
        sums = attestation.read_sums(self.pack)
        sign(self.pack, subjects=[{"name": "result.json",
                                   "digest": {"sha256": sums["result.json"]}}])
        code, lines = self.verify()
        self.assertEqual(code, attestation.EXIT_FAIL)
        self.assertIn("evidence.md is not covered by the signature", "\n".join(lines))

    def test_predicate_must_match_the_pack(self):
        pred = attestation.build_predicate(self.pack)
        pred["result"] = "fail"
        sign(self.pack, predicate=pred)
        code, lines = self.verify()
        self.assertEqual(code, attestation.EXIT_FAIL)
        self.assertIn("disagrees with result.json/run.json on result", "\n".join(lines))

    def test_other_attestation_types_are_rejected(self):
        sign(self.pack, predicate_type="https://slsa.dev/provenance/v1")
        self.assertEqual(self.verify()[0], attestation.EXIT_FAIL)

    def test_gh_failure_fails(self):
        sign(self.pack)
        code, lines = self.verify(gh=fake_gh(self.d, exit_code=1))
        self.assertEqual(code, attestation.EXIT_FAIL)
        self.assertIn("signature verification failed", "\n".join(lines))

    def test_certificate_must_name_the_packs_commit_and_run(self):
        sign(self.pack)
        other = dict(CERT, sourceRepositoryDigest="f" * 40,
                     runInvocationURI="https://github.com/acme/web/actions/runs/7/attempts/1")
        code, lines = self.verify(gh=fake_gh(self.d, cert=other))
        text = "\n".join(lines)
        self.assertEqual(code, attestation.EXIT_FAIL)
        self.assertIn("signed at commit " + "f" * 40, text)
        self.assertIn("signed in workflow run https://github.com/acme/web/actions/runs/7", text)

    def test_unsigned_pack_is_integrity_only(self):
        code, lines = self.verify()
        self.assertEqual(code, attestation.EXIT_UNSIGNED)
        self.assertIn("not signed", "\n".join(lines))

    def test_without_gh_the_signature_is_not_claimed(self):
        sign(self.pack)
        code, lines = self.verify(gh="")
        self.assertEqual(code, attestation.EXIT_UNSIGNED)
        self.assertIn("NOT verified", "\n".join(lines))

    def test_repo_defaults_to_the_pack_with_a_note(self):
        sign(self.pack)
        code, lines = self.verify(repo=None)
        self.assertEqual(code, attestation.EXIT_OK)
        self.assertIn("taken from the pack itself", "\n".join(lines))

    def test_bad_bundles(self):
        for text in ("not json", json.dumps({"dsseEnvelope": {"payloadType": "x"}}),
                     json.dumps({"dsseEnvelope": {"payloadType": "application/vnd.in-toto+json",
                                                  "payload": "!!"}})):
            (self.pack / attestation.BUNDLE_NAME).write_text(text)
            self.assertEqual(self.verify()[0], attestation.EXIT_FAIL, text)

    def test_hostile_sums_lines(self):
        (self.pack / "SHA256SUMS").write_text("0" * 64 + "  ../etc/passwd\n")
        code, lines = self.verify()
        self.assertEqual(code, attestation.EXIT_FAIL)
        self.assertIn("is not '<sha256>  <file name>'", "\n".join(lines))


class CliTest(unittest.TestCase):
    def test_predicate_command(self):
        import subprocess
        with tempfile.TemporaryDirectory() as d:
            pack = make_pack(Path(d))
            proc = subprocess.run([sys.executable, str(ROOT / "checks" / "attestation.py"),
                                   "predicate", str(pack)], capture_output=True, text=True)
            self.assertEqual(proc.returncode, 0, proc.stderr)
            self.assertEqual(json.loads(proc.stdout)["commit"], COMMIT)

    def test_verify_command_exit_code(self):
        import subprocess
        with tempfile.TemporaryDirectory() as d:
            pack = make_pack(Path(d))
            env = dict(os.environ, PATH=str(Path(d)))  # no gh on PATH
            proc = subprocess.run([sys.executable, str(ROOT / "checks" / "attestation.py"),
                                   "verify", str(pack)], capture_output=True, text=True, env=env)
            self.assertEqual(proc.returncode, attestation.EXIT_UNSIGNED, proc.stdout)
            self.assertIn("INTEGRITY ONLY", proc.stdout)


if __name__ == "__main__":
    unittest.main()
