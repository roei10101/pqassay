"""Tests for checks/evidence.py: the auditor evidence pack."""

import hashlib
import json
import subprocess
import sys
import tempfile
import unittest
from datetime import datetime, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "checks"))
import cbom  # noqa: E402
import evidence  # noqa: E402

NOW = datetime(2026, 12, 17, 15, 0, 0, tzinfo=timezone.utc)

ACTIONS_ENV = {"GITHUB_REPOSITORY": "acme/web", "GITHUB_SHA": "0123abcd" * 5,
               "GITHUB_REF": "refs/pull/7/merge", "GITHUB_EVENT_NAME": "pull_request",
               "GITHUB_SERVER_URL": "https://github.com", "GITHUB_RUN_ID": "42",
               "GITHUB_RUN_ATTEMPT": "2", "RUNNER_OS": "Linux",
               "PQASSAY_TOOL_REPOSITORY": "roei10101/pqassay", "PQASSAY_TOOL_REF": "v0.1.0",
               "GITHUB_TOKEN": "must-not-appear", "HOME": "/home/runner"}


def probe(peer, group, ok=True):
    return {"peer": peer, "peer_args": [], "role": "server", "handshake_ok": ok,
            "protocol": "TLSv1.3" if ok else None, "group": group if ok else None,
            "cipher": "TLS_AES_256_GCM_SHA384" if ok else None, "errors": [],
            "raw_tail": "", "offered_groups": [], "accepted_pq_groups": [],
            "signature": "ecdsa_secp256r1_sha256" if ok else None, "peer_desc": "",
            "peer_version": "", "hello_retry_request": False}


RESULT = {
    "schema_version": 1, "tool": "pqassay", "scope": "TLS 1.3", "strict": False,
    "overall": "fail",
    "checks": [
        {"id": "server.interop", "title": "Server: Interoperability", "status": "pass",
         "summary": "TLS 1.3 handshake completed with X25519MLKEM768.", "details": "",
         "probe": probe("reference", "X25519MLKEM768")},
        {"id": "server.fallback", "title": "Server: Classic fallback | legacy", "status": "fail",
         "summary": "A client without\npost-quantum support cannot connect.", "details": "",
         "probe": probe("legacy", None, ok=False)},
        {"id": "server.keyshare-preference", "title": "Server: Hybrid preferred",
         "status": "warn", "summary": "Server selected X25519.", "details": "",
         "probe": probe("reference", "X25519")},
    ],
    "environment": {"reference": "OpenSSL 3.5.10", "legacy": "OpenSSL 3.0.2",
                    "peers": {"server.peer.go-default": "go1.27.5 crypto/tls"},
                    "reference_images": {
                        "reference": "ghcr.io/roei10101/pqassay/openssl-3.5@sha256:" + "ab" * 32}},
    "config_hints": [], "app_log_tail": "```\n## injected from the application",
}


class RunMetadataTest(unittest.TestCase):
    def test_actions_metadata(self):
        meta = evidence.run_metadata(ACTIONS_ENV, NOW)
        self.assertEqual(meta, {
            "generated_at": "2026-12-17T15:00:00Z", "repository": "acme/web",
            "commit": "0123abcd" * 5, "ref": "refs/pull/7/merge", "event": "pull_request",
            "runner_os": "Linux", "tool_ref": "v0.1.0",
            "tool_repository": "roei10101/pqassay",
            "run_url": "https://github.com/acme/web/actions/runs/42/attempts/2"})

    def test_outside_actions_only_the_time_is_known(self):
        self.assertEqual(evidence.run_metadata({"HOME": "/root"}, NOW),
                         {"generated_at": "2026-12-17T15:00:00Z"})


class RenderTest(unittest.TestCase):
    def render(self, result=RESULT):
        return evidence.render_evidence(result, cbom.build_cbom(result, "acme/web"),
                                        evidence.run_metadata(ACTIONS_ENV, NOW),
                                        {"result.json": "f" * 64})

    def test_header_names_commit_run_and_tool(self):
        text = self.render()
        self.assertIn("| Result | At least one required check failed |", text)
        self.assertIn("| Commit | " + "0123abcd" * 5 + " |", text)
        self.assertIn("| Workflow run | https://github.com/acme/web/actions/runs/42/attempts/2 |",
                      text)
        self.assertIn("| pqassay version | roei10101/pqassay @ v0.1.0 |", text)

    def test_every_check_with_its_status(self):
        text = self.render()
        self.assertIn("| `server.interop` | Server: Interoperability | Pass | "
                      "TLS 1.3 handshake completed with X25519MLKEM768. |", text)
        # Pipes and newlines cannot break the table.
        self.assertIn("| `server.fallback` | Server: Classic fallback \\| legacy | Fail | "
                      "A client without post-quantum support cannot connect. |", text)
        self.assertIn("| Warning |", text)
        self.assertIn("3 checks: 1 passed, 1 warnings, 1 failed.", text)

    def test_environment_inventory_limitations_and_hashes(self):
        text = self.render()
        self.assertIn("- `legacy`: OpenSSL 3.0.2", text)
        self.assertIn("- `server.peer.go-default`: go1.27.5 crypto/tls", text)
        self.assertIn("openssl-3.5@sha256:" + "ab" * 32, text)
        self.assertIn("| X25519MLKEM768 | kem | Yes (NIST category 3) |", text)
        self.assertIn("| X25519 | ", text)
        self.assertIn("No (classical only)", text)
        self.assertIn("not an active man-in-the-middle test", text)
        self.assertIn("- `result.json`: `" + "f" * 64 + "`", text)

    def test_prebuilt_application_images_are_named(self):
        result = {**RESULT, "environment": {**RESULT["environment"], "app_images": {
            "server": "ghcr.io/acme/web@sha256:" + "cd" * 32}}}
        self.assertIn("- server: `ghcr.io/acme/web@sha256:" + "cd" * 32 + "`",
                      self.render(result))
        self.assertNotIn("Prebuilt application images", self.render())

    def test_application_output_is_not_quoted(self):
        self.assertNotIn("injected from the application", self.render())

    def test_error_result_claims_nothing(self):
        result = {"schema_version": 1, "tool": "pqassay", "overall": "error",
                  "scope": "MVP 0", "error": "configuration error: x", "checks": []}
        text = self.render(result)
        self.assertIn("The checks could not run; nothing was verified", text)
        self.assertIn("shows no evidence about the application", text)
        self.assertNotIn("## Checks", text)


class WritePackTest(unittest.TestCase):
    def test_pack_files_and_checksums(self):
        with tempfile.TemporaryDirectory() as d:
            pack = Path(d) / "evidence"
            path = evidence.write_pack(pack, RESULT, "# report\n",
                                       cbom.build_cbom(RESULT, "acme/web"), ACTIONS_ENV, NOW)
            self.assertEqual(path, pack / "evidence.md")
            self.assertEqual(sorted(p.name for p in pack.iterdir()),
                             sorted([*evidence.PACK_FILES, "SHA256SUMS"]))
            self.assertEqual(json.loads((pack / "result.json").read_text()), RESULT)
            run = json.loads((pack / "run.json").read_text())
            self.assertEqual(run["commit"], "0123abcd" * 5)
            for name in evidence.PACK_FILES:
                self.assertNotIn("must-not-appear", (pack / name).read_text())
            sums = dict(line.split("  ")[::-1]
                        for line in (pack / "SHA256SUMS").read_text().splitlines())
            for name, digest in sums.items():
                self.assertEqual(hashlib.sha256((pack / name).read_bytes()).hexdigest(), digest)
            self.assertEqual(set(sums), set(evidence.PACK_FILES))
            # The format sha256sum -c expects, where the tool exists.
            try:
                proc = subprocess.run(["sha256sum", "-c", "SHA256SUMS"], cwd=pack,
                                      capture_output=True, text=True)
            except FileNotFoundError:
                return
            self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)

    def test_pack_without_cbom(self):
        with tempfile.TemporaryDirectory() as d:
            pack = Path(d)
            evidence.write_pack(pack, RESULT, "# report\n", None, {}, NOW)
            self.assertFalse((pack / "cbom.json").exists())
            self.assertNotIn("cbom.json", (pack / "SHA256SUMS").read_text())
            self.assertNotIn("Cryptographic inventory", (pack / "evidence.md").read_text())


if __name__ == "__main__":
    unittest.main()
