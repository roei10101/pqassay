"""Unit tests for checks/pqassay.py that do not need Docker.

Run with: python3 -m unittest discover -s tests
"""

import json
import os
import sys
import dataclasses
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "checks"))

import dockerops  # noqa: E402
import pq_chain  # noqa: E402
import pq_perf  # noqa: E402
import pq_probes  # noqa: E402
import pq_refserver  # noqa: E402
import pq_session  # noqa: E402
import pq_shares  # noqa: E402
import pqassay  # noqa: E402

FIXTURES = Path(__file__).resolve().parent / "fixtures"


def probe_from_fixture(name, peer="reference", args=()):
    p = pqassay.Probe(peer=peer, peer_args=list(args))
    pqassay.parse_s_client((FIXTURES / name).read_text(), p)
    return p


class SystemOpenSSLNoteTest(unittest.TestCase):
    def render(self, environment):
        return pqassay.render_markdown({
            "overall": "pass", "scope": "MVP 0", "strict": False, "checks": [],
            "environment": environment, "config_hints": []})

    def test_note_follows_the_system_openssl_line(self):
        # Found on Caddy (Go) on Alpine: the line showed OpenSSL 3.5.9, which
        # Caddy does not use.
        report = self.render({"server_app_openssl": "OpenSSL 3.5.9 (apk libssl3 3.5.9-r0)"})
        line = "- System OpenSSL in the application image (server): OpenSSL 3.5.9"
        self.assertIn(line, report)
        self.assertLess(report.index(line), report.index(pqassay.SYSTEM_OPENSSL_NOTE))
        self.assertEqual(report.count(pqassay.SYSTEM_OPENSSL_NOTE), 1)
        self.assertNotIn(pqassay.SYSTEM_OPENSSL_NOTE, self.render({"pqassay": "0.3.0"}))


class ParseSClientTest(unittest.TestCase):
    def test_hybrid_handshake(self):
        p = probe_from_fixture("s_client-3.5-hybrid-ok.txt")
        self.assertTrue(p.handshake_ok)
        self.assertEqual(p.protocol, "TLSv1.3")
        self.assertEqual(p.group, "X25519MLKEM768")

    def test_certificate_request_is_recorded(self):
        # Real output against `s_server -verify 1` (OpenSSL 3.5, 2026-12-23).
        p = probe_from_fixture("s_client-3.5-hybrid-certificate-request.txt")
        self.assertTrue(p.handshake_ok)
        self.assertEqual(p.group, "X25519MLKEM768")
        self.assertTrue(p.client_certificate_requested)
        # "No client certificate CA names sent" is printed without one too.
        self.assertFalse(probe_from_fixture("s_client-3.5-hybrid-ok.txt")
                         .client_certificate_requested)

    def test_interop_notes_an_untested_client_certificate_request(self):
        p = probe_from_fixture("s_client-3.5-hybrid-certificate-request.txt")
        check = pqassay.check_interop(p)
        self.assertEqual(check.status, "pass")
        self.assertEqual(check.details, pqassay.CLIENT_CERTIFICATE_REQUESTED_NOTE)
        self.assertIn("'client-certificate: required'", check.details)
        # In mTLS mode the request is expected: no note.
        self.assertEqual(pqassay.check_interop(p, mtls=True).details, "")
        self.assertEqual(pqassay.check_interop(
            probe_from_fixture("s_client-3.5-hybrid-ok.txt")).details, "")

    def test_interop_names_a_server_without_tls_1_3(self):
        # coturn 4.6.1 (Ubuntu 26.04, 2026-12-24) serves TLS 1.2 only: the
        # hybrid-only client fails, the OpenSSL 3.0 client gets TLS 1.2.
        failed = probe_from_fixture("s_client-3.0-handshake-failure.txt")
        tls12 = dataclasses.replace(probe_from_fixture("s_client-3.0-classic-ok.txt"),
                                    protocol="TLSv1.2")
        check = pqassay.check_interop(failed, fallback=tls12)
        self.assertEqual(check.status, "fail")
        self.assertIn("connected only with TLSv1.2", check.details)
        self.assertIn("the server does not speak TLS 1.3", check.details)
        self.assertNotIn("spelled exactly", check.details)
        # A TLS 1.3 fallback, or none: the group list note as before.
        for fallback in (probe_from_fixture("s_client-3.0-classic-ok.txt"), None):
            self.assertIn("spelled exactly",
                          pqassay.check_interop(failed, fallback=fallback).details)

    def test_classical_handshake_on_3_5(self):
        p = probe_from_fixture("s_client-3.5-classic-ok.txt")
        self.assertTrue(p.handshake_ok)
        self.assertEqual(p.group, "X25519")

    def test_classical_handshake_on_3_0(self):
        p = probe_from_fixture("s_client-3.0-classic-ok.txt", peer="legacy")
        self.assertTrue(p.handshake_ok)
        self.assertEqual(p.protocol, "TLSv1.3")
        self.assertEqual(p.group, "X25519")

    def test_nist_curve_on_3_0_and_3_5(self):
        # For NIST curves s_client prints "ECDH, prime256v1, 256 bits" and
        # 3.5 prints no "Negotiated TLS1.3 group" line.
        for name, peer in (("s_client-3.0-p256-ok.txt", "legacy"),
                           ("s_client-3.5-p256-ok.txt", "reference")):
            p = probe_from_fixture(name, peer=peer)
            self.assertTrue(p.handshake_ok, name)
            self.assertEqual(p.group, "prime256v1", name)
            self.assertIn(p.group, pqassay.CLASSICAL_GROUPS)

    def test_failed_handshake_is_not_success(self):
        # s_client still prints "Protocol: TLSv1.3" here; it must not count.
        p = probe_from_fixture("s_client-3.0-handshake-failure.txt", peer="legacy")
        self.assertFalse(p.handshake_ok)
        self.assertIsNone(p.group)
        self.assertTrue(any("handshake failure" in e for e in p.errors))

    def test_empty_output_is_failure(self):
        p = pqassay.Probe(peer="reference", peer_args=[])
        pqassay.parse_s_client("", p)
        self.assertFalse(p.handshake_ok)


class MldsaCertificateTest(unittest.TestCase):
    def test_signature_is_parsed(self):
        p = pqassay.Probe(peer="reference", peer_args=[])
        pqassay.parse_s_client((FIXTURES / "s_client-3.5-mldsa65.txt").read_text(), p)
        self.assertTrue(p.handshake_ok)
        self.assertEqual(p.signature, "mldsa65")

    def test_cert_fallback(self):
        classical = ok_probe("X25519MLKEM768")
        classical.signature = "ecdsa_secp256r1_sha256"
        check = pqassay.check_cert_fallback(classical, "mldsa65")
        self.assertEqual(check.status, "pass")
        self.assertIn("ecdsa_secp256r1_sha256", check.summary)
        missing = pqassay.check_cert_fallback(failed_probe(), "mldsa65")
        self.assertEqual(missing.status, "fail")
        self.assertIn("two ssl_certificate", missing.details)
        impossible = ok_probe("X25519MLKEM768")
        impossible.signature = "mldsa65"
        self.assertEqual(pqassay.check_cert_fallback(impossible, "mldsa65").status, "fail")

    def test_failed_handshakes_point_at_an_mldsa_only_certificate(self):
        def result(check_id, status, ok):
            return pqassay.CheckResult(check_id, "t", status, "s", "d", {"handshake_ok": ok})
        checks = [result("server.fallback", "fail", False),
                  result("server.peer.go-default", "fail", False),
                  result("server.peer.rustls-default", "pass", True),
                  result("server.downgrade", "fail", True)]
        pqassay._blame_mldsa_only_certificate(checks)
        self.assertIn("only an ML-DSA certificate", checks[0].details)
        self.assertIn("only an ML-DSA certificate", checks[1].details)
        self.assertEqual(checks[2].details, "d")
        self.assertEqual(checks[3].details, "d")


class ParseServerTraceTest(unittest.TestCase):
    def parse(self, name):
        return pqassay.parse_server_trace((FIXTURES / name).read_text())

    def test_hybrid_after_hello_retry_request_is_one_handshake(self):
        self.assertEqual(self.parse("s_server-3.5-hybrid-after-hrr.txt"),
                         [{"group": "X25519MLKEM768", "tls13": True, "completed": True,
                           "offered": ["X25519", "X25519MLKEM768"], "client_tls13": True,
                           "psk_modes": ["psk_dhe_ke"],
                           # Both ClientHellos: X25519 first, then the hybrid
                           # share the HelloRetryRequest asked for.
                           "client_shares": ["X25519 04bf953cb39f40b5",
                                             "ML-KEM-768 687f957132d0a0a7",
                                             "X25519 1549740845e6f902"],
                           # From the server's CertificateVerify.
                           "signature": "ecdsa_secp256r1_sha256",
                           "hello_retry_request": True}])

    def test_hello_retry_request_reaches_the_client_probe(self):
        p = pqassay.Probe(peer="reference", peer_args=[], role="client")
        pqassay.fill_client_probe(
            p, (FIXTURES / "s_server-3.5-hybrid-after-hrr.txt").read_text(), 0, "")
        self.assertTrue(p.hello_retry_request)
        p = pqassay.Probe(peer="legacy", peer_args=[], role="client")
        pqassay.fill_client_probe(
            p, (FIXTURES / "s_server-3.0-classic-ok.txt").read_text(), 0, "")
        self.assertFalse(p.hello_retry_request)

    def test_classical_on_3_0(self):
        self.assertEqual(self.parse("s_server-3.0-classic-ok.txt"),
                         [{"group": "X25519", "tls13": True, "completed": True,
                           # OpenSSL 3.0 prints X25519MLKEM768 as "UNKNOWN (4588)".
                           "offered": ["X25519MLKEM768", "X25519", "secp256r1", "X448",
                                       "secp384r1", "secp521r1", "ffdhe2048", "ffdhe3072"],
                           "client_tls13": True, "psk_modes": ["psk_dhe_ke"],
                           # OpenSSL 3.0 names the hybrid group "UNKNOWN (4588)".
                           "client_shares": ["ML-KEM-768 20e054b53c5485c1",
                                             "X25519 a57c5b3128cd9164",
                                             "X25519 b931dd1d6c695c7d"],
                           "signature": "ecdsa_secp256r1_sha256"}])

    def test_p384_on_3_0_is_a_known_classical_group(self):
        # A rustls client against the OpenSSL 3.0 fallback server: the trace
        # names the group "secp384r1 (P-384)", which must not be reported as
        # an unrecognised group.
        handshakes = self.parse("s_server-3.0-rustls-p384.txt")
        self.assertEqual(handshakes[0]["group"], "secp384r1")
        self.assertIn(handshakes[0]["group"], pqassay.CLASSICAL_GROUPS)

    def test_tls12_reports_version_and_named_curve(self):
        # s_client -tls1_2 -groups P-256 against the 3.5 reference server: the
        # group is in the ServerKeyExchange, not in a key_share.
        self.assertEqual(self.parse("s_server-3.5-tls12-p256.txt"),
                         [{"group": "secp256r1", "tls13": False, "completed": True,
                           "offered": ["secp256r1"], "client_tls13": False,
                           "version": "TLSv1.2"}])
        p = pqassay.Probe(peer="legacy", peer_args=[], role="client")
        pqassay.fill_client_probe(
            p, (FIXTURES / "s_server-3.5-tls12-p256.txt").read_text(), 0, "")
        self.assertEqual((p.protocol, p.group), ("TLSv1.2", "secp256r1"))
        check = pqassay.check_client_fallback(p)
        self.assertEqual(check.status, "warn")
        self.assertEqual(check.summary, "Connected, but with TLSv1.2 (secp256r1).")

    def test_client_offering_psk_ke(self):
        # The psk_key_exchange_modes lines of an OpenSSL 3.5 client with
        # AllowNoDHEKEX, as s_server -trace prints them.
        trace = (FIXTURES / "s_server-3.0-no-shared-group.txt").read_text().replace(
            "          psk_dhe_ke (1)\n", "          psk_dhe_ke (1)\n          psk_ke (0)\n", 1)
        self.assertIn("psk_ke (0)", trace)
        p = pqassay.Probe(peer="reference", peer_args=[], role="client")
        pqassay.fill_client_probe(p, trace, 1, "")
        self.assertEqual(p.psk_modes, ["psk_dhe_ke", "psk_ke"])
        check = pqassay.check_client_psk_modes(p)
        self.assertEqual((check.id, check.status), ("client.psk-modes", "warn"))
        self.assertIn("psk_dhe_ke, psk_ke", check.summary)
        self.assertIn("AllowNoDHEKEX", check.details)
        # GnuTLS clients (lftp, wget, aria2 on Ubuntu 26.04) offer psk_ke by
        # default: the advice must not be OpenSSL's alone.
        self.assertIn("add +ECDHE-PSK, and not +PSK, to the priority string", check.details)
        self.assertEqual(check.probe["errors"], ["the first ClientHello offered psk_ke"])
        self.assertEqual(pqassay.check_client_psk_modes(p, strict=True).status, "fail")
        # Only psk_dhe_ke, or no extension at all: nothing to report.
        p.psk_modes = ["psk_dhe_ke"]
        self.assertIsNone(pqassay.check_client_psk_modes(p))
        p.psk_modes = None
        self.assertIsNone(pqassay.check_client_psk_modes(p))

    def test_no_shared_group(self):
        self.assertEqual(self.parse("s_server-3.0-no-shared-group.txt"),
                         [{"group": None, "tls13": False, "completed": False,
                           "offered": ["X25519MLKEM768"], "client_tls13": True,
                           "psk_modes": ["psk_dhe_ke"],
                           "client_shares": ["ML-KEM-768 7ab6fb98545453bf",
                                             "X25519 e8b01256a3f7e01d"]}])

    def test_client_offering_a_nist_curve_hybrid_is_explained(self):
        # A real OpenSSL 3.5 client with -groups SecP256r1MLKEM768:X25519:P-256
        # against the interop server, which accepts only X25519MLKEM768.
        p = pqassay.Probe(peer="reference", peer_args=[], role="client")
        pqassay.fill_client_probe(
            p, (FIXTURES / "s_server-3.5-nist-hybrid-client.txt").read_text(), 1, "")
        self.assertFalse(p.handshake_ok)
        self.assertEqual(p.offered_groups, ["SecP256r1MLKEM768", "X25519", "secp256r1"])
        check = pqassay.check_client_interop(p)
        self.assertEqual(check.status, "fail")
        self.assertIn("offered: SecP256r1MLKEM768, X25519, secp256r1", check.details)
        self.assertIn("The client does offer SecP256r1MLKEM768", check.details)
        self.assertIn("only Go accepts it by default", check.details)
        self.assertIn('"X25519MLKEM768:SecP256r1MLKEM768:X25519:P-256"', check.details)

    def test_client_downgrade_names_a_missing_hybrid_group(self):
        p = pqassay.Probe(peer="reference", peer_args=[], role="client", handshake_ok=True,
                           protocol="TLSv1.3", group="X25519", app_exit=0,
                           offered_groups=["SecP256r1MLKEM768", "X25519", "secp256r1"])
        check = pqassay.check_client_downgrade(p)
        self.assertEqual(check.status, "fail")
        self.assertIn("does not offer X25519MLKEM768", check.summary)
        p.offered_groups = ["X25519", "X25519MLKEM768"]
        self.assertIn("both sides support", pqassay.check_client_downgrade(p).summary)
        self.assertIn("lists a classical group before",
                      pqassay.check_client_downgrade(p).details)

    def test_client_downgrade_names_a_classical_key_share(self):
        # Hybrid first in supported_groups, classical result without a
        # HelloRetryRequest: the first ClientHello had only a classical share.
        p = pqassay.Probe(peer="reference", peer_args=[], role="client", handshake_ok=True,
                           protocol="TLSv1.3", group="X25519", app_exit=0,
                           offered_groups=["X25519MLKEM768", "X25519", "secp256r1"])
        check = pqassay.check_client_downgrade(p)
        self.assertEqual(check.status, "fail")
        self.assertIn("key share only for a classical group", check.details)
        self.assertNotIn("lists a classical group before", check.details)

    def test_exit_code_alone_is_not_trusted(self):
        p = pqassay.Probe(peer="legacy", peer_args=[], role="client")
        pqassay.fill_client_probe(
            p, (FIXTURES / "s_server-3.0-no-shared-group.txt").read_text(), 0, "")
        self.assertFalse(p.handshake_ok)
        self.assertEqual(pqassay.check_client_fallback(p).status, "fail")


def ok_probe(group, protocol="TLSv1.3", peer="reference", role="server", app_exit=None,
             other_groups=()):
    return pqassay.Probe(peer=peer, peer_args=[], role=role, handshake_ok=True,
                         protocol=protocol, group=group, cipher="TLS_AES_256_GCM_SHA384",
                         app_exit=app_exit, other_groups=list(other_groups))


def failed_probe(peer="reference", role="server", app_exit=None):
    return pqassay.Probe(peer=peer, peer_args=[], role=role, app_exit=app_exit)


class CheckLogicTest(unittest.TestCase):
    def test_interop(self):
        self.assertEqual(pqassay.check_interop(ok_probe("X25519MLKEM768")).status, "pass")
        self.assertEqual(pqassay.check_interop(failed_probe()).status, "fail")
        self.assertEqual(pqassay.check_interop(ok_probe("X25519")).status, "fail")
        self.assertEqual(pqassay.check_interop(ok_probe("MLKEM768")).status, "fail")
        self.assertEqual(pqassay.check_interop(ok_probe("X25519MLKEM768", "TLSv1.2")).status, "fail")

    def test_interop_names_the_other_pq_groups_the_server_accepts(self):
        probe = failed_probe()
        probe.accepted_pq_groups = ["SecP256r1MLKEM768"]
        check = pqassay.check_interop(probe)
        self.assertEqual(check.status, "fail")
        self.assertIn("does accept SecP256r1MLKEM768", check.details)
        self.assertIn('"X25519MLKEM768:SecP256r1MLKEM768 / X25519:P-256"', check.details)
        self.assertNotIn("pure ML-KEM without", check.details)

        probe.accepted_pq_groups = ["MLKEM768", "MLKEM1024"]
        details = pqassay.check_interop(probe).details
        self.assertIn("accepts MLKEM768 and MLKEM1024: pure ML-KEM", details)
        self.assertNotIn("NIST curve", details)

        probe.accepted_pq_groups = []
        details = pqassay.check_interop(probe).details
        self.assertIn("does not accept any other post-quantum group", details)
        self.assertIn("SecP384r1MLKEM1024", details)

    def test_checks_after_a_failed_interop_name_the_real_cause(self):
        downgrade = pqassay.check_downgrade(ok_probe("X25519"), server_has_hybrid=False)
        self.assertEqual(downgrade.status, "fail")
        self.assertIn("does not accept X25519MLKEM768", downgrade.summary)
        self.assertNotIn("both sides", downgrade.summary)
        keyshare = pqassay.check_keyshare_preference(ok_probe("X25519"), server_has_hybrid=False)
        self.assertEqual(keyshare.status, "warn")
        self.assertIn("does not accept X25519MLKEM768 at all", keyshare.summary)

    def test_fallback(self):
        self.assertEqual(pqassay.check_fallback(ok_probe("X25519", peer="legacy")).status, "pass")
        self.assertEqual(pqassay.check_fallback(ok_probe("secp256r1", peer="legacy")).status, "pass")
        self.assertEqual(pqassay.check_fallback(failed_probe("legacy")).status, "fail")
        self.assertEqual(pqassay.check_fallback(ok_probe("X25519", "TLSv1.2", "legacy")).status, "warn")
        self.assertEqual(pqassay.check_fallback(ok_probe("weird", peer="legacy")).status, "warn")

    def test_downgrade(self):
        self.assertEqual(pqassay.check_downgrade(ok_probe("X25519MLKEM768")).status, "pass")
        self.assertEqual(pqassay.check_downgrade(ok_probe("X25519")).status, "fail")
        self.assertEqual(pqassay.check_downgrade(ok_probe(None)).status, "fail")
        self.assertEqual(pqassay.check_downgrade(failed_probe()).status, "fail")

    def test_keyshare_preference_warns_by_default(self):
        self.assertEqual(pqassay.check_keyshare_preference(ok_probe("X25519MLKEM768")).status, "pass")
        self.assertEqual(pqassay.check_keyshare_preference(ok_probe("X25519")).status, "warn")
        self.assertEqual(pqassay.check_keyshare_preference(failed_probe()).status, "warn")

    def test_keyshare_preference_fails_in_strict_mode(self):
        check = pqassay.check_keyshare_preference
        self.assertEqual(check(ok_probe("X25519MLKEM768"), strict=True).status, "pass")
        self.assertEqual(check(ok_probe("X25519"), strict=True).status, "fail")
        self.assertEqual(check(failed_probe(), strict=True).status, "fail")


class ClientCheckLogicTest(unittest.TestCase):
    def test_interop(self):
        check = pqassay.check_client_interop
        self.assertEqual(check(ok_probe("X25519MLKEM768", role="client", app_exit=0)).status, "pass")
        self.assertEqual(check(failed_probe(role="client", app_exit=1)).status, "fail")
        self.assertEqual(check(ok_probe("X25519MLKEM768", "TLSv1.2 or older", role="client",
                                        app_exit=0)).status, "fail")

    def test_no_clienthello_is_not_blamed_on_the_group_list(self):
        # The server saw no ClientHello: the check cannot know which groups
        # the application offers, so it must not say it lacks the hybrid one.
        for app_exit, ended in ((pqassay.APP_TIMED_OUT, "was stopped after"),
                                (1, "exited with code 1")):
            p = pqassay.Probe(peer="reference", peer_args=["-groups", "X25519MLKEM768"],
                              role="client")
            pqassay.fill_client_probe(p, "ACCEPT\n", app_exit, "cannot connect")
            self.assertEqual(p.client_hellos, 0)
            for check in (pqassay.check_client_interop, pqassay.check_client_fallback,
                          pqassay.check_client_downgrade):
                result = check(p)
                with self.subTest(check=result.id, app_exit=app_exit):
                    self.assertEqual(result.status, "fail")
                    self.assertIn("did not start a TLS handshake", result.summary)
                    self.assertIn(ended, result.details)
                    self.assertNotIn("does not offer", result.details)

    def run_app(self, wait=None, start_code=0):
        """run_client_app against a fake docker; wait is the exit code, or
        None for an application that does not exit in time."""
        import subprocess
        from unittest import mock
        calls = []

        def fake_docker(*args, **kwargs):
            calls.append((args, kwargs.get("timeout")))
            if args[0] == "start":
                return subprocess.CompletedProcess(args, start_code, "", "no such file")
            if args[0] == "wait":
                if wait is None:
                    raise pqassay.DockerTimeout("docker command timed out")
                return subprocess.CompletedProcess(args, 0, f"{wait}\n", "")
            if args[0] == "logs":
                return subprocess.CompletedProcess(args, 0, "connecting...\n", "")
            return subprocess.CompletedProcess(args, 0, "", "")
        with mock.patch.object(dockerops, "docker", fake_docker):
            exit_code, output = pqassay.run_client_app("net", "app", Path("/ca"))
        return exit_code, output, calls

    def test_application_timeout_counts_from_its_start(self):
        exit_code, output, calls = self.run_app(wait=None)
        self.assertEqual(exit_code, pqassay.APP_TIMED_OUT)
        self.assertIn("connecting...", output)
        self.assertRegex(output, r"did not exit within 30s \(its container took [0-9.]+s to start\)")
        commands = [args[0] for args, _ in calls]
        self.assertEqual(commands, ["create", "start", "wait", "logs", "rm"])
        timeouts = {args[0]: timeout for args, timeout in calls}
        self.assertEqual(timeouts["wait"], pqassay.PROBE_TIMEOUT_S)
        self.assertEqual(timeouts["start"], pqassay.APP_START_TIMEOUT_S)
        name = calls[0][0][calls[0][0].index("--name") + 1]
        self.assertEqual(calls[-1][0], ("rm", "--force", name))

    def test_application_exit_code_and_output(self):
        exit_code, output, calls = self.run_app(wait=3)
        self.assertEqual((exit_code, output), (3, "connecting...\n"))
        self.assertEqual(calls[-1][0][:2], ("rm", "--force"))

    def test_container_that_cannot_start_is_reported_and_removed(self):
        exit_code, output, calls = self.run_app(start_code=127)
        self.assertEqual((exit_code, output), (127, "no such file"))
        self.assertEqual([args[0] for args, _ in calls], ["create", "start", "rm"])

    def test_exit_code_must_match_handshake(self):
        check = pqassay.check_client_interop
        # Handshake completed but the app says it failed.
        self.assertEqual(check(ok_probe("X25519MLKEM768", role="client", app_exit=1)).status, "fail")
        # App says success but no handshake completed.
        self.assertEqual(check(failed_probe(role="client", app_exit=0)).status, "fail")

    def test_fallback(self):
        check = pqassay.check_client_fallback
        self.assertEqual(check(ok_probe("X25519", peer="legacy", role="client", app_exit=0)).status, "pass")
        self.assertEqual(check(failed_probe("legacy", role="client", app_exit=1)).status, "fail")
        self.assertEqual(check(ok_probe("X25519", "TLSv1.2 or older", "legacy", "client", 0)).status, "warn")

    def test_downgrade(self):
        check = pqassay.check_client_downgrade
        self.assertEqual(check(ok_probe("X25519MLKEM768", role="client", app_exit=0)).status, "pass")
        self.assertEqual(check(ok_probe("X25519", role="client", app_exit=0)).status, "fail")
        # A later reconnection with a classical group is also a downgrade.
        self.assertEqual(check(ok_probe("X25519MLKEM768", role="client", app_exit=0,
                                        other_groups=["X25519"])).status, "fail")


class SecureModeConfigTest(unittest.TestCase):
    """--source: trusted config from the base checkout, code from the PR checkout."""

    def setUp(self):
        import os
        import tempfile
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        root = Path(self.tmp.name)
        self.base, self.pr = root / "base", root / "pr"
        for tree in (self.base, self.pr):
            (tree / "app").mkdir(parents=True)
            (tree / "app" / "Dockerfile").write_text(f"FROM scratch # {tree.name}\n")
        self.config = self.base / "app" / "pqassay.yml"
        self.config.write_text("version: 0\nserver:\n  port: 4433\n")
        self.old_cwd = os.getcwd()
        os.chdir(self.base)
        self.addCleanup(os.chdir, self.old_cwd)

    def test_paths_resolve_in_the_pull_request_checkout(self):
        cfg = pqassay.load_config(Path("app/pqassay.yml"), self.pr)
        self.assertEqual(cfg.server.dockerfile, (self.pr / "app" / "Dockerfile").resolve())
        self.assertEqual(cfg.source_root, self.pr.resolve())

    def test_context_escaping_the_checkout_is_rejected(self):
        self.config.write_text("version: 0\nserver:\n  port: 1\n  context: ../..\n")
        with self.assertRaises(pqassay.ConfigError):
            pqassay.load_config(Path("app/pqassay.yml"), self.pr)

    def test_symlinked_context_is_rejected(self):
        outside = Path(self.tmp.name) / "runner-files"
        outside.mkdir()
        (outside / "Dockerfile").write_text("FROM scratch\n")
        (self.pr / "app" / "ctx").symlink_to(outside)
        self.config.write_text("version: 0\nserver:\n  port: 1\n  context: ctx\n"
                               "  dockerfile: ctx/Dockerfile\n")
        with self.assertRaises(pqassay.ConfigError):
            pqassay.load_config(Path("app/pqassay.yml"), self.pr)

    def test_hints_skip_symlinks(self):
        secret = Path(self.tmp.name) / "secret.conf"
        secret.write_text("Groups = X25519\n")
        (self.pr / "app" / "leak.conf").symlink_to(secret)
        (self.pr / "app" / "real.conf").write_text("Groups = X25519MLKEM768\n")
        hints = pqassay.find_config_hints(self.pr / "app", self.pr.resolve())
        self.assertEqual(hints, ["app/real.conf:1: Groups = X25519MLKEM768"])

    def test_key_exchange_hints_come_first(self):
        # Code scanning puts every alert on the first hint: on the group
        # list, not on "ssl_protocols TLSv1.3" a few lines above it.
        root = Path(__file__).resolve().parent.parent
        hints = pqassay.find_config_hints(root / "examples" / "nginx-weak-flat-list", root)
        self.assertEqual(hints[0], "examples/nginx-weak-flat-list/nginx.conf:28: "
                                   "ssl_ecdh_curve X25519MLKEM768:X25519:P-256;")
        self.assertIn("examples/nginx-weak-flat-list/nginx.conf:23: ssl_protocols TLSv1.3;",
                      hints)
        self.assertEqual([pqassay.hint_rank(h) for h in hints], sorted(
            pqassay.hint_rank(h) for h in hints))
        self.assertEqual(pqassay.hint_rank(hints[-1]), 2)  # the comment on line 27
        # A C #define is a setting, not a comment.
        self.assertEqual(pqassay.hint_rank('a.c:1: #define TLS_GROUPS "X25519:P-256"'), 0)
        # A file of only version settings still fills up to the limit.
        (self.pr / "app" / "a.conf").write_text("ssl_protocols TLSv1.2;\n" * 3)
        (self.pr / "app" / "b.conf").write_text("ssl_ecdh_curve X25519;\n")
        hints = pqassay.find_config_hints(self.pr / "app", self.pr.resolve(), limit=3)
        self.assertEqual(hints, ["app/b.conf:1: ssl_ecdh_curve X25519;",
                                 "app/a.conf:1: ssl_protocols TLSv1.2;",
                                 "app/a.conf:2: ssl_protocols TLSv1.2;"])


def probe_outputs():
    """Real tls-probe output lines captured from the Go, rustls and Java peers."""
    return (FIXTURES / "tls-probe-real-outputs.jsonl").read_text().splitlines()


def peer_probe(line, profile_id="go-default"):
    p = pqassay.Probe(peer=profile_id, peer_args=[])
    pqassay.parse_probe_json(line, p)
    return p


PROFILES = {prof.id: prof for prof in pqassay.SERVER_PEER_PROFILES}


class ParseProbeJsonTest(unittest.TestCase):
    def test_hybrid_handshake(self):
        p = peer_probe(probe_outputs()[0])
        self.assertTrue(p.handshake_ok)
        self.assertEqual((p.protocol, p.group), ("TLSv1.3", "X25519MLKEM768"))
        self.assertEqual(p.peer_version, "go1.27.5 crypto/tls")
        self.assertFalse(p.hello_retry_request)

    def test_failed_handshake_keeps_the_error(self):
        p = peer_probe(probe_outputs()[1])
        self.assertFalse(p.handshake_ok)
        self.assertIsNone(p.group)
        self.assertEqual(p.errors, ["remote error: tls: handshake failure"])

    def test_hello_retry_request(self):
        p = peer_probe(probe_outputs()[2])
        self.assertTrue(p.hello_retry_request)
        self.assertEqual(p.group, "X25519")

    def test_json_line_after_other_output(self):
        p = peer_probe("Picked up JAVA_TOOL_OPTIONS: -Dx=y\n" + probe_outputs()[3])
        self.assertTrue(p.handshake_ok)
        self.assertEqual(p.group, "X448")

    def test_no_json_is_a_failure_not_a_crash(self):
        for output in ["", "exec format error", "{not json", "[1, 2]"]:
            p = peer_probe(output)
            self.assertFalse(p.handshake_ok)
            self.assertTrue(p.errors)

    def test_boringssl_error(self):
        p = peer_probe(probe_outputs()[5], "boringssl-classical")
        self.assertFalse(p.handshake_ok)
        self.assertEqual(p.peer_version, "BoringSSL 7ed38a89a1a4")
        self.assertIn("NO_SHARED_GROUP", p.errors[0])

    def test_ok_must_be_literally_true(self):
        p = peer_probe('{"peer": "x", "ok": "yes", "group": "X25519MLKEM768"}')
        self.assertFalse(p.handshake_ok)
        self.assertIsNone(p.group)


class PeerCheckLogicTest(unittest.TestCase):
    def test_profiles_are_well_formed(self):
        self.assertEqual(len(PROFILES), len(pqassay.SERVER_PEER_PROFILES), "duplicate id")
        for prof in pqassay.SERVER_PEER_PROFILES:
            self.assertIn(prof.expects, ("hybrid", "classical"))
            self.assertIn(prof.image, pqassay.REFERENCE_IMAGES)
            self.assertNotIn(prof.image, ("reference", "legacy"))
            self.assertTrue(prof.why)
        # The matrix must contain both kinds of client.
        self.assertEqual({p.expects for p in PROFILES.values()}, {"hybrid", "classical"})

    def check(self, profile_id, line):
        return pqassay.check_peer(PROFILES[profile_id], peer_probe(line, profile_id))

    def test_hybrid_client_with_another_pq_group_warns(self):
        line = ('{"peer":"go1.27.5 crypto/tls","ok":true,"version":"TLSv1.3",'
                '"group":"SecP256r1MLKEM768","cipher":"TLS_AES_128_GCM_SHA256",'
                '"hello_retry_request":true}')
        check = self.check("go-default", line)
        self.assertEqual(check.status, "warn")
        self.assertIn("post-quantum, but not X25519MLKEM768", check.summary)

    def test_hybrid_client(self):
        out = probe_outputs()
        self.assertEqual(self.check("go-default", out[0]).status, "pass")
        self.assertEqual(self.check("go-default", out[1]).status, "fail")
        classical = self.check("rustls-default", out[2])
        self.assertEqual(classical.status, "fail")
        self.assertIn("after a HelloRetryRequest", classical.summary)
        self.assertEqual(self.check("java27-default", out[4]).status, "fail")  # TLS 1.2

    def test_classical_client(self):
        out = probe_outputs()
        self.assertEqual(self.check("java21-default", out[3]).status, "pass")
        self.assertEqual(self.check("go-classical", out[2]).status, "pass")
        locked_out = self.check("go-classical", out[1])
        self.assertEqual(locked_out.status, "fail")
        self.assertIn("OpenSSL 3.0 fallback check passes", locked_out.details)
        self.assertEqual(self.check("java21-default", out[4]).status, "warn")  # TLS 1.2
        self.assertEqual(self.check("go-classical", out[0]).status, "fail")  # PQ group: bug

    def test_check_ids(self):
        result = self.check("rustls-classical", probe_outputs()[2])
        self.assertEqual(result.id, "server.peer.rustls-classical")


CLIENT_PROFILES = {prof.id: prof for prof in pqassay.CLIENT_PEER_PROFILES}


def client_peer_probe(server_output, app_exit, profile_id="go-default"):
    p = pqassay.Probe(peer=profile_id, peer_args=[], role="client")
    pqassay.fill_client_peer_probe(p, server_output, app_exit, "app output")
    return p


class ClientPeerMatrixTest(unittest.TestCase):
    def test_profiles_are_well_formed(self):
        self.assertEqual(len(CLIENT_PROFILES), len(pqassay.CLIENT_PEER_PROFILES))
        for prof in pqassay.CLIENT_PEER_PROFILES:
            self.assertIn(prof.expects, ("hybrid", "classical"))
            self.assertIn(prof.image, pqassay.REFERENCE_IMAGES)
            self.assertTrue(prof.why)

    def test_first_completed_handshake_is_judged(self):
        out = probe_outputs()
        p = client_peer_probe("ACCEPT\n" + out[1] + "\n" + out[0] + "\n" + out[2], 0)
        self.assertTrue(p.handshake_ok)
        self.assertEqual(p.group, "X25519MLKEM768")
        self.assertEqual(p.other_groups, ["X25519"])
        self.assertEqual(p.peer_version, "go1.27.5 crypto/tls")

    def test_no_connection(self):
        p = client_peer_probe("ACCEPT\n", 1)
        self.assertFalse(p.handshake_ok)
        self.assertIn("never received a connection", p.errors[0])

    def test_failed_handshakes_keep_the_server_errors(self):
        p = client_peer_probe("ACCEPT\n" + probe_outputs()[1], 1)
        self.assertFalse(p.handshake_ok)
        self.assertIn("remote error: tls: handshake failure", p.errors)

    def test_checks(self):
        out = probe_outputs()
        hybrid = CLIENT_PROFILES["go-default"]
        classical = CLIENT_PROFILES["go-classical"]
        ok = pqassay.check_peer(hybrid, client_peer_probe(out[0], 0))
        self.assertEqual((ok.id, ok.status), ("client.peer.go-default", "pass"))
        # Exit code 0 without a completed handshake is never trusted.
        lying = pqassay.check_peer(classical, client_peer_probe(out[1], 0, "go-classical"))
        self.assertEqual(lying.status, "fail")
        self.assertIn("exited 0", lying.summary)
        locked_out = pqassay.check_peer(classical, client_peer_probe(out[1], 1, "go-classical"))
        self.assertEqual(locked_out.status, "fail")
        self.assertIn("X25519MLKEM768:X25519:P-256", locked_out.details)  # client syntax
        downgraded = pqassay.check_peer(hybrid, client_peer_probe(out[2], 0))
        self.assertEqual(downgraded.status, "fail")


class ReferenceTagTest(unittest.TestCase):
    def test_tags_are_content_addressed(self):
        import re
        for name in pqassay.REFERENCE_IMAGES:
            tag = pqassay.reference_image_tag(name)
            self.assertRegex(tag, r"^ghcr\.io/roei10101/pqassay/[a-z0-9.-]+:[0-9a-f]{16}$")
            self.assertEqual(tag, pqassay.reference_image_tag(name))
        self.assertNotEqual(pqassay.reference_image_tag("reference"),
                            pqassay.reference_image_tag("legacy"))

    def test_targets_of_one_directory_get_distinct_names(self):
        java21 = pqassay.reference_image_tag("java21")
        java27 = pqassay.reference_image_tag("java27")
        self.assertNotEqual(java21, java27)
        # Same build directory, so the same content hash.
        self.assertEqual(java21.rsplit(":", 1)[1], java27.rsplit(":", 1)[1])


def windows_bash(os_name: str = os.name, system_root: str | None = None,
                 exe_dir: str | None = None, cwd: str | None = None, exists=None,
                 which=None, paths=os.path) -> str | None:
    """On Windows, the bash.exe that subprocess runs for a bare "bash", or
    None elsewhere or when there is none. CreateProcess does not search
    PATH first: it tries the directory of the program (python.exe), the
    current directory, System32, System and the Windows directory, and
    only then PATH. So System32's bash.exe, the WSL launcher, wins over
    Git for Windows' bash whatever PATH says."""
    import shutil
    if os_name != "nt":
        return None
    exists = exists or os.path.isfile
    root = system_root or os.environ.get("SystemRoot", r"C:\Windows")
    for folder in (exe_dir if exe_dir is not None else paths.dirname(sys.executable),
                   cwd if cwd is not None else os.getcwd(),
                   paths.join(root, "System32"), paths.join(root, "System"), root):
        candidate = paths.join(folder, "bash.exe")
        if exists(candidate):
            return candidate
    return (which or shutil.which)("bash")


def wsl_bash_launcher(path: str | None, system_root: str | None = None,
                      paths=os.path) -> bool:
    """Whether path is Windows' WSL launcher (System32's or SysNative's
    bash.exe, or the WindowsApps alias) rather than a real bash. Without a
    working WSL distribution the launcher never runs the script, and a
    test that waits on it hangs."""
    if not path:
        return False
    root = system_root or os.environ.get("SystemRoot", r"C:\Windows")
    folder = paths.normcase(paths.dirname(paths.abspath(path)))
    launchers = {paths.normcase(paths.join(root, d)) for d in ("System32", "SysNative")}
    return folder in launchers or folder.endswith(paths.normcase(r"\Microsoft\WindowsApps"))


WINDOWS_BASH = windows_bash()
# The readiness scripts run in Linux containers; these tests run them with
# the local bash, which must be a real bash.
skip_on_wsl_bash = unittest.skipIf(
    wsl_bash_launcher(WINDOWS_BASH),
    f"a bare 'bash' starts the WSL launcher ({WINDOWS_BASH}) here: Windows searches "
    "System32 before PATH, so Git for Windows' bash is not used. These tests need a "
    "real bash: run them on Linux or macOS (CI does), or in WSL with a working "
    "distribution")


class WslBashLauncherTest(unittest.TestCase):
    def test_bare_bash_resolves_like_createprocess(self):
        import ntpath
        system32 = r"C:\Windows\System32\bash.exe"
        git = r"C:\Program Files\Git\usr\bin\bash.exe"

        def resolve(present, on_path=git):
            return windows_bash("nt", r"C:\Windows", r"C:\Python313", r"C:\work",
                                exists=lambda p: p in present, which=lambda _: on_path,
                                paths=ntpath)
        # System32 wins over Git's bash first in PATH.
        self.assertEqual(resolve({system32}), system32)
        self.assertEqual(resolve(set()), git)
        self.assertEqual(resolve({r"C:\work\bash.exe", system32}), r"C:\work\bash.exe")
        self.assertIsNone(windows_bash("posix"))

    def test_only_the_wsl_launcher_is_recognised(self):
        import ntpath

        def check(path):
            return wsl_bash_launcher(path, r"C:\Windows", ntpath)
        self.assertTrue(check(r"C:\Windows\System32\bash.exe"))
        self.assertTrue(check(r"c:\windows\system32\BASH.EXE"))
        self.assertTrue(check(r"C:\Users\r\AppData\Local\Microsoft\WindowsApps\bash.exe"))
        self.assertFalse(check(r"C:\Program Files\Git\usr\bin\bash.exe"))
        self.assertFalse(check(None))


class WaitUntilReadyTest(unittest.TestCase):
    """A readiness attempt that times out means "not ready yet": the wait
    goes on until its deadline instead of aborting the run."""

    def run_with(self, outcomes, timeout_s=30, answer="tcp"):
        import subprocess
        from unittest import mock
        calls = []

        def fake_docker(*args, **kwargs):
            calls.append(args)
            if args[0] == "inspect":
                return subprocess.CompletedProcess(args, 0, "true\n", "")
            if args[0] == "rm":
                return subprocess.CompletedProcess(args, 0, "", "")
            # The last outcome repeats.
            outcome = outcomes.pop(0) if len(outcomes) > 1 else outcomes[0]
            if outcome == "timeout":
                raise pqassay.DockerTimeout("docker command timed out after 20s")
            return subprocess.CompletedProcess(args, outcome, "", "")
        with mock.patch.object(dockerops, "docker", fake_docker), \
                mock.patch.object(pqassay.time, "sleep", lambda s: None):
            pqassay.wait_until_ready("net", "probe", "app", "app", 4433, timeout_s,
                                     answer=answer)
        return calls

    def test_stalled_attempt_is_removed_and_retried(self):
        calls = self.run_with(["timeout", 1, 0])
        runs = [c for c in calls if c[0] == "run"]
        self.assertEqual(len(runs), 3)
        stalled = runs[0][runs[0].index("--name") + 1]
        self.assertIn(("rm", "--force", "--volumes", stalled), calls)

    def test_exit_during_start_up_names_an_out_of_memory_kill(self):
        import subprocess
        from unittest import mock
        oom = ("Hint: the container was killed, most likely for running out of memory: "
               "pqassay limits the application to 512 MB, and files written to /tmp")
        for state, killed in (("false 137 true", True), ("false 1 false", False)):
            def fake_docker(*args, **kwargs):
                out = state + "\n" if args[0] == "inspect" else "InnoDB initialization"
                return subprocess.CompletedProcess(args, 0, out, "")
            with self.subTest(state=state), mock.patch.object(dockerops, "docker", fake_docker), \
                    self.assertRaises(pqassay.InfraError) as ctx:
                pqassay.wait_until_ready("net", "probe", "app", "app", 3306, 5)
            self.assertIn("InnoDB initialization", str(ctx.exception))
            self.assertEqual(oom in str(ctx.exception), killed)
        self.assertIn("512m", pqassay._hardened_run_args())

    def test_waits_for_a_protocol_answer(self):
        # 1: no TCP yet; 2: TCP accepted but no answer; 0: answered.
        calls = self.run_with([1, 2, 2, 0], answer="tls")
        runs = [c for c in calls if c[0] == "run"]
        self.assertEqual(len(runs), 4)
        script = runs[0][runs[0].index("-c") + 1]
        self.assertIn("openssl s_client", script)
        self.assertIn("H=app", runs[0])
        self.assertIn("P=4433", runs[0])

    def test_tcp_without_an_answer_is_probed_anyway(self):
        # A server that drops a ClientHello it does not expect, or waits for a
        # PROXY header, was judged by the checks before: it still is, once
        # the deadline has passed, and the log says why.
        from unittest import mock
        with mock.patch.object(pqassay.dockerops, "log") as log:
            calls = self.run_with([2], timeout_s=0.05, answer="ssh")
        self.assertTrue(any(c[0] == "run" for c in calls))
        self.assertIn("accepted TCP connections on port 4433 but did not answer in SSH",
                      log.call_args.args[0])
        self.assertIn("probing it anyway", log.call_args.args[0])
        # Without any accepted connection it is still a start-up error.
        with self.assertRaisesRegex(pqassay.InfraError, "did not accept TCP connections"):
            self.run_with([1], timeout_s=0.05, answer="tls")

    def test_an_attempt_waits_no_longer_than_the_deadline(self):
        calls = self.run_with([0], timeout_s=3, answer="tls")
        run = next(c for c in calls if c[0] == "run")
        script = run[run.index("-c") + 1]
        self.assertRegex(script, r"timeout [123] openssl s_client")

    @skip_on_wsl_bash
    def test_ready_scripts_parse_and_answer_only_in_their_protocol(self):
        import subprocess
        import pq_sandbox
        from pq_config import STARTTLS_PROTOCOLS
        self.assertEqual(set(pq_sandbox.READY_SCRIPTS),
                         {"tcp", "tls", "ssh", *STARTTLS_PROTOCOLS})
        for answer, script in pq_sandbox.READY_SCRIPTS.items():
            with self.subTest(answer=answer):
                text = script.format(t=pq_sandbox.READY_ANSWER_TIMEOUT_S)
                self.assertEqual(subprocess.run(["bash", "-n", "-c", text]).returncode, 0)
                # Nothing that a later check measures: no request after a
                # handshake, at most one handshake.
                self.assertLessEqual(text.count("s_client"), 1)
                self.assertNotIn("GET ", text)

    @skip_on_wsl_bash
    def test_ready_scripts_against_local_servers(self):
        # The scripts as bash runs them, against throwaway local listeners.
        import shutil
        import socket
        import subprocess
        import threading
        import pq_sandbox
        if not shutil.which("timeout") or not shutil.which("head"):
            self.skipTest("coreutils missing")

        def serve(reply, expect=0):
            server = socket.socket()
            server.bind(("127.0.0.1", 0))
            server.listen(1)

            def run():
                conn, _ = server.accept()
                if expect:
                    conn.recv(expect)
                if reply:
                    conn.sendall(reply)
                conn.close()
            threading.Thread(target=run, daemon=True).start()
            return server.getsockname()[1]

        def ready(answer, port):
            script = pq_sandbox.READY_SCRIPTS[answer].format(t=2)
            return subprocess.run(["bash", "-c", script], env={"H": "127.0.0.1", "P": str(port),
                                  "PATH": "/usr/bin:/bin"}).returncode
        self.assertEqual(ready("ssh", serve(b"SSH-2.0-OpenSSH_10.2\r\n")), 0)
        self.assertEqual(ready("ssh", serve(b"")), 2)
        self.assertEqual(ready("smtp", serve(b"220 mail ESMTP\r\n")), 0)
        self.assertEqual(ready("postgres", serve(b"N", expect=8)), 0)
        self.assertEqual(ready("ldap", serve(b"0\x0c", expect=31)), 0)
        closed = socket.socket()
        closed.bind(("127.0.0.1", 0))
        port = closed.getsockname()[1]
        closed.close()
        self.assertEqual(ready("tcp", port), 1)

    def test_deadline_still_ends_the_wait(self):
        with self.assertRaises(pqassay.InfraError) as ctx:
            self.run_with([1], timeout_s=0.05)
        self.assertIn("did not accept TCP connections", str(ctx.exception))


class BuildContextTest(unittest.TestCase):
    def test_build_context_arg(self):
        import argparse
        import tempfile
        with tempfile.TemporaryDirectory() as tmp:
            self.assertEqual(pqassay.build_context_arg(f"maven-repo={tmp}"),
                             ("maven-repo", Path(tmp).resolve()))
            for bad in ("maven-repo", "=x", f"Bad Name={tmp}", "maven-repo=/nonexistent/dir"):
                with self.subTest(value=bad), self.assertRaises(argparse.ArgumentTypeError):
                    pqassay.build_context_arg(bad)

    def test_application_builds_get_the_build_contexts(self):
        # The fix verification (autofix.py) builds through run_checks, so
        # the contexts must reach the application builds there.
        import tempfile
        from unittest import mock
        seen = []
        with tempfile.TemporaryDirectory() as tmp:
            (Path(tmp) / "Dockerfile").write_text("FROM scratch\n")
            (Path(tmp) / "pqassay.yml").write_text(
                "version: 0\nserver:\n  dockerfile: Dockerfile\n  port: 4433\n")
            cfg = pqassay.load_config(Path(tmp) / "pqassay.yml")
        def fake_build(*args, **kwargs):
            seen.append(kwargs.get("build_contexts"))
            raise RuntimeError("stop after the builds")
        with mock.patch.object(dockerops, "build_image", fake_build):
            with self.assertRaises(RuntimeError):
                pqassay.run_checks(cfg, "ref", "legacy", {"server": "app"}, build=True,
                                   ensure_peers=False,
                                   build_contexts={"maven-repo": Path("/m2")})
        self.assertEqual(seen, [{"maven-repo": Path("/m2")}])


    def test_application_builds_build_the_target_stage(self):
        import tempfile
        from unittest import mock
        seen = []
        with tempfile.TemporaryDirectory() as tmp:
            (Path(tmp) / "Dockerfile").write_text(
                "FROM scratch AS release\nFROM scratch AS artifacts\n")
            (Path(tmp) / "pqassay.yml").write_text(
                "version: 0\nserver:\n  target: Release\n  port: 4433\n"
                "upstream:\n  target: artifacts\n  port: 8080\n")
            cfg = pqassay.load_config(Path(tmp) / "pqassay.yml")
        def fake_build(tag, context, dockerfile=None, target=None, **kwargs):
            seen.append((tag, target))
        with mock.patch.object(dockerops, "build_image", fake_build), \
                mock.patch.object(pqassay, "_run_side_by_side",
                                  lambda tasks: [f(*a) for f, *a in tasks]), \
                self.assertRaises(Exception):
            pqassay.run_checks(cfg, "ref", "legacy", {"server": "app", "upstream": "up"},
                               build=True, ensure_peers=False)
        # Docker compares stage names without regard to case.
        self.assertEqual(sorted(seen), [("app", "release"), ("up", "artifacts")])


class BuildTargetConfigTest(unittest.TestCase):
    DOCKERFILE = ("FROM ubuntu:26.04 AS build\nRUN make\n"
                  "FROM ubuntu:26.04 AS Release\nEXPOSE 8443\n"
                  "FROM scratch AS export\nCOPY --from=build /out /\n")

    def load(self, server: str, dockerfile: str | None = None):
        import tempfile
        with tempfile.TemporaryDirectory() as tmp:
            (Path(tmp) / "Dockerfile").write_text(dockerfile or self.DOCKERFILE)
            (Path(tmp) / "pqassay.yml").write_text(f"version: 0\nserver:\n{server}")
            return pqassay.load_config(Path(tmp) / "pqassay.yml")

    def test_target_names_a_stage(self):
        self.assertEqual(self.load("  port: 8443\n  target: release\n").server.target, "release")
        self.assertIsNone(self.load("  port: 8443\n").server.target)

    def test_unknown_stage_lists_the_stages(self):
        with self.assertRaises(pqassay.ConfigError) as cm:
            self.load("  port: 8443\n  target: relase\n")
        self.assertIn("no stage named 'relase'; its stages are build, release, export",
                      str(cm.exception))
        with self.assertRaises(pqassay.ConfigError) as cm:
            self.load("  port: 8443\n  target: release\n", "FROM ubuntu:26.04\n")
        self.assertIn("it has no named stages", str(cm.exception))

    def test_bad_names_and_image(self):
        for bad in ("'-x'", "'a b'", "'$STAGE'"):
            with self.subTest(target=bad), self.assertRaises(pqassay.ConfigError):
                self.load(f"  port: 8443\n  target: {bad}\n")
        with self.assertRaises(pqassay.ConfigError) as cm:
            self.load("  port: 8443\n  image: nginx:1.29\n  target: release\n")
        self.assertIn("not both", str(cm.exception))

    def test_stage_names(self):
        self.assertEqual(pqassay.dockerfile_stages(
            "FROM --platform=$BUILDPLATFORM golang:1.27 as Build\n"
            "  from alpine:3.23 AS run\nFROM build\n# FROM x AS commented\n"),
            ["build", "run"])

    def test_stage_names_as_docker_reads_them(self):
        # A FROM split over continuation lines, tabs, a byte order mark and
        # a heredoc body that only looks like a FROM line.
        for text, expected in (
                ("FROM --platform=$BUILDPLATFORM golang:1.27 \\\n    AS build\n"
                 "FROM build AS run\n", ["build", "run"]),
                ("FROM\tubuntu:26.04\tAS\trelease\n", ["release"]),
                ("\ufeffFROM ubuntu:26.04 AS release\n", ["release"]),
                ("FROM ubuntu:26.04 AS a\nRUN <<EOF\nFROM fake AS b\nEOF\n", ["a"])):
            with self.subTest(text=text):
                self.assertEqual(pqassay.dockerfile_stages(text), expected)
        # A valid stage is never rejected because of how its FROM is written.
        self.assertEqual(self.load("  port: 8443\n  target: build\n",
                                   "FROM --platform=$BUILDPLATFORM ubuntu:26.04 \\\n"
                                   "    AS build\nFROM scratch\n").server.target, "build")


class SlowBuildStepsTest(unittest.TestCase):
    def test_slowest_steps_named_by_their_first_line(self):
        progress = "\n".join([
            "#1 [internal] load build definition from Dockerfile",
            "#1 DONE 0.0s",
            "#5 [build 1/4] FROM mirror.gcr.io/library/maven:3.10.3@sha256:d83a",
            "#5 resolve mirror.gcr.io/library/maven:3.10.3 0.2s done",
            "#5 DONE 412.7s",
            "#9 [build 3/4] RUN mvn -q -B dependency:go-offline",
            "#9 DONE 30.1s",
            "#10 [build 4/4] RUN mvn -q -B -o package -DskipTests",
            "#10 DONE 55.0s",
        ])
        self.assertEqual(pqassay.slowest_build_steps(progress), [
            (412.7, "[build 1/4] FROM mirror.gcr.io/library/maven:3.10.3@sha256:d83a"),
            (55.0, "[build 4/4] RUN mvn -q -B -o package -DskipTests"),
            (30.1, "[build 3/4] RUN mvn -q -B dependency:go-offline"),
        ])

    def test_no_steps(self):
        self.assertEqual(pqassay.slowest_build_steps(""), [])


class DockerTimeoutTest(unittest.TestCase):
    """A timed-out docker command reports the end of what it wrote, so a
    stalled build shows the step it stalled in."""

    def run_timeout(self, stdout, stderr):
        import subprocess
        from unittest import mock

        def fake_run(cmd, **kwargs):
            raise subprocess.TimeoutExpired(cmd, kwargs["timeout"], stdout, stderr)
        with mock.patch.object(pqassay.subprocess, "run", fake_run):
            with self.assertRaises(pqassay.DockerTimeout) as ctx:
                pqassay.docker("build", "--progress=plain", ".", timeout=900)
        return str(ctx.exception)

    def test_partial_output_tail_is_reported(self):
        log = "\n".join(f"#7 step {i}" for i in range(100))
        message = self.run_timeout(None, log.encode())
        self.assertIn("timed out after 900s: docker build --progress=plain .", message)
        self.assertIn("#7 step 99", message)
        self.assertIn(f"#7 step {100 - pqassay.TIMEOUT_TAIL_LINES}", message)
        self.assertNotIn(f"#7 step {99 - pqassay.TIMEOUT_TAIL_LINES}\n", message)

    def test_no_output(self):
        message = self.run_timeout(None, None)
        self.assertNotIn("last output", message)


class BinaryOutputTest(unittest.TestCase):
    """A container may print bytes that are not UTF-8: with ALPN h2
    negotiated, s_client prints the server's HTTP/2 SETTINGS frame (seen with
    nginx and etcd behind server.alpn-route). The probe is still read."""

    def test_probe_reads_output_with_binary_frames(self):
        import tempfile
        from unittest import mock
        summary = (b"New, TLSv1.3, Cipher is TLS_AES_256_GCM_SHA384\n"
                   b"Negotiated TLS1.3 group: X25519MLKEM768\n"
                   b"ALPN protocol: h2\n"
                   # An HTTP/2 SETTINGS frame and a WINDOW_UPDATE.
                   b"\x00\x00\x12\x04\x00\x00\x00\x00\x00\x00\x03\x00\x00\x00\x80"
                   b"\x00\x04\x00\x01\x00\x00\x00\x05\x00\xff\xff\xff"
                   b"\x00\x00\x04\x08\x00\x00\x00\x00\x00\x7f\xff\x00\x00\n")
        with tempfile.TemporaryDirectory() as d:
            (Path(d) / "out").write_bytes(summary)
            fake = Path(d) / "docker"
            fake.write_text(f"#!/bin/sh\ncat '{d}/out'\n")
            fake.chmod(0o755)
            with mock.patch.dict(os.environ, {"PATH": f"{d}:{os.environ['PATH']}"}):
                probe = pq_probes.run_probe("net", "img", "reference", "h", 443,
                                            ["-alpn", "h2,http/1.1"])
        self.assertEqual(probe.group, "X25519MLKEM768")
        self.assertEqual(probe.cipher, "TLS_AES_256_GCM_SHA384")


class ProbeStdinTest(unittest.TestCase):
    """The s_client probes that send nothing get /dev/null as stdin (no
    -i): their end of input must not depend on docker's attach stream."""

    def test_probes_do_not_attach_stdin(self):
        import subprocess
        from unittest import mock
        import pq_ports
        import pq_probes
        calls = []

        def fake(*args, **kwargs):
            calls.append((args, kwargs))
            return subprocess.CompletedProcess(args, 0, "", "")
        with mock.patch.object(dockerops, "docker_run_probe", fake), \
                mock.patch.object(pq_probes, "MTLS_CLIENT_DIR", None):
            pq_probes.run_probe("net", "ref", "reference", "app", 8443, [])
            pq_ports.run_tls_port_probe("net", "ref", "app", 9443)
        self.assertEqual(len(calls), 2)
        for args, kwargs in calls:
            self.assertNotIn("-i", args)
            self.assertIsNone(kwargs.get("stdin"))


class ProbeRetryTest(unittest.TestCase):
    """docker_run_probe retries a timed-out probe once and removes it."""

    def run_with(self, outcomes):
        import subprocess
        from unittest import mock
        calls = []

        def fake_docker(*args, **kwargs):
            calls.append(args)
            if args[0] == "rm":
                return subprocess.CompletedProcess(args, 0, "", "")
            outcome = outcomes.pop(0)
            if outcome == "timeout":
                raise pqassay.DockerTimeout("docker command timed out: docker run --rm ...")
            return subprocess.CompletedProcess(args, 0, outcome, "")
        removed = []
        with mock.patch.object(dockerops, "docker", fake_docker), \
                mock.patch.object(dockerops, "remove_in_background", removed.append), \
                mock.patch.object(dockerops, "log", lambda m: None):
            self.removed = removed
            try:
                return pqassay.docker_run_probe("img", "-connect", "h:1", timeout=5), calls
            except pqassay.DockerTimeout as exc:
                return exc, calls

    def test_first_attempt_succeeds(self):
        proc, calls = self.run_with(["ok"])
        self.assertEqual(proc.stdout, "ok")
        self.assertEqual(len(calls), 1)
        # Not --rm: the timeout ends when the process exits, and the
        # container is removed in the background afterwards.
        self.assertEqual(calls[0][:2], ("run", "--name"))
        self.assertNotIn("--rm", calls[0])
        self.assertEqual(self.removed, [calls[0][2]])

    def test_stall_is_retried_and_removed(self):
        proc, calls = self.run_with(["timeout", "ok"])
        self.assertEqual(proc.stdout, "ok")
        name = calls[0][2]
        self.assertEqual(calls[1], ("rm", "--force", "--volumes", name))
        self.assertNotEqual(calls[2][2], name)
        self.assertEqual(self.removed, [calls[2][2]])

    def test_application_that_always_hangs_is_still_an_error(self):
        exc, calls = self.run_with(["timeout", "timeout"])
        self.assertIsInstance(exc, pqassay.InfraError)
        self.assertEqual([c[0] for c in calls], ["run", "rm", "run", "rm"])


class BackgroundRemovalTest(unittest.TestCase):
    """A finished probe container is removed after docker run returns; it
    stays tracked for the run's cleanup until the removal succeeds."""

    def remove(self, outcome):
        import subprocess
        from unittest import mock
        name = "pqassay-probe-test"
        with dockerops._LIVE_LOCK:
            dockerops._LIVE_RESOURCES["container"].add(name)

        def fake_run(cmd, **kwargs):
            self.assertEqual(cmd, ["docker", "rm", "--force", "--volumes", name])
            if outcome == "timeout":
                raise subprocess.TimeoutExpired(cmd, kwargs["timeout"])
            if outcome == "missing":
                return subprocess.CompletedProcess(
                    cmd, 1, "", f"Error response from daemon: No such container: {name}\n")
            return subprocess.CompletedProcess(cmd, outcome, "", "")
        with mock.patch.object(dockerops.subprocess, "run", fake_run):
            dockerops._remove(name)
        with dockerops._LIVE_LOCK:
            tracked = name in dockerops._LIVE_RESOURCES["container"]
            dockerops._LIVE_RESOURCES["container"].discard(name)
        return tracked

    def test_removed_container_is_no_longer_tracked(self):
        self.assertFalse(self.remove(0))

    def test_failed_or_slow_removal_stays_tracked(self):
        self.assertTrue(self.remove(1))
        self.assertTrue(self.remove("timeout"))

    def test_container_that_was_never_created_is_untracked(self):
        self.assertFalse(self.remove("missing"))

    def test_removal_thread_is_waited_for_at_exit(self):
        # A daemon thread was cut off when pqassay ended right after its
        # last probe, leaving that container behind.
        from unittest import mock
        started = []
        with mock.patch.object(dockerops.threading, "Thread") as thread:
            thread.return_value.start.side_effect = lambda: started.append(True)
            dockerops.remove_in_background("pqassay-probe-x")
        self.assertFalse(thread.call_args.kwargs.get("daemon", False))
        self.assertEqual(started, [True])

    def test_forced_removal_with_flags_untracks_only_names(self):
        with dockerops._LIVE_LOCK:
            dockerops._LIVE_RESOURCES["container"].update({"a", "--volumes"})
        dockerops._track_resources(("rm", "--force", "--volumes", "a"))
        with dockerops._LIVE_LOCK:
            left = set(dockerops._LIVE_RESOURCES["container"]) & {"a", "--volumes"}
            dockerops._LIVE_RESOURCES["container"].discard("--volumes")
        self.assertEqual(left, {"--volumes"})

    def test_run_once_is_bounded_until_exit_only(self):
        import subprocess
        from unittest import mock
        calls, removed = [], []

        def fake_docker(*args, **kwargs):
            calls.append((args, kwargs["timeout"]))
            return subprocess.CompletedProcess(args, 0, "", "")
        with mock.patch.object(dockerops, "docker", fake_docker), \
                mock.patch.object(dockerops, "remove_in_background", removed.append):
            dockerops.run_once("n1", "--network", "net", "img", timeout=20)
        self.assertEqual(calls, [(("run", "--name", "n1", "--network", "net", "img"), 20)])
        self.assertEqual(removed, ["n1"])


class OpensslVersionTest(unittest.TestCase):
    """openssl_version adds the upstream tag label of source-built images."""

    def version(self, label: str, inspect_rc: int = 0) -> str:
        import subprocess
        from unittest import mock

        def fake_docker(*args, **kwargs):
            if args[0] == "run":
                return subprocess.CompletedProcess(args, 0, "OpenSSL 3.5.10 1 Dec 2026\n", "")
            return subprocess.CompletedProcess(args, inspect_rc, label + "\n", "")
        with mock.patch.object(dockerops, "docker", fake_docker):
            return pqassay.openssl_version("img")

    def test_source_build_names_its_tag(self):
        self.assertEqual(self.version("openssl-3.5.10"),
                         "OpenSSL 3.5.10 1 Dec 2026 (built from upstream tag openssl-3.5.10)")

    def test_package_build_has_no_tag(self):
        self.assertEqual(self.version("<no value>"), "OpenSSL 3.5.10 1 Dec 2026")
        self.assertEqual(self.version("", inspect_rc=1), "OpenSSL 3.5.10 1 Dec 2026")

    def test_reference_dockerfile_pins_version_and_checksum(self):
        import re
        text = (pqassay.REPO_ROOT / "reference" / "openssl-3.5" / "Dockerfile").read_text()
        self.assertRegex(text, r"(?m)^ARG OPENSSL_VERSION=3\.5\.\d+$")
        self.assertRegex(text, r"(?m)^ARG OPENSSL_SHA256=[0-9a-f]{64}$")
        self.assertIn('echo "${OPENSSL_SHA256}  /src/openssl.tar.gz" | sha256sum -c -', text)
        self.assertIn(f'{pqassay.UPSTREAM_TAG_LABEL}="openssl-${{OPENSSL_VERSION}}"', text)
        self.assertTrue(re.search(r"enable-ssl-trace", text))


class CompareBaseTest(unittest.TestCase):
    @staticmethod
    def result(**statuses):
        checks = [pqassay.check_interop(ok_probe("X25519MLKEM768"))]
        out = []
        for cid, status in statuses.items():
            c = pqassay.asdict(checks[0])
            c["id"], c["status"] = "server." + cid.replace("_", "-"), status
            out.append(c)
        overall = "fail" if any(c["status"] == "fail" for c in out) else "pass"
        return {"overall": overall, "checks": out, "scope": "test", "strict": False,
                "environment": {"reference": "ref", "legacy": "legacy"}}

    def test_classifies_each_check(self):
        head = self.result(interop="pass", fallback="fail", downgrade="fail",
                           keyshare_preference="warn")
        base = self.result(interop="fail", fallback="pass", downgrade="fail")
        cmp = pqassay.compare_results(head, base)
        changes = {k: v["change"] for k, v in cmp["changes"].items()}
        self.assertEqual(changes, {
            "server.interop": "fixed",
            "server.fallback": "new-failure",
            "server.downgrade": "still-failing",
            "server.keyshare-preference": "new-check",
        })
        self.assertEqual(cmp["counts"], {"fixed": 1, "new-failure": 1,
                                         "still-failing": 1, "new-check": 1})

    def test_warning_is_not_a_failure(self):
        head = self.result(keyshare_preference="warn")
        base = self.result(keyshare_preference="pass")
        cmp = pqassay.compare_results(head, base)
        self.assertEqual(cmp["changes"]["server.keyshare-preference"]["change"], "unchanged")

    def test_a_new_or_cleared_warning_is_a_change(self):
        # A PR that limits a proxy's upstream groups to classical ones, in
        # front of an application that still accepts them, turns
        # server.proxy-upstream-group from pass to warn. The headline used to
        # say that no check changed its result.
        head = self.result(keyshare_preference="warn", downgrade="pass")
        base = self.result(keyshare_preference="pass", downgrade="warn")
        cmp = pqassay.compare_results(head, base)
        self.assertEqual(cmp["changes"]["server.keyshare-preference"],
                         {"base": "pass", "change": "unchanged",
                          "warning_change": "new-warning"})
        self.assertEqual(cmp["changes"]["server.downgrade"]["warning_change"],
                         "warning-cleared")
        self.assertEqual((cmp["counts"]["new-warning"], cmp["counts"]["warning-cleared"]),
                         (1, 1))
        headline = pqassay._comparison_headline(cmp)
        self.assertEqual(headline, "Compared with the base branch, this PR adds 1 new "
                                   "warning(s), clears 1 warning(s).")
        report = pqassay.render_markdown({**head, "comparison": cmp})
        self.assertIn("| ⚠️ Warning (new in this PR) | ✅ Pass |", report)
        self.assertIn("| ✅ Pass (fixed by this PR) | ⚠️ Warning |", report)
        # Failures keep their own wording; a warning on both sides is no change.
        same = pqassay.compare_results(self.result(keyshare_preference="warn"),
                                       self.result(keyshare_preference="warn"))
        self.assertNotIn("warning_change", same["changes"]["server.keyshare-preference"])
        self.assertEqual(pqassay._comparison_headline(same),
                         "Compared with the base branch: no check changed its result.")
        fixed = pqassay.compare_results(self.result(keyshare_preference="warn"),
                                        self.result(keyshare_preference="fail"))
        self.assertEqual(fixed["changes"]["server.keyshare-preference"],
                         {"base": "fail", "change": "fixed"})

    def test_footer_states_what_certificates_are_checked(self):
        footer = pqassay.render_markdown(self.result(interop="pass"))
        self.assertIn("the chain the server sends to a client without ML-DSA is checked",
                      footer)
        self.assertIn("ML-DSA certificate chains are not validated", footer)
        self.assertIn("Client certificates are tested only with `client-certificate: "
                      "required`", footer)
        self.assertNotIn("not certificate chains", footer)

    def test_base_error_disables_comparison(self):
        head = self.result(interop="pass")
        cmp = pqassay.compare_results(head, {"overall": "error", "error": "no config"})
        self.assertEqual(cmp["base_overall"], "error")
        self.assertEqual(cmp["changes"], {})
        head["comparison"] = cmp
        report = pqassay.render_markdown(head)
        self.assertIn("not available", report)
        self.assertNotIn("Base branch |", report)

    def test_report_shows_base_column_and_headline(self):
        head = self.result(interop="pass", fallback="fail")
        base = self.result(interop="fail", fallback="pass")
        head["comparison"] = pqassay.compare_results(head, base)
        report = pqassay.render_markdown(head)
        self.assertIn("this PR introduces 1 new failure(s), fixes 1 failure(s).", report)
        self.assertIn("| Check | Result | Base branch | Parameters | What happened |", report)
        self.assertIn("(fixed by this PR)", report)
        self.assertIn("(new in this PR)", report)

    def test_report_without_changes(self):
        head = self.result(interop="pass")
        head["comparison"] = pqassay.compare_results(head, self.result(interop="pass"))
        self.assertIn("no check changed its result", pqassay.render_markdown(head))

    def with_group(self, result, check_id, group, ok=True):
        for c in result["checks"]:
            if c["id"] == check_id:
                c["probe"] = dict(c["probe"], group=group, handshake_ok=ok)
        return result

    def test_group_change_kinds(self):
        cases = [("X25519MLKEM768", "X25519", "now-classical"),
                 ("secp256r1", "X25519MLKEM768", "now-post-quantum"),
                 ("secp256r1", "secp384r1", "group-changed"),
                 ("mlkem768x25519-sha256", "curve25519-sha256", "now-classical"),
                 ("curve25519-sha256", "sntrup761x25519-sha512", "now-post-quantum")]
        for was, now, kind in cases:
            head = self.with_group(self.result(go_classical="pass"), "server.go-classical", now)
            base = self.with_group(self.result(go_classical="pass"), "server.go-classical", was)
            entry = pqassay.compare_results(head, base)["changes"]["server.go-classical"]
            self.assertEqual((entry["change"], entry["group_change"], entry["base_group"],
                              entry["head_group"]), ("unchanged", kind, was, now))

    def test_failed_handshake_is_no_group_change(self):
        head = self.with_group(self.result(interop="fail"), "server.interop", "X25519", ok=False)
        base = self.result(interop="pass")
        entry = pqassay.compare_results(head, base)["changes"]["server.interop"]
        self.assertEqual(entry["change"], "new-failure")
        self.assertNotIn("group_change", entry)

    def test_report_shows_newly_classical_peer(self):
        head = self.with_group(self.result(go_classical="pass"), "server.go-classical", "X25519")
        base = self.with_group(self.result(go_classical="pass"), "server.go-classical",
                               "X25519MLKEM768")
        head["comparison"] = pqassay.compare_results(head, base)
        self.assertEqual(head["comparison"]["counts"]["now-classical"], 1)
        report = pqassay.render_markdown(head)
        self.assertIn("moves 1 peer(s) from a post-quantum to a classical key exchange", report)
        self.assertIn("(now classical: `X25519`)", report)
        self.assertIn("✅ Pass, `X25519MLKEM768`", report)

    def test_group_names_cannot_inject_markdown(self):
        self.assertEqual(pqassay._md_text("X25519 | [x](http://e)"), "`X25519xhttpe`")
        self.assertEqual(pqassay._md_text("|||"), "?")


class ReferenceSourcesTest(unittest.TestCase):
    """The run records where each reference image came from."""

    DIGEST = "sha256:" + "ab" * 32

    def ensure(self, pull_rc: int, repo_digests: str, inspect_rc: int = 0) -> str:
        import subprocess
        from unittest import mock

        calls = []

        def fake_docker(*args, **kwargs):
            calls.append(args)
            if args[0] == "pull":
                return subprocess.CompletedProcess(args, pull_rc, "", "")
            if args[:2] == ("image", "inspect"):
                return subprocess.CompletedProcess(args, inspect_rc, repo_digests + "\n", "")
            return subprocess.CompletedProcess(args, 0, "", "")
        with mock.patch.object(dockerops, "docker", fake_docker), \
                mock.patch.object(dockerops, "build_image") as build, \
                mock.patch.dict(pqassay.REFERENCE_SOURCES, clear=True):
            pqassay.ensure_reference_image("go-tls", "pqassay-test-go-tls", allow_pull=True)
            self.built = build.called
            return pqassay.REFERENCE_SOURCES["go-tls"]

    def test_pulled_image_records_its_registry_digest(self):
        remote = pqassay.reference_image_tag("go-tls")
        repo = remote.rsplit(":", 1)[0]
        digests = json.dumps(["mirror.example/other@sha256:" + "cd" * 32,
                              f"{repo}@{self.DIGEST}"])
        self.assertEqual(self.ensure(0, digests), f"{repo}@{self.DIGEST}")
        self.assertFalse(self.built)

    def test_pulled_image_without_digest_falls_back_to_the_tag(self):
        remote = pqassay.reference_image_tag("go-tls")
        self.assertEqual(self.ensure(0, "[]"), remote)
        self.assertEqual(self.ensure(0, "not json"), remote)
        self.assertEqual(self.ensure(0, "", inspect_rc=1), remote)

    def test_missing_prebuilt_image_is_built_locally(self):
        self.assertEqual(self.ensure(1, ""), "built locally from reference/go-tls")
        self.assertTrue(self.built)

    def test_report_lists_reference_images(self):
        result = {"overall": "pass", "checks": [], "scope": "test", "strict": False,
                  "environment": {"reference": "ref", "reference_images": {
                      "reference": "built locally from reference/openssl-3.5",
                      "go-tls": f"ghcr.io/roei10101/pqassay/go-tls@{self.DIGEST}"}}}
        report = pqassay.render_markdown(result)
        self.assertIn(f"- Reference images: go-tls `ghcr.io/roei10101/pqassay/go-tls@{self.DIGEST}`, "
                      "reference `built locally from reference/openssl-3.5`", report)


    def test_report_names_the_tested_prebuilt_image(self):
        result = {"overall": "pass", "checks": [], "scope": "test", "strict": False,
                  "environment": {"app_images": {"server": f"ghcr.io/o/app@{self.DIGEST}"}}}
        self.assertIn(f"- Prebuilt application image: server `ghcr.io/o/app@{self.DIGEST}`",
                      pqassay.render_markdown(result))


class ReportEscapingTest(unittest.TestCase):
    HOSTILE = ("normal line\n```\n## Injected heading\n</details><img src=x onerror=alert(1)>\n"
               "\x1b[31m::error::fake\x1b[0m @someone\n" + "A" * 5000)

    def report_for(self, app_output):
        probe = failed_probe(role="client", peer="legacy", app_exit=0)
        probe.app_output = app_output
        check = pqassay.asdict(pqassay.check_client_fallback(probe))
        result = {"overall": "fail", "checks": [check], "scope": "test", "strict": False,
                  "environment": {"reference": "ref", "legacy": "legacy"},
                  "config_hints": ["src/app.c:3: ```` sneaky"]}
        return pqassay.render_markdown(result)

    def test_long_hints_are_wrapped_not_cut(self):
        # The general start-up note is over 500 characters: the report cut
        # it at MAX_LINE_CHARS, mid-sentence.
        [hint] = pqassay.startup_hints("Error: x", "1", False)
        self.assertGreater(len(hint), pqassay.MAX_LINE_CHARS)
        error = f"the application container exited during start-up (exit code 1):\nError: x" \
                f"\n\nHint: {hint}"
        report = pqassay.render_markdown({"overall": "error", "error": error, "checks": [],
                                          "environment": {}})
        self.assertNotIn("[line truncated]", report)
        lines = report.splitlines()
        start = next(i for i, l in enumerate(lines) if l.startswith("Hint: "))
        wrapped = [lines[start]] + [l[2:] for l in lines[start + 1:] if l.startswith("  ")]
        self.assertEqual(" ".join(wrapped), f"Hint: {hint}")
        self.assertTrue(all(len(l) <= pqassay.HINT_WIDTH for l in wrapped))
        # Only hint lines are wrapped: other long lines keep the cap.
        self.assertEqual(pqassay.wrap_hints("A" * 500), "A" * 500)

    def test_untrusted_text_cannot_close_the_code_block(self):
        report = self.report_for(self.HOSTILE)
        lines = report.splitlines()
        start = lines.index("<details><summary>Application output</summary>") + 2
        fence = lines[start]
        self.assertGreater(len(fence), 3)
        end = lines.index(fence, start + 1)
        block = lines[start + 1:end]
        self.assertIn("## Injected heading", block)
        self.assertIn("</details><img src=x onerror=alert(1)>", block)
        self.assertEqual(lines[end + 1], "</details>")

    def test_control_characters_and_long_lines(self):
        report = self.report_for(self.HOSTILE)
        self.assertNotIn("\x1b", report)
        self.assertIn("::error::fake @someone", report)
        self.assertIn("A" * pqassay.MAX_LINE_CHARS + " [line truncated]", report)
        self.assertNotIn("A" * (pqassay.MAX_LINE_CHARS + 1), report)

    def test_source_hints_are_fenced_too(self):
        report = self.report_for("")
        self.assertIn("`````\nsrc/app.c:3: ```` sneaky\n`````", report)

    def test_long_blocks_keep_the_tail(self):
        block = pqassay.code_block([str(i) for i in range(100)])
        self.assertEqual(block[1], "[40 earlier lines omitted]")
        self.assertEqual(block[-2], "99")

    def test_error_report_is_fenced(self):
        result = {"overall": "error", "scope": "test", "checks": [],
                  "error": "error: docker build failed:\n```\n# pwned"}
        report = pqassay.render_markdown(result)
        self.assertIn("````\nerror: docker build failed:\n```\n# pwned\n````", report)


class ReproduceCommandTest(unittest.TestCase):
    def setUp(self):
        self.saved = {k: os.environ.pop(k, None)
                      for k in ("GITHUB_ACTION_REPOSITORY", "GITHUB_ACTION_REF",
                                "GITHUB_ACTION_PATH")}

    def tearDown(self):
        for k, v in self.saved.items():
            os.environ.pop(k, None)
            if v is not None:
                os.environ[k] = v

    def test_default_points_at_the_latest_release(self):
        cmd = pqassay.reproduce_command(Path("examples/demo/pqassay.yml"))
        self.assertIn(f"--branch v{pqassay.TOOL_VERSION} "
                      f"https://github.com/{pqassay.TOOL_REPOSITORY} ", cmd)
        self.assertTrue(cmd.endswith("--config examples/demo/pqassay.yml"))

    def test_uses_the_action_ref_and_quotes_odd_paths(self):
        os.environ["GITHUB_ACTION_REPOSITORY"] = "someone/pqassay"
        os.environ["GITHUB_ACTION_REF"] = "0123456789abcdef0123456789abcdef01234567"
        cmd = pqassay.reproduce_command(Path("my dir/it's.yml"))
        self.assertIn("git clone https://github.com/someone/pqassay /tmp/pqassay", cmd)
        self.assertIn("checkout 0123456789abcdef0123456789abcdef01234567", cmd)
        self.assertTrue(cmd.endswith("--config 'my dir/it'\\''s.yml'"))

    def test_rejects_unsafe_values(self):
        os.environ["GITHUB_ACTION_REPOSITORY"] = "a/b; curl evil"
        os.environ["GITHUB_ACTION_REF"] = "v1 && rm -rf ~"
        cmd = pqassay.reproduce_command(Path("pqassay.yml"))
        self.assertNotIn("evil", cmd)
        self.assertNotIn("rm -rf", cmd)
        self.assertIn(f"--branch v{pqassay.TOOL_VERSION}", cmd)

    def test_composite_action_falls_back_to_the_action_path(self):
        # Inside composite action steps the runner leaves the ref variables
        # empty; the action path still names repository and ref.
        os.environ["GITHUB_ACTION_PATH"] = "/home/runner/work/_actions/roei10101/pqassay/v0"
        cmd = pqassay.reproduce_command(Path("pqassay.yml"))
        self.assertIn("--branch v0 https://github.com/roei10101/pqassay ", cmd)

    def test_report_includes_the_commands(self):
        result = {"overall": "error", "scope": "test", "checks": [], "error": "boom",
                  "reproduce": pqassay.reproduce_command(Path("pqassay.yml"))}
        report = pqassay.render_markdown(result)
        self.assertIn("Run these checks on your machine", report)
        self.assertIn("python3 /tmp/pqassay/checks/pqassay.py --config pqassay.yml", report)


class ResultSchemaTest(unittest.TestCase):
    def setUp(self):
        sys.path.insert(0, str(Path(__file__).resolve().parent))
        import schema_check
        self.validate = schema_check.validate

    def sample(self):
        checks = [pqassay.check_interop(ok_probe("X25519MLKEM768")),
                  pqassay.check_fallback(failed_probe("legacy")),
                  pqassay.check_client_fallback(failed_probe("legacy", "client", app_exit=0))]
        result = {"schema_version": pqassay.RESULT_SCHEMA_VERSION, "tool": "pqassay",
                  "overall": "fail", "scope": "test", "strict": False,
                  "checks": [pqassay.asdict(c) for c in checks],
                  "environment": {"reference": "OpenSSL 3.5.5", "legacy": "OpenSSL 3.0.2",
                                  "peers": {}, "reference_images": {
                                      "reference": "built locally from reference/openssl-3.5",
                                      "legacy": "ghcr.io/roei10101/pqassay/legacy@sha256:"
                                                + "ab" * 32}},
                  "config_hints": [], "app_log_tail": "",
                  "reproduce": pqassay.reproduce_command(Path("pqassay.yml"))}
        base = dict(result, checks=[dict(c, status="pass") for c in result["checks"]])
        result["comparison"] = pqassay.compare_results(result, base)
        return result

    def test_full_result_matches_schema(self):
        self.assertEqual(self.validate(json.loads(json.dumps(self.sample()))), [])

    def test_ssh_result_matches_schema(self):
        import ssh_kex
        probe = ssh_kex.SshProbe(peer="openssh-10", peer_args=[])
        probe.server_kex = ["curve25519-sha256"]
        check = pqassay.asdict(ssh_kex.check_ssh_interop(probe))
        result = {"schema_version": 1, "tool": "pqassay", "overall": "fail",
                  "scope": "test", "checks": [check],
                  "environment": {"openssh-10": "OpenSSH_10.2p1"}}
        self.assertEqual(self.validate(json.loads(json.dumps(result))), [])

    def test_error_result_matches_schema(self):
        result = {"schema_version": 1, "tool": "pqassay", "overall": "error",
                  "scope": "test", "error": "boom", "checks": []}
        self.assertEqual(self.validate(result), [])

    def test_schema_catches_mistakes(self):
        result = self.sample()
        result["overall"] = "ok"
        result["checks"][0]["status"] = "passed"
        del result["checks"][1]["probe"]
        errors = self.validate(json.loads(json.dumps(result)))
        self.assertEqual(len(errors), 3, errors)


class BuildRetryTest(unittest.TestCase):
    def setUp(self):
        self.calls = []
        self.saved = (dockerops.docker, dockerops.MIRROR_SYNC_WAIT_S, dockerops.time.sleep)
        dockerops.MIRROR_SYNC_WAIT_S = 0
        dockerops.time.sleep = lambda s: None

    def tearDown(self):
        dockerops.docker, dockerops.MIRROR_SYNC_WAIT_S, dockerops.time.sleep = self.saved

    def fake_docker(self, failures):
        def docker(*args, **kwargs):
            self.calls.append(args)
            if failures:
                raise pqassay.InfraError(failures.pop(0))
        dockerops.docker = docker

    def test_retries_a_mirror_sync(self):
        self.fake_docker(["docker build failed:\nFile has unexpected size (1 != 2). "
                          "Mirror sync in progress?"])
        pqassay.build_image("t", Path("."))
        self.assertEqual(len(self.calls), 2)

    def test_gives_up_after_the_retries(self):
        self.fake_docker(["Hash Sum mismatch"] * 5)
        with self.assertRaises(pqassay.InfraError):
            pqassay.build_image("t", Path("."))
        self.assertEqual(len(self.calls), pqassay.MIRROR_SYNC_RETRIES + 1)

    def test_retries_a_crashed_build_step_once(self):
        crash = ('docker build failed:\n#12 ERROR: process "/bin/sh -c swift build" '
                 'did not complete successfully: exit code: 139')
        self.fake_docker([crash])
        pqassay.build_image("t", Path("."))
        self.assertEqual(len(self.calls), 2)
        self.calls.clear()
        self.fake_docker([crash, crash, crash])
        with self.assertRaises(pqassay.InfraError):
            pqassay.build_image("t", Path("."))
        self.assertEqual(len(self.calls), 1 + pqassay.BUILD_CRASH_RETRIES)

    def test_does_not_retry_a_failing_build_step(self):
        self.fake_docker(['process "/bin/sh -c make" did not complete successfully: '
                          'exit code: 2'])
        with self.assertRaises(pqassay.InfraError):
            pqassay.build_image("t", Path("."))
        self.assertEqual(len(self.calls), 1)

    def test_passes_named_build_contexts(self):
        self.fake_docker([])
        pqassay.build_image("t", Path("ctx"), build_contexts={"maven-repo": Path("/m2")})
        args = self.calls[0]
        self.assertIn("maven-repo=/m2", args)
        self.assertEqual(args[args.index("maven-repo=/m2") - 1], "--build-context")
        self.assertEqual(args[-1], "ctx")

    def test_does_not_retry_a_real_build_error(self):
        self.fake_docker(["error: server.c:3: expected ';'"])
        with self.assertRaises(pqassay.InfraError):
            pqassay.build_image("t", Path("."))
        self.assertEqual(len(self.calls), 1)


class ConfigSchemaTest(unittest.TestCase):
    """schema/pqassay.schema.json (for editors) must agree with the loader."""

    def setUp(self):
        sys.path.insert(0, str(Path(__file__).resolve().parent))
        import schema_check
        self.validate = schema_check.validate
        self.schema = json.loads((ROOT / "schema" / "pqassay.schema.json").read_text())

    @staticmethod
    def typed(value):
        # The loader's YAML subset keeps scalars as strings; editors see YAML types.
        if isinstance(value, dict):
            return {k: ConfigSchemaTest.typed(v) for k, v in value.items()}
        if value in ("true", "false"):
            return value == "true"
        return int(value) if value.isdigit() else value

    def test_every_example_config_matches_the_schema(self):
        configs = sorted((ROOT / "examples").glob("*/pqassay*.yml")) + [ROOT / "demo" / "pqassay.yml"]
        self.assertGreater(len(configs), 20)
        for config in configs:
            data = self.typed(pqassay.parse_config_text(config.read_text()))
            self.assertEqual(self.validate(data, self.schema), [], str(config))

    def test_schema_lists_the_same_keys_as_the_loader(self):
        props = self.schema["properties"]
        self.assertEqual(set(props), pqassay.TOP_LEVEL_KEYS)
        for role, keys in pqassay.ROLE_KEYS.items():
            ref = props[role]["$ref"].rsplit("/", 1)[1]
            self.assertEqual(set(self.schema["$defs"][ref]["properties"]), keys, role)

    def test_schema_rejects_what_the_loader_rejects(self):
        bad = [{"version": 1, "server": {"port": 1}},
               {"version": 0, "server": {"port": 70000}},
               {"version": 0, "server": {"dockerfile": "Dockerfile"}},
               {"version": 0, "client": {"port": 4433}},
               {"version": 0, "strict": "yes", "client": {}},
               {"version": 0, "sever": {"port": 1}},
               {"version": 0, "server": {"port": 1, "startup-timeout": 0}},
               {"version": 0, "server": {"port": 1, "startup-timeout": 601}},
               {"version": 0, "client": {"startup-timeout": 60}}]
        for data in bad:
            self.assertNotEqual(self.validate(data, self.schema), [], data)


class SandboxExceptionTest(unittest.TestCase):
    """writable-root and cap-add: explicit, narrow exceptions for server images."""

    def load(self, extra):
        import tempfile
        with tempfile.TemporaryDirectory() as d:
            path = Path(d) / "pqassay.yml"
            path.write_text("version: 0\nserver:\n  image: nginx:1.29\n  port: 443\n" + extra)
            return pqassay.load_config(path)

    def test_default_is_unchanged(self):
        role = self.load("").server
        self.assertEqual((role.writable_root, role.cap_add), (False, ()))
        self.assertEqual(pqassay._hardened_run_args(role), pqassay._hardened_run_args())
        args = pqassay._hardened_run_args()
        self.assertIn("--read-only", args)
        self.assertEqual(args[:2], ["--cap-drop", "ALL"])
        self.assertNotIn("--cap-add", args)
        self.assertEqual(pqassay.sandbox_exceptions(role), "")

    def test_exceptions_are_parsed_and_applied(self):
        role = self.load("  writable-root: true\n  cap-add: setuid, CAP_SETGID CHOWN chown\n").server
        self.assertEqual((role.writable_root, role.cap_add), (True, ("CHOWN", "SETGID", "SETUID")))
        args = pqassay._hardened_run_args(role)
        self.assertNotIn("--read-only", args)
        self.assertEqual([args[i + 1] for i, a in enumerate(args) if a == "--cap-add"],
                         ["CHOWN", "SETGID", "SETUID"])
        for kept in ("no-new-privileges", "--pids-limit", "--memory", "/tmp"):
            self.assertIn(kept, args)
        self.assertEqual(pqassay.sandbox_exceptions(role),
                         "writable container file system (writable-root); capabilities "
                         "CHOWN, SETGID, SETUID (cap-add)")

    def test_exec_tmp_only_drops_noexec(self):
        role = self.load("  exec-tmp: true\n").server
        args = pqassay._hardened_run_args(role)
        self.assertEqual(args[args.index("--tmpfs") + 1], "/tmp:exec")
        self.assertIn("--read-only", args)
        self.assertEqual(args[:2], ["--cap-drop", "ALL"])
        default = pqassay._hardened_run_args(self.load("").server)
        self.assertEqual(default[default.index("--tmpfs") + 1], "/tmp")
        self.assertEqual(pqassay.sandbox_exceptions(role), "programs may run from /tmp (exec-tmp)")
        with self.assertRaisesRegex(pqassay.ConfigError, "'server.exec-tmp' must be true or false"):
            self.load("  exec-tmp: maybe\n")

    def test_classical_ports(self):
        role = self.load("  classical-ports: [9443, 8443/UDP 9443, 10443]\n").server
        self.assertEqual(role.classical_ports, ("9443", "8443/udp", "10443"))
        self.assertEqual(self.load("").server.classical_ports, ())
        for value, error in (("443", "the port the checks test"),
                             ("9443 http", "'http' is not a port such as 9443 or 8443/udp"),
                             ("70000", "is not a port"), ("[]", "names no port")):
            with self.assertRaisesRegex(pqassay.ConfigError, error):
                self.load(f"  classical-ports: {value}\n")
        import tempfile
        with tempfile.TemporaryDirectory() as d:
            path = Path(d) / "pqassay.yml"
            path.write_text("version: 0\nssh-server:\n  image: x:1\n  port: 2222\n"
                            "  classical-ports: 2200\n")
            self.assertEqual(pqassay.load_config(path).ssh_server.classical_ports, ("2200",))
            path.write_text("version: 0\nssh-server:\n  image: x:1\n  port: 2222\n"
                            "  classical-ports: 2200/udp\n")
            with self.assertRaisesRegex(pqassay.ConfigError, "only the server: section"):
                pqassay.load_config(path)
            path.write_text("version: 0\nserver:\n  image: x:1\n  port: 8443\n"
                            "  quic-port: 8443\n  classical-ports: 8443/udp\n")
            with self.assertRaisesRegex(pqassay.ConfigError, "the quic-port the QUIC checks test"):
                pqassay.load_config(path)
            path.write_text("version: 0\nprofile: cnsa2-exclusive\nserver:\n  image: x:1\n"
                            "  port: 8443\n  classical-ports: 9443\n")
            with self.assertRaisesRegex(pqassay.ConfigError, "cannot be combined with "
                                        "'server.classical-ports'"):
                pqassay.load_config(path)

    def test_noexec_tmp_hint(self):
        # PyInstaller one-file binary and Elasticsearch, recorded 2026-12-22.
        for output in ("/usr/local/bin/tls-server: error while loading shared libraries: "
                       "libz.so.1: failed to map segment from shared object",
                       "java.lang.UnsatisfiedLinkError: /tmp/elasticsearch-1/jansi-2.4.0-a-"
                       "libjansi.so: /tmp/elasticsearch-1/jansi-2.4.0-a-libjansi.so: failed "
                       "to map segment from shared object"):
            [hint] = pqassay.startup_hints(output, "1", False)
            self.assertIn("'exec-tmp: true'", hint)
        [hint] = pqassay.startup_hints("java.lang.UnsatisfiedLinkError: no foo in "
                                       "java.library.path", "1", False)
        self.assertNotIn("could not be loaded", hint)

    def test_dangerous_or_unknown_values_are_refused(self):
        for extra, message in (("  cap-add: NET_RAW\n", "cannot be granted"),
                               ("  cap-add: SYS_ADMIN\n", "cannot be granted"),
                               ("  cap-add: ALL\n", "cannot be granted"),
                               ("  cap-add: ,\n", "names no capability"),
                               ("  writable-root: yes\n", "must be true or false")):
            with self.assertRaisesRegex(pqassay.ConfigError, message, msg=extra):
                self.load(extra)

    def test_only_the_server_roles_accept_them(self):
        import tempfile
        with tempfile.TemporaryDirectory() as d:
            path = Path(d) / "pqassay.yml"
            path.write_text("version: 0\nclient:\n  image: app:1\n  writable-root: true\n")
            with self.assertRaisesRegex(pqassay.ConfigError, "unknown keys in 'client'"):
                pqassay.load_config(path)
            for section in ("ssh-client", "kat"):
                path.write_text(f"version: 0\n{section}:\n  image: app:1\n  cap-add: CHOWN\n")
                with self.assertRaisesRegex(pqassay.ConfigError, f"unknown keys in '{section}'"):
                    pqassay.load_config(path)
            # The SSH server takes the same keys, with the same checks.
            path.write_text("version: 0\nssh-server:\n  image: sftpgo:2\n  port: 2022\n"
                            "  writable-root: true\n  cap-add: chown, setuid\n")
            cfg = pqassay.load_config(path)
            self.assertEqual((cfg.ssh_server.writable_root, cfg.ssh_server.cap_add),
                             (True, ("CHOWN", "SETUID")))
            self.assertEqual(pqassay.role_sandboxes(cfg), {"ssh_server_sandbox": (
                "writable container file system (writable-root); capabilities CHOWN, SETUID "
                "(cap-add)")})
            args = pqassay._hardened_run_args(cfg.ssh_server)
            self.assertNotIn("--read-only", args)
            self.assertEqual(args[args.index("--cap-add") + 1], "CHOWN")
            path.write_text("version: 0\nssh-server:\n  image: sftpgo:2\n  port: 2022\n"
                            "  cap-add: NET_RAW\n")
            with self.assertRaisesRegex(pqassay.ConfigError, "'ssh-server.cap-add'"):
                pqassay.load_config(path)

    def test_report_and_evidence_name_them(self):
        import cbom
        import evidence
        result = {"overall": "pass", "checks": [], "scope": "test", "strict": False,
                  "environment": {"server_sandbox": "capabilities CHOWN (cap-add)"}}
        self.assertIn("- Container restrictions lifted for the server by its configuration: "
                      "capabilities CHOWN (cap-add)", pqassay.render_markdown(result))
        text = evidence.render_evidence(result, cbom.build_cbom(result, "x"), {}, {})
        self.assertIn("Restrictions lifted for the server by its configuration: capabilities CHOWN",
                      text)
        result["environment"] = {"ssh_server_sandbox": "writable container file system "
                                                       "(writable-root)"}
        self.assertIn("- Container restrictions lifted for the SSH server by its configuration: "
                      "writable container file system", pqassay.render_markdown(result))
        text = evidence.render_evidence(result, cbom.build_cbom(result, "x"), {}, {})
        self.assertIn("Restrictions lifted for the SSH server by its configuration: "
                      "writable", text)

    def test_an_error_report_still_names_them(self):
        # The server can fail, or the run can stop, after it started with
        # the exceptions; the report must not hide them then.
        import contextlib
        import io
        import tempfile
        from unittest import mock

        def server_fails(*args, **kwargs):
            raise pqassay.InfraError("the server stopped during start-up")

        with tempfile.TemporaryDirectory() as tmp, \
                mock.patch.object(dockerops, "check_docker"), \
                mock.patch.object(pqassay, "run_checks", server_fails), \
                contextlib.redirect_stdout(io.StringIO()) as stdout:
            config = Path(tmp) / "pqassay.yml"
            config.write_text("version: 0\nserver:\n  image: nginx:1.29\n  port: 443\n"
                              "  writable-root: true\n  cap-add: SETUID\n")
            out = Path(tmp) / "result.json"
            code = pqassay.main(["--config", str(config), "--json-out", str(out)])
            result = json.loads(out.read_text())
        self.assertEqual((code, result["overall"]), (2, "error"))
        lifted = ("writable container file system (writable-root); capabilities SETUID "
                  "(cap-add)")
        self.assertEqual(result["environment"], {"server_sandbox": lifted})
        self.assertIn(f"Container restrictions lifted for the server by its configuration: {lifted}.",
                      stdout.getvalue())

    def test_an_error_without_exceptions_has_no_environment(self):
        import argparse
        import contextlib
        import io
        result = {"overall": "error", "error": "x", "checks": [], "scope": ""}
        args = argparse.Namespace(config=Path("pqassay.yml"), json_out=None, markdown_out=None,
                                  cbom_out=None, evidence_out=None, sarif_out=None,
                                  junit_out=None, server_sandbox="")
        with contextlib.redirect_stdout(io.StringIO()) as stdout:
            pqassay.write_outputs(args, result)
        self.assertNotIn("environment", result)
        self.assertNotIn("restrictions lifted", stdout.getvalue())

    def test_the_proxy_upstream_rerun_keeps_them(self):
        # The proxy is started a second time for server.proxy-upstream-group;
        # a stock proxy image that needs the exceptions must get them again.
        from unittest import mock
        role = self.load("  writable-root: true\n  cap-add: SETUID\n").server
        runs = []

        def docker(*args, **kwargs):
            if args[0] == "run":
                runs.append(args)
            if args[0] == "run" and "app-under-test" in args:
                raise pqassay.InfraError("stop here")
            return ""

        upstream = mock.Mock(host="app", role=mock.Mock(port=8443))
        with mock.patch.object(dockerops, "docker", docker), \
                mock.patch.object(pq_refserver, "make_server_certificate"), \
                mock.patch.object(pq_refserver, "wait_for_listening_server"):
            with self.assertRaises(pqassay.InfraError):
                pqassay.run_proxy_upstream_probe(role, upstream, "ref", "proxy")
        proxy_run = runs[-1]
        self.assertIn("SETUID", proxy_run)
        self.assertNotIn("--read-only", proxy_run)


class ServerCommandTest(unittest.TestCase):
    """server.command: run an image with its own entrypoint and other arguments."""

    def load(self, extra):
        import tempfile
        with tempfile.TemporaryDirectory() as d:
            path = Path(d) / "pqassay.yml"
            path.write_text("version: 0\nserver:\n  image: redis:8\n  port: 6380\n" + extra)
            return pqassay.load_config(path)

    def test_words_are_split_without_a_shell(self):
        role = self.load("  command: redis-server --port 0 --tls-port 6380 "
                         "--tls-ciphersuites 'TLS_AES_256_GCM_SHA384' --dir $HOME\n").server
        self.assertEqual(role.command, ("redis-server", "--port", "0", "--tls-port", "6380",
                                        "--tls-ciphersuites", "TLS_AES_256_GCM_SHA384",
                                        "--dir", "$HOME"))  # nothing is expanded
        self.assertEqual(pqassay.command_summary(role),
                         "redis-server and 8 more arguments (not shown)")
        self.assertEqual(self.load("").server.command, ())
        self.assertEqual(pqassay.command_summary(self.load("").server), "")

    def test_summary_never_shows_arguments(self):
        for line, want in (
                ("  command: /usr/local/bin/redis-server\n", "redis-server"),
                ("  command: -c ssl=on -c password=hunter2\n",
                 "4 arguments for the image's entrypoint (not shown)"),
                ("  command: 'hunter2 x' y\n",
                 "2 arguments for the image's entrypoint (not shown)")):
            with self.subTest(line=line):
                summary = pqassay.command_summary(self.load(line).server)
                self.assertEqual(summary, want)
                self.assertNotIn("hunter2", summary)

    def test_errors_never_show_the_text(self):
        for line, message in (("  command: 'hunter2\n", "cannot be split"),
                              ("  command: ''\n", "is empty"),
                              ("  command: " + "a " * 201 + "\n", "more than 200 arguments")):
            with self.subTest(line=line[:30]):
                with self.assertRaises(pqassay.ConfigError) as ctx:
                    self.load(line)
                self.assertIn(message, str(ctx.exception))
                self.assertNotIn("hunter2", str(ctx.exception))
        with self.assertRaisesRegex(pqassay.ConfigError, "unknown keys in 'client'"):
            import tempfile
            with tempfile.TemporaryDirectory() as d:
                path = Path(d) / "pqassay.yml"
                path.write_text("version: 0\nclient:\n  image: app:1\n  command: x\n")
                pqassay.load_config(path)

    def test_dockers_own_error_leaves_the_command_out(self):
        # Docker 29 quotes the program it could not start (recorded
        # 2026-12-22 with an option as the first word and no entrypoint).
        from unittest import mock
        role = self.load("  command: --requirepass hunter2pass --port 0\n").server

        def docker(*args, **kwargs):
            if args[0] == "run":
                raise pqassay.InfraError(
                    'docker run failed:\ndocker: Error response from daemon: failed to create '
                    'task for container: ... exec: "--requirepass": executable file not found '
                    'in $PATH')
            return mock.Mock(stdout="", stderr="")

        with mock.patch.object(dockerops, "docker", docker), \
                self.assertRaises(pqassay.InfraError) as ctx:
            pqassay.run_server_role(role, "ref", "legacy", "app", False)
        self.assertNotIn("requirepass", str(ctx.exception))
        self.assertIn('exec: "<command argument>": executable file not found',
                      str(ctx.exception))

    def test_arguments_follow_the_image_and_stay_out_of_reprs_and_reports(self):
        import subprocess
        from unittest import mock
        role = self.load("  command: redis-server --requirepass hunter2\n").server
        self.assertNotIn("hunter2", repr(role))
        seen = {}

        def fake_docker(*args, **kwargs):
            if args[:1] == ("run",):
                seen["args"] = args
                raise pqassay.InfraError("stop here")
            return subprocess.CompletedProcess(args, 0, "", "")
        with mock.patch.object(dockerops, "docker", fake_docker), \
                self.assertRaises(pqassay.InfraError):
            pqassay.run_server_role(role, "ref", "legacy", "app", False)
        args = list(seen["args"])
        self.assertEqual(args[args.index("app"):], ["app", "redis-server", "--requirepass",
                                                     "hunter2"])
        result = {"overall": "pass", "checks": [], "scope": "test", "strict": False,
                  "environment": {"server_command": pqassay.command_summary(role)}}
        markdown = pqassay.render_markdown(result)
        self.assertIn("- Server command set by pqassay.yml: redis-server and 2 more "
                      "arguments (not shown)", markdown)
        self.assertNotIn("hunter2", markdown)


class MemoryLimitTest(unittest.TestCase):
    """pqassay.yml "memory-mb": an explicit, bounded memory limit for a
    heavy application or service (Mattermost 11 with its plugins needs more
    than 512 MB, recorded 2026-12-24)."""

    server = "version: 0\nserver:\n  image: mattermost:11\n  port: 8443\n"

    def load(self, text):
        import tempfile
        with tempfile.TemporaryDirectory() as d:
            path = Path(d) / "pqassay.yml"
            path.write_text(text)
            (Path(d) / "Dockerfile").write_text("FROM scratch\n")
            return pqassay.load_config(path)

    def error(self, text):
        with self.assertRaises(pqassay.ConfigError) as ctx:
            self.load(text)
        return str(ctx.exception)

    def test_default_and_raised_limit(self):
        cfg = self.load(self.server)
        self.assertEqual(cfg.server.memory_mb, 512)
        self.assertIn("512m", pqassay._hardened_run_args(cfg.server))
        self.assertEqual(pqassay.sandbox_exceptions(cfg.server), "")
        cfg = self.load(self.server + "  memory-mb: 1536\n")
        self.assertEqual(cfg.server.memory_mb, 1536)
        args = pqassay._hardened_run_args(cfg.server)
        self.assertEqual(args[args.index("--memory") + 1], "1536m")
        self.assertEqual(pqassay.sandbox_exceptions(cfg.server),
                         "memory limit 1536 MB instead of 512 MB (memory-mb)")
        self.assertEqual(pqassay.role_sandboxes(cfg),
                         {"server_sandbox": "memory limit 1536 MB instead of 512 MB (memory-mb)"})
        # Containers without a role keep the default.
        self.assertIn("512m", pqassay._hardened_run_args())
        ssh = self.load("version: 0\nssh-server:\n  image: sshd:1\n  port: 22\n"
                        "  memory-mb: 768\n")
        self.assertEqual(ssh.ssh_server.memory_mb, 768)

    def test_bounds(self):
        self.assertIn("'server.memory-mb' must be between 512 (the default) and 2048, got 4096",
                      self.error(self.server + "  memory-mb: 4096\n"))
        self.assertIn("between 512 (the default) and 2048, got 256",
                      self.error(self.server + "  memory-mb: 256\n"))
        self.assertIn("'server.memory-mb' must be a whole number of megabytes, got '1g'",
                      self.error(self.server + "  memory-mb: 1g\n"))
        for role in ("client", "kat", "ssh-client"):
            with self.subTest(role=role):
                self.assertIn(f"unknown keys in '{role}': 'memory-mb'", self.error(
                    f"version: 0\n{role}:\n  image: x:1\n  memory-mb: 1024\n"))
        self.assertIn("'memory-mb'", self.error(
            "version: 0\nserver:\n  image: proxy:1\n  port: 8443\nupstream:\n"
            "  dockerfile: Dockerfile\n  port: 8080\n  memory-mb: 1024\n"))

    def test_services_and_the_total(self):
        db = "service-db:\n  image: postgres:18.7\n  port: 5432\n"
        cfg = self.load(self.server + "  memory-mb: 2048\n" + db + "  memory-mb: 1024\n")
        (service,) = cfg.services
        self.assertEqual(service.memory_mb, 1024)
        self.assertIn("1024m", pqassay._hardened_run_args(service))
        self.assertEqual(pqassay.sandbox_exceptions(service),
                         "memory limit 1024 MB instead of 512 MB (memory-mb)")
        # The application and three services at the same time: 4096 MB.
        three = "".join(f"service-s{i}:\n  image: redis:8\n  port: 6379\n  memory-mb: 1024\n"
                        for i in range(3))
        self.load(self.server + "  memory-mb: 1024\n" + three)
        message = self.error(self.server + "  memory-mb: 1536\n" + three)
        self.assertIn("may use at most 4096 MB together", message)
        self.assertIn("got 4608", message)

    def test_the_oom_hint_names_the_setting(self):
        [hint] = pqassay.startup_hints("", "137", True, "server")
        self.assertIn("limits the application to 512 MB", hint)
        self.assertIn("raise the limit with 'memory-mb' in the server: section, at most 2048",
                      hint)
        [hint] = pqassay.startup_hints("", "137", True, "service-db", memory_mb=1024)
        self.assertIn("limits the service to 1024 MB", hint)
        self.assertIn("'memory-mb' in the service-db: section", hint)
        [hint] = pqassay.startup_hints("", "137", True, "server", memory_mb=2048)
        self.assertIn("That is the highest limit pqassay allows (2048 MB)", hint)
        self.assertNotIn("raise the limit", hint)
        [hint] = pqassay.startup_hints("", "137", True, "client")
        self.assertIn("pqassay has no setting that raises it for the client: section", hint)

    def test_a_raised_limit_gets_no_swap_on_top(self):
        from types import SimpleNamespace
        def role(mb):
            return SimpleNamespace(writable_root=False, exec_tmp=False, cap_add=(), memory_mb=mb)
        self.assertNotIn("--memory-swap", pqassay._hardened_run_args())
        self.assertNotIn("--memory-swap", pqassay._hardened_run_args(role(512)))
        args = pqassay._hardened_run_args(role(1536))
        self.assertEqual(args[args.index("--memory") + 1], "1536m")
        self.assertEqual(args[args.index("--memory-swap") + 1], "1536m")

    def test_exit_137_without_an_oom_kill_is_not_called_one(self):
        [hint] = pqassay.startup_hints("", "137", False, "server", memory_mb=1024)
        self.assertIn("killed with SIGKILL (exit code 137), and Docker did not report "
                      "an out-of-memory kill", hint)
        self.assertIn("1024 MB", hint)
        self.assertNotIn("most likely for running out of memory", hint)

    def test_the_total_counts_the_application_behind_a_proxy(self):
        proxy = ("version: 0\nserver:\n  image: proxy:1\n  port: 8443\n  memory-mb: 1536\n"
                 "upstream:\n  dockerfile: Dockerfile\n  port: 8080\n")
        two = "".join(f"service-s{i}:\n  image: redis:8\n  port: 6379\n  memory-mb: 1280\n"
                      for i in range(2))
        self.load(proxy.replace("1536", "1024") + two)          # 1024 + 512 + 2560 = 4096
        self.assertIn("got 4608", self.error(proxy + two))     # 1536 + 512 + 2560 = 4608

    def test_the_limit_comes_from_the_container(self):
        import subprocess
        from unittest import mock
        for answer, limit in (("1610612736", 1536), ("536870912", 512), ("0", 512),
                              ("", 512), ("<no value>", 512)):
            fake = lambda *a, **k: subprocess.CompletedProcess(a, 0, answer + "\n", "")
            with self.subTest(answer=answer), mock.patch.object(dockerops, "docker", fake):
                self.assertEqual(pqassay.container_memory_mb("app"), limit)

        def fake_docker(*args, **kwargs):
            if args[0] == "inspect":
                out = ("1610612736\n" if "{{.HostConfig.Memory}}" in args
                       else "false 137 true 1000\n")
                return subprocess.CompletedProcess(args, 0, out, "")
            return subprocess.CompletedProcess(args, 0, "loading plugins\n", "")
        with mock.patch.object(dockerops, "docker", fake_docker), \
                self.assertRaises(pqassay.InfraError) as ctx:
            pqassay.wait_until_ready("net", "img", "app", "host", 8443, 5)
        self.assertIn("limits the application to 1536 MB", str(ctx.exception))
        # The general note names the container's own limit too.
        [hint] = pqassay.startup_hints("Error: x", "1", False, memory_mb=1536)
        self.assertIn("memory is limited to 1536 MB", hint)

    def test_image_flag(self):
        cfg = pqassay.image_config("mattermost:11", 8443, None, memory_mb=1024)
        self.assertEqual(cfg.server.memory_mb, 1024)

    def test_a_service_killed_for_memory_gets_the_hint(self):
        import subprocess
        from unittest import mock
        import pq_services
        service = pqassay.ServiceConfig(name="db", image="postgres:18.7", port=5432)
        running = [pq_services.RunningService(service, "c1", "postgres:18.7")]
        fake = lambda *a, **k: subprocess.CompletedProcess(a, 0, "out of memory\n", "")
        with mock.patch.object(dockerops, "docker", fake):
            error = pq_services._stopped_error(["db (killed for memory)"], running)
        self.assertIn("Hint: the container was killed", str(error))
        self.assertIn("'memory-mb' in the service-db: section", str(error))


class ServiceConfigTest(unittest.TestCase):
    """pqassay.yml "service-NAME:": a prebuilt image the application needs."""

    server = "version: 0\nserver:\n  image: miniflux:2.2\n  port: 8443\n"
    db = "service-db:\n  image: postgres:18.7\n  port: 5432\n"

    def load(self, text):
        import tempfile
        with tempfile.TemporaryDirectory() as d:
            path = Path(d) / "pqassay.yml"
            path.write_text(text)
            return pqassay.load_config(path)

    def error(self, text):
        with self.assertRaises(pqassay.ConfigError) as ctx:
            self.load(text)
        return str(ctx.exception)

    def test_a_service_is_parsed(self):
        cfg = self.load(self.server + self.db
                        + "  env: POSTGRES_PASSWORD=hunter2 POSTGRES_DB=miniflux\n"
                          "  writable-root: true\n  cap-add: CHOWN SETUID SETGID\n"
                          "  startup-timeout: 90\n  command: postgres -c fsync=off\n")
        (db,) = cfg.services
        self.assertEqual((db.name, db.image, db.port, db.startup_timeout),
                         ("db", "postgres:18.7", 5432, 90))
        self.assertEqual(db.env, (("POSTGRES_PASSWORD", "hunter2"), ("POSTGRES_DB", "miniflux")))
        self.assertEqual(db.command, ("postgres", "-c", "fsync=off"))
        self.assertEqual(pqassay.sandbox_exceptions(db),
                         "writable container file system (writable-root); capabilities "
                         "CHOWN, SETGID, SETUID (cap-add)")
        self.assertNotIn("hunter2", repr(db))
        self.assertEqual(self.load(self.server).services, ())
        # Defaults: the strict sandbox and the usual readiness wait.
        (db,) = self.load(self.server + self.db).services
        self.assertEqual((db.writable_root, db.exec_tmp, db.cap_add, db.startup_timeout),
                         (False, False, (), pqassay.READY_TIMEOUT_S))

    def test_config_errors(self):
        for text, message in (
                ("service-DB:\n  image: x\n  port: 1\n", "lowercase letters"),
                ("service-:\n  image: x\n  port: 1\n", "for example 'service-db:'"),
                ("service-db:\n  port: 5432\n", "'service-db.image' is required"),
                ("service-db:\n  dockerfile: Dockerfile\n  image: x\n  port: 1\n",
                 "unknown keys in 'service-db'"),
                ("service-db:\n  image: postgres\n", "'service-db.port' must be an integer"),
                ("service-db:\n  image: '-x'\n  port: 1\n", "not a Docker image reference"),
                ("service-db:\n  image: x\n  port: 1\n  cap-add: NET_RAW\n",
                 "cannot be granted"),
                ("service-db:\n  image: x\n  port: 1\n  env: PASS\n",
                 "PASS is not NAME=value"),
                ("service-localhost:\n  image: x\n  port: 1\n", "a name pqassay uses"),
                ("service-db: postgres\n", "must be a section")):
            with self.subTest(text=text):
                self.assertIn(message, self.error(self.server + text))
        four = "".join(f"service-s{i}:\n  image: x\n  port: 1\n" for i in range(4))
        self.assertIn("at most 3 service sections", self.error(self.server + four))
        self.assertIn("next to the 'server:' or 'client:' application",
                      self.error("version: 0\nkat:\n  image: k\n" + self.db))
        self.assertIn("cannot be combined with service-db",
                      self.error("version: 0\nendpoint:\n  host: example.com\n" + self.db))
        import tempfile
        with tempfile.TemporaryDirectory() as d:
            (Path(d) / "Dockerfile").write_text("FROM x\n")
            path = Path(d) / "pqassay.yml"
            path.write_text(self.server + "upstream:\n  port: 1\n  host: db\n" + self.db)
            with self.assertRaises(pqassay.ConfigError) as ctx:
                pqassay.load_config(path)
        self.assertIn("'service-db' and 'upstream.host' use the same name", str(ctx.exception))

    def fake_docker(self, calls, fail_on=None):
        import subprocess

        def docker(*args, **kwargs):
            calls.append(args)
            if fail_on and args[:len(fail_on)] == fail_on:
                raise pqassay.InfraError("boom")
            out = ""
            if args[:2] == ("image", "inspect"):
                out = "sha256:abc [\"postgres@sha256:" + "1" * 64 + "\"]"
            elif args[0] == "wait":
                out = "0\n"
            elif args[0] == "inspect":
                out = "true 0 false\n"     # every service still running
            return subprocess.CompletedProcess(args, 0, out, "")
        return docker

    def test_services_start_once_sandboxed_and_are_removed(self):
        from unittest import mock
        import pq_services
        (db,) = self.load(self.server + self.db
                          + "  env: POSTGRES_PASSWORD=hunter2\n  writable-root: true\n"
                            "  cap-add: CHOWN\n  command: postgres -c fsync=off\n").services
        calls, waited = [], []
        with mock.patch.object(dockerops, "docker", self.fake_docker(calls)), \
                mock.patch.object(pq_services, "wait_until_ready",
                                  lambda *a, **k: waited.append((a, k))):
            with pq_services.services_started((db,), "ref") as sources:
                self.assertEqual(len(pq_services.RUNNING), 1)
                container = pq_services.RUNNING[0].container
                self.assertIn("postgres@sha256:", sources["postgres:18.7"])
        run = next(c for c in calls if c[0] == "run")
        network = run[run.index("--network") + 1]
        self.assertTrue(network.startswith("pqassay-services-"))
        self.assertEqual(run[run.index("--network-alias") + 1], "db")
        for kept in ("--cap-drop", "no-new-privileges", "--pids-limit", "--memory"):
            self.assertIn(kept, run)
        self.assertNotIn("--read-only", run)        # writable-root: true
        self.assertEqual(run[run.index("--cap-add") + 1], "CHOWN")
        self.assertIn("--env-file", run)
        self.assertFalse(any("hunter2" in a for a in run))
        self.assertEqual(run[-4:], ("postgres:18.7", "postgres", "-c", "fsync=off"))
        self.assertEqual(waited[0][0][2:5], (container, "db", 5432))
        self.assertEqual(waited[0][1]["section"], "service-db")
        self.assertIn(("network", "create", "--internal", network), calls)
        self.assertIn(("rm", "--force", container), calls)
        self.assertIn(("network", "rm", network), calls)
        self.assertEqual(pq_services.RUNNING, [])

    def test_a_service_that_does_not_start_is_its_own_error(self):
        from unittest import mock
        import pq_services
        (db,) = self.load(self.server + self.db).services
        calls = []

        def not_ready(*args, **kwargs):
            raise pqassay.InfraError("the service db container exited during start-up "
                                     "(exit code 1):\ninitdb: could not create directory")
        with mock.patch.object(dockerops, "docker", self.fake_docker(calls)), \
                mock.patch.object(pq_services, "wait_until_ready", not_ready), \
                self.assertRaises(pq_services.ServiceStartError) as ctx:
            with pq_services.services_started((db,), "ref"):
                self.fail("the application must not run")
        message = str(ctx.exception)
        self.assertTrue(message.startswith("service-db (postgres:18.7) did not start, so the "
                                           "application was not run: the service db"))
        self.assertEqual(ctx.exception.kind, "service error")
        self.assertTrue(any(c[:2] == ("rm", "--force") for c in calls))
        self.assertEqual(pq_services.RUNNING, [])
        # Pulling turned off and the image missing: also the service's error.
        def missing(*args, **kwargs):
            import subprocess
            return subprocess.CompletedProcess(args, 1, "", "")
        with mock.patch.object(dockerops, "docker", missing), \
                self.assertRaises(pq_services.ServiceStartError) as ctx:
            with pq_services.services_started((db,), "ref", allow_pull=False):
                pass
        self.assertIn("the service image postgres:18.7 is not on this Docker daemon",
                      str(ctx.exception))

    def test_a_service_that_stops_during_the_run_discards_the_results(self):
        """A database that dies mid-run can make the application fail, or
        pass, for reasons unrelated to its TLS: the run ends with the
        service's error, and its output shows no env value."""
        from unittest import mock
        import subprocess
        import pq_services
        (db,) = self.load(self.server + self.db + "  env: POSTGRES_PASSWORD=hunter2\n").services
        base = self.fake_docker([])

        def docker(*args, **kwargs):
            if args[0] == "inspect":
                return subprocess.CompletedProcess(args, 0, "false 137 true\n", "")
            if args[0] == "logs":
                return subprocess.CompletedProcess(
                    args, 0, "LOG: password is hunter2\nFATAL: out of memory\n", "")
            return base(*args, **kwargs)
        with mock.patch.object(dockerops, "docker", docker), \
                mock.patch.object(pq_services, "wait_until_ready", lambda *a, **k: None):
            with self.assertRaises(pq_services.ServiceStartError) as ctx:
                with pq_services.services_started((db,), "ref"):
                    pass                      # the checks "passed"
            message = str(ctx.exception)
            self.assertIn("the service db (killed for memory) stopped while the checks ran",
                          message)
            self.assertIn("FATAL: out of memory", message)
            self.assertNotIn("hunter2", message)
            self.assertIn("[value of POSTGRES_PASSWORD not shown]", message)
            # The application's own start-up error is replaced by the
            # service's when a service stopped.
            with self.assertRaises(pq_services.ServiceStartError) as ctx:
                with pq_services.services_started((db,), "ref"):
                    raise pqassay.InfraError("the application container exited during start-up")
            self.assertIn("stopped while the checks ran", str(ctx.exception))
        self.assertEqual(pq_services.RUNNING, [])
        # With every service up, the application's error stays its own.
        with mock.patch.object(dockerops, "docker", self.fake_docker([])), \
                mock.patch.object(pq_services, "wait_until_ready", lambda *a, **k: None), \
                self.assertRaises(pqassay.InfraError) as ctx:
            with pq_services.services_started((db,), "ref"):
                raise pqassay.InfraError("the application container exited during start-up")
        self.assertNotIsInstance(ctx.exception, pq_services.ServiceStartError)

    def test_a_service_start_error_shows_no_env_value(self):
        from unittest import mock
        import pq_services
        (db,) = self.load(self.server + self.db
                          + "  env: POSTGRES_PASSWORD=hunter2 PGPORT=1\n").services

        def not_ready(*args, **kwargs):
            raise pqassay.InfraError("the service db container exited during start-up:\n"
                                     "initdb: bad password hunter2 on port 1")
        with mock.patch.object(dockerops, "docker", self.fake_docker([])), \
                mock.patch.object(pq_services, "wait_until_ready", not_ready), \
                self.assertRaises(pq_services.ServiceStartError) as ctx:
            with pq_services.services_started((db,), "ref"):
                pass
        self.assertNotIn("hunter2", str(ctx.exception))
        # Values shorter than MIN_REDACTED_VALUE are left (they hide nothing).
        self.assertIn("on port 1", str(ctx.exception))

    def test_every_application_network_reaches_the_services(self):
        from unittest import mock
        import pq_services
        (db,) = self.load(self.server + self.db).services
        calls = []
        running = pq_services.RunningService(db, "pqassay-service-db-1", "postgres:18.7")
        with mock.patch.object(dockerops, "docker", self.fake_docker(calls)), \
                mock.patch.object(pq_services, "RUNNING", [running]):
            pqassay.run_client_app("pqassay-net1", "app", Path("/tmp/ca"))
        connect = calls.index(("network", "connect", "--alias", "db", "pqassay-net1",
                               "pqassay-service-db-1"))
        create = next(i for i, c in enumerate(calls) if c[0] == "create")
        disconnect = calls.index(("network", "disconnect", "--force", "pqassay-net1",
                                  "pqassay-service-db-1"))
        self.assertLess(connect, create)
        self.assertGreater(disconnect, create)
        # Disconnected also when the application's run fails.
        calls.clear()
        with mock.patch.object(dockerops, "docker", self.fake_docker(calls, ("create",))), \
                mock.patch.object(pq_services, "RUNNING", [running]), \
                self.assertRaises(pqassay.InfraError):
            pqassay.run_client_app("pqassay-net2", "app", Path("/tmp/ca"))
        self.assertEqual(calls[-1][:4], ("network", "disconnect", "--force", "pqassay-net2"))
        # Without services nothing is connected.
        calls.clear()
        with mock.patch.object(dockerops, "docker", self.fake_docker(calls)):
            pqassay.run_client_app("pqassay-net3", "app", Path("/tmp/ca"))
        self.assertFalse(any(c[:2] == ("network", "connect") for c in calls))

    def test_start_up_hints_offer_the_service_its_exceptions(self):
        # Recorded: postgres:18.7 under the default restrictions.
        output = ("chmod: changing permissions of '/run/postgresql': Read-only file system\n"
                  "chown: changing ownership of '/var/lib/postgresql/18/docker': Operation "
                  "not permitted")
        hints = pqassay.startup_hints(output, "1", False, "service-db", user="")
        self.assertEqual(len(hints), 2)
        self.assertIn("For a service image you cannot change, 'writable-root: true'", hints[0])
        self.assertIn("in the service-db: section", hints[1])
        self.assertFalse(any("has no setting" in h for h in hints))
        self.assertTrue(pqassay.can_lift("service-db"))
        self.assertFalse(pqassay.can_lift("upstream"))

    def test_the_report_names_images_and_exceptions_but_no_values(self):
        import pq_services
        services = self.load(self.server + self.db
                             + "  env: POSTGRES_PASSWORD=hunter2\n  writable-root: true\n"
                               "  command: postgres -c password=hunter2\n"
                               "service-cache:\n  image: redis:8\n  port: 6379\n").services
        summary = pq_services.service_summary(services, {"postgres:18.7": "postgres@sha256:1"})
        self.assertEqual(summary,
                         "db: postgres@sha256:1, restrictions lifted: writable container file "
                         "system (writable-root), variables POSTGRES_PASSWORD (values not "
                         "shown), command with 3 argument(s); cache: redis:8")
        self.assertNotIn("hunter2", summary)
        result = {"overall": "pass", "scope": "", "checks": [],
                  "environment": {"services": summary}}
        self.assertIn("- Services started next to the application by pqassay.yml: db: "
                      "postgres@sha256:1", pqassay.render_markdown(result))

    def test_the_schema_agrees(self):
        import json
        sys.path.insert(0, str(Path(__file__).resolve().parent))
        import schema_check
        schema = json.loads((ROOT / "schema" / "pqassay.schema.json").read_text())
        self.assertEqual(set(schema["$defs"]["service"]["properties"]), pqassay.SERVICE_KEYS)
        good = {"version": 0, "server": {"image": "x", "port": 1},
                "service-db": {"image": "postgres:18.7", "port": 5432, "env": "A=b",
                               "writable-root": True}}
        self.assertEqual(schema_check.validate(good, schema), [])
        for bad in ({**good, "service-db": {"port": 5432}},
                    {**good, "service-db": {"image": "x", "port": 1, "dockerfile": "D"}},
                    {**good, "service-DB": {"image": "x", "port": 1}}):
            self.assertNotEqual(schema_check.validate(bad, schema), [], bad)


    def test_a_service_cannot_take_a_name_pqassay_uses(self):
        """The application reaches pqassay's reference servers and probes by
        these names: a service under one of them would take their place."""
        for name in ("pqassay-server", "pqassay-ssh-server", "control-openssl-0",
                     "app-under-test", "localhost"):
            with self.subTest(name=name):
                self.assertIn("is a name pqassay uses itself", self.error(
                    self.server + f"service-{name}:\n  image: x\n  port: 1\n"))

class ServerEnvTest(unittest.TestCase):
    """server.env: variables for images configured through the environment."""

    def load(self, env_line):
        import tempfile
        with tempfile.TemporaryDirectory() as d:
            path = Path(d) / "pqassay.yml"
            path.write_text("version: 0\nserver:\n  image: mariadb:11.8\n  port: 3306\n"
                            + env_line)
            return pqassay.load_config(path)

    def test_pairs_are_parsed_with_shell_quoting(self):
        role = self.load("  env: A=1 GROUPS='X25519MLKEM768 / X25519' EMPTY=\n").server
        self.assertEqual(role.env, (("A", "1"), ("GROUPS", "X25519MLKEM768 / X25519"),
                                    ("EMPTY", "")))
        self.assertEqual(pqassay.env_summary(role), "A, GROUPS, EMPTY (values not shown)")
        self.assertEqual(self.load("").server.env, ())
        self.assertEqual(pqassay.env_summary(self.load("").server), "")

    def test_errors_never_show_values(self):
        for line, message in (("  env: TOKEN\n", "TOKEN is not NAME=value"),
                              ("  env: 1BAD=hunter2\n", "an entry is not NAME=value"),
                              ("  env: PQASSAY_HOST=hunter2\n", "reserved"),
                              ("  env: A=hunter2 A=hunter2\n", "A is set twice"),
                              ("  env: A='hunter2\n", "cannot be read"),
                              ("  env: ''\n", "names no variable")):
            with self.subTest(line=line):
                with self.assertRaises(pqassay.ConfigError) as ctx:
                    self.load(line)
                self.assertIn(message, str(ctx.exception))
                self.assertNotIn("hunter2", str(ctx.exception))

    def test_compose_style_env_and_command_get_the_one_line_form(self):
        # Copied from a compose file: a mapping or list below the key, or a
        # flow list on one line. The first used to say only "nesting deeper
        # than one level is not supported"; a flow list was split into words
        # such as '[nginx,'.
        for text, message in (
                ("  env:\n    DB_PASSWORD: hunter2\n",
                 "line 5: 'server.env' must be on one line, as NAME=value pairs"),
                ("  env:\n    - DB_PASSWORD=hunter2\n", "'server.env' must be on one line"),
                ("  command:\n    - nginx\n    - hunter2\n",
                 "line 5: 'server.command' must be on one line, as shell words"),
                ('  command: ["nginx", "-c", "hunter2"]\n', "'server.command' is a YAML list"),
                ("  env: {DB_PASSWORD: hunter2}\n", "'server.env' is a YAML list or mapping"),
                ("  env: [DB_PASSWORD=hunter2]\n", "'server.env' is a YAML list or mapping"),
                ("  build-args:\n    A: b\n",
                 "line 5: 'server.build-args' has no value on its line; nesting deeper")):
            with self.subTest(text=text):
                with self.assertRaises(pqassay.ConfigError) as ctx:
                    self.load(text)
                self.assertIn(message, str(ctx.exception))
                self.assertNotIn("hunter2", str(ctx.exception))
        self.assertIn("for example 'env: LISTEN_ADDR=:8443", pqassay._nested_value_message(
            "server", "env"))
        # Brackets inside one word are still an ordinary argument.
        role = self.load("  command: nginx -g [x]\n").server
        self.assertEqual(role.command, ("nginx", "-g", "[x]"))
        # So is the test program, which v0.4.0 accepted; one-item and
        # spaced flow lists are still lists.
        role = self.load("  command: [ -f /tls/cert.pem ]\n").server
        self.assertEqual(role.command, ("[", "-f", "/tls/cert.pem", "]"))
        for text in ('[nginx]', '[ "nginx" ]', "[nginx, -g, x]", "[]"):
            with self.subTest(text=text):
                self.assertTrue(pqassay._flow_collection(text))

    def test_values_reach_the_container_through_a_private_env_file(self):
        from unittest import mock
        role = self.load("  env: SECRETISH=hunter2 B=2\n").server
        seen = {}

        def fake_docker(*args, **kwargs):
            if args[:1] == ("run",):
                path = Path(args[args.index("--env-file") + 1])
                seen["file"] = path.read_text()
                seen["mode"] = path.stat().st_mode & 0o777
                seen["args"] = args
                raise pqassay.InfraError("stop here")
            return subprocess.CompletedProcess(args, 0, "", "")
        import subprocess
        with mock.patch.object(dockerops, "docker", fake_docker), \
                self.assertRaises(pqassay.InfraError):
            pqassay.run_server_role(role, "ref", "legacy", "app", False)
        self.assertEqual(seen["file"], "SECRETISH=hunter2\nB=2\n")
        self.assertEqual(seen["mode"], 0o600)
        self.assertFalse(any("hunter2" in a for a in seen["args"]))
        self.assertFalse(Path(seen["args"][seen["args"].index("--env-file") + 1]).exists())

    def test_config_hints_skip_pqassay_configuration_files(self):
        import tempfile
        with tempfile.TemporaryDirectory() as d:
            root = Path(d)
            (root / "pqassay.yml").write_text("server:\n  env: TLS_GROUPS=X25519:P-256\n")
            (root / "pqassay.broken.yml").write_text("  env: TLS_GROUPS=X25519:P-256\n")
            (root / "nginx.conf").write_text("ssl_ecdh_curve X25519:P-256;\n")
            hints = pqassay.find_config_hints(root, root)
        self.assertEqual(hints, ["nginx.conf:1: ssl_ecdh_curve X25519:P-256;"])

    def test_any_pqassay_configuration_is_skipped_whatever_its_name(self):
        # The action's config input can name any file; hints and fix
        # proposals must not quote its env values either.
        import tempfile
        import autofix
        with tempfile.TemporaryDirectory() as d:
            root = Path(d)
            (root / "ci").mkdir()
            (root / "ci" / "tls-check.yml").write_text(
                "version: 0\nserver:\n  image: app:1\n  port: 443\n"
                "  env: TLS_GROUPS=X25519:P-256\n")
            (root / "app.yml").write_text("tls:\n  supported_groups: X25519:P-256\n")
            hints = pqassay.find_config_hints(root, root)
            files = [p.relative_to(root).as_posix() for p in autofix._source_files(root)]
        self.assertEqual(hints, ["app.yml:2: supported_groups: X25519:P-256"])
        self.assertEqual(files, ["app.yml"])

    def test_values_are_not_in_the_role_repr(self):
        role = self.load("  env: A=hunter2\n").server
        self.assertNotIn("hunter2", repr(role))
        self.assertNotIn("hunter2", repr(pqassay.Config(server=role, client=None)))

    def test_the_env_file_is_removed_when_the_network_cannot_be_created(self):
        from unittest import mock
        role = self.load("  env: A=hunter2\n").server
        made = []
        real_mkdtemp = pqassay.tempfile.mkdtemp

        def mkdtemp(**kwargs):
            made.append(real_mkdtemp(**kwargs))
            return made[-1]

        def docker(*args, **kwargs):
            if args[:2] == ("network", "create"):
                raise pqassay.InfraError("no network")
            return mock.Mock(stdout="", stderr="")

        with mock.patch.object(dockerops, "docker", docker), \
                mock.patch.object(pqassay.tempfile, "mkdtemp", mkdtemp), \
                self.assertRaises(pqassay.InfraError):
            pqassay.run_server_role(role, "ref", "legacy", "app", False)
        self.assertEqual(len(made), 1)
        self.assertFalse(Path(made[0]).exists())

    def test_the_run_deadline_removes_the_env_file(self):
        # The deadline ends the process with os._exit, which skips finally
        # blocks; remove_live_resources must delete the file itself.
        from unittest import mock
        role = self.load("  env: A=hunter2\n").server
        with mock.patch.object(pqassay.subprocess, "run"):
            with pqassay.server_env_args(role) as args:
                path = Path(args[1])
                self.assertTrue(path.exists())
                pqassay.remove_live_resources()
                self.assertFalse(path.parent.exists())
        self.assertEqual(pqassay._LIVE_DIRS, set())

    def test_the_proxy_upstream_rerun_gets_the_env_again(self):
        from unittest import mock
        role = self.load("  env: A=hunter2\n").server
        seen = {}

        def docker(*args, **kwargs):
            if args[0] == "run" and "app-under-test" in args:
                path = Path(args[args.index("--env-file") + 1])
                seen["file"], seen["path"] = path.read_text(), path
                raise pqassay.InfraError("stop here")
            return mock.Mock(stdout="", stderr="")

        upstream = mock.Mock(host="app", role=mock.Mock(port=8443))
        with mock.patch.object(dockerops, "docker", docker), \
                mock.patch.object(pq_refserver, "make_server_certificate"), \
                mock.patch.object(pq_refserver, "wait_for_listening_server"), \
                self.assertRaises(pqassay.InfraError):
            pqassay.run_proxy_upstream_probe(role, upstream, "ref", "proxy")
        self.assertEqual(seen["file"], "A=hunter2\n")
        self.assertFalse(seen["path"].exists())

    def test_report_and_evidence_name_variables_only(self):
        import cbom
        import evidence
        result = {"overall": "pass", "checks": [], "scope": "test", "strict": False,
                  "environment": {"server_env": "A, B (values not shown)"}}
        self.assertIn("- Environment variables set for the server by pqassay.yml: A, B "
                      "(values not shown)", pqassay.render_markdown(result))
        self.assertIn("Environment variables set for the server by pqassay.yml: A, B",
                      evidence.render_evidence(result, cbom.build_cbom(result, "x"), {}, {}))


class ImageCommandLineTest(unittest.TestCase):
    """--image REF --port N: the server checks against an image, no pqassay.yml."""

    def run_main(self, argv):
        import contextlib
        import io
        import tempfile
        from unittest import mock
        seen = {}

        def fake_run_checks(cfg, *args, **kwargs):
            seen["cfg"] = cfg
            return {"overall": "pass", "scope": "test", "checks": [], "environment": {},
                    "strict": False}
        with tempfile.TemporaryDirectory() as tmp, \
                mock.patch.object(dockerops, "check_docker", lambda: None), \
                mock.patch.object(pqassay, "run_checks", fake_run_checks), \
                mock.patch.dict(os.environ, {"GITHUB_ACTION_REPOSITORY": "",
                                             "GITHUB_ACTION_REF": "",
                                             "GITHUB_ACTION_PATH": ""}), \
                contextlib.redirect_stderr(io.StringIO()), \
                contextlib.redirect_stdout(io.StringIO()):
            out = Path(tmp) / "result.json"
            cwd = os.getcwd()
            os.chdir(tmp)  # no pqassay.yml here: --image must not read one
            try:
                code = pqassay.main([*argv, "--json-out", str(out)])
            finally:
                os.chdir(cwd)
            return code, json.loads(out.read_text()), seen.get("cfg")

    def test_image_and_port_make_a_server_role(self):
        code, result, cfg = self.run_main(["--image", "ghcr.io/acme/db:1", "--port", "5432",
                                           "--starttls", "postgres"])
        self.assertEqual(code, 0)
        self.assertEqual((cfg.server.image, cfg.server.port, cfg.server.starttls),
                         ("ghcr.io/acme/db:1", 5432, "postgres"))
        self.assertIsNone(cfg.server.dockerfile)
        self.assertIsNone(cfg.client)
        self.assertTrue(result["reproduce"].endswith(
            "checks/pqassay.py --image ghcr.io/acme/db:1 --port 5432 --starttls postgres"),
            result["reproduce"])

    def test_sandbox_exceptions_from_the_command_line(self):
        code, result, cfg = self.run_main(["--image", "redis:7.4", "--port", "6380",
                                           "--writable-root", "--cap-add", "setuid,CAP_SETGID",
                                           "--exec-tmp"])
        self.assertEqual(code, 0)
        self.assertEqual((cfg.server.writable_root, cfg.server.cap_add, cfg.server.exec_tmp),
                         (True, ("SETGID", "SETUID"), True))
        self.assertEqual(pqassay._hardened_run_args(cfg.server).count("--cap-add"), 2)
        self.assertTrue(result["reproduce"].endswith(
            "--image redis:7.4 --port 6380 --writable-root --cap-add setuid,CAP_SETGID "
            "--exec-tmp"), result["reproduce"])
        # Without them the image runs with every restriction.
        code, result, cfg = self.run_main(["--image", "redis:8", "--port", "6380"])
        self.assertEqual(pqassay.sandbox_exceptions(cfg.server), "")
        for argv, message in (
                (["--image", "app:1", "--port", "443", "--cap-add", "NET_RAW"],
                 "--cap-add: 'NET_RAW' cannot be granted"),
                (["--image", "app:1", "--port", "443", "--cap-add", ","],
                 "--cap-add names no capability"),
                (["--writable-root"], "go with --image"),
                (["--cap-add", "CHOWN"], "go with --image"),
                (["--exec-tmp"], "go with --image")):
            with self.subTest(argv=argv):
                code, result, cfg = self.run_main(argv)
                self.assertEqual(code, 2)
                self.assertIn(message, result["error"])

    def test_wrong_combinations_are_configuration_errors(self):
        for argv, message in (
                (["--image", "app:1"], "--image needs --port"),
                (["--image", "app:1", "--port", "0"], "between 1 and 65535"),
                (["--image", "app:1", "--port", "443", "--starttls", "gopher"],
                 "--starttls must be one of"),
                (["--image", "app 1", "--port", "443"], "not a Docker image reference"),
                (["--port", "443"], "go with --image"),
                (["--image", "app:1", "--port", "443", "--endpoint", "example.com"],
                 "not both"),
                (["--image", "app:1", "--port", "443", "--source", "src"],
                 "cannot be combined")):
            code, result, cfg = self.run_main(argv)
            self.assertEqual(code, 2, argv)
            self.assertIsNone(cfg, argv)
            self.assertIn(message, result["error"], argv)


class PrebuiltImageTest(unittest.TestCase):
    """pqassay.yml "image": test a prebuilt image instead of building one."""

    def load(self, text):
        import tempfile
        with tempfile.TemporaryDirectory() as d:
            path = Path(d) / "pqassay.yml"
            path.write_text(text)
            return pqassay.load_config(path)

    def test_image_replaces_the_build(self):
        cfg = self.load("version: 0\nserver:\n  image: registry.example.com:5000/app:pr-42\n"
                        "  port: 8443\nclient:\n  image: app@sha256:" + "a" * 64 + "\n")
        self.assertEqual(cfg.server.image, "registry.example.com:5000/app:pr-42")
        self.assertIsNone(cfg.server.context)
        self.assertIsNone(cfg.server.dockerfile)
        self.assertEqual(cfg.client.image, "app@sha256:" + "a" * 64)

    def test_image_and_a_build_are_exclusive(self):
        for extra in ("  dockerfile: Dockerfile\n", "  context: .\n"):
            with self.assertRaisesRegex(pqassay.ConfigError, "either 'image'"):
                self.load("version: 0\nserver:\n  image: app:1\n  port: 1\n" + extra)

    def test_image_must_be_a_reference(self):
        for bad in ("--privileged", "app:1 --rm", "", "app;id"):
            with self.assertRaisesRegex(pqassay.ConfigError, "not a Docker image reference"):
                self.load(f"version: 0\nserver:\n  image: '{bad}'\n  port: 1\n")

    def test_schema_agrees(self):
        sys.path.insert(0, str(Path(__file__).resolve().parent))
        import schema_check
        schema = json.loads((ROOT / "schema" / "pqassay.schema.json").read_text())
        ok = {"version": 0, "server": {"image": "app:1", "port": 1}, "kat": {"image": "k:2"}}
        self.assertEqual(schema_check.validate(ok, schema), [])
        for bad in ({"version": 0, "server": {"image": "app:1", "dockerfile": "D", "port": 1}},
                    {"version": 0, "client": {"image": "app:1", "context": "."}},
                    {"version": 0, "client": {"image": "-x"}}):
            self.assertNotEqual(schema_check.validate(bad, schema), [], bad)

    def fake_docker(self, local, pull_ok=True):
        import subprocess
        calls = []

        def docker(*args, **kwargs):
            calls.append(args)
            if args[:2] == ("image", "inspect"):
                code = 0 if local or ("pull",) in [c[:1] for c in calls] else 1
                return subprocess.CompletedProcess(args, code, "sha256:" + "b" * 64, "")
            if args[0] == "pull":
                return subprocess.CompletedProcess(args, 0 if pull_ok else 1, "",
                                                   "" if pull_ok else "not found")
            return subprocess.CompletedProcess(args, 0, "", "")
        return docker, calls

    def test_a_local_image_is_tagged_not_pulled(self):
        from unittest import mock
        docker, calls = self.fake_docker(local=True)
        with mock.patch.object(dockerops, "docker", docker):
            pqassay.use_prebuilt_image("pqassay/app-under-test:server-x", "app:1", True)
        self.assertNotIn("pull", [c[0] for c in calls])
        self.assertIn(("tag", "app:1", "pqassay/app-under-test:server-x"), calls)

    def test_a_missing_image_is_pulled(self):
        from unittest import mock
        docker, calls = self.fake_docker(local=False)
        with mock.patch.object(dockerops, "docker", docker):
            pqassay.use_prebuilt_image("t", "ghcr.io/o/app:1", True)
        self.assertIn(("pull", "--quiet", "ghcr.io/o/app:1"), calls)

    def test_the_registry_digest_of_the_tested_image_is_recorded(self):
        from unittest import mock
        docker, _ = self.fake_docker(local=True)

        def with_digests(*args, **kwargs):
            proc = docker(*args, **kwargs)
            if args[:2] == ("image", "inspect") and "{{.Id}} {{json .RepoDigests}}" in args:
                proc.stdout += ' ["ghcr.io/other/app@sha256:' + "c" * 64 + '",' \
                    ' "ghcr.io/o/app@sha256:' + "d" * 64 + '"]'
            return proc
        with mock.patch.object(dockerops, "docker", with_digests), \
                mock.patch.dict(pqassay.APP_IMAGE_SOURCES, clear=True):
            pqassay.use_prebuilt_image("t", "ghcr.io/o/app:1", True)
            self.assertEqual(pqassay.APP_IMAGE_SOURCES,
                             {"ghcr.io/o/app:1": "ghcr.io/o/app@sha256:" + "d" * 64})

    def test_an_image_without_a_registry_digest_is_named_by_its_id(self):
        from unittest import mock
        docker, _ = self.fake_docker(local=True)
        with mock.patch.object(dockerops, "docker", docker), \
                mock.patch.dict(pqassay.APP_IMAGE_SOURCES, clear=True):
            pqassay.use_prebuilt_image("t", "app:pr", True)
            self.assertEqual(pqassay.APP_IMAGE_SOURCES,
                             {"app:pr": "app:pr (image ID sha256:" + "b" * 64 + ")"})

    def test_prebuilt_image_source_matches_docker_hub_names(self):
        digest = "nginx@sha256:" + "e" * 64
        for image in ("nginx:1.29", "docker.io/library/nginx:1.29", "library/nginx",
                      "nginx@sha256:" + "e" * 64):
            self.assertEqual(pqassay.prebuilt_image_source(image, "sha256:1", f'["{digest}"]'),
                             digest, image)
        self.assertEqual(pqassay.prebuilt_image_source(
            "localhost:5000/app", "sha256:1", '["localhost:5000/app@sha256:' + "f" * 64 + '"]'),
            "localhost:5000/app@sha256:" + "f" * 64)
        self.assertEqual(pqassay.prebuilt_image_source("my/nginx:1", "sha256:1",
                                                       f'["{digest}"]'),
                         "my/nginx:1 (image ID sha256:1)")
        self.assertEqual(pqassay.prebuilt_image_source("app:1", "sha256:1", "null"),
                         "app:1 (image ID sha256:1)")

    def test_a_missing_image_that_cannot_be_pulled_is_an_error(self):
        from unittest import mock
        docker, _ = self.fake_docker(local=False, pull_ok=False)
        with mock.patch.object(dockerops, "docker", docker):
            with self.assertRaisesRegex(pqassay.InfraError, "could not be pulled: not found"):
                pqassay.use_prebuilt_image("t", "app:1", True)
        docker, calls = self.fake_docker(local=False)
        with mock.patch.object(dockerops, "docker", docker):
            with self.assertRaisesRegex(pqassay.InfraError, "pulling is turned off"):
                pqassay.use_prebuilt_image("t", "app:1", False)
        self.assertNotIn("pull", [c[0] for c in calls])

    def test_compare_base_is_refused(self):
        import tempfile
        with tempfile.TemporaryDirectory() as d:
            (Path(d) / "pqassay.yml").write_text("version: 0\nserver:\n  image: app:1\n"
                                                 "  port: 1\n")
            out = Path(d) / "r.json"
            cwd = os.getcwd()
            os.chdir(d)
            try:
                code = pqassay.main(["--config", "pqassay.yml", "--source", d,
                                     "--compare-base", "--json-out", str(out)])
            finally:
                os.chdir(cwd)
            self.assertEqual(code, 2)
            self.assertIn("compare-base builds the base revision",
                          json.loads(out.read_text())["error"])


class ConfigErrorMessageTest(unittest.TestCase):
    def load(self, text):
        import tempfile
        with tempfile.TemporaryDirectory() as d:
            (Path(d) / "Dockerfile").write_text("FROM scratch\n")
            path = Path(d) / "pqassay.yml"
            path.write_text(text)
            with self.assertRaises(pqassay.ConfigError) as ctx:
                pqassay.load_config(path)
            return str(ctx.exception)

    def test_duplicate_sections_are_rejected(self):
        msg = self.load("version: 0\nserver:\n  port: 1\nserver:\n  port: 2\n")
        self.assertEqual(msg, "line 4: duplicate key 'server'")

    def test_duplicate_keys_in_a_section_are_rejected(self):
        msg = self.load("version: 0\nserver:\n  port: 1\n  port: 2\n")
        self.assertEqual(msg, "line 4: duplicate key 'port'")

    def test_suggests_the_closest_top_level_key(self):
        msg = self.load("version: 0\nsever:\n  port: 1\n")
        self.assertIn("'sever' (did you mean 'server'?)", msg)

    def test_suggests_the_closest_section_key(self):
        msg = self.load("version: 0\nserver:\n  prot: 4433\n")
        self.assertIn("unknown keys in 'server': 'prot' (did you mean 'port'?)", msg)
        self.assertIn("Allowed: cap-add, classical-ports, client-certificate, command, context, dockerfile, env, "
                      "exec-tmp, image, max-handshake-bytes", msg)

    def test_client_has_no_port(self):
        msg = self.load("version: 0\nclient:\n  port: 4433\n")
        self.assertIn("unknown keys in 'client': 'port'", msg)


class ConfigTest(unittest.TestCase):
    def test_valid(self):
        data = pqassay.parse_config_text(
            "# comment\nversion: 0\nserver:\n  dockerfile: Dockerfile  # c\n  port: '4433'\n")
        self.assertEqual(data, {"version": "0",
                                "server": {"dockerfile": "Dockerfile", "port": "4433"}})

    def test_rejects_lists_and_deep_nesting(self):
        with self.assertRaises(pqassay.ConfigError):
            pqassay.parse_config_text("server:\n  - a\n")
        with self.assertRaises(pqassay.ConfigError):
            pqassay.parse_config_text("server:\n  a:\n    b: 1\n")

    def test_load_examples(self):
        cfg = pqassay.load_config(ROOT / "examples" / "good-migration" / "pqassay.yml")
        self.assertEqual(cfg.server.port, 4433)
        self.assertTrue(cfg.server.dockerfile.is_file())
        self.assertIsNone(cfg.client)
        cfg = pqassay.load_config(ROOT / "examples" / "client-good-migration" / "pqassay.yml")
        self.assertIsNone(cfg.server)
        self.assertTrue(cfg.client.dockerfile.is_file())

    def test_requires_a_role(self):
        import tempfile
        with tempfile.TemporaryDirectory() as d:
            path = Path(d) / "pqassay.yml"
            path.write_text("version: 0\nstrict: true\n")
            with self.assertRaises(pqassay.ConfigError):
                pqassay.load_config(path)

    def test_strict_flag(self):
        import tempfile
        with tempfile.TemporaryDirectory() as d:
            path = Path(d) / "pqassay.yml"
            (Path(d) / "Dockerfile").write_text("FROM scratch\n")
            path.write_text("version: 0\nserver:\n  port: 1\n")
            self.assertFalse(pqassay.load_config(path).strict)
            path.write_text("version: 0\nstrict: true\nserver:\n  port: 1\n")
            self.assertTrue(pqassay.load_config(path).strict)
            path.write_text("version: 0\nstrict: yes\nserver:\n  port: 1\n")
            with self.assertRaises(pqassay.ConfigError):
                pqassay.load_config(path)

    def test_rejects_unknown_keys(self):
        import tempfile
        with tempfile.TemporaryDirectory() as d:
            path = Path(d) / "pqassay.yml"
            path.write_text("version: 0\nserver:\n  port: 1\n  command: x\n")
            with self.assertRaises(pqassay.ConfigError):
                pqassay.load_config(path)
            (Path(d) / "Dockerfile").write_text("FROM scratch\n")
            path.write_text("version: 0\nclient:\n  port: 1\n")
            with self.assertRaises(pqassay.ConfigError):
                pqassay.load_config(path)
            path.write_text("version: 1\nserver:\n  port: 1\n")
            with self.assertRaises(pqassay.ConfigError):
                pqassay.load_config(path)

class MissingProbeImageTest(unittest.TestCase):
    def test_missing_probe_image_is_an_infrastructure_error(self):
        # Real docker 29 output when a peer image is missing (recorded
        # 2026-12-22): the SSH peer rows used to fail as "Key exchange failed".
        stderr = ("Unable to find image 'pqassay/ssh:go-ssh' locally\n"
                  "docker: Error response from daemon: pull access denied for pqassay/ssh, "
                  "repository does not exist or may require 'docker login'\n\n"
                  "Run 'docker run --help' for more information\n")
        import subprocess
        from unittest import mock
        proc = subprocess.CompletedProcess([], 125, "", stderr)
        why = pqassay.missing_image_error(proc)
        self.assertIn("the probe image pqassay/ssh:go-ssh is not available (docker: "
                      "Error response from daemon: pull access denied", why)
        self.assertIn("says nothing about the application", why)
        with mock.patch.object(dockerops, "docker", return_value=proc):
            with self.assertRaisesRegex(pqassay.InfraError, "pqassay/ssh:go-ssh"):
                pqassay.docker_run_probe("pqassay/ssh:go-ssh", timeout=5)
        # A peer or application that exits 125 itself, or a docker error
        # about something else, is not a missing image.
        for code, err in ((125, "some other daemon error"), (1, stderr)):
            self.assertIsNone(pqassay.missing_image_error(
                subprocess.CompletedProcess([], code, "", err)))
        self.assertEqual(pqassay.missing_image_error(subprocess.CompletedProcess(
            [], 125, "", "Error response from daemon: No such image: ref:1\n"))[:28],
            "the probe image ref:1 is not")
        # Docker prints "Unable to find image" before every pull; when the
        # pull worked and something else failed, the image is not missing
        # (recorded with Docker 29).
        pulled = ("Unable to find image 'ubuntu:26.04' locally\n26.04: Pulling from "
                  "library/ubuntu\nStatus: Downloaded newer image for ubuntu:26.04\n"
                  "docker: Error response from daemon: failed to set up container "
                  "networking: network pqassay-x not found\n")
        self.assertIsNone(pqassay.missing_image_error(
            subprocess.CompletedProcess([], 125, "", pulled)))
        # A registry that cannot be reached: the image cannot be had either.
        offline = ("Unable to find image 'pqassay/peer:rustls' locally\n"
                   "docker: Error response from daemon: Get \"https://registry-1.docker.io/"
                   "v2/\": dial tcp: lookup registry-1.docker.io: no such host\n")
        self.assertIn("pqassay/peer:rustls is not available",
                      pqassay.missing_image_error(
                          subprocess.CompletedProcess([], 125, "", offline)))


if __name__ == "__main__":
    unittest.main()


class StartupTimeoutTest(unittest.TestCase):
    """pqassay.yml "startup-timeout" for slow-starting servers."""

    def config(self, text):
        import tempfile
        with tempfile.TemporaryDirectory() as d:
            (Path(d) / "Dockerfile").write_text("FROM scratch\n")
            path = Path(d) / "pqassay.yml"
            path.write_text(text)
            return pqassay.load_config(path)

    def error(self, text):
        with self.assertRaises(pqassay.ConfigError) as ctx:
            self.config(text)
        return str(ctx.exception)

    def test_default_and_explicit_values(self):
        cfg = self.config("version: 0\nserver:\n  port: 1\nssh-server:\n  port: 2\n"
                          "  startup-timeout: 120\n")
        self.assertEqual(cfg.server.startup_timeout, pqassay.READY_TIMEOUT_S)
        self.assertEqual(cfg.ssh_server.startup_timeout, 120)
        cfg = self.config("version: 0\nserver:\n  port: 1\n  startup-timeout: 600\n")
        self.assertEqual(cfg.server.startup_timeout, 600)

    def test_invalid_values_name_the_field(self):
        self.assertEqual(self.error("version: 0\nserver:\n  port: 1\n  startup-timeout: 2m\n"),
                         "'server.startup-timeout' must be a whole number of seconds, got '2m'")
        self.assertEqual(self.error("version: 0\nssh-server:\n  port: 1\n  startup-timeout: 0\n"),
                         "'ssh-server.startup-timeout' must be between 1 and 600 seconds, got 0")
        self.assertIn("between 1 and 600",
                      self.error("version: 0\nserver:\n  port: 1\n  startup-timeout: 601\n"))

    def test_only_server_roles_accept_it(self):
        for role in ("client", "ssh-client", "kat"):
            self.assertIn(f"unknown keys in '{role}': 'startup-timeout'",
                          self.error(f"version: 0\n{role}:\n  startup-timeout: 60\n"))

    def test_timeout_message_points_to_the_setting(self):
        import subprocess
        from unittest import mock

        def fake_docker(*args, **kwargs):
            out = "" if args[0] == "logs" else "true\n"
            return subprocess.CompletedProcess(args, 0, out, "")
        with mock.patch.object(dockerops, "docker", fake_docker):
            with self.assertRaises(pqassay.InfraError) as ctx:
                pqassay.wait_until_ready("net", "img", "app", "host", 8443, timeout_s=0)
        self.assertEqual(str(ctx.exception),
                         "the application did not accept TCP connections on port 8443 within "
                         "0 seconds; if it needs longer to start, raise 'startup-timeout' in "
                         "pqassay.yml")

    def test_timeout_message_shows_attempts_and_the_still_running_output(self):
        # Found in CI: MariaDB's first-run initialisation on a busy runner
        # went past the deadline, and the error gave no clue whether the
        # server was still starting or waiting on something else.
        import subprocess
        from unittest import mock
        clock = iter(range(0, 100, 10))

        def fake_docker(*args, **kwargs):
            if args[0] == "inspect":
                return subprocess.CompletedProcess(args, 0, "true 0 false\n", "")
            if args[0] == "logs":
                self.assertIn(str(pqassay.READY_TIMEOUT_LOG_LINES), args)
                return subprocess.CompletedProcess(args, 0, "", "InnoDB: Initializing buffer pool\n")
            return subprocess.CompletedProcess(args, 1, "", "")
        with mock.patch.object(dockerops, "docker", fake_docker), \
                mock.patch.object(pqassay.time, "monotonic", lambda: next(clock)), \
                mock.patch.object(pqassay.time, "sleep", lambda s: None), \
                self.assertRaises(pqassay.InfraError) as ctx:
            pqassay.wait_until_ready("net", "img", "app", "host", 3306, 25)
        first, _, rest = str(ctx.exception).partition("\n")
        self.assertEqual(first, "the application did not accept TCP connections on port 3306 "
                                "within 25 seconds (2 connection attempts); if it needs longer "
                                "to start, raise 'startup-timeout' in pqassay.yml:")
        self.assertEqual(rest, "InnoDB: Initializing buffer pool")


class PolicyGroupTest(unittest.TestCase):
    REQ = "SecP384r1MLKEM1024"

    def test_config(self):
        import tempfile
        with tempfile.TemporaryDirectory() as d:
            path = Path(d) / "pqassay.yml"
            (Path(d) / "Dockerfile").write_text("FROM scratch\n")
            path.write_text(f"version: 0\nserver:\n  port: 1\n  require-group: {self.REQ}\n"
                            f"client:\n  require-group: MLKEM1024\n")
            cfg = pqassay.load_config(path)
            self.assertEqual(cfg.server.require_group, self.REQ)
            self.assertEqual(cfg.client.require_group, "MLKEM1024")
            path.write_text("version: 0\nserver:\n  port: 1\n  require-group: SecP384r1MLKEM768\n")
            with self.assertRaises(pqassay.ConfigError) as ctx:
                pqassay.load_config(path)
            self.assertIn("did you mean", str(ctx.exception))
            path.write_text("version: 0\nssh-server:\n  port: 1\n  require-group: MLKEM1024\n")
            with self.assertRaises(pqassay.ConfigError):
                pqassay.load_config(path)

    def test_cnsa2_profile(self):
        import tempfile
        with tempfile.TemporaryDirectory() as d:
            path = Path(d) / "pqassay.yml"
            (Path(d) / "Dockerfile").write_text("FROM scratch\n")
            path.write_text("version: 0\nprofile: cnsa2\nserver:\n  port: 1\nclient:\n"
                            f"  require-group: {self.REQ}\n  require-signature: mldsa87\n")
            cfg = pqassay.load_config(path)
            self.assertEqual(cfg.profile, "cnsa2")
            # The default is pure ML-KEM-1024; the hybrid is accepted when set.
            self.assertEqual(cfg.server.require_group, "MLKEM1024")
            self.assertEqual(cfg.client.require_group, self.REQ)
            self.assertEqual(cfg.server.require_group_source, "profile: cnsa2")
            self.assertEqual(cfg.client.require_group_source, "require-group")
            self.assertEqual(cfg.server.require_cipher_suite, "TLS_AES_256_GCM_SHA384")
            # ML-DSA-87 signatures (CNSA TLS profile section 8).
            self.assertEqual(cfg.server.require_signature, "mldsa87")
            self.assertEqual(cfg.server.require_signature_source, "profile: cnsa2")
            self.assertEqual(cfg.client.require_signature, "mldsa87")
            self.assertEqual(cfg.client.require_signature_source, "require-signature")
            path.write_text("version: 0\nprofile: cnsa2\nendpoint:\n  host: example.com\n")
            endpoint = pqassay.load_config(path).endpoint
            self.assertEqual(endpoint.require_group, "MLKEM1024")
            self.assertEqual(endpoint.require_signature, "mldsa87")
            self.assertEqual(endpoint.require_cipher_suite, "TLS_AES_256_GCM_SHA384")
            path.write_text("version: 0\nserver:\n  port: 1\n")
            self.assertIsNone(pqassay.load_config(path).server.require_cipher_suite)
            for text, message in (
                    ("version: 0\nprofile: cnsa2\nserver:\n  port: 1\n"
                     "  require-group: X25519MLKEM768\n", "requires ML-KEM-1024"),
                    ("version: 0\nprofile: cnsa2\nserver:\n  port: 1\n"
                     "  require-signature: mldsa65\n", "requires mldsa87"),
                    ("version: 0\nprofile: cnsa3\nserver:\n  port: 1\n", "must be one of"),
                    ("version: 0\nprofile: cnsa2\nssh-server:\n  port: 1\n",
                     "needs a 'server:'")):
                path.write_text(text)
                with self.assertRaises(pqassay.ConfigError) as ctx:
                    pqassay.load_config(path)
                self.assertIn(message, str(ctx.exception))

    def test_cipher_suite(self):
        required = "TLS_AES_256_GCM_SHA384"
        # The required suite comes last: only a server that imposes its own
        # order selects it.
        self.assertEqual(pqassay.cipher_offer(required),
                         "TLS_AES_128_GCM_SHA256:TLS_CHACHA20_POLY1305_SHA256:"
                         "TLS_AES_256_GCM_SHA384")
        good = ok_probe("MLKEM1024")
        good.cipher = required
        check = pqassay.check_cipher_suite(required, good)
        self.assertEqual((check.id, check.status), ("server.cipher-suite", "pass"))
        self.assertIn("although the client preferred TLS_AES_128_GCM_SHA256", check.summary)
        client_order = ok_probe("MLKEM1024")
        client_order.cipher = "TLS_AES_128_GCM_SHA256"
        check = pqassay.check_cipher_suite(required, client_order)
        self.assertEqual(check.status, "fail")
        self.assertIn("follows the client's order", check.summary)
        self.assertIn("ssl_prefer_server_ciphers on;", check.details)
        self.assertIn("section 7.1", check.details)
        self.assertEqual(pqassay.check_cipher_suite(required, failed_probe()).status, "fail")

    def test_client_cipher_suite(self):
        required = "TLS_AES_256_GCM_SHA384"
        check = pqassay.check_client_cipher_suite(
            required, ok_probe("MLKEM1024", role="client", app_exit=0))
        self.assertEqual((check.id, check.status), ("client.cipher-suite", "pass"))
        # The client reached the server but no handshake completed: it does
        # not offer the required suite.
        refused = failed_probe(role="client", app_exit=1)
        refused.client_hellos = 1
        check = pqassay.check_client_cipher_suite(required, refused)
        self.assertEqual(check.status, "fail")
        self.assertIn("accepts only TLS_AES_256_GCM_SHA384", check.summary)
        self.assertIn("section 7.1", check.details)
        # Exit code 0 without a completed handshake is never trusted, and a
        # client that never connects fails with the shared explanation.
        self.assertEqual(pqassay.check_client_cipher_suite(
            required, failed_probe(role="client", app_exit=0)).status, "fail")
        never = failed_probe(role="client", app_exit=1)
        never.client_hellos = 0
        silent = pqassay.check_client_cipher_suite(required, never)
        self.assertIn("did not start a TLS handshake", silent.summary)

    def test_policy_offer(self):
        self.assertEqual(pqassay.policy_offer(self.REQ),
                         "SecP384r1MLKEM1024:X25519MLKEM768:X25519")
        self.assertEqual(pqassay.policy_offer("X25519MLKEM768"), "X25519MLKEM768:X25519")

    def test_server(self):
        check = pqassay.check_policy_group
        good = ok_probe(self.REQ)
        self.assertEqual(check(self.REQ, good, ok_probe(self.REQ)).status, "pass")
        missing = check(self.REQ, failed_probe(), ok_probe("X25519MLKEM768"))
        self.assertEqual(missing.status, "fail")
        self.assertIn("does not accept it", missing.summary)
        self.assertIn(f"requires {self.REQ} (require-group)", missing.details)
        by_profile = check("MLKEM1024", failed_probe(), ok_probe("X25519MLKEM768"),
                           source="profile: cnsa2")
        self.assertIn("requires MLKEM1024 (profile: cnsa2)", by_profile.details)
        moved = check(self.REQ, good, ok_probe("X25519MLKEM768"))
        self.assertEqual(moved.status, "fail")
        self.assertIn("was given X25519MLKEM768", moved.summary)
        self.assertIn(f'"{self.REQ}:X25519MLKEM768 / X25519:P-256"', moved.details)
        self.assertEqual(moved.probe["group"], "X25519MLKEM768")
        self.assertEqual(check(self.REQ, ok_probe(self.REQ, "TLSv1.2"), good).status, "fail")

    def test_client(self):
        check = pqassay.check_client_policy_group

        def client(group, app_exit=0):
            p = ok_probe(group)
            p.role, p.app_exit = "client", app_exit
            return p
        self.assertEqual(check(self.REQ, client(self.REQ), client(self.REQ)).status, "pass")
        absent = failed_probe(role="client", app_exit=1)
        absent.offered_groups = ["X25519MLKEM768", "X25519"]
        result = check(self.REQ, absent, client("X25519MLKEM768"))
        self.assertEqual(result.status, "fail")
        self.assertIn("offered: X25519MLKEM768, X25519", result.details)
        result = check(self.REQ, client(self.REQ), client("X25519MLKEM768"))
        self.assertEqual(result.status, "fail")
        self.assertIn("chose X25519MLKEM768", result.summary)
        # Exit code 0 without a completed handshake is never trusted.
        self.assertEqual(check(self.REQ, failed_probe(role="client", app_exit=0),
                               client(self.REQ)).status, "fail")

    def test_peer_getting_the_policy_group_is_not_a_warning(self):
        profile = pqassay.CLIENT_PEER_PROFILES[0]
        probe = ok_probe(self.REQ, role="client", app_exit=0)
        self.assertEqual(pqassay.check_peer(profile, probe).status, "warn")
        check = pqassay.check_peer(profile, probe, self.REQ)
        self.assertEqual(check.status, "pass")
        self.assertIn("the group the policy requires", check.summary)


SERVER_PEER_PROFILES_BY_ID = {prof.id: prof for prof in pqassay.SERVER_PEER_PROFILES}


class RejectedCertificateTest(unittest.TestCase):
    """A peer that refuses the server's certificate is not a key exchange failure."""

    JAVA = ("javax.net.ssl.SSLHandshakeException: (bad_certificate) Failed to parse server "
            "certificates")

    def test_java_refusing_the_certificate_names_the_certificate(self):
        for peer in ("java27-default", "java21-default"):
            probe = failed_probe()
            probe.errors = [self.JAVA]
            check = pqassay.check_peer(SERVER_PEER_PROFILES_BY_ID[peer], probe)
            self.assertEqual(check.status, "fail")
            self.assertIn("rejected the server's certificate", check.summary)
            self.assertIn("Failed to parse server certificates", check.details)
            self.assertNotIn("post-quantum support.", check.summary)
            self.assertNotIn("X25519:P-256", check.details)

    def test_go_and_rustls_wordings_are_recognised(self):
        for error in ("tls: failed to parse certificate from server: x509: malformed issuer",
                      "invalid peer certificate: BadEncoding"):
            probe = failed_probe()
            probe.errors = [error]
            self.assertIsNotNone(pqassay._rejected_certificate(probe), error)

    def test_other_failures_keep_their_explanation(self):
        probe = failed_probe()
        probe.errors = ["javax.net.ssl.SSLHandshakeException: Received fatal alert: "
                        "handshake_failure"]
        check = pqassay.check_peer(SERVER_PEER_PROFILES_BY_ID["java21-default"], probe)
        self.assertIn("without post-quantum support", check.summary)
        # In the client role the certificate is the peer's, not the application's.
        probe = failed_probe(role="client", app_exit=1)
        probe.errors = [self.JAVA]
        check = pqassay.check_peer(CLIENT_PROFILES["go-default"], probe)
        self.assertNotIn("rejected the server's certificate", check.summary)


class HelloRetryRequestNamingTest(unittest.TestCase):
    """A result reached only after a HelloRetryRequest says so."""

    def hrr_probe(self, role):
        p = ok_probe("X25519MLKEM768", role=role, app_exit=0 if role == "client" else None)
        p.hello_retry_request = True
        return p

    def test_client_interop_and_downgrade_name_the_extra_round_trip(self):
        for check_fn in (pqassay.check_client_interop, pqassay.check_client_downgrade):
            check = check_fn(self.hrr_probe("client"))
            self.assertEqual(check.status, "pass")
            self.assertIn("after a HelloRetryRequest (one extra round trip)", check.summary)
            self.assertIn("RFC 8446, section 4.1.4", check.details)
            plain = check_fn(ok_probe("X25519MLKEM768", role="client", app_exit=0))
            self.assertNotIn("HelloRetryRequest", plain.summary)
            self.assertEqual(plain.details, "")

    def test_peer_matrix_names_the_extra_round_trip_per_role(self):
        server = pqassay.check_peer(SERVER_PEER_PROFILES_BY_ID["go-default"],
                                    self.hrr_probe("server"))
        client = pqassay.check_peer(CLIENT_PROFILES["go-default"], self.hrr_probe("client"))
        for check in (server, client):
            self.assertEqual(check.status, "pass")
            self.assertIn("after a HelloRetryRequest (one extra round trip)", check.summary)
        self.assertIn("first group tuple", server.details)
        self.assertIn("first ClientHello", client.details)


class HybridShareValidationTest(unittest.TestCase):
    def answers(self, bad="alert", short="alert", valid=None):
        def a(resp):
            if resp == "alert":
                return {"response": "alert", "alert": "illegal_parameter"}
            if resp == "server_hello":
                return {"response": "server_hello", "group": "X25519MLKEM768"}
            return {"response": resp}
        return {"valid": valid or a("server_hello"), "bad-coefficient": a(bad), "short": a(short)}

    def check(self, answers, strict=False):
        probe = pqassay.Probe(peer="go-hybrid-share", peer_args=[])
        return pqassay.check_hybrid_share_validation(probe, answers, strict)

    def test_rejected(self):
        c = self.check(self.answers())
        self.assertEqual(c.status, "pass")
        self.assertIn("bad-coefficient: alert illegal_parameter", c.summary)
        self.assertEqual(self.check(self.answers(bad="closed")).status, "pass")

    def test_accepted_short_share_warns_or_fails_with_strict(self):
        c = self.check(self.answers(short="server_hello"))
        self.assertEqual(c.status, "warn")
        self.assertIn("(short)", c.summary)
        self.assertIn("one byte too short", c.details)
        self.assertEqual(self.check(self.answers(short="server_hello"), strict=True).status, "fail")

    def test_inconclusive_without_a_working_control(self):
        c = self.check(self.answers(valid={"response": "alert", "alert": "decode_error"}))
        self.assertEqual(c.status, "warn")
        self.assertIn("Inconclusive", c.summary)


class ClientHybridShareTest(unittest.TestCase):
    def answers(self, short="alert", zero="alert", valid="waiting", retries=()):
        def a(resp):
            out = {"response": resp, "retries": list(retries), "elapsed_ms": 5}
            if resp == "alert":
                out["alert"] = "illegal_parameter"
            return out
        return {"valid": a(valid), "short": a(short), "zero-x25519": a(zero)}

    def probe(self):
        return pqassay.Probe(peer="go-hybrid-share", peer_args=[], role="client")

    def validation(self, answers, strict=False):
        return pqassay.check_client_hybrid_share_validation(self.probe(), answers, strict)

    def retry(self, answers, strict=False):
        return pqassay.check_client_classical_retry(self.probe(), answers, strict)

    def test_rejected(self):
        c = self.validation(self.answers())
        self.assertEqual(c.id, "client.hybrid-share-validation")
        self.assertEqual(c.status, "pass")
        self.assertIn("short: alert illegal_parameter", c.summary)
        self.assertEqual(self.validation(self.answers(zero="closed")).status, "pass")
        self.assertEqual(self.retry(self.answers()).status, "pass")

    def test_accepted_share_warns_or_fails_with_strict(self):
        c = self.validation(self.answers(zero="waiting"))
        self.assertEqual(c.status, "warn")
        self.assertIn("(zero-x25519)", c.summary)
        self.assertIn("all-zero X25519", c.details)
        self.assertEqual(self.validation(self.answers(short="closed_late"), strict=True).status,
                         "fail")

    def test_inconclusive_when_the_control_is_rejected(self):
        c = self.validation(self.answers(valid="alert"))
        self.assertEqual(c.status, "warn")
        self.assertIn("Inconclusive", c.summary)

    def test_skipped_without_a_hybrid_key_share(self):
        answers = self.answers(valid="no_hybrid_share")
        self.assertIsNone(self.validation(answers))
        self.assertIsNone(self.retry(answers))
        self.assertIsNone(self.validation({}))

    def test_classical_retry_warns_or_fails_with_strict(self):
        answers = self.answers(retries=["no_hybrid_share"])
        c = self.retry(answers)
        self.assertEqual(c.id, "client.no-classical-retry")
        self.assertEqual(c.status, "warn")
        self.assertIn("(short, zero-x25519)", c.summary)
        self.assertEqual(self.retry(answers, strict=True).status, "fail")
        # Retrying with the hybrid group still offered is fine.
        self.assertEqual(self.retry(self.answers(retries=["alert"])).status, "pass")
        # A retry after the share was accepted is not a fallback from a rejection.
        self.assertEqual(self.retry(self.answers(short="waiting", zero="waiting",
                                                 retries=["no_hybrid_share"])).status, "pass")

    def middlebox(self, reset=(), close=(), reset_response="middlebox_reset"):
        answers = self.answers()
        answers["middlebox-reset"] = {"response": reset_response, "retries": list(reset)}
        answers["middlebox-close"] = {"response": "middlebox_closed", "retries": list(close)}
        return answers

    def test_classical_retry_after_a_middlebox_reset(self):
        # The share modes are rejected without a retry; only the reset
        # leads to a classical retry, as in client-broken-middlebox-retry.
        c = self.retry(self.middlebox(reset=["no_hybrid_share"]))
        self.assertEqual(c.status, "warn")
        self.assertIn("after a middlebox reset the connection (TCP RST)", c.summary)
        self.assertNotIn("invalid", c.summary)
        self.assertIn("injecting a TCP reset", c.details)
        self.assertIn("middlebox-reset", c.probe["errors"][0])
        self.assertEqual(self.retry(self.middlebox(close=["no_hybrid_share"]),
                                    strict=True).status, "fail")
        # Retrying with the hybrid group still offered is fine.
        c = self.retry(self.middlebox(reset=["middlebox_reset"], close=["middlebox_closed"]))
        self.assertEqual(c.status, "pass")
        self.assertIn("nor after a middlebox reset or closed the connection", c.summary)
        # The middlebox never saw a hybrid ClientHello: the reset part was not
        # tested, so the check cannot claim it passed.
        c = self.retry(self.middlebox(reset=["no_hybrid_share"],
                                      reset_response="no_hybrid_share"))
        self.assertEqual(c.status, "warn")
        self.assertIn("Inconclusive", c.summary)
        self.assertIn("middlebox-reset: no_hybrid_share", c.summary)
        self.assertEqual(self.retry(self.middlebox(reset_response="no_client_hello"),
                                    strict=True).status, "fail")


def session_trace(resumed=False, share="AA" * 1088 + "11" * 32, ticket=False,
                  group="X25519MLKEM768", completed=True):
    """A minimal `s_client -trace` connection in OpenSSL 3.5's format."""
    hello = ["Received TLS Record", "Header:", "  Version = TLS 1.2 (0x303)",
             "  Content Type = Handshake (22)", "  Length = 1210",
             "    ServerHello, Length=1206", "      extensions, length = 1134",
             "        extension_type=supported_versions(43), length=2"]
    if share is not None:
        hello += ["        extension_type=key_share(51), length=1124",
                  f"            NamedGroup: {group} (4588)",
                  f"            key_exchange:  (len={len(share) // 2}): {share}"]
    if resumed:
        hello += ["        extension_type=psk(41), length=2"]
    lines = ["CONNECTED(00000003)", "Sent TLS Record", "    ClientHello, Length=1500", "",
             *hello, "", "Received TLS Record", "    EncryptedExtensions, Length=2", ""]
    if completed:
        lines.append(f"{'Reused' if resumed else 'New'}, TLSv1.3, Cipher is TLS_AES_256_GCM_SHA384")
        if share is not None:
            lines.insert(0, f"Negotiated TLS1.3 group: {group}")
    if ticket:
        lines += ["Received TLS Record", "    NewSessionTicket, Length=229"]
    return "\n".join(lines) + "\n"


class SessionKeysTest(unittest.TestCase):
    def check(self, first, second, strict=False):
        conns = [pqassay.parse_session_connection(first), pqassay.parse_session_connection(second)]
        probe = pqassay.Probe(peer="reference", peer_args=[])
        pqassay.parse_s_client(second, probe)
        return pqassay.check_session_keys(probe, conns, strict)

    def test_parse(self):
        conn = pqassay.parse_session_connection(session_trace(ticket=True))
        self.assertEqual(conn, {"resumed": False, "completed": True, "ticket": True,
                                "share_group": "X25519MLKEM768",
                                "share": "AA" * 1088 + "11" * 32})
        conn = pqassay.parse_session_connection(session_trace(resumed=True, share=None))
        self.assertEqual((conn["resumed"], conn["share_group"], conn["share"]), (True, None, None))

    def test_resumption_with_a_new_hybrid_key_exchange_passes(self):
        c = self.check(session_trace(ticket=True),
                       session_trace(resumed=True, share="BB" * 1088 + "22" * 32))
        self.assertEqual(c.id, "server.session-keys")
        self.assertEqual(c.status, "pass")
        self.assertEqual(c.summary, "The resumed connection ran a new X25519MLKEM768 key "
                                    "exchange; the server's X25519 share differed between "
                                    "the two connections.")

    def test_no_ticket_passes(self):
        c = self.check(session_trace(), session_trace(share="BB" * 1088 + "22" * 32))
        self.assertEqual(c.status, "pass")
        self.assertTrue(c.summary.startswith("The server sent no session ticket"))
        c = self.check(session_trace(ticket=True), session_trace(share="BB" * 1088 + "22" * 32))
        self.assertTrue(c.summary.startswith("The server sent a session ticket but did not resume"))

    def test_psk_ke_resumption_warns(self):
        c = self.check(session_trace(ticket=True), session_trace(resumed=True, share=None))
        self.assertEqual(c.status, "warn")
        self.assertEqual(c.summary, "The server resumed a session without a key exchange (psk_ke).")
        self.assertIn("no forward secrecy", c.details)
        self.assertIn("here X25519MLKEM768", c.details)
        self.assertIn("PreferNoDHEKEX", c.details)
        self.assertEqual(self.check(session_trace(ticket=True),
                                    session_trace(resumed=True, share=None), strict=True).status,
                         "fail")

    def test_reused_x25519_share_warns(self):
        # Different ML-KEM ciphertexts, same X25519 half (the last 32 bytes).
        c = self.check(session_trace(ticket=True),
                       session_trace(resumed=True, share="BB" * 1088 + "11" * 32))
        self.assertEqual(c.status, "warn")
        self.assertEqual(c.summary, "The server sent the same X25519 share in two connections.")
        self.assertIn("X25519 share repeated: 1111111111111111...", c.probe["errors"])

    def test_classical_shares_are_not_compared(self):
        c = self.check(session_trace(group="x25519", share="11" * 32),
                       session_trace(group="x25519", share="11" * 32))
        self.assertEqual(c.status, "pass")

    def test_incomplete_second_connection_is_inconclusive(self):
        c = self.check(session_trace(ticket=True), session_trace(completed=False))
        self.assertEqual(c.status, "warn")
        self.assertTrue(c.summary.startswith("Inconclusive"))

    def test_script_resumes_only_with_a_ticket(self):
        script = pqassay.SESSION_SCRIPT
        self.assertIn("-sess_out sess.pem", script)
        self.assertIn("-sess_in sess.pem", script)
        self.assertIn("-allow_no_dhe_kex", script)
        self.assertIn(pqassay.SESSION_MARKER, script)


class SignaturePolicyTest(unittest.TestCase):
    """require-signature: ML-DSA server authentication in both roles."""

    def config(self, text):
        import tempfile
        with tempfile.TemporaryDirectory() as d:
            (Path(d) / "Dockerfile").write_text("FROM scratch\n")
            path = Path(d) / "pqassay.yml"
            path.write_text(text)
            return pqassay.load_config(path)

    def test_config(self):
        cfg = self.config("version: 0\nserver:\n  port: 1\n  require-signature: mldsa87\n"
                          "client:\n  require-signature: mldsa65\n")
        self.assertEqual((cfg.server.require_signature, cfg.client.require_signature),
                         ("mldsa87", "mldsa65"))
        self.assertIsNone(self.config("version: 0\nserver:\n  port: 1\n").server.require_signature)
        with self.assertRaises(pqassay.ConfigError) as ctx:
            self.config("version: 0\nserver:\n  port: 1\n  require-signature: ML-DSA-65\n")
        self.assertEqual(str(ctx.exception),
                         "'server.require-signature' must be one of mldsa44, mldsa65, mldsa87, "
                         "got 'ML-DSA-65' (did you mean 'mldsa65'?)")
        for role in ("ssh-server:\n  port: 1", "ssh-client:", "kat:"):
            with self.assertRaises(pqassay.ConfigError):
                self.config(f"version: 0\n{role}\n  require-signature: mldsa65\n")

    def test_s_client_certificate_line(self):
        p = pqassay.Probe(peer="reference", peer_args=[])
        pqassay.parse_s_client(
            "Certificate chain\n 0 s:CN=app\n   i:CN=ca\n"
            "   a:PKEY: ML-DSA-65, 15616 (bit); sigalg: ecdsa-with-SHA256\n"
            "Peer signature type: mldsa65\nNew, TLSv1.3, Cipher is TLS_AES_256_GCM_SHA384\n", p)
        self.assertEqual((p.signature, p.certificate),
                         ("mldsa65", "ML-DSA-65 key, signed with ecdsa-with-SHA256"))

    def server(self, signature, certificate="", ok=True):
        p = ok_probe("X25519MLKEM768") if ok else failed_probe()
        p.signature, p.certificate = signature, certificate
        return pqassay.check_policy_signature("mldsa65", p)

    def test_server_pass(self):
        c = self.server("mldsa65", "ML-DSA-65 key, signed with ecdsa-with-SHA256")
        self.assertEqual((c.id, c.status), ("server.policy-signature", "pass"))
        self.assertEqual(c.details, "")

    def test_server_pass_notes_go_and_ml_dsa_signed_certificates(self):
        c = self.server("mldsa65", "ML-DSA-65 key, signed with ML-DSA-65")
        self.assertEqual(c.status, "pass")
        self.assertIn("go.dev/issue/82536", c.details)

    def test_server_classical_signature_fails(self):
        c = self.server("ecdsa_secp256r1_sha256", "id-ecPublicKey key, signed with ecdsa-with-SHA256")
        self.assertEqual(c.status, "fail")
        self.assertEqual(c.summary, "The policy requires mldsa65, but the server signed with "
                                    "ecdsa_secp256r1_sha256.")
        self.assertIn("ML-DSA-65 certificate", c.details)
        self.assertEqual(self.server(None, ok=False).status, "fail")

    def test_server_names_an_ml_dsa_certificate_of_another_parameter_set(self):
        p = ok_probe("X25519MLKEM768")
        p.signature = "ecdsa_secp256r1_sha256"
        c = pqassay.check_policy_signature("mldsa87", p, source="profile: cnsa2",
                                           default_signature="mldsa65")
        self.assertEqual(c.status, "fail")
        self.assertIn("requires mldsa87 (profile: cnsa2)", c.details)
        self.assertIn("A default OpenSSL 3.5 client got mldsa65", c.details)
        self.assertIn("ML-DSA-87 certificate", c.details)
        plain = pqassay.check_policy_signature("mldsa87", p,
                                               default_signature="ecdsa_secp256r1_sha256")
        self.assertIn("requires mldsa87 (require-signature)", plain.details)
        self.assertNotIn("another parameter set", plain.details)

    def client(self, signature, ok=True):
        p = ok_probe("X25519MLKEM768", role="client", app_exit=0) if ok else \
            failed_probe(role="client", app_exit=1)
        p.signature = signature
        return pqassay.check_client_policy_signature("mldsa65", p)

    def test_client(self):
        c = self.client("mldsa65")
        self.assertEqual((c.id, c.status), ("client.policy-signature", "pass"))
        c = self.client(None, ok=False)
        self.assertEqual(c.status, "fail")
        self.assertIn("signature_algorithms_cert", c.details)
        self.assertIn("go.dev/issue/82536", c.details)
        self.assertEqual(self.client("ecdsa_secp256r1_sha256").status, "fail")


class MutualTlsTest(unittest.TestCase):
    """client-certificate: required (mTLS) in the server role."""

    def config(self, text):
        import tempfile
        with tempfile.TemporaryDirectory() as d:
            (Path(d) / "Dockerfile").write_text("FROM scratch\n")
            path = Path(d) / "pqassay.yml"
            path.write_text(text)
            return pqassay.load_config(path)

    def test_config(self):
        cfg = self.config("version: 0\nserver:\n  port: 1\n  client-certificate: required\n")
        self.assertTrue(cfg.server.client_certificate)
        self.assertFalse(self.config("version: 0\nserver:\n  port: 1\n").server.client_certificate)
        with self.assertRaises(pqassay.ConfigError):
            self.config("version: 0\nserver:\n  port: 1\n  client-certificate: optional\n")
        self.assertTrue(self.config("version: 0\nclient:\n  client-certificate: required\n")
                        .client.client_certificate)
        with self.assertRaises(pqassay.ConfigError):
            self.config("version: 0\nssh-client:\n  client-certificate: required\n")

    def test_http_status_line_between_s_client_lines(self):
        # s_client's stderr can land in the middle of the answer.
        m = pqassay.HTTP_STATUS_RE.search("---\nrHTTP/1.1 200 OK\r\nServer: x\nead R BLOCK\n")
        self.assertEqual(m.group(1), "HTTP/1.1 200 OK")

    def probe(self, ok=True, response="", error=None):
        p = ok_probe("X25519MLKEM768") if ok else failed_probe()
        p.app_response = response
        if error:
            p.errors = [error]
        return p

    def test_no_cert_refused_in_handshake(self):
        c = pqassay.check_client_certificate_required(
            self.probe(ok=False, error="tlsv13 alert certificate required"),
            self.probe(), [])
        self.assertEqual((c.id, c.status), ("server.client-certificate-required", "pass"))
        self.assertIn("certificate required", c.details)

    def test_no_cert_refused_by_http_status(self):
        c = pqassay.check_client_certificate_required(
            self.probe(response="HTTP/1.1 400 Bad Request"),
            self.probe(response="HTTP/1.1 200 OK"), ["rustls-default"])
        self.assertEqual(c.status, "pass")
        self.assertIn("'HTTP/1.1 400 Bad Request'", c.details)
        self.assertIn("left out of the peer matrix: rustls-default", c.details)

    def test_no_cert_let_in_fails(self):
        c = pqassay.check_client_certificate_required(
            self.probe(response="HTTP/1.1 200 OK"), self.probe(response="HTTP/1.1 200 OK"), [])
        self.assertEqual(c.status, "fail")
        self.assertIn("ssl_verify_client on", c.details)
        # Not HTTP: no answer either way, and no alert, counts as let in.
        c = pqassay.check_client_certificate_required(self.probe(), self.probe(), [])
        self.assertEqual(c.status, "fail")

    def test_valid_certificate_refused_fails(self):
        c = pqassay.check_client_certificate_required(
            self.probe(ok=False), self.probe(ok=False, error="alert unknown ca"), [])
        self.assertEqual(c.status, "fail")
        self.assertIn("ssl_client_certificate", c.details)

    def test_mldsa_client(self):
        base = self.probe(response="HTTP/1.1 200 OK")
        c = pqassay.check_mldsa_client_auth(self.probe(response="HTTP/1.1 200 OK"), base)
        self.assertEqual((c.id, c.status), ("server.mldsa-client-auth", "pass"))
        refused = self.probe(response="HTTP/1.1 400 Bad Request")
        self.assertEqual(pqassay.check_mldsa_client_auth(refused, base).status, "warn")
        self.assertEqual(pqassay.check_mldsa_client_auth(refused, base, strict=True).status, "fail")
        # No answer where the classical client got one: refused.
        self.assertEqual(pqassay.check_mldsa_client_auth(self.probe(), base).status, "warn")
        c = pqassay.check_mldsa_client_auth(self.probe(ok=False), self.probe(ok=False))
        self.assertEqual(c.status, "warn")
        self.assertIn("Not judged", c.summary)


class ClientMutualTlsTest(unittest.TestCase):
    """client-certificate: required in the client role."""

    TRACE = """Received TLS Record
Header:
    ClientHello, Length=10
Sent TLS Record
    ServerHello, Length=10
Received TLS Record
    Certificate, Length=%d
      context (len=0):
      certificate_list, length=%d
%sReceived TLS Record
    Finished, Length=48
"""
    VERIFY = """Received TLS Record
    CertificateVerify, Length=3313
      Signature Algorithm: mldsa65 (0x0905)
"""

    def fill(self, trace, app_exit=0):
        p = pqassay.Probe(peer="reference", peer_args=[], role="client")
        pqassay.fill_client_probe(p, trace, app_exit, "")
        return p

    def test_trace(self):
        p = self.fill(self.TRACE % (5524, 5520, self.VERIFY))
        self.assertEqual(p.client_auth, "mldsa65")
        p = self.fill(self.TRACE % (4, 0, ""))
        self.assertEqual(p.client_auth, "no certificate")
        self.assertEqual(self.fill("").client_auth, "")

    def client_probe(self, auth, ok=True, app_exit=0):
        p = ok_probe("X25519MLKEM768", role="client", app_exit=app_exit) if ok else \
            failed_probe(role="client", app_exit=app_exit)
        p.client_auth = auth
        return p

    def test_client_certificate(self):
        c = pqassay.check_client_certificate(self.client_probe("ecdsa_secp256r1_sha256"))
        self.assertEqual((c.id, c.status), ("client.client-certificate", "pass"))
        c = pqassay.check_client_certificate(self.client_probe("no certificate", ok=False))
        self.assertEqual(c.status, "fail")
        self.assertIn("$PQASSAY_CLIENT_CERT_FILE", c.details)
        self.assertIn("first read", c.details)  # exited 0 although refused
        c = pqassay.check_client_certificate(self.client_probe("", ok=False, app_exit=1))
        self.assertEqual(c.summary, "Could not connect to a server that requires a client "
                                    "certificate.")

    def test_mldsa(self):
        base = self.client_probe("ecdsa_secp256r1_sha256")
        c = pqassay.check_client_mldsa_auth(self.client_probe("mldsa65"), base)
        self.assertEqual((c.id, c.status), ("client.mldsa-client-auth", "pass"))
        refused = self.client_probe("no certificate", ok=False, app_exit=1)
        c = pqassay.check_client_mldsa_auth(refused, base)
        self.assertEqual(c.status, "warn")
        self.assertIn("The server saw: no certificate.", c.details)
        self.assertEqual(pqassay.check_client_mldsa_auth(refused, base, strict=True).status,
                         "fail")
        c = pqassay.check_client_mldsa_auth(refused, self.client_probe("", ok=False, app_exit=1))
        self.assertIn("Not judged", c.summary)

    def test_blame(self):
        checks = [pqassay.check_client_interop(failed_probe(role="client", app_exit=1)),
                  pqassay.check_client_downgrade(ok_probe("X25519MLKEM768", role="client",
                                                          app_exit=0))]
        pqassay._blame_missing_client_certificate(checks)
        self.assertIn("sent no client certificate", checks[0].details)
        self.assertNotIn("client certificate", checks[1].details)


class QuicTest(unittest.TestCase):
    """quic-port: QUIC (HTTP/3) probes read from s_client -quic -trace."""

    HELLO = """Sent TLS Record
    ClientHello, Length=1426
            NamedGroup: X25519MLKEM768 (4588)
Sent Frame: Crypto
Sent Datagram
  Length: 1200
Sent Datagram
  Length: 1200
Received Datagram
"""
    DONE = """Received TLS Record
    ServerHello, Length=1174
        extension_type=key_share(51), length=1124
            NamedGroup: %s
Received TLS Record
    Finished, Length=32
Sent TLS Record
    Finished, Length=32
Sent Datagram
Received Frame: Handshake done
"""
    CLOSE = """Received Frame: Connection close (transport)
    Error Code: 296
    Reason: 
"""

    def parse(self, text):
        p = pqassay.Probe(peer="reference-quic", peer_args=[])
        pqassay.parse_quic_trace(text, p)
        return p

    def test_config(self):
        import tempfile
        with tempfile.TemporaryDirectory() as d:
            (Path(d) / "Dockerfile").write_text("FROM scratch\n")
            path = Path(d) / "pqassay.yml"
            path.write_text("version: 0\nserver:\n  port: 443\n  quic-port: 443\n")
            self.assertEqual(pqassay.load_config(path).server.quic_port, 443)
            path.write_text("version: 0\nserver:\n  port: 443\n  quic-port: udp\n")
            with self.assertRaises(pqassay.ConfigError):
                pqassay.load_config(path)

    def test_hybrid(self):
        p = self.parse(self.HELLO + self.DONE % "X25519MLKEM768 (4588)")
        self.assertEqual((p.handshake_ok, p.group, p.initial_datagrams, p.protocol),
                         (True, "X25519MLKEM768", 2, "TLSv1.3"))
        c = pqassay.check_quic_interop(p, True)
        self.assertEqual((c.id, c.status), ("server.quic-interop", "pass"))
        self.assertIn("2 Initial datagrams", c.details)
        self.assertEqual(pqassay.check_quic_downgrade(p, True).status, "pass")

    def test_classical(self):
        p = self.parse(self.HELLO + self.DONE % "ecdh_x25519 (29)")
        self.assertEqual(p.group, "X25519")
        self.assertEqual(pqassay.check_quic_fallback(p).status, "pass")
        c = pqassay.check_quic_downgrade(p, True)
        self.assertEqual(c.status, "fail")
        self.assertIn("Over TCP the same client succeeded", c.details)
        self.assertNotIn("Over TCP", pqassay.check_quic_downgrade(p, False).details)

    def test_handshake_failure(self):
        p = self.parse(self.HELLO + self.CLOSE +
                       "4087:error:0A0000CF:SSL routines:quic_do_handshake:protocol is shutdown\n")
        self.assertFalse(p.handshake_ok)
        self.assertEqual(p.errors[0], "the server closed the QUIC connection: TLS alert "
                                      "handshake_failure")
        self.assertTrue(p.errors[1].startswith("error:0A0000CF:"))
        c = pqassay.check_quic_interop(p, True)
        self.assertEqual(c.status, "fail")
        self.assertIn("The client saw: the server closed", c.details)
        self.assertEqual(pqassay.check_quic_fallback(p).status, "fail")

    def test_quic_go_peer_only_with_quic_port(self):
        import tempfile
        with tempfile.TemporaryDirectory() as d:
            (Path(d) / "Dockerfile").write_text("FROM scratch\n")
            path = Path(d) / "pqassay.yml"
            path.write_text("version: 0\nserver:\n  port: 443\n")
            self.assertNotIn("quic-go", pqassay.required_reference_images(pqassay.load_config(path)))
            path.write_text("version: 0\nserver:\n  port: 443\n  quic-port: 443\n")
            self.assertIn("quic-go", pqassay.required_reference_images(pqassay.load_config(path)))

    def test_client_config(self):
        import tempfile
        with tempfile.TemporaryDirectory() as d:
            (Path(d) / "Dockerfile").write_text("FROM scratch\n")
            path = Path(d) / "pqassay.yml"
            path.write_text("version: 0\nclient:\n  quic: true\n")
            cfg = pqassay.load_config(path)
            self.assertTrue(cfg.client.quic)
            self.assertIn("quic-go", pqassay.required_reference_images(cfg))
            for extra in ("require-group: X25519MLKEM768", "client-certificate: required"):
                path.write_text(f"version: 0\nclient:\n  quic: true\n  {extra}\n")
                with self.assertRaises(pqassay.ConfigError):
                    pqassay.load_config(path)
            path.write_text("version: 0\nclient:\n  quic: yes\n")
            with self.assertRaises(pqassay.ConfigError):
                pqassay.load_config(path)

    def quic_client(self, ok, group, app_exit, hrr=False, errors=()):
        p = pqassay.Probe(peer="quic-go-server", peer_args=[], role="client", handshake_ok=ok,
                          group=group, app_exit=app_exit, hello_retry_request=hrr,
                          errors=list(errors))
        p.peer_desc = "quic-go HTTP/3 server, default settings"
        return p

    def test_client_checks(self):
        c = pqassay.check_go_server_client("quic", "interop",
                                           self.quic_client(True, "X25519MLKEM768", 0))
        self.assertEqual((c.id, c.status), ("client.quic-interop", "pass"))
        c = pqassay.check_go_server_client("quic", "interop", self.quic_client(
            False, None, 1, errors=["the server saw no completed handshake"]))
        self.assertEqual(c.status, "fail")
        self.assertIn("CurvePreferences", c.details)
        self.assertIn("The server saw no completed handshake.", c.details)
        c = pqassay.check_go_server_client("quic", "downgrade",
                                           self.quic_client(True, "X25519", 0))
        self.assertEqual(c.status, "fail")
        c = pqassay.check_go_server_client("quic", "fallback",
                                           self.quic_client(True, "X25519", 0, hrr=True))
        self.assertEqual(c.summary, "Connected over QUIC (HTTP/3) with X25519 after a "
                                    "HelloRetryRequest.")
        # The exit code must agree with the handshake.
        c = pqassay.check_go_server_client("quic", "interop",
                                           self.quic_client(False, None, 0))
        self.assertEqual(c.status, "fail")
        self.assertIn("exited 0", c.summary)

    def test_grpc_client(self):
        import tempfile
        with tempfile.TemporaryDirectory() as d:
            (Path(d) / "Dockerfile").write_text("FROM scratch\n")
            path = Path(d) / "pqassay.yml"
            path.write_text("version: 0\nclient:\n  grpc: true\n")
            cfg = pqassay.load_config(path)
            self.assertTrue(cfg.client.grpc)
            self.assertIn("grpc-go", pqassay.required_reference_images(cfg))
            path.write_text("version: 0\nclient:\n  grpc: true\n  quic: true\n")
            with self.assertRaises(pqassay.ConfigError):
                pqassay.load_config(path)
        p = self.quic_client(True, "secp256r1", 0)
        c = pqassay.check_go_server_client("grpc", "downgrade", p)
        self.assertEqual((c.id, c.status), ("client.grpc-downgrade", "fail"))
        self.assertIn("1.82 and older offer only P-256", c.details)
        self.assertEqual(c.title, "Client: gRPC default server gets the hybrid group")

    def test_no_answer(self):
        p = self.parse("Sent TLS Record\n    ClientHello, Length=1426\nSent Datagram\n")
        self.assertFalse(p.handshake_ok)
        self.assertIn("no QUIC answer", p.errors[0])


class RunDeadlineTest(unittest.TestCase):
    def test_tracks_and_forgets_named_resources(self):
        live = pqassay._LIVE_RESOURCES
        pqassay._track_resources(("network", "create", "--internal", "pqassay-t1"))
        pqassay._track_resources(("run", "--detach", "--name", "pqassay-server-t1", "img"))
        self.assertIn("pqassay-t1", live["network"])
        self.assertIn("pqassay-server-t1", live["container"])
        pqassay._track_resources(("rm", "--force", "pqassay-server-t1"))
        pqassay._track_resources(("network", "rm", "pqassay-t1"))
        self.assertNotIn("pqassay-t1", live["network"])
        self.assertNotIn("pqassay-server-t1", live["container"])

    def test_deadline_writes_an_error_report_and_exits_2(self):
        import subprocess
        import tempfile
        import time
        with tempfile.TemporaryDirectory() as tmp:
            tmp = Path(tmp)
            # A docker CLI whose builds hang and whose clean-up calls are logged.
            fake = tmp / "docker"
            fake.write_text('#!/bin/sh\necho "$@" >> "$(dirname "$0")/calls"\n'
                            'case "$1" in rm|network) exit 0 ;; version) echo 29.0; exit 0 ;; esac\n'
                            'exec sleep 30\n')
            fake.chmod(0o755)
            env = dict(os.environ, PATH=f"{tmp}:{os.environ['PATH']}")
            env.pop("GITHUB_STEP_SUMMARY", None)
            started = time.monotonic()
            proc = subprocess.run(
                [sys.executable, str(ROOT / "checks" / "pqassay.py"),
                 "--config", str(ROOT / "examples" / "good-migration" / "pqassay.yml"),
                 "--timeout-minutes", "0.02", "--json-out", str(tmp / "r.json")],
                cwd=ROOT, env=env, capture_output=True, text=True, timeout=60)
            self.assertLess(time.monotonic() - started, 20)
            self.assertEqual(proc.returncode, 2, proc.stderr)
            result = json.loads((tmp / "r.json").read_text())
            self.assertEqual(result["overall"], "error")
            self.assertIn("did not finish within 0.02 minutes", result["error"])
            self.assertIn("did not finish", proc.stdout)


class StartupHintsTest(unittest.TestCase):
    # Last lines of the official nginx:1.29 image under pqassay's docker run
    # flags (recorded 2026-12-17): first with the read-only root file
    # system, then with only the capabilities dropped.
    NGINX_READ_ONLY = ('nginx: [emerg] mkdir() "/var/cache/nginx/client_temp" failed '
                       '(30: Read-only file system)')
    NGINX_NO_CAPS = ('nginx: [emerg] chown("/var/cache/nginx/client_temp", 101) failed '
                     '(1: Operation not permitted)')

    def test_a_defined_service_is_not_advised_again(self):
        """service-db is in pqassay.yml and was ready, yet the application
        could not reach db: the advice is to check the address and port it
        uses, not to add the section it already has."""
        output = 'could not translate host name "db" to address'
        hints = pqassay.startup_hints(output, "1", False, services=(("db", 5432),))
        self.assertIn("'service-db:' is in pqassay.yml and was accepting connections on port "
                      "5432", hints[0])
        self.assertNotIn("Describe it", hints[0])
        # Another host still gets the advice to describe it.
        hints = pqassay.startup_hints('could not translate host name "cache" to address', "1",
                                      False, services=(("db", 5432),))
        self.assertIn("'service-cache:' section", hints[0])

    def test_read_only_root(self):
        hints = pqassay.startup_hints(self.NGINX_READ_ONLY, "1", False)
        self.assertEqual(len(hints), 1)
        self.assertIn("only /tmp is writable", hints[0])

    def test_dropped_capabilities(self):
        hints = pqassay.startup_hints(self.NGINX_NO_CAPS, "1", False)
        self.assertEqual(len(hints), 1)
        self.assertIn("capability dropped", hints[0])
        self.assertIn("'cap-add: CHOWN'", hints[0])

    def test_official_postgres_socket_directory(self):
        # postgres:18 (18.7) under pqassay's flags, recorded 2026-12-23: the
        # lock file in the read-only /var/run/postgresql, then (socket moved
        # to /tmp) the entrypoint's psql still looking there.
        for output in ('FATAL:  could not create lock file "/var/run/postgresql/.s.PGSQL.5432'
                       '.lock": Read-only file system',
                       'psql: error: connection to server on socket "/var/run/postgresql/'
                       '.s.PGSQL.5432" failed: No such file or directory'):
            with self.subTest(output=output[:30]):
                [hint] = pqassay.startup_hints(output, "1", False)
                self.assertIn("ln -s /tmp /var/run/postgresql", hint)
                self.assertIn("ENV PGDATA=/tmp/pgdata", hint)
                self.assertIn("'writable-root: true'", hint)
        # Other read-only failures keep the general hint.
        [hint] = pqassay.startup_hints(self.NGINX_READ_ONLY, "1", False)
        self.assertNotIn("PostgreSQL", hint)

    def test_a_missing_dependency_is_not_blamed_on_the_restrictions(self):
        # miniflux 2.2 (recorded 2026-12-24): no PostgreSQL next to it. The
        # general restriction note sent users to writable-root and cap-add.
        cases = {
            'level=INFO msg="The default value for DATABASE_URL is used"\n'
            'dial tcp 127.0.0.1:5432: connect: connection refused':
                "PostgreSQL at 127.0.0.1:5432",
            "Error: connect ECONNREFUSED 127.0.0.1:6379": "Redis at 127.0.0.1:6379",
            # psql 18 and Node 22 with nothing listening, recorded 2026-12-24.
            'psql: error: connection to server at "localhost" (127.0.0.1), port 5432 failed: '
            'Connection refused': "PostgreSQL at port 5432",
            'psql: error: could not translate host name "db" to address: Temporary failure '
            'in name resolution': "the host db",
            "Error: getaddrinfo EAI_AGAIN redis": "the host redis",
            # nginx 1.28 (Ubuntu 26.04) in front of a compose service,
            # recorded 2026-12-24.
            '[emerg] 1#1: host not found in upstream "api" in /etc/nginx/edge.conf:18':
                "the host api",
            "dial tcp: lookup db on 127.0.0.11:53: no such host": "the host db",
            "Error: getaddrinfo ENOTFOUND redis": "the host redis",
            'could not translate host name "postgres" to address': "the host postgres",
            "dial tcp 127.0.0.1:7000: connect: connection refused": "127.0.0.1:7000",
        }
        for output, what in cases.items():
            with self.subTest(output=output[:40]):
                hint = pqassay.startup_hints(output, "1", False)[0]
                self.assertIn(f"could not reach {what}, a service it needs", hint)
                self.assertIn("next to it only the services that pqassay.yml names in "
                              "'service-NAME:' sections", hint)
                self.assertNotIn("writable-root", hint)
        # What a service section should be called: the host name the
        # application asked for, or, for its own loopback address, any name
        # the application is then pointed at.
        def hint(output, section="server"):
            return pqassay.startup_hints(output, "1", False, section)[0]
        self.assertIn("Describe it in a 'service-redis:' section",
                      hint("Error: getaddrinfo EAI_AGAIN redis"))
        local = hint("dial tcp 127.0.0.1:5432: connect: connection refused")
        self.assertIn("point the application at NAME instead of the loopback address, through "
                      "'env' in the server: section", local)
        self.assertIn("with NAME the host name the application uses",
                      hint("dial tcp 10.0.0.5:5432: connect: connection refused"))
        # The client and upstream sections have no env: the image carries it.
        self.assertIn("in its image (ENV in its Dockerfile)",
                      hint("dial tcp 127.0.0.1:5432: connect: connection refused", "client"))
        # SSH servers get no services: the earlier wording stays.
        ssh = hint("Error: getaddrinfo EAI_AGAIN redis", "ssh-server")
        self.assertIn("pqassay starts only the application's own container", ssh)
        self.assertNotIn("service-", ssh)
        # nginx in front of a compose service is pointed at 'upstream:',
        # which starts that service next to it.
        nginx = '[emerg] 1#1: host not found in upstream "api" in /etc/nginx/edge.conf:18'
        hints = pqassay.startup_hints(nginx, "1", False)
        self.assertEqual(len(hints), 2)
        self.assertIn("an 'upstream:' section with 'host: api'", hints[1])
        self.assertEqual(len(pqassay.startup_hints(nginx, "1", False, "ssh-server")), 1)
        # Other failures are not read as a missing service.
        for output in ("dial tcp 10.0.0.1:443: i/o timeout", self.NGINX_READ_ONLY,
                       'psql: error: connection to server on socket "/var/run/postgresql/'
                       '.s.PGSQL.5432" failed: No such file or directory'):
            with self.subTest(output=output[:40]):
                self.assertIsNone(pqassay.missing_dependency(output))

    def test_docker_dns_server_misbehaving_names_the_service(self):
        # Mattermost 11 without its database (recorded 2026-12-24): Go's
        # resolver on pqassay's internal network says "server misbehaving",
        # not "no such host", and the general note sent users to
        # writable-root.
        output = ('Error: failed to initialize platform: cannot create store: error setting '
                  'up connections: dial tcp: lookup db on 127.0.0.11:53: server misbehaving')
        hint = pqassay.startup_hints(output, "1", False)[0]
        self.assertIn("could not reach the host db, a service it needs", hint)
        self.assertNotIn("writable-root", hint)
        self.assertEqual(pqassay.missing_dependency(output), "the host db")
        # An Internet name is blocked on purpose and often only warned about:
        # Mattermost logs this before it runs out of memory, and the note
        # must stay about the memory limit.
        notices = ('{"level":"warn","msg":"Failed to perform initial product notices fetch",'
                   '"error":"Get \\"https://notices.mattermost.com/\\": dial tcp: lookup '
                   'notices.mattermost.com on 127.0.0.11:53: server misbehaving"}')
        self.assertIsNone(pqassay.missing_dependency(notices))
        hints = pqassay.startup_hints(notices, "137", True)
        self.assertEqual(len(hints), 1)
        self.assertIn("running out of memory", hints[0])

    def test_a_restriction_that_stops_a_local_service_keeps_its_hint(self):
        """An image that starts its own database next to the application
        (supervisord, an entrypoint): the read-only root stops the database,
        and the application then reports a refused connection to it. The
        restriction hint stays, and the connection error is not said to be
        unrelated to the restrictions."""
        output = ("redis-server: Can't open the log file: Read-only file system\n"
                  "Error: connect ECONNREFUSED 127.0.0.1:6379")
        hints = pqassay.startup_hints(output, "1", False)
        self.assertEqual(len(hints), 2)
        self.assertIn("the root file system is read-only", hints[0])
        self.assertIn("could not reach Redis at 127.0.0.1:6379. If the image starts that "
                      "service itself", hints[1])
        self.assertNotIn("none of pqassay's restrictions", hints[1])
        for output in ("chown: changing ownership of '/data': Operation not permitted\n"
                       'psql: error: connection to server at "localhost" (127.0.0.1), port '
                       "5432 failed: Connection refused",):
            hints = pqassay.startup_hints(output, "1", False)
            with self.subTest(output=output[:30]):
                self.assertIn("every Linux capability dropped", hints[0])
                self.assertIn("If the image starts that service itself", hints[1])
        # A host on another container cannot be stopped by a restriction in
        # this one, and a non-root permission error is the image's own.
        for output, user in (("mkdir /var/cache: Read-only file system\n"
                              "dial tcp: lookup db on 127.0.0.11:53: no such host", None),
                             ("open /etc/key.pem: permission denied\n"
                              "dial tcp 127.0.0.1:5432: connect: connection refused", "app")):
            hints = pqassay.startup_hints(output, "1", False, user=user)
            with self.subTest(output=output[:30]):
                self.assertIn("none of pqassay's restrictions causes this", hints[-1])

    def test_permission_denied_as_a_non_root_user_names_the_image_permissions(self):
        # Found with ghostunnel: a root-owned 0600 key read by USER 65534;
        # reproduced with a minimal image, which fails the same way under a
        # plain `docker run`.
        output = "cat: /key.pem: Permission denied"
        for user in ("65534", "nobody", "app:app", "1000:1000"):
            with self.subTest(user=user):
                [hint] = pqassay.startup_hints(output, "1", False, user=user)
                self.assertIn(f"The image runs as user {user} (USER in the Dockerfile)", hint)
                self.assertIn("same failure happens with a plain `docker run`", hint)
                self.assertNotIn("DAC_OVERRIDE", hint)
                self.assertNotIn("writable-root", hint)
        for user in (None, "", "root", "0", "0:0", "root:root"):
            with self.subTest(user=user):
                [hint] = pqassay.startup_hints(output, "1", False, user=user)
                self.assertIn("If the server runs as root, it lacks DAC_OVERRIDE", hint)

    def test_the_hints_read_past_the_lines_shown(self):
        # Vault 2.2 in dev mode (recorded 2026-12-24): the error comes before
        # 40 lines of shutdown, and the hint was the general one.
        import subprocess
        from unittest import mock
        error = ("Error initializing Dev mode: open /home/vault/.vault-token.tmp: read-only "
                 "file system")
        log = "\n".join(["==> Vault server configuration:", error]
                        + [f"2026-12-24T21:29:53Z [INFO]  core: step {i}" for i in range(40)])
        shown, earlier = pqassay.exit_output(log, "")
        self.assertEqual(len(shown.splitlines()), 30)
        self.assertEqual(earlier, error)
        self.assertEqual(pqassay.exit_output("a\nb", ""), ("a\nb", ""))
        # Each stream keeps its own tail, as before: a program that logs to
        # stdout and fails on stderr shows both.
        shown, _ = pqassay.exit_output("\n".join(f"out {i}" for i in range(40)), "err 1\nerr 2")
        self.assertEqual(shown.splitlines()[0], "out 10")
        self.assertEqual(shown.splitlines()[-2:], ["err 1", "err 2"])

        def fake_docker(*args, **kwargs):
            if args[0] == "inspect":
                return subprocess.CompletedProcess(args, 0, "false 1 false 100\n", "")
            self.assertEqual(args[:3], ("logs", "--tail", "300"))
            return subprocess.CompletedProcess(args, 0, log + "\n", "")
        with mock.patch.object(pqassay.dockerops, "docker", fake_docker), \
                self.assertRaises(pqassay.InfraError) as ctx:
            pqassay.wait_until_ready("net", "img", "app", "host", 8200, 5)
        message = str(ctx.exception)
        self.assertIn(f"(exit code 1):\n[earlier in its output]\n{error}\n[...]\n", message)
        self.assertIn("Hint: the root file system is read-only", message)
        self.assertNotIn("one of pqassay's restrictions may have stopped it", message)
        self.assertNotIn("core: step 9\n", message)

    def test_the_lines_shown_give_the_first_hints(self):
        # A warning the program recovered from (no disk cache on a read-only
        # root, so it kept the cache in memory) is earlier in the output; the
        # cause, a database it cannot reach, is at the end.
        earlier = "WARN cache: mkdir /var/cache/app: read-only file system, using memory"
        tail = "FATAL dial tcp db:5432: connect: connection refused"
        scanned = "\n".join([earlier] + [f"step {i}" for i in range(40)] + [tail])
        shown, _ = pqassay.exit_output(scanned, "")
        self.assertIn("read-only", pqassay.startup_hints(scanned, "1", False)[0])
        hints = pqassay.exit_hints(scanned, shown, "1", False)
        self.assertIn("could not reach PostgreSQL at db:5432", hints[0])
        self.assertIn("the root file system is read-only", hints[1])
        # Nothing recognised anywhere: the general note, once.
        hints = pqassay.exit_hints("Error: x\n" * 50, "Error: x", "1", False)
        self.assertEqual(len(hints), 1)
        self.assertIn("one of pqassay's restrictions may have stopped it", hints[0])

    def test_the_general_note_suggests_only_what_is_not_set(self):
        # Mattermost 11 with writable-root, recorded 2026-12-24: the note said
        # the root was read-only and to "try 'writable-root: true' first".
        note = lambda lifted, section="server": pqassay.startup_hints(
            "Error: something failed", "1", False, section, lifted=frozenset(lifted))[0]
        plain = note(())
        self.assertIn("the root file system is read-only (only /tmp is writable, and noexec), "
                      "every Linux capability is dropped and memory is limited to 512 MB.",
                      plain)
        self.assertIn("try 'writable-root: true' first, then 'cap-add' or 'exec-tmp', in the "
                      "server: section", plain)
        writable = note(("writable-root",))
        self.assertNotIn("read-only", writable)
        self.assertNotIn("try 'writable-root", writable)
        self.assertIn("/tmp is noexec, every Linux capability is dropped and memory", writable)
        self.assertIn("The server: section already sets 'writable-root'.", writable)
        self.assertIn("try 'cap-add' or 'exec-tmp', in the server: section", writable)
        everything = note(("writable-root", "exec-tmp", "cap-add"), "service-db")
        self.assertIn("so: every Linux capability is dropped except those in 'cap-add' and "
                      "memory is limited to 512 MB.", everything)
        self.assertIn("already sets 'writable-root' and 'exec-tmp'.", everything)
        self.assertIn("For a service image you cannot change, try more capabilities in "
                      "'cap-add', in the service-db: section", everything)
        self.assertIn("(only /tmp is writable)", note(("exec-tmp",)))
        # A section without these settings keeps its own ending.
        self.assertIn("pqassay has no setting that lifts these for the client: section",
                      note((), "client"))

    def test_the_lifted_restrictions_come_from_the_container(self):
        import subprocess
        from unittest import mock
        answers = {"readonly=true caps=0 tmp=": set(),
                   "readonly=false caps=2 tmp=exec": {"writable-root", "cap-add", "exec-tmp"},
                   "readonly=false caps=0 tmp=rw,exec,size=64m": {"writable-root", "exec-tmp"},
                   "false 1 false 65534": set(), "": set()}
        for answer, lifted in answers.items():
            fake = lambda *a, **k: subprocess.CompletedProcess(a, 0, answer + "\n", "")
            with self.subTest(answer=answer), mock.patch.object(dockerops, "docker", fake):
                self.assertEqual(pqassay.lifted_restrictions("app"), lifted)

    def test_exit_during_start_up_passes_the_image_user_to_the_hints(self):
        import subprocess
        from unittest import mock

        def fake_docker(*args, **kwargs):
            if args[0] == "inspect":
                return subprocess.CompletedProcess(args, 0, "false 1 false 65534\n", "")
            return subprocess.CompletedProcess(args, 0, "", "open /key.pem: permission denied\n")
        with mock.patch.object(pqassay.dockerops, "docker", fake_docker), \
                self.assertRaises(pqassay.InfraError) as ctx:
            pqassay.wait_until_ready("net", "img", "app", "host", 8443, 5)
        self.assertIn("The image runs as user 65534", str(ctx.exception))

    def test_a_program_that_exits_with_0_is_told_to_stay_in_the_foreground(self):
        # nghttpx 1.68 with the packaged nghttpx.conf (errors to syslog),
        # recorded 2026-12-24: one line of output, exit code 0.
        hints = pqassay.startup_hints(
            "2026-12-24T04:45:24.082Z 1 1 2be6ccdb NOTICE (shrpx.cc:3274) Loading "
            "configuration from /etc/nghttpx/nghttpx.conf", "0", False)
        self.assertEqual(len(hints), 1, hints)
        self.assertIn("exited normally (exit code 0)", hints[0])
        self.assertIn("run the server in the foreground", hints[0])
        # Output that names a restriction keeps its own hint.
        hints = pqassay.startup_hints("open() \"/run/nginx.pid\" failed (30: Read-only file "
                                      "system)", "0", False)
        self.assertTrue(any("read-only" in h for h in hints))
        self.assertFalse(any("exit code 0" in h for h in hints))

    def test_a_program_that_is_not_found_is_not_blamed_on_the_restrictions(self):
        # Found by a fix verification: Ubuntu 24.04 -> 26.04 left a start
        # script calling PostgreSQL 16's initdb, and the report blamed the
        # sandbox with the general note.
        for output in ("/start.sh: 4: /usr/lib/postgresql/16/bin/initdb: not found",
                       'exec: "nginx": executable file not found in $PATH',
                       "/docker-entrypoint.sh: exec: line 9: /app/server: "
                       "No such file or directory"):
            with self.subTest(output=output[:30]):
                [hint] = pqassay.startup_hints(output, "127", False)
                self.assertIn("a program the container runs was not found", hint)
                self.assertNotIn("writable-root", hint)
        # Another exit code with "No such file or directory" (SQLite under
        # a read-only root) keeps the general note.
        [hint] = pqassay.startup_hints("unable to open database file: No such file or "
                                       "directory", "1", False)
        self.assertIn("one of pqassay's restrictions may have stopped it", hint)

    def test_hints_name_the_narrowest_exception(self):
        self.assertIn("'writable-root: true'",
                      pqassay.startup_hints(self.NGINX_READ_ONLY, "1", False)[0])
        # linuxserver images (s6-overlay), recorded 2026-12-22.
        [hint] = pqassay.startup_hints("chown: changing ownership of '/app': Operation not "
                                       "permitted", "1", False)
        self.assertIn("'cap-add: CHOWN'", hint)
        [hint] = pqassay.startup_hints('nginx: [emerg] setgid(101) failed (1: Operation not '
                                       'permitted)\nsetuid(101) failed', "1", False)
        self.assertIn("'cap-add: SETGID SETUID'", hint)
        # redis:7.4 (Debian 12): its entrypoint switches to the redis user
        # with setpriv, which names one call; switching needs both.
        for call in ("setresuid", "setresgid"):
            [hint] = pqassay.startup_hints(f"setpriv: {call} failed: Operation not permitted",
                                           "127", False)
            self.assertIn("'cap-add: SETGID SETUID'", hint, call)
        [hint] = pqassay.startup_hints("bind: Operation not permitted", "1", False)
        self.assertIn("'cap-add: CHOWN SETGID SETUID'", hint)
        # Ubuntu 26.04 nginx as root with CHOWN, SETGID and SETUID granted.
        [hint] = pqassay.startup_hints('[emerg] 1#1: open() "/var/log/nginx/error.log" failed '
                                       '(13: Permission denied)', "1", False)
        self.assertIn("DAC_OVERRIDE", hint)
        self.assertIn("'cap-add: CHOWN DAC_OVERRIDE SETGID SETUID'", hint)

    def test_program_with_file_capabilities(self):
        # Found on real software: smallstep/step-ca 0.31.0 runs as user step,
        # but its binary carries cap_net_bind_service (setcap in the
        # Dockerfile), so it cannot be executed with every capability
        # dropped. The hint used to say to run as an unprivileged user.
        for output, program in (
                ("/entrypoint.sh: line 111: /usr/local/bin/step-ca: Operation not permitted",
                 "/usr/local/bin/step-ca"),
                ("exec /usr/local/bin/step-ca: operation not permitted",
                 "/usr/local/bin/step-ca")):
            with self.subTest(output=output):
                [hint] = pqassay.startup_hints(output, "126", False)
                self.assertIn(f"{program} could not be started at all", hint)
                self.assertIn("file capabilities", hint)
                self.assertIn("'cap-add: NET_BIND_SERVICE'", hint)
                self.assertNotIn("USER in the Dockerfile", hint)
                [hint] = pqassay.startup_hints(output, "126", False, "upstream")
                self.assertNotIn("cap-add", hint)

    def test_program_name_is_only_quoted_when_plain(self):
        # The path comes from the image: one with markup or a workflow
        # command in it gets the general hint, which quotes nothing.
        for path in ("/bin/`id`", "/bin/<b>x</b>", "/bin/x::error::y", "/bin/a\x1b[31m"):
            with self.subTest(path=path):
                [hint] = pqassay.startup_hints(f"exec {path}: operation not permitted",
                                               "126", False)
                self.assertNotIn(path, hint)
                self.assertNotIn("could not be started at all", hint)
                self.assertIn("every Linux capability dropped", hint)

    def test_default_wait_leaves_room_for_a_busy_runner(self):
        self.assertGreaterEqual(pqassay.READY_TIMEOUT_S, 60)

    def test_out_of_memory(self):
        self.assertIn("512 MB", pqassay.startup_hints("", "137", True)[0])
        self.assertIn("512 MB", pqassay.startup_hints("", "137", False)[0])

    def test_wait_until_ready_reports_exit_code_and_hint(self):
        import subprocess
        from unittest import mock

        def fake_docker(*args, **kwargs):
            if args[0] == "inspect":
                return subprocess.CompletedProcess(args, 0, "false 1 false\n", "")
            return subprocess.CompletedProcess(args, 0, "", self.NGINX_READ_ONLY + "\n")
        with mock.patch.object(dockerops, "docker", fake_docker):
            with self.assertRaises(pqassay.InfraError) as ctx:
                pqassay.wait_until_ready("net", "img", "app", "host", 8443, 5)
        text = str(ctx.exception)
        self.assertIn("exited during start-up (exit code 1)", text)
        self.assertIn("Read-only file system", text)
        self.assertIn("Hint: the root file system is read-only", text)

    def test_an_unexplained_exit_names_the_restrictions(self):
        # Found on real software: SFTPGo 2.8 (drakkan/sftpgo 46c8379) creates
        # its SQLite database in /var/lib/sftpgo and, under the read-only
        # root, only logs "unable to open database file: no such file or
        # directory". No pattern matched, so the report gave no hint at all.
        sftpgo = ('{"level":"error","sender":"service","message":"error initializing data '
                  'provider: unable to open database file: no such file or directory"}')
        [hint] = pqassay.startup_hints(sftpgo, "1", False)
        self.assertIn("if the image starts with a plain `docker run`", hint)
        self.assertIn("the root file system is read-only", hint)
        self.assertIn("'writable-root: true' first", hint)
        self.assertIn("in the server: section", hint)
        # Only when nothing more specific matched.
        [hint] = pqassay.startup_hints(self.NGINX_READ_ONLY, "1", False)
        self.assertNotIn("plain `docker run`", hint)

    def test_ssh_server_hints_name_its_own_section(self):
        # SFTPGo 2.8 under the read-only root (drakkan/sftpgo 46c8379).
        [hint] = pqassay.startup_hints("unable to open database file: no such file or "
                                       "directory", "1", False, "ssh-server")
        self.assertIn("'writable-root: true' first", hint)
        self.assertIn("in the ssh-server: section", hint)
        [hint] = pqassay.startup_hints(self.NGINX_READ_ONLY, "1", False, "ssh-server")
        self.assertIn("in the ssh-server: section", hint)

    def test_sections_without_exceptions_are_not_told_to_use_them(self):
        # upstream: has no writable-root, cap-add or exec-tmp: pqassay.yml
        # refuses them there.
        for section in ("upstream",):
            for output in (self.NGINX_READ_ONLY, self.NGINX_NO_CAPS, "Permission denied",
                           "failed to map segment from shared object", "panic"):
                with self.subTest(section=section, output=output):
                    [hint] = pqassay.startup_hints(output, "1", False, section)
                    self.assertNotIn("writable-root", hint)
                    self.assertNotIn("cap-add", hint)
                    self.assertNotIn("exec-tmp", hint)
                    self.assertIn("no setting that lifts this", hint.replace("these", "this"))
                    self.assertIn(f"the {section}: section", hint)


class DockerPreflightTest(unittest.TestCase):
    def run_with(self, outcome):
        import subprocess
        from unittest import mock

        def fake_run(cmd, **kwargs):
            if isinstance(outcome, Exception):
                raise outcome
            return subprocess.CompletedProcess(cmd, outcome[0], outcome[1], outcome[2])
        with mock.patch.object(pqassay.subprocess, "run", fake_run):
            pqassay.check_docker()

    def test_a_running_daemon_passes(self):
        self.run_with((0, "29.0.1\n", ""))

    def test_no_cli(self):
        with self.assertRaisesRegex(pqassay.InfraError, "Docker is not installed"):
            self.run_with(FileNotFoundError("docker"))

    def test_daemon_not_running(self):
        stderr = ("Client: Docker Engine\nCannot connect to the Docker daemon at "
                  "unix:///var/run/docker.sock. Is the docker daemon running?\n")
        with self.assertRaisesRegex(pqassay.InfraError,
                                    "cannot reach the Docker daemon.*Is the docker daemon running"):
            self.run_with((1, "", stderr))

    def test_daemon_hangs(self):
        import subprocess
        with self.assertRaisesRegex(pqassay.InfraError, "did not answer"):
            self.run_with(subprocess.TimeoutExpired("docker", 30))


class RunnerMountsTest(unittest.TestCase):
    """The pqassay container image: TMPDIR and the working directory must
    be mounted from the host (see the Dockerfile at the repository root)."""
    MOUNTINFO = ("22 1 0:21 / / rw - overlay overlay rw\n"
                 "30 22 8:1 /home/me/repo /work rw - ext4 /dev/sda1 rw\n"
                 "31 22 8:1 /tmp/pqassay /tmp/pqassay rw - ext4 /dev/sda1 rw\n"
                 "32 22 8:1 /home/me/my\\040repo /my\\040dir rw - ext4 /dev/sda1 rw\n")

    def check(self, mountinfo, cwd="/work", tmp="/tmp/pqassay"):
        import tempfile
        from unittest import mock
        with tempfile.NamedTemporaryFile("w", suffix=".txt", delete=False) as f:
            f.write(mountinfo)
        self.addCleanup(os.unlink, f.name)
        with mock.patch.dict(os.environ, {"TMPDIR": tmp}), \
                mock.patch.object(pqassay.os, "getcwd", return_value=cwd), \
                mock.patch.object(pqassay.os.path, "realpath", side_effect=lambda p: p):
            pqassay.check_runner_mounts(f.name)

    def test_mount_points_decode_octal_escapes(self):
        self.assertIn("/my dir", pqassay._mount_points(self.MOUNTINFO))

    def test_both_mounted(self):
        self.check(self.MOUNTINFO)

    def test_tmpdir_not_mounted(self):
        with self.assertRaisesRegex(pqassay.InfraError,
                                    r"TMPDIR /tmp/pqassay is not mounted from the host\. "
                                    r"Run it as: docker run .*-v /tmp/pqassay:/tmp/pqassay"):
            self.check(self.MOUNTINFO.replace("/tmp/pqassay /tmp/pqassay", "/x /x"))

    def test_working_directory_not_mounted(self):
        with self.assertRaisesRegex(pqassay.InfraError,
                                    r"the working directory /elsewhere is not mounted"):
            self.check(self.MOUNTINFO, cwd="/elsewhere")

    # GitLab's Docker executor: one volume at /builds, shared with the
    # docker:dind service; the job runs in /builds/<group>/<project>.
    GITLAB = ("22 1 0:21 / / rw,relatime - overlay overlay rw\n"
              "23 22 0:23 / /proc rw,nosuid shared:2 - proc proc rw\n"
              "24 22 0:24 / /dev rw,nosuid - tmpfs tmpfs rw,size=65536k\n"
              "25 24 0:25 / /dev/shm rw - tmpfs shm rw\n"
              "26 22 0:26 / /sys ro - sysfs sysfs ro\n"
              "30 22 8:1 /var/lib/docker/volumes/runner-x/_data /builds rw - ext4 /dev/sda1 rw\n")

    def test_subdirectories_of_a_mount(self):
        self.check(self.GITLAB, cwd="/builds/group/project",
                   tmp="/builds/group/project/.pqassay-tmp")

    def test_mount_types_after_optional_fields(self):
        points = pqassay._mount_points(self.GITLAB)
        self.assertEqual(points, {"/builds"})

    def test_root_and_runtime_directories_are_not_host_mounts(self):
        with self.assertRaisesRegex(pqassay.InfraError, "TMPDIR /dev/shm/x is not mounted"):
            self.check(self.GITLAB, cwd="/builds/group/project", tmp="/dev/shm/x")
        with self.assertRaisesRegex(pqassay.InfraError, "working directory /work is not mounted"):
            self.check(self.GITLAB, cwd="/work", tmp="/builds/t")

    def test_a_sibling_with_a_common_prefix_is_not_inside(self):
        with self.assertRaisesRegex(pqassay.InfraError, "working directory /builds2 is not"):
            self.check(self.GITLAB, cwd="/builds2", tmp="/builds/t")

    def test_only_inside_the_image(self):
        from unittest import mock
        import subprocess
        done = subprocess.CompletedProcess([], 0, "29.0.1\n", "")
        with mock.patch.object(pqassay.subprocess, "run", return_value=done), \
                mock.patch.object(dockerops, "check_runner_mounts") as mounts:
            with mock.patch.dict(os.environ, {"PQASSAY_RUNNER_IMAGE": ""}):
                pqassay.check_docker()
            mounts.assert_not_called()
            with mock.patch.dict(os.environ, {"PQASSAY_RUNNER_IMAGE": "1"}):
                pqassay.check_docker()
            mounts.assert_called_once()


class ToolVersionTest(unittest.TestCase):
    def test_action_ref_or_local(self):
        from unittest import mock
        with mock.patch.dict(os.environ, {"GITHUB_ACTION_REPOSITORY": "roei10101/pqassay",
                                          "GITHUB_ACTION_REF": "v0"}):
            self.assertEqual(pqassay.tool_version(), "roei10101/pqassay@v0")
        with mock.patch.dict(os.environ, {"GITHUB_ACTION_REPOSITORY": "",
                                          "GITHUB_ACTION_REF": ""}):
            self.assertEqual(pqassay.tool_version(), "local checkout")
        with mock.patch.dict(os.environ, {"GITHUB_ACTION_REPOSITORY": "a/b",
                                          "GITHUB_ACTION_REF": "x; rm -rf /"}):
            self.assertEqual(pqassay.tool_version(), "local checkout")

    def test_action_path_fallback(self):
        from unittest import mock
        env = {"GITHUB_ACTION_REPOSITORY": "", "GITHUB_ACTION_REF": ""}
        for path, want in (
                ("/home/runner/work/_actions/roei10101/pqassay/v0", "roei10101/pqassay@v0"),
                ("/r/_actions/a/b/feature/x", "a/b@feature/x"),
                ("/r/_actions/a/b", "local checkout"),
                ("/home/runner/work/repo/repo", "local checkout"),
                ("/r/_actions/a/b/x;rm", "local checkout")):
            with mock.patch.dict(os.environ, {**env, "GITHUB_ACTION_PATH": path}):
                self.assertEqual(pqassay.tool_version(), want, path)


class StartTlsTest(unittest.TestCase):
    """pqassay.yml server "starttls" (examples/postgres-*, mysql-*, mariadb-*)."""

    config = StartupTimeoutTest.config
    error = StartupTimeoutTest.error

    def test_config(self):
        self.assertIsNone(self.config("version: 0\nserver:\n  port: 1\n").server.starttls)
        cfg = self.config("version: 0\nserver:\n  port: 5432\n  starttls: postgres\n")
        self.assertEqual(cfg.server.starttls, "postgres")
        cfg = self.config("version: 0\nserver:\n  port: 3306\n  starttls: mysql\n")
        self.assertEqual(cfg.server.starttls, "mysql")
        cfg = self.config("version: 0\nserver:\n  port: 3389\n  starttls: ldap\n")
        self.assertEqual(cfg.server.starttls, "ldap")
        for protocol in ("smtp", "imap"):
            cfg = self.config(f"version: 0\nserver:\n  port: 1587\n  starttls: {protocol}\n")
            self.assertEqual(cfg.server.starttls, protocol)
        self.assertIn("must be one of postgres, mysql, ldap, smtp, imap",
                      self.error("version: 0\nserver:\n  port: 110\n  starttls: pop3\n"))
        self.assertIn("cannot be combined with 'starttls'",
                      self.error("version: 0\nserver:\n  port: 1\n  starttls: postgres\n"
                                 "  max-handshake-ms: 5\n"))
        self.assertIn("unknown keys in 'client'",
                      self.error("version: 0\nclient:\n  starttls: postgres\n"))
        # The mTLS probes compare HTTP responses, so they need TLS from the start.
        self.assertIn("'server.client-certificate' cannot be combined with 'starttls'",
                      self.error("version: 0\nserver:\n  port: 1\n  starttls: postgres\n"
                                 "  client-certificate: required\n"))
        self.assertIn("'server.quic-port' cannot be combined with 'starttls'",
                      self.error("version: 0\nserver:\n  port: 1\n  starttls: postgres\n"
                                 "  quic-port: 443\n"))

    def test_controls_run_the_same_clients_as_the_checks(self):
        # The controls must not run peers whose images were not pulled.
        from unittest import mock
        import controls
        cfg = self.config("version: 0\nserver:\n  port: 5432\n  starttls: postgres\n")
        self.assertEqual(pqassay.server_peer_profiles(cfg.server), [])
        plain = self.config("version: 0\nserver:\n  port: 1\n")
        self.assertEqual(pqassay.server_peer_profiles(plain.server),
                         pqassay.SERVER_PEER_PROFILES)
        seen = []

        class Stop(Exception):
            pass

        def fake_controls(ref, legacy, profiles=None):
            seen.append(profiles)
            raise Stop

        for config in (cfg, plain):
            with mock.patch.object(controls, "run_controls", fake_controls), \
                    self.assertRaises(Stop):
                pqassay.run_checks(config, "ref", "legacy", {}, build=False)
        self.assertEqual(seen, [[], pqassay.SERVER_PEER_PROFILES])
        needed = set(pqassay.required_reference_images(plain))
        self.assertEqual({p.image for p in seen[1]} - needed, set())

    def test_every_protocol_has_a_refusal_hint_and_a_schema_entry(self):
        self.assertEqual(set(pqassay.STARTTLS_REFUSAL_HINTS), set(pqassay.STARTTLS_PROTOCOLS))
        schema = json.loads((ROOT / "schema" / "pqassay.schema.json").read_text())
        server = schema["$defs"]["tlsServerRole"]["properties"]
        self.assertEqual(server["starttls"]["enum"], list(pqassay.STARTTLS_PROTOCOLS))

    def test_refused_upgrade(self):
        # Real s_client 3.5 output: MariaDB refusing a client host that
        # matches no account, and PostgreSQL with ssl = off.
        refused = probe_from_fixture("s_client-3.5-starttls-mysql-host-refused.txt")
        why = pqassay.starttls_refusal("mysql", [refused, refused])
        self.assertIn("did not upgrade the connection to TLS over mysql STARTTLS", why)
        self.assertIn("Only MySQL protocol version 10 is supported.", why)
        self.assertIn("matches no account", why)
        ssl_off = probe_from_fixture("s_client-3.5-starttls-postgres-ssl-off.txt")
        why = pqassay.starttls_refusal("postgres", [ssl_off])
        self.assertIn("ssl = on", why)
        self.assertNotIn("s_client:", why)

    def test_an_error_naming_a_restriction_is_not_a_plaintext_protocol(self):
        # vsftpd 3.0.5 with every capability dropped (Ubuntu 26.04,
        # 2026-12-24) answers the ClientHello with its fatal error.
        why = pqassay.restriction_error(9990, "500 OOPS: setgroups")
        self.assertTrue(why.startswith('the server on port 9990 sent an error instead of a TLS '
                                       'handshake: "500 OOPS: setgroups"'), why)
        self.assertIn("cap-add: SETGID SETUID", why)
        self.assertNotIn("STARTTLS", why)
        # A protocol greeting names no restriction.
        for greeting in ("INFO {}", "220 mail.example ESMTP", ""):
            self.assertIsNone(pqassay.restriction_error(4443, greeting))
        # A plaintext service refusing the client is not a restriction: the
        # plaintext advice fits it.
        self.assertIsNone(pqassay.restriction_error(21, "530 Permission denied"))
        self.assertIn("read-only", pqassay.restriction_error(
            21, "500 OOPS: cannot open /var/log/x: Read-only file system"))

    def test_port_that_does_not_speak_tls(self):
        # Real s_client 3.5 output: NATS 2 with a tls block, which sends its
        # plaintext INFO line before any TLS (recorded 2026-12-22). Every
        # check used to fail, with advice about the server's group list.
        nats = probe_from_fixture("s_client-3.5-not-tls-nats.txt")
        self.assertFalse(nats.handshake_ok)
        why = pqassay.not_tls_reply(4443, [nats, nats])
        self.assertIn("server on port 4443 answered the TLS ClientHello with data that is "
                      "not TLS", why)
        self.assertIn("'starttls:'", why)
        self.assertIn("'handshake_first: true'", why)
        # One probe that failed for another reason, or got a handshake: the
        # port speaks TLS, so the checks report on it as usual.
        for other in ("s_client-3.0-handshake-failure.txt", "s_client-3.5-hybrid-ok.txt"):
            self.assertIsNone(pqassay.not_tls_reply(4443, [nats, probe_from_fixture(other)]),
                              other)
        self.assertIsNone(pqassay.not_tls_reply(4443, []))
        # With what NATS sends unprompted, the report quotes it.
        why = pqassay.not_tls_reply(4443, [nats], pqassay.quote_greeting(
            'INFO {"server_id":"N1","tls_required":true}\r\n'))
        self.assertIn('it sent "INFO ??server_id?:?N1?,?tls_required?:true?"', why)
        self.assertIn("'starttls:'", why)

    def test_plain_http_port(self):
        # Found on real software: traefik/whoami serves plain HTTP until
        # --cert/--key are given. It sends nothing unprompted, and answers a
        # plain request with "HTTP/1.0 200 OK" (verified in a full run).
        probe = probe_from_fixture("s_client-3.5-not-tls-nats.txt")
        why = pqassay.not_tls_reply(8080, [probe, probe], "", "HTTP/1.0 200 OK")
        self.assertIn("the server on port 8080 serves plain HTTP, not TLS", why)
        self.assertIn('a plain HTTP request with "HTTP/1.0 200 OK"', why)
        self.assertIn("'command:' or 'env:'", why)
        self.assertNotIn("starttls", why)
        # A server that greets first is named by its greeting instead.
        why = pqassay.not_tls_reply(4443, [probe], "INFO {}", "HTTP/1.0 200 OK")
        self.assertIn('it sent "INFO {}"', why)

    def test_http_reply_keeps_only_status_lines(self):
        import subprocess
        from unittest import mock
        for out, expected in (("HTTP/1.1 400 Bad Request\r\nServer: x\r\n", "HTTP/1.1 400 Bad Request"),
                              ("", ""), ("garbage\n", "")):
            proc = subprocess.CompletedProcess([], 0, out, "")
            with self.subTest(out=out), \
                    mock.patch.object(pqassay.dockerops, "docker_run_probe", lambda *a, **k: proc):
                self.assertEqual(pqassay.http_reply("net", "ref", "host", 80), expected)

    def test_ssh_server_on_a_tls_port(self):
        # Found on real software: `pqassay init` set up soft-serve's SSH
        # port (23231) as a TLS server, and the error then pointed at
        # STARTTLS and NATS instead of the 'ssh-server:' section. OpenSSL
        # fails on the SSH banner just as on NATS's INFO line.
        probe = probe_from_fixture("s_client-3.5-not-tls-nats.txt")
        why = pqassay.not_tls_reply(23231, [probe, probe],
                                    pqassay.quote_greeting("SSH-2.0-Go\r\n"))
        self.assertIn("the server on port 23231 is an SSH server, not a TLS server: it "
                      "greeted with \"SSH-2.0-Go\"", why)
        self.assertIn("'ssh-server:' section", why)
        self.assertNotIn("starttls", why)

    def test_quoted_greeting_is_one_safe_short_line(self):
        self.assertEqual(pqassay.quote_greeting(""), "")
        self.assertEqual(pqassay.quote_greeting("\n\n"), "")
        self.assertEqual(pqassay.quote_greeting("220 mail ESMTP\r\nsecond line\r\n"),
                         "220 mail ESMTP")
        self.assertEqual(pqassay.quote_greeting("SSH-2.0-x `rm` <b>\x1b[31m\n"),
                         "SSH-2.0-x ?rm? ?b???31m")
        self.assertEqual(len(pqassay.quote_greeting("A" * 500)), pqassay.GREETING_MAX_CHARS)

    def test_refused_ldap_starttls(self):
        # Real s_client 3.5 output: OpenLDAP 2.6 without a certificate.
        refused = probe_from_fixture("s_client-3.5-starttls-ldap-no-certificate.txt")
        why = pqassay.starttls_refusal("ldap", [refused])
        self.assertIn("(s_client: STARTTLS failed, LDAP Result Code: 2)", why)
        self.assertIn("TLSCertificateFile", why)

    def test_mail_server_without_starttls(self):
        # Real s_client 3.5 output: Dovecot 2.4 (IMAP and the SMTP submission
        # service) with ssl = no. s_client sends a ClientHello anyway, so only
        # its "Didn't find STARTTLS" line shows that the upgrade never happened.
        for protocol, words in (("smtp", "EHLO response"), ("imap", "capabilities")):
            with self.subTest(protocol=protocol):
                probe = probe_from_fixture(f"s_client-3.5-starttls-{protocol}-not-offered.txt")
                why = pqassay.starttls_refusal(protocol, [probe, probe])
                self.assertIn(f"over {protocol} STARTTLS (s_client: Didn't find STARTTLS", why)
                self.assertIn(words, why)
        ok = probe_from_fixture("s_client-3.5-hybrid-ok.txt")
        not_offered = probe_from_fixture("s_client-3.5-starttls-imap-not-offered.txt")
        self.assertIsNone(pqassay.starttls_refusal("imap", [not_offered, ok]))

    def test_a_tls_level_failure_is_not_a_refused_upgrade(self):
        # MySQL 9.7 upgrades, then rejects the hybrid-only ClientHello: that
        # is a finding about TLS, reported by the checks.
        alert = probe_from_fixture("s_client-3.5-starttls-mysql-no-hybrid.txt")
        self.assertFalse(alert.handshake_ok)
        refused = probe_from_fixture("s_client-3.5-starttls-mysql-host-refused.txt")
        ok = probe_from_fixture("s_client-3.5-hybrid-ok.txt")
        self.assertIsNone(pqassay.starttls_refusal("mysql", [alert]))
        self.assertIsNone(pqassay.starttls_refusal("mysql", [refused, ok]))
        self.assertIsNone(pqassay.starttls_refusal(None, [refused]))

    def test_refused_upgrade_is_an_error_not_a_failed_check(self):
        from unittest import mock
        cfg = self.config("version: 0\nserver:\n  port: 3306\n  starttls: mysql\n")
        with mock.patch.object(pq_probes, "run_probe",
                               lambda *a: probe_from_fixture(
                                   "s_client-3.5-starttls-mysql-host-refused.txt")), \
                self.assertRaisesRegex(pqassay.InfraError, "did not upgrade"):
            pqassay.probe_tls_server("net", "app", 3306, cfg.server, "ref", "legacy",
                                     strict=False)

    def test_peer_images_are_not_needed(self):
        cfg = self.config("version: 0\nserver:\n  port: 5432\n  starttls: postgres\n")
        self.assertEqual(pqassay.required_reference_images(cfg), ["reference", "legacy"])
        cfg = self.config("version: 0\nserver:\n  port: 1\n")
        self.assertIn("go-tls", pqassay.required_reference_images(cfg))

    def test_every_probe_upgrades_first_and_tls_only_peers_are_left_out(self):
        from unittest import mock
        cfg = self.config("version: 0\nserver:\n  port: 5432\n  starttls: postgres\n"
                          "  require-group: SecP384r1MLKEM1024\n")
        calls = []

        def fake_probe(network, image, peer, host, port, args):
            calls.append(args)
            return probe_from_fixture("s_client-3.5-hybrid-ok.txt", peer, args)

        def fake_session(network, image, host, port, starttls=None):
            calls.append(["session", starttls])
            return probe_from_fixture("s_client-3.5-hybrid-ok.txt"), [{}, {}]

        def must_not_run(*args, **kwargs):
            raise AssertionError("a TLS-only probe ran over STARTTLS")

        def fake_chain(network, image, host, port, starttls=None):
            calls.append(["chain", starttls])
            return probe_from_fixture("s_client-3.5-hybrid-ok.txt")

        with mock.patch.object(pq_probes, "run_probe", fake_probe), \
                mock.patch.object(pq_session, "run_session_probe", fake_session), \
                mock.patch.object(pq_chain, "run_chain_probe", fake_chain), \
                mock.patch.object(pq_session, "check_session_keys",
                                  lambda *a: pqassay.CheckResult("server.session-keys", "", "pass",
                                                                 "", "", {})), \
                mock.patch.object(pq_probes, "run_peer_probe", must_not_run), \
                mock.patch.object(pq_shares, "run_hybrid_share_probes", must_not_run):
            checks = pqassay.probe_tls_server("net", "app", 5432, cfg.server, "ref", "legacy",
                                              strict=False)
        probes = [c for c in calls if c[0] not in ("session", "chain")]
        self.assertEqual(len(probes), 6)
        for args in probes:
            self.assertEqual(args[:2], ["-starttls", "postgres"], args)
        self.assertIn(["session", "postgres"], calls)
        self.assertIn(["chain", "postgres"], calls)
        self.assertFalse([c.id for c in checks
                          if ".peer." in c.id or c.id == "server.hybrid-share-validation"])


class PerformanceBudgetTest(unittest.TestCase):
    """pqassay.yml max-handshake-bytes / max-handshake-ms and server.performance."""

    config = StartupTimeoutTest.config
    error = StartupTimeoutTest.error

    def downgrade(self, size=1857):
        p = probe_from_fixture("s_client-3.5-hybrid-ok.txt")
        p.handshake_bytes_read = size
        return p

    def test_byte_counts_only_for_completed_handshakes(self):
        p = probe_from_fixture("s_client-3.5-hybrid-ok.txt")
        self.assertEqual((p.handshake_bytes_read, p.handshake_bytes_written), (1857, 1567))
        p = probe_from_fixture("s_client-3.0-handshake-failure.txt", peer="legacy")
        self.assertIsNone(p.handshake_bytes_read)

    def test_config(self):
        cfg = self.config("version: 0\nserver:\n  port: 1\n")
        self.assertIsNone(cfg.server.max_handshake_bytes)
        self.assertIsNone(cfg.server.max_handshake_ms)
        cfg = self.config("version: 0\nserver:\n  port: 1\n  max-handshake-bytes: 14000\n"
                          "  max-handshake-ms: 2.5\n")
        self.assertEqual(cfg.server.max_handshake_bytes, 14000)
        self.assertEqual(cfg.server.max_handshake_ms, 2.5)
        self.assertIn("must be a whole number",
                      self.error("version: 0\nserver:\n  port: 1\n  max-handshake-bytes: 1.5\n"))
        self.assertIn("between 500 and",
                      self.error("version: 0\nserver:\n  port: 1\n  max-handshake-bytes: 10\n"))
        self.assertIn("must be a number",
                      self.error("version: 0\nserver:\n  port: 1\n  max-handshake-ms: fast\n"))
        self.assertIn("unknown keys in 'client'",
                      self.error("version: 0\nclient:\n  max-handshake-ms: 5\n"))

    def test_size_within_and_over_budget(self):
        c = pqassay.check_performance(self.downgrade(10219), 14000, None, None, None)
        self.assertEqual(c.status, "pass")
        self.assertIn("10,219 bytes", c.details)
        self.assertNotIn("congestion window", c.details)
        c = pqassay.check_performance(self.downgrade(15792), 14000, None, None, None)
        self.assertEqual(c.status, "fail")
        self.assertIn("15,792 bytes is over the budget of 14,000 bytes", c.summary)
        self.assertIn("congestion window", c.details)
        self.assertEqual(c.probe["performance"]["handshake_bytes"], 15792)

    def test_time_budget_uses_the_measurement(self):
        timing = {"ok": True, "median_ms": 1.4, "p95_ms": 1.9, "handshakes": 50,
                  "group": "X25519MLKEM768"}
        classical = {"ok": True, "median_ms": 1.1}
        c = pqassay.check_performance(self.downgrade(), None, 50, timing, classical)
        self.assertEqual(c.status, "pass")
        self.assertIn("Median full handshake 1.4 ms", c.details)
        self.assertIn("classical X25519 only: 1.1 ms", c.details)
        self.assertIn("compare them between runs", c.details)
        c = pqassay.check_performance(self.downgrade(), None, 1, timing, classical)
        self.assertEqual(c.status, "fail")
        self.assertIn("1.4 ms is over the budget of 1 ms", c.summary)

    def test_unmeasurable_budget_warns(self):
        c = pqassay.check_performance(self.downgrade(), None, 50,
                                      {"ok": False, "error": "remote error: tls: handshake failure"},
                                      None)
        self.assertEqual(c.status, "warn")
        self.assertIn("handshake failure", c.summary)
        failed = probe_from_fixture("s_client-3.0-handshake-failure.txt", peer="legacy")
        c = pqassay.check_performance(failed, 14000, None, None, None)
        self.assertEqual(c.status, "warn")

    def test_slow_first_run_is_measured_again(self):
        from unittest import mock
        runs = iter([{"ok": True, "median_ms": 90.0}, {"ok": True, "median_ms": 3.0},
                     {"ok": True, "median_ms": 2.0}])
        with mock.patch.object(pq_perf, "run_bench_probe", lambda *a: next(runs)):
            timing, classical = pqassay.measure_handshake_time("net", "host", 1, 50)
        self.assertEqual(timing["median_ms"], 3.0)
        self.assertEqual(timing["runs"], 2)
        self.assertEqual(classical["median_ms"], 2.0)
        runs = iter([{"ok": True, "median_ms": 3.0}, {"ok": True, "median_ms": 2.0}])
        with mock.patch.object(pq_perf, "run_bench_probe", lambda *a: next(runs)):
            timing, classical = pqassay.measure_handshake_time("net", "host", 1, 50)
        self.assertNotIn("runs", timing)  # within budget: measured once
        self.assertEqual(classical["median_ms"], 2.0)
        with mock.patch.object(pq_perf, "run_bench_probe",
                               lambda *a: {"ok": False, "error": "x"}):
            timing, classical = pqassay.measure_handshake_time("net", "host", 1, 50)
        self.assertFalse(timing["ok"])
        self.assertIsNone(classical)


class ProxyForwardingTest(unittest.TestCase):
    """pqassay.yml "upstream:" and the check server.proxy-forwarding."""

    def test_forwarding_probe_presents_the_client_certificate_in_mtls_mode(self):
        from unittest import mock
        seen = []

        def fake_run(*args, **kwargs):
            seen.append(args)
            return mock.Mock(stdout="HTTP/1.1 200 OK\n", stderr="")

        with mock.patch.object(dockerops, "docker_run_probe", fake_run):
            pqassay.run_forwarding_probe("net", "ref", "app", 443, "/")
            with mock.patch.object(pq_probes, "MTLS_CLIENT_DIR", Path("/tmp/c")):
                pqassay.run_forwarding_probe("net", "ref", "app", 443, "/")
        self.assertNotIn("-cert", seen[0])
        self.assertIn("-cert", seen[1])
        self.assertIn(f"/tmp/c:{pqassay.MTLS_MOUNT}:ro", seen[1])

    config = StartupTimeoutTest.config
    error = StartupTimeoutTest.error
    server = "version: 0\nserver:\n  port: 8443\n"

    def upstream(self):
        return self.config(self.server + "upstream:\n  port: 9443\n").upstream

    def test_config(self):
        self.assertIsNone(self.config(self.server).upstream)
        up = self.upstream()
        self.assertEqual((up.host, up.path, up.role.port), ("app", "/", 9443))
        self.assertEqual(up.role.startup_timeout, pqassay.READY_TIMEOUT_S)
        up = self.config(self.server + "upstream:\n  port: 9443\n  host: backend\n"
                         "  path: /healthz?full=1\n  startup-timeout: 90\n").upstream
        self.assertEqual((up.host, up.path, up.role.startup_timeout),
                         ("backend", "/healthz?full=1", 90))

    def test_separate_builds_tag_the_upstream_too(self):
        # A proposed fix (and compare-base) builds the whole configuration
        # again under its own tags; with an upstream that used to raise
        # KeyError: 'upstream' before any check ran.
        from unittest import mock
        cfg = self.config(self.server + "upstream:\n  port: 9443\n")
        built = []

        class Stop(Exception):
            pass

        def fake_side_by_side(tasks):
            built.extend(task[1] for task in tasks)
            raise Stop
        tags = pqassay.app_image_tags("fix-1", "t")
        self.assertEqual(set(tags), set(pqassay.APP_IMAGE_ROLES))
        with mock.patch.object(pqassay, "_run_side_by_side", fake_side_by_side), \
                self.assertRaises(Stop):
            pqassay.run_checks(cfg, "ref", "legacy", tags, build=True, ensure_peers=False)
        self.assertEqual(built, ["pqassay/app-under-test:fix-1-server-t",
                                 "pqassay/app-under-test:fix-1-upstream-t"])

    def test_config_errors(self):
        self.assertIn("needs a 'server:' section",
                      self.error("version: 0\nkat:\n  context: .\nupstream:\n  port: 9443\n"))
        self.assertIn("'upstream.port' must be an integer",
                      self.error(self.server + "upstream:\n  host: app\n"))
        for host in ("app-under-test", "app.internal", "-x", "a b"):
            self.assertIn("'upstream.host'",
                          self.error(self.server + f"upstream:\n  port: 1\n  host: {host}\n"),
                          host)
        for path in ("healthz", "/a b", "/" + "x" * 200):
            self.assertIn("'upstream.path'",
                          self.error(self.server + f"upstream:\n  port: 1\n  path: {path}\n"),
                          path)
        self.assertIn("unknown keys in 'upstream'",
                      self.error(self.server + "upstream:\n  port: 1\n  require-group: MLKEM768\n"))
        self.assertIn("cannot be combined",
                      self.error("version: 0\nendpoint:\n  host: example.com\n"
                                 "upstream:\n  port: 1\n"))

    def outcome(self, stdout, handshake=True, log=None):
        p = probe_from_fixture("s_client-3.5-hybrid-ok.txt" if handshake
                               else "s_client-3.0-handshake-failure.txt")
        return pqassay.check_proxy_forwarding(p, pqassay.http_status_line(stdout),
                                              self.upstream(), log)

    def test_status_line_from_real_s_client_output(self):
        # Recorded with examples/proxy-good and proxy-broken-upstream-groups.
        for name, line in (("s_client-3.5-proxy-200.txt", "HTTP/1.1 200 ok"),
                           ("s_client-3.5-proxy-502.txt", "HTTP/1.1 502 Bad Gateway")):
            text = (FIXTURES / name).read_text()
            self.assertEqual(pqassay.http_status_line(text), line, name)
            p = probe_from_fixture(name)
            self.assertEqual((p.handshake_ok, p.group), (True, "X25519MLKEM768"), name)
        # Only a line that starts with the status counts, not text inside one.
        self.assertIsNone(pqassay.http_status_line("subject=CN=HTTP/1.1 200 ok\n"))

    def test_pass_on_an_answer_from_the_application(self):
        c = self.outcome((FIXTURES / "s_client-3.5-proxy-200.txt").read_text())
        self.assertEqual((c.id, c.status), ("server.proxy-forwarding", "pass"))
        self.assertIn('"HTTP/1.1 200 ok" from app:9443', c.summary)
        self.assertEqual(c.probe["http_status"], "HTTP/1.1 200 ok")
        # An application error is the application's answer, not the proxy's.
        self.assertEqual(self.outcome("HTTP/1.1 500 Internal Server Error\r\n").status, "pass")

    def test_a_pass_the_proxy_answered_itself_becomes_a_warning(self):
        # Recorded behind nginx 1.28.3 with "location / { return 200 ...; }" and
        # the application under /api/: GET / got 200, and the upstream probe's
        # reference server saw no connection at all.
        passed = self.outcome((FIXTURES / "s_client-3.5-proxy-200.txt").read_text())
        silent = (FIXTURES / "s_server-3.5-proxy-upstream-no-connection.txt").read_text()
        c = pqassay.forwarding_answered_by_proxy(passed, silent, self.upstream())
        self.assertEqual((c.id, c.status), ("server.proxy-forwarding", "warn"))
        self.assertIn('got "HTTP/1.1 200 ok", but the proxy answered it without '
                      "connecting to the application at app:9443", c.summary)
        self.assertIn("Set 'path:' in the upstream: section", c.details)
        self.assertEqual(c.probe, passed.probe)
        # Any connection upstream keeps the pass: a handshake, classical or
        # hybrid, and plain HTTP that s_server rejects.
        for name in ("hybrid", "classical", "tls12", "plain-http"):
            trace = (FIXTURES / f"s_server-3.5-proxy-upstream-{name}.txt").read_text()
            self.assertTrue(pqassay.reached_upstream(trace), name)
            self.assertIs(pqassay.forwarding_answered_by_proxy(passed, trace, self.upstream()),
                          passed, name)
        self.assertFalse(pqassay.reached_upstream(silent))
        # A completed handshake that carried no request is not a forwarded
        # request: a health check (HAProxy check-ssl) connects that way while
        # the proxy answers the path itself. Recorded with OpenSSL 3.5
        # s_client closing at EOF on stdin right after the handshake.
        bare = (FIXTURES / "s_server-3.5-proxy-upstream-handshake-only.txt").read_text()
        self.assertEqual([h["completed"] for h in pqassay.parse_server_trace(bare)], [True])
        self.assertFalse(pqassay.reached_upstream(bare))
        self.assertEqual(pqassay.forwarding_answered_by_proxy(passed, bare,
                                                              self.upstream()).status, "warn")
        # A connection that sends nothing at all and an error that is not a
        # plain HTTP request are not enough either.
        self.assertFalse(pqassay.reached_upstream(
            silent + "4097:error:0A000126:SSL routines::unexpected eof while reading\n"))
        # A failure stays as it is: its own message already explains it.
        failed = self.outcome("HTTP/1.1 502 Bad Gateway\r\n")
        self.assertIs(pqassay.forwarding_answered_by_proxy(failed, silent, self.upstream()),
                      failed)

    def test_gateway_errors_fail_with_the_proxy_log(self):
        log = pqassay.upstream_log_lines(
            "2026/12/17 [notice] start worker process 7\n"
            "2026/12/17 [error] SSL_do_handshake() failed (SSL: error:0A000410) "
            "while SSL handshaking to upstream, client: 172.22.0.4\n")
        self.assertEqual(len(log), 1)
        c = self.outcome((FIXTURES / "s_client-3.5-proxy-502.txt").read_text(), log=log)
        self.assertEqual(c.status, "fail")
        for code in ("502 Bad Gateway", "503 Service Unavailable", "504 Gateway Timeout"):
            c = self.outcome(f"HTTP/1.1 {code}\r\nServer: nginx\r\n", log=log)
            self.assertEqual(c.status, "fail", code)
            self.assertIn(code, c.summary)
            self.assertIn("handshaking to upstream", c.details)

    def test_no_response_or_no_handshake_fails(self):
        c = self.outcome("closed\n")
        self.assertEqual(c.status, "fail")
        self.assertIn("no HTTP response", c.summary)
        c = self.outcome("", handshake=False)
        self.assertEqual(c.status, "fail")
        self.assertIn("server.interop", c.details)

    def test_haproxy_log_lines_are_about_the_backend_only(self):
        # Real HAProxy 3.2.28 output (examples/haproxy-proxy-broken-upstream-
        # curves, with and without "check" on the server line). The client-side
        # handshake failures from pqassay's own probes must not be quoted.
        log = pqassay.upstream_log_lines(
            (FIXTURES / "haproxy-3.2-upstream-curves.txt").read_text(), limit=10)
        self.assertEqual(log, [
            'Server app/app is DOWN, reason: Layer6 invalid response, info: "SSL handshake '
            'failure", check duration: 0ms. 0 active and 0 backup servers left. 0 sessions '
            'active, 0 requeued, 0 remaining in queue.',
            "backend 'app' has no server available!",
            "backend app has no server available!",
            '172.22.0.4:46448 [18/Dec/2026:19:15:18.561] https~ app/<NOSRV> 0/-1/-1/-1/0 503 '
            '217 - - SC-- 1/1/0/0/0 0/0 "GET / HTTP/1.1"',
            '172.22.0.4:39654 [18/Dec/2026:19:14:56.621] https~ app/app 0/0/-1/-1/3010 503 '
            '217 - - SC-- 1/1/0/0/3 0/0 "GET / HTTP/1.1"'])
        self.assertEqual(pqassay.upstream_log_lines(
            '1.2.3.4:1 [18/Dec/2026:19:14:57.001] https~ app/app 0/0/1/2/3 200 512 - - ---- '
            '1/1/0/0/0 0/0 "GET / HTTP/1.1"\n'
            "2026/12/17 [info] SSL_do_handshake() failed while SSL handshaking, client: 1.2.3.4"),
            [])

    def test_upstream_log_lines_keep_the_last_few(self):
        lines = [f"[error] {i} connect() failed while connecting to upstream" for i in range(5)]
        self.assertEqual(pqassay.upstream_log_lines("\n".join(lines)), lines[-3:])
        self.assertEqual(pqassay.upstream_log_lines("nothing relevant"), [])
        self.assertTrue(pqassay.upstream_log_lines("upstream " + "x" * 1000)[0].endswith(" ..."))


class ProxyUpstreamGroupTest(unittest.TestCase):
    """server.proxy-upstream-group, from s_server traces recorded behind nginx
    (examples/proxy-*) and Envoy: what the proxy offers the application."""

    upstream = ProxyForwardingTest.upstream
    config = ProxyForwardingTest.config
    server = ProxyForwardingTest.server

    def check(self, fixture, strict=False):
        trace = (FIXTURES / fixture).read_text() if fixture else ""
        return pqassay.check_proxy_upstream_group(trace, self.upstream(), strict)

    def test_hybrid_upstream_passes(self):
        c = self.check("s_server-3.5-proxy-upstream-hybrid.txt")
        self.assertEqual((c.id, c.status), ("server.proxy-upstream-group", "pass"))
        self.assertIn("offered X25519MLKEM768", c.summary)
        self.assertIn("agreed on X25519MLKEM768", c.summary)
        self.assertEqual(c.probe["offered_groups"][:2], ["X25519MLKEM768", "X25519"])
        self.assertEqual(c.probe["role"], "client")

    def test_classical_upstream_warns_and_fails_when_strict(self):
        c = self.check("s_server-3.5-proxy-upstream-classical.txt")
        self.assertEqual(c.status, "warn")
        self.assertIn("only classical groups", c.summary)
        self.assertIn("X25519 and secp256r1", c.summary)
        self.assertEqual(c.probe["group"], "X25519")
        self.assertEqual(self.check("s_server-3.5-proxy-upstream-classical.txt",
                                    strict=True).status, "fail")

    def test_tls12_upstream_names_the_version(self):
        # Envoy 1.40 with no upstream tls_params (examples/envoy-proxy-broken-
        # default-upstream): a TLS 1.2 ClientHello without supported_versions.
        c = self.check("s_server-3.5-proxy-upstream-tls12.txt")
        self.assertEqual(c.status, "warn")
        self.assertIn("at most TLS 1.2", c.summary)
        self.assertIn("X25519 and secp256r1", c.summary)
        self.assertIn("tls_maximum_protocol_version: TLSv1_3", c.details)
        self.assertEqual(c.probe["protocol"], "TLSv1.2")
        self.assertEqual(self.check("s_server-3.5-proxy-upstream-tls12.txt",
                                    strict=True).status, "fail")

    def test_plain_http_upstream_is_named(self):
        c = self.check("s_server-3.5-proxy-upstream-plain-http.txt")
        self.assertEqual(c.status, "warn")
        self.assertIn("plain HTTP", c.summary)
        self.assertTrue(c.probe["errors"])
        self.assertEqual(self.check("s_server-3.5-proxy-upstream-plain-http.txt",
                                    strict=True).status, "fail")

    def test_no_connection_is_a_warning_even_when_strict(self):
        # Nothing to judge: the proxy never connected upstream.
        for strict in (False, True):
            c = self.check(None, strict)
            self.assertEqual(c.status, "warn")
            self.assertIn("did not open a connection", c.summary)
            self.assertIn("set 'path:' in the upstream: section", c.details)


class HandshakeSizeComparisonTest(unittest.TestCase):
    def result(self, size):
        probe = {"peer": "reference", "role": "server", "handshake_ok": True,
                 "handshake_bytes_read": size}
        return {"overall": "pass", "checks": [{"id": "server.downgrade", "status": "pass",
                                               "probe": probe}]}

    def test_reports_a_real_change_only(self):
        comp = pqassay.compare_results(self.result(15792), self.result(10219))
        self.assertEqual(comp["handshake_bytes"], {"base": 10219, "now": 15792})
        self.assertIn("grows the server's handshake from 10,219 to 15,792 bytes",
                      pqassay._comparison_headline(comp))
        comp = pqassay.compare_results(self.result(10300), self.result(10219))
        self.assertNotIn("handshake_bytes", comp)
        comp = pqassay.compare_results(self.result(None), self.result(10219))
        self.assertNotIn("handshake_bytes", comp)
        self.assertEqual(pqassay._comparison_headline(comp),
                         "Compared with the base branch: no check changed its result.")


class DocsVersionTest(unittest.TestCase):
    def test_clone_commands_use_the_latest_release(self):
        import re
        versions = re.findall(r"^## \[(\d+\.\d+\.\d+)\] - ",
                              (ROOT / "CHANGELOG.md").read_text(), re.M)
        self.assertTrue(versions)
        for doc in ("README.md", "docs/quickstart.md"):
            tags = re.findall(r"git clone --depth 1 --branch (v\S+) https://github.com/"
                              r"roei10101/pqassay", (ROOT / doc).read_text())
            self.assertTrue(tags, doc)
            self.assertEqual(set(tags), {f"v{versions[0]}"}, doc)
        self.assertEqual(pqassay.TOOL_VERSION, versions[0])


class InternalErrorTest(unittest.TestCase):
    """An unexpected exception still produces an error result."""

    def test_a_crash_is_reported_as_an_internal_error(self):
        import contextlib
        import io
        import tempfile
        from unittest import mock

        def crash():
            raise RuntimeError("boom")

        with tempfile.TemporaryDirectory() as tmp, \
                mock.patch.object(dockerops, "check_docker", crash), \
                mock.patch.object(dockerops, "remove_live_resources") as cleanup, \
                contextlib.redirect_stderr(io.StringIO()) as stderr:
            out = Path(tmp) / "result.json"
            code = pqassay.main(["--endpoint", "example.com", "--json-out", str(out)])
            result = json.loads(out.read_text())
        self.assertEqual(code, 2)
        self.assertEqual(result["overall"], "error")
        self.assertTrue(result["error"].startswith("internal error: RuntimeError: boom."),
                        result["error"])
        self.assertIn("Traceback", stderr.getvalue())
        cleanup.assert_called_once_with()


class ClientKeySharesTest(unittest.TestCase):
    """client.key-shares: the same key in two runs or two connections."""

    def test_fingerprints_split_the_hybrid_share(self):
        mlkem, x25519 = "11" * 1184, "22" * 32
        fps = pqassay.share_fingerprints("X25519MLKEM768", mlkem + x25519)
        self.assertEqual([f.split(" ")[0] for f in fps], ["ML-KEM-768", "X25519"])
        # The X25519 half fingerprints like a standalone X25519 share.
        self.assertEqual(fps[1], pqassay.share_fingerprints("X25519", x25519)[0])
        # An unexpected length is fingerprinted whole, under the group name.
        self.assertEqual(pqassay.share_fingerprints("X25519MLKEM768", "33" * 10)[0][:15],
                         "X25519MLKEM768 ")
        self.assertEqual(pqassay.share_fingerprints("X25519", "zz"), [])

    def test_fresh_keys_report_nothing(self):
        runs = [("a", [["ML-KEM-768 1", "X25519 2"]]), ("b", [["ML-KEM-768 3", "X25519 4"]])]
        self.assertIsNone(pqassay.check_client_key_shares(runs))
        # One connection only: nothing to compare.
        self.assertIsNone(pqassay.check_client_key_shares(runs[:1]))
        # The hybrid and the X25519 share of one ClientHello may share a key.
        self.assertIsNone(pqassay.check_client_key_shares([("a", [["X25519 2", "X25519 2"]])]))

    def test_the_report_says_what_was_compared(self):
        # client.key-shares appears only when a key repeats, so "How this
        # was tested" says what the comparison covered, also when nothing
        # was recorded (which would otherwise look like a clean result).
        once = [("interop", [["ML-KEM-768 1", "X25519 2"]]),
                ("downgrade", [["ML-KEM-768 3", "X25519 4"]])]
        self.assertEqual(pqassay.key_share_coverage(once),
                         "2 connections from 2 separate runs compared for repeated keys; the "
                         "application connected once per run, so reuse inside one long-lived "
                         "process was not observable")
        retried = once + [("middlebox-reset", [["X25519 5"], ["X25519 6"]])]
        self.assertIn("4 connections from 3 separate runs", pqassay.key_share_coverage(retried))
        self.assertIn("observable in 1 of them", pqassay.key_share_coverage(retried))
        self.assertTrue(pqassay.key_share_coverage([("a", [])]).startswith("not compared"))
        result = {"overall": "pass", "checks": [], "scope": "t", "strict": False,
                  "environment": {"client_key_shares": "2 connections ..."}}
        self.assertIn("- Client key shares: 2 connections ...", pqassay.render_markdown(result))

    def test_same_key_in_separate_runs_fails(self):
        runs = [("interop", [["ML-KEM-768 1", "X25519 2"]]),
                ("downgrade", [["ML-KEM-768 3", "X25519 2"]])]
        c = pqassay.check_client_key_shares(runs)
        self.assertEqual((c.id, c.status), ("client.key-shares", "fail"))
        self.assertIn("same X25519 key in separate runs", c.summary)
        self.assertIn("interop, downgrade", c.details)
        self.assertIn("2 connections from 2 separate runs", c.details)
        self.assertEqual(c.probe["errors"], ["repeated key: X25519 2"])

    def test_same_key_in_one_run_warns_or_fails_with_strict(self):
        runs = [("middlebox-reset", [["ML-KEM-768 1", "X25519 2"], ["ML-KEM-768 1", "X25519 5"]]),
                ("interop", [["ML-KEM-768 3", "X25519 4"]])]
        c = pqassay.check_client_key_shares(runs)
        self.assertEqual(c.status, "warn")
        self.assertIn("reused the same ML-KEM-768 key in two connections of one run", c.summary)
        self.assertEqual(pqassay.check_client_key_shares(runs, strict=True).status, "fail")
