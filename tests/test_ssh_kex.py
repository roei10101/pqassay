"""Unit tests for checks/ssh_kex.py that do not need Docker.

The fixtures are real `ssh -vv` logs of the reference clients against the
SSH examples in examples/ssh-*.

Run with: python3 -m unittest discover -s tests
"""

import sys
import tempfile
import unittest
from dataclasses import asdict
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "checks"))

import dockerops  # noqa: E402
import pqassay  # noqa: E402
import ssh_kex  # noqa: E402

FIXTURES = Path(__file__).resolve().parent / "fixtures"


def probe(name, peer="openssh-10", args=()):
    p = ssh_kex.SshProbe(peer=peer, peer_args=list(args))
    ssh_kex.parse_ssh_client_log((FIXTURES / name).read_text(), p)
    return p


class ParseSshClientLogTest(unittest.TestCase):
    def test_mlkem_key_exchange(self):
        p = probe("ssh-10-mlkem-ok.txt")
        self.assertTrue(p.handshake_ok)
        self.assertEqual(p.protocol, "SSH-2.0")
        self.assertEqual(p.group, "mlkem768x25519-sha256")
        self.assertEqual(p.server_kex[0], "mlkem768x25519-sha256")
        self.assertNotIn("ext-info-s", p.server_kex)
        self.assertNotIn("kex-strict-s-v00@openssh.com", p.server_kex)
        self.assertTrue(p.server_software.startswith("OpenSSH_10.2"))
        self.assertEqual(p.errors, [])
        self.assertFalse(p.client_pq_warning)

    def test_ntru_class_client(self):
        p = probe("ssh-9.6-sntrup-ok.txt", peer="openssh-9.6")
        self.assertTrue(p.handshake_ok)
        self.assertEqual(p.group, "sntrup761x25519-sha512@openssh.com")

    def test_classical_on_old_client(self):
        p = probe("ssh-8.9-classic-ok.txt", peer="openssh-8.9")
        self.assertTrue(p.handshake_ok)
        self.assertEqual(p.group, "curve25519-sha256")

    def test_classical_on_openssh_10_records_user_warning(self):
        p = probe("ssh-10-classic-ok.txt")
        self.assertTrue(p.handshake_ok)
        self.assertEqual(p.group, "curve25519-sha256")
        self.assertTrue(p.client_pq_warning)

    def test_no_matching_method_keeps_server_offer(self):
        p = probe("ssh-10-no-match.txt")
        self.assertFalse(p.handshake_ok)
        self.assertIsNone(p.group)
        self.assertEqual(p.server_kex, ["sntrup761x25519-sha512@openssh.com",
                                        "curve25519-sha256", "curve25519-sha256@libssh.org"])
        self.assertTrue(any("Unable to negotiate" in e for e in p.errors))

    def test_unreachable_server(self):
        p = probe("ssh-10-unreachable.txt")
        self.assertFalse(p.handshake_ok)
        self.assertEqual(p.server_kex, [])
        self.assertTrue(any("Could not resolve" in e for e in p.errors))

    def test_newkeys_without_service_accept_is_not_a_completed_exchange(self):
        # The algorithm was agreed and NEWKEYS arrived, but the connection broke
        # before any message under the new keys: the keys did not match.
        text = (FIXTURES / "ssh-10-mlkem-ok.txt").read_text()
        cut = text.split("debug1: SSH2_MSG_SERVICE_ACCEPT received")[0]
        cut = cut.split("debug1: SSH2_MSG_EXT_INFO received")[0]
        p = ssh_kex.SshProbe(peer="openssh-10", peer_args=[])
        ssh_kex.parse_ssh_client_log(cut + "Corrupted MAC on input.\n", p)
        self.assertFalse(p.handshake_ok)
        self.assertTrue(p.keys_unconfirmed)
        result = ssh_kex.check_ssh_interop(p)
        self.assertEqual(result.status, "fail")
        self.assertIn("derived different keys", result.details)

    def test_wrong_hybrid_secret_fails_signature_check(self):
        # Real log against examples/ssh-broken-hybrid-secret (SHA3-256 combiner).
        p = probe("ssh-10-mlkem-bad-signature.txt")
        self.assertFalse(p.handshake_ok)
        self.assertEqual(p.group, "mlkem768x25519-sha256")
        self.assertTrue(any("incorrect signature" in e for e in p.errors))
        result = ssh_kex.check_ssh_interop(p)
        self.assertEqual(result.status, "fail")
        self.assertIn("did not verify", result.details)
        self.assertIn("SHA-256", result.details)


class SshChecksTest(unittest.TestCase):
    def test_interop(self):
        self.assertEqual(ssh_kex.check_ssh_interop(probe("ssh-10-mlkem-ok.txt")).status, "pass")
        failed = ssh_kex.check_ssh_interop(probe("ssh-10-no-match.txt"))
        self.assertEqual(failed.status, "fail")
        self.assertIn("is not in the server's list", failed.details)
        self.assertIn("Add it first in the server's KexAlgorithms", failed.details)
        self.assertIn("update-crypto-policies --set DEFAULT:PQ", failed.details)
        self.assertNotIn("upgrade", failed.details.lower())

    def test_erlang_ssh_server_advice(self):
        # Ubuntu 26.04 Erlang/OTP 27 ssh daemon, run 2026-12-24: it sends
        # "SSH-2.0-Erlang/5.2.11.4" and offers no ML-KEM.
        from dataclasses import replace
        failed = probe("ssh-10-no-match.txt")
        old = ssh_kex.check_ssh_interop(replace(failed, server_software="Erlang/5.2.11.4"))
        self.assertIn("The server is Erlang/OTP's ssh application 5.2.11.4, and ssh added "
                      "mlkem768x25519-sha256 in 5.5 (Erlang/OTP 28.4)", old.details)
        self.assertNotIn("KexAlgorithms", old.details)
        self.assertNotIn("update-crypto-policies", old.details)
        new = ssh_kex.check_ssh_interop(replace(failed, server_software="Erlang/5.5.1"))
        self.assertIn("{modify_algorithms, [{prepend, [{kex, ['mlkem768x25519-sha256']}]}]}",
                      new.details)
        self.assertNotIn("Upgrade", new.details)

    def test_missing_mlkem_advice_by_server_software(self):
        from dataclasses import replace
        failed = probe("ssh-10-no-match.txt")
        # OpenSSH before 9.9 has no mlkem768x25519-sha256: no setting helps.
        old = ssh_kex.check_ssh_interop(
            replace(failed, server_software="OpenSSH_9.6p1 Ubuntu-3ubuntu13.14"))
        self.assertIn("the server reports OpenSSH_9.6p1 Ubuntu-3ubuntu13.14: OpenSSH added "
                      "mlkem768x25519-sha256 in 9.9, so no setting adds it", old.details)
        self.assertNotIn("KexAlgorithms", old.details)
        # tinysshd 20250501 (Ubuntu 26.04, recorded 2026-12-22) has no
        # key exchange setting and offers sntrup761 only.
        tiny = ssh_kex.check_ssh_interop(replace(failed, server_software="tinyssh YykEOlPL"))
        self.assertIn("KexAlgorithms", tiny.details)
        self.assertIn("The server reports tinyssh YykEOlPL: if it has no such setting, or "
                      "its version predates mlkem768x25519-sha256, upgrade it", tiny.details)
        # A version string that claims 9.6 over a 9.9+ list (the plain
        # sntrup761x25519-sha512 name arrived with mlkem in 9.9): the method
        # was configured away, so the setting advice applies.
        disguised = ssh_kex.check_ssh_interop(replace(
            failed, server_software="OpenSSH_9.6",
            server_kex=["sntrup761x25519-sha512", "curve25519-sha256"]))
        self.assertIn("Add it first in the server's KexAlgorithms", disguised.details)
        self.assertIn("the version string was probably changed", disguised.details)
        self.assertNotIn("no setting adds it", disguised.details)
        for software in ("OpenSSH_9.9p2", None):
            with self.subTest(software=software):
                self.assertNotIn("upgrade", ssh_kex.check_ssh_interop(
                    replace(failed, server_software=software)).details.lower())

    def test_fallback(self):
        ok = probe("ssh-8.9-classic-ok.txt", peer="openssh-8.9")
        self.assertEqual(ssh_kex.check_ssh_fallback(ok).status, "pass")
        locked_out = probe("ssh-8.9-no-match.txt", peer="openssh-8.9")
        result = ssh_kex.check_ssh_fallback(locked_out)
        self.assertEqual(result.status, "fail")
        self.assertIn("locked out", result.details)

    def test_downgrade(self):
        self.assertEqual(ssh_kex.check_ssh_downgrade(probe("ssh-10-mlkem-ok.txt")).status, "pass")
        self.assertEqual(ssh_kex.check_ssh_downgrade(probe("ssh-10-sntrup-ok.txt")).status, "pass")
        classical = ssh_kex.check_ssh_downgrade(probe("ssh-10-classic-ok.txt"))
        self.assertEqual(classical.status, "fail")
        self.assertIn("WARNING", classical.details)

    def test_ntru_clients_warn_by_default_and_fail_when_strict(self):
        ok = probe("ssh-9.6-sntrup-ok.txt", peer="openssh-9.6")
        self.assertEqual(ssh_kex.check_ssh_ntru_clients(ok).status, "pass")
        weak = probe("ssh-9.6-classic-ok.txt", peer="openssh-9.6")
        self.assertEqual(ssh_kex.check_ssh_ntru_clients(weak).status, "warn")
        self.assertEqual(ssh_kex.check_ssh_ntru_clients(weak, strict=True).status, "fail")
        self.assertIn("Add sntrup761x25519-sha512 after mlkem768x25519-sha256 in "
                      "KexAlgorithms", ssh_kex.check_ssh_ntru_clients(weak).details)

    def test_ntru_advice_for_an_erlang_server(self):
        # Ubuntu 26.04 Erlang/OTP 27 ssh daemon (run 2026-12-24) was told to
        # add sntrup761x25519-sha512 to KexAlgorithms; Erlang has neither.
        weak = probe("ssh-9.6-classic-ok.txt", peer="openssh-9.6")
        weak.server_software = "Erlang/5.2.11.4"
        details = ssh_kex.check_ssh_ntru_clients(weak).details
        self.assertNotIn("KexAlgorithms", details)
        self.assertIn("The server (Erlang/5.2.11.4) is Erlang/OTP's ssh application, which "
                      "does not implement sntrup761x25519-sha512", details)

    def test_ntru_advice_for_a_go_server(self):
        # Found on real software: soft-serve (Go x/crypto/ssh, banner
        # "SSH-2.0-Go") was told to add sntrup761x25519-sha512 to
        # KexAlgorithms, which Go does not implement.
        weak = probe("ssh-9.6-classic-ok.txt", peer="openssh-9.6")
        weak.server_software = "Go"
        details = ssh_kex.check_ssh_ntru_clients(weak).details
        self.assertNotIn("KexAlgorithms", details)
        self.assertIn("The server (Go) is built on Go's golang.org/x/crypto/ssh, which does "
                      "not implement sntrup761x25519-sha512", details)
        self.assertIn("upgrading to OpenSSH 9.9 or later", details)
        # SFTPGo 2.8.0 (stock golang.org/x/crypto v0.59.0, no replace) names itself.
        weak.server_software = "SFTPGo_2.8.0"
        self.assertNotIn("KexAlgorithms", ssh_kex.check_ssh_ntru_clients(weak).details)
        for other in ("OpenSSH_9.6p1 Ubuntu-3ubuntu13", "Gogs", None):
            weak.server_software = other
            self.assertIn("in KexAlgorithms", ssh_kex.check_ssh_ntru_clients(weak).details, other)

    def test_peer_description(self):
        p = ssh_kex.SshProbe(peer="openssh-8.9", peer_args=ssh_kex.LEGACY_CLASSICAL_ONLY)
        self.assertIn("OpenSSH 8.9", p.peer_desc)
        self.assertIn("KexAlgorithms=-sntrup761x25519-sha512@openssh.com", p.peer_desc)


# Real ssh-probe output (reference/go-ssh) against the SSH examples.
GO_OK = '{"peer":"Go x/crypto/ssh v0.62.0 (go1.27.5)","ok":true,"kex":"mlkem768x25519-sha256"}'
GO_CLASSICAL = '{"peer":"Go x/crypto/ssh v0.62.0 (go1.27.5)","ok":true,"kex":"ecdh-sha2-nistp384"}'
GO_NO_COMMON = ('{"peer":"Go x/crypto/ssh v0.62.0 (go1.27.5)","ok":false,"error":"ssh: handshake '
                'failed: ssh: no common algorithm for key exchange; we offered: '
                '[\\"curve25519-sha256\\" \\"ext-info-c\\"], peer offered: '
                '[\\"mlkem768x25519-sha256\\" \\"ext-info-s\\" '
                '\\"kex-strict-s-v00@openssh.com\\"]"}')
GO_BAD_SIGNATURE = ('{"peer":"Go x/crypto/ssh v0.62.0 (go1.27.5)","ok":false,"error":'
                    '"ssh: handshake failed: ssh: signature did not verify"}')


def go_probe(stdout, profile):
    p = ssh_kex.SshProbe(peer=profile.id, peer_args=list(profile.args))
    ssh_kex.fill_ssh_peer_probe(p, stdout)
    return p


class SshClientAppTest(unittest.TestCase):
    """The SSH client role runs the application like the TLS client role:
    its 30 s count from the container's start, not from `docker run`."""

    def run_app(self, wait):
        import subprocess
        from unittest import mock
        calls = []

        def fake_docker(*args, **kwargs):
            calls.append((args, kwargs.get("timeout")))
            if args[0] == "wait":
                if wait is None:
                    raise pqassay.DockerTimeout("docker command timed out")
                return subprocess.CompletedProcess(args, 0, f"{wait}\n", "")
            if args[0] == "logs":
                return subprocess.CompletedProcess(args, 0, "debug1: Connecting\n", "")
            return subprocess.CompletedProcess(args, 0, "", "")
        with mock.patch.object(dockerops, "docker", fake_docker):
            result = ssh_kex.run_ssh_client_app("net", "pqassay-sshd-x-app", "img", Path("/k"))
        return result, calls

    def test_timeout_counts_from_the_start_and_keeps_the_output(self):
        (code, output), calls = self.run_app(wait=None)
        self.assertEqual(code, pqassay.APP_TIMED_OUT)
        self.assertIn("debug1: Connecting", output)
        self.assertRegex(output, r"did not exit within 30s \(its container took [0-9.]+s to start\)")
        self.assertEqual([a[0] for a, _ in calls], ["create", "start", "wait", "logs", "rm"])
        timeouts = {a[0]: t for a, t in calls}
        self.assertEqual(timeouts["wait"], pqassay.PROBE_TIMEOUT_S)
        self.assertEqual(timeouts["create"], pqassay.APP_START_TIMEOUT_S)
        self.assertEqual(timeouts["start"], pqassay.APP_START_TIMEOUT_S)
        self.assertEqual(calls[-1][0], ("rm", "--force", "pqassay-sshd-x-app"))

    def test_exit_code_and_output(self):
        (code, output), calls = self.run_app(wait=255)
        self.assertEqual((code, output), (255, "debug1: Connecting\n"))
        self.assertIn("--cap-drop", calls[0][0])


class RestrictionStoppedConnectionsTest(unittest.TestCase):
    # Real output: Ubuntu 26.04's stock OpenSSH 10.2 started as root under
    # pqassay's restrictions (recorded 2026-12-22). sshd starts, then fails
    # its privilege separation for every connection; the client sees a
    # reset right after sending its KEXINIT. Every check used to fail.
    PRIVSEP = 'chroot("/run/sshd"): Operation not permitted [preauth]'

    def test_dropped_clients_with_a_restriction_in_the_log_stop_the_run(self):
        reset = probe("ssh-10-reset-before-kex.txt")
        self.assertFalse(reset.handshake_ok)
        self.assertEqual(reset.server_kex, [])
        why = ssh_kex.restriction_stopped_connections([reset, reset], self.PRIVSEP)
        self.assertIn("dropped every client before the key exchange", why)
        self.assertIn(self.PRIVSEP, why)
        self.assertIn("'cap-add: SYS_CHROOT SETGID SETUID', in the ssh-server: section", why)
        # The general note on root images (CHOWN DAC_OVERRIDE) does not
        # fit OpenSSH.
        self.assertNotIn("DAC_OVERRIDE", why)

    def test_otherwise_the_checks_report_as_usual(self):
        reset = probe("ssh-10-reset-before-kex.txt")
        ok = probe("ssh-10-mlkem-ok.txt")
        no_match = probe("ssh-10-no-match.txt")
        # One client got through, or the server sent its offer: the server
        # really answered, so the checks judge it.
        self.assertIsNone(ssh_kex.restriction_stopped_connections([reset, ok], self.PRIVSEP))
        self.assertTrue(no_match.server_kex)
        self.assertIsNone(ssh_kex.restriction_stopped_connections([no_match], self.PRIVSEP))
        # Nothing in the log names a restriction (a server that is down or
        # broken for other reasons).
        self.assertIsNone(ssh_kex.restriction_stopped_connections(
            [reset], "fatal: no hostkeys available -- exiting."))
        self.assertIsNone(ssh_kex.restriction_stopped_connections([], self.PRIVSEP))


class SshPeerMatrixTest(unittest.TestCase):
    default, classical = ssh_kex.SSH_SERVER_PEER_PROFILES[:2]

    def test_parse(self):
        p = go_probe(GO_OK, self.default)
        self.assertTrue(p.handshake_ok)
        self.assertEqual(p.group, "mlkem768x25519-sha256")
        self.assertEqual(p.peer_version, "Go x/crypto/ssh v0.62.0 (go1.27.5)")

    def test_server_offer_from_error(self):
        p = go_probe(GO_NO_COMMON, self.classical)
        self.assertFalse(p.handshake_ok)
        self.assertEqual(p.server_kex, ["mlkem768x25519-sha256"])

    def test_no_result(self):
        p = go_probe("panic: something", self.default)
        self.assertFalse(p.handshake_ok)
        self.assertIn("printed no result", p.errors[0])

    def test_pq_client_must_get_pq(self):
        self.assertEqual(ssh_kex.check_ssh_peer(self.default, go_probe(GO_OK, self.default)).status,
                         "pass")
        fell_back = ssh_kex.check_ssh_peer(self.default, go_probe(GO_CLASSICAL, self.default))
        self.assertEqual(fell_back.status, "fail")
        self.assertIn("has no sntrup761", fell_back.details)
        bad = ssh_kex.check_ssh_peer(self.default, go_probe(GO_BAD_SIGNATURE, self.default))
        self.assertEqual(bad.status, "fail")
        self.assertIn("different shared secret", bad.details)

    def test_classical_client_must_connect(self):
        ok = ssh_kex.check_ssh_peer(self.classical,
                                    go_probe(GO_CLASSICAL.replace("ecdh-sha2-nistp384",
                                                                  "curve25519-sha256"),
                                             self.classical))
        self.assertEqual(ok.status, "pass")
        locked_out = ssh_kex.check_ssh_peer(self.classical, go_probe(GO_NO_COMMON, self.classical))
        self.assertEqual(locked_out.status, "fail")
        self.assertEqual(locked_out.id, "ssh-server.peer.go-classical")


class SshConfigTest(unittest.TestCase):
    def write(self, text):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        (Path(tmp.name) / "Dockerfile").write_text("FROM scratch\n")
        path = Path(tmp.name) / "pqassay.yml"
        path.write_text(text)
        return path

    def test_ssh_server_section_alone(self):
        cfg = pqassay.load_config(self.write(
            "version: 0\nssh-server:\n  dockerfile: Dockerfile\n  port: 2222\n"))
        self.assertIsNone(cfg.server)
        self.assertIsNone(cfg.client)
        self.assertEqual(cfg.ssh_server.port, 2222)

    def test_ssh_server_with_tls_server(self):
        cfg = pqassay.load_config(self.write(
            "version: 0\nserver:\n  port: 4433\nssh-server:\n  port: 22\n"))
        self.assertEqual(cfg.server.port, 4433)
        self.assertEqual(cfg.ssh_server.port, 22)

    def test_ssh_server_requires_port(self):
        with self.assertRaises(pqassay.ConfigError):
            pqassay.load_config(self.write("version: 0\nssh-server:\n  context: .\n"))


class SshReportTest(unittest.TestCase):
    def test_report_shows_key_exchange_and_server_offer(self):
        check = ssh_kex.check_ssh_interop(probe(
            "ssh-10-no-match.txt", args=["-o", "KexAlgorithms=mlkem768x25519-sha256"]))
        result = {"overall": "fail", "scope": "MVP 0: SSH", "strict": False,
                  "checks": [asdict(check)], "environment": {"openssh-10": "OpenSSH_10.2p1"},
                  "config_hints": []}
        report = pqassay.render_markdown(result)
        self.assertIn("- Reference client: OpenSSH 10.2 `ssh -o KexAlgorithms="
                      "mlkem768x25519-sha256`", report)
        self.assertIn("- Key exchange: failed", report)
        self.assertIn("- Server offered: `sntrup761x25519-sha512@openssh.com,"
                      "curve25519-sha256,curve25519-sha256@libssh.org`", report)
        self.assertIn("- SSH client: OpenSSH_10.2p1", report)
        self.assertIn("<summary>Client errors</summary>", report)


if __name__ == "__main__":
    unittest.main()
