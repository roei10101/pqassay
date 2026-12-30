"""Tests for checks/pq_ports.py: the application's other TLS and SSH ports.
No Docker."""

import subprocess
import sys
import unittest
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "checks"))

import dockerops  # noqa: E402
import pq_ports  # noqa: E402
import pq_probes  # noqa: E402
import pq_server_role  # noqa: E402
import ssh_kex  # noqa: E402
from pq_probes import Probe  # noqa: E402
from ssh_kex import SshProbe  # noqa: E402

# /proc/net/tcp and /proc/net/tcp6 as the kernel writes them (trimmed).
PROC = """\
  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode
   0: 00000000:20FB 00000000:0000 0A 00000000:00000000 00:00000000 00000000 65534        0 1 1
   1: 00000000:24CB 00000000:0000 0A 00000000:00000000 00:00000000 00000000 65534        0 2 1
   2: 0100007F:1F90 00000000:0000 0A 00000000:00000000 00:00000000 00000000 65534        0 3 1
   3: 0B0012AC:20FB 020012AC:B2C4 01 00000000:00000000 00:00000000 00000000 65534        0 4 1
   4: 0B0012AC:0CEA 00000000:0000 0A 00000000:00000000 00:00000000 00000000 65534        0 5 1
  sl  local_address                         remote_address                        st tx_queue
   0: 00000000000000000000000000000000:20FB 00000000000000000000000000000000:0000 0A 0 0
   1: 00000000000000000000000001000000:2382 00000000000000000000000000000000:0000 0A 0 0
   2: 0000000000000000FFFF00000100007F:2383 00000000000000000000000000000000:0000 0A 0 0
   3: 00000000000000000000000000000000:1A0B 00000000000000000000000000000000:0000 0A 0 0
"""


UDP_HEADER = ("   sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt"
              "   uid  timeout inode ref pointer drops\n")


def tls(group, ok=True):
    return Probe(peer="reference", peer_args=[], handshake_ok=ok, group=group)


class ParseTest(unittest.TestCase):
    def test_listening_ports_outside_loopback(self):
        # 8443 twice (IPv4 and IPv6), 9419, 3306 on one address, 6667 on
        # IPv6; not 8080 (127.0.0.1), 9090 (::1) or 9091 (::ffff:127.0.0.1),
        # and not the established connection.
        self.assertEqual(pq_ports.parse_proc_net_tcp(PROC), [3306, 6667, 8443, 9419])

    def test_udp_sockets(self):
        # 8443 unbound (QUIC); not 53 on loopback, not a connected socket.
        udp = (UDP_HEADER
               + "  10: 00000000:20FB 00000000:0000 07 00000000:00000000 00:00000000 00000000 0 0 1 2 0 0\n"
               + "  11: 0100007F:0035 00000000:0000 07 00000000:00000000 00:00000000 00000000 0 0 1 2 0 0\n"
               + "  12: 0B0012AC:9C40 020012AC:01BB 01 00000000:00000000 00:00000000 00000000 0 0 1 2 0 0\n")
        self.assertEqual(pq_ports.parse_proc_net_tcp(udp, pq_ports.UNBOUND_UDP_STATE), [8443])

    def test_listening_sockets_reads_the_helper_output(self):
        out = ("== tcp\n" + PROC + "== tcp6\n== udp\n" + UDP_HEADER
               + "   1: 00000000:20FB 00000000:0000 07 00000000:00000000 00:00000000 00000000 0 0 1 2 0 0\n"
               + "== udp6\n")
        done = subprocess.CompletedProcess([], 0, out, "")
        with mock.patch.object(dockerops, "docker_run_probe", return_value=done) as run:
            self.assertEqual(pq_ports.listening_sockets("app-1", "ref"),
                             ([3306, 6667, 8443, 9419], [8443]))
        args = run.call_args.args
        self.assertEqual(args[args.index("--network") + 1], "container:app-1")
        self.assertIn("udp6", args[-1])
        for flag in ("--read-only", "no-new-privileges", "65534:65534"):
            self.assertIn(flag, args)
        empty = subprocess.CompletedProcess([], 1, "", "no such container")
        with mock.patch.object(dockerops, "docker_run_probe", return_value=empty), \
                mock.patch.object(dockerops, "log"):
            self.assertIsNone(pq_ports.listening_sockets("app-1", "ref"))


class CheckTest(unittest.TestCase):
    def test_not_reported_without_another_tls_port(self):
        self.assertIsNone(pq_ports.check_other_ports("server", 8443, [], {}, False))
        self.assertIsNone(pq_ports.check_other_ports(
            "server", 8443, ["9090"], {"9090": tls(None, ok=False)}, False))

    def test_classical_port_warns_and_strict_fails(self):
        probes = {"9443": tls("X25519"), "9444": tls("X25519MLKEM768"),
                  "9090": tls(None, ok=False)}
        check = pq_ports.check_other_ports("server", 8443, ["9090", "9443", "9444"], probes,
                                           False)
        self.assertEqual((check.id, check.status), ("server.other-ports", "warn"))
        self.assertIn("port 9443", check.summary)
        self.assertIn("tested port 8443", check.summary)
        self.assertIn("- port 9443: X25519 (no post-quantum group)", check.details)
        self.assertIn("- port 9444: X25519MLKEM768\n", check.details)
        self.assertNotIn("9090", check.details)
        self.assertEqual(check.probe["group"], "X25519")
        strict = pq_ports.check_other_ports("server", 8443, ["9443"], {"9443": tls("X25519")},
                                            True)
        self.assertEqual(strict.status, "fail")

    def test_classical_ports_on_purpose_do_not_warn(self):
        probes = {"9443": tls("X25519"), "9444": tls("X25519MLKEM768"),
                  "8443/udp": tls("X25519")}
        ports = ["9443", "9444", "8443/udp"]
        check = pq_ports.check_other_ports("server", 8443, ports, probes, True,
                                           ("9443", "8443/udp"))
        self.assertEqual(check.status, "pass")
        self.assertEqual("Ports 8443/udp, 9443 keep a classical key exchange on purpose "
                         "(classical-ports in pqassay.yml); every other TLS port of the "
                         "application gives a post-quantum one.", check.summary)
        self.assertIn("- port 9443: X25519 (classical on purpose: classical-ports in "
                      "pqassay.yml)", check.details)
        # No quic-port advice for a QUIC listener kept classical on purpose.
        self.assertNotIn("set 'quic-port", check.details)
        self.assertNotIn("Stale", check.details)
        self.assertEqual(check.probe["classical_on_purpose"], ["8443/udp", "9443"])
        # Another classical port still warns, and the listed one stays labelled.
        probes["9445"] = tls("X25519")
        check = pq_ports.check_other_ports("server", 8443, ports + ["9445"], probes, False,
                                           ("9443",))
        self.assertEqual(check.status, "warn")
        self.assertIn("listens on port 8443/udp, 9445, which", check.summary)
        self.assertNotIn("9443", check.summary)
        self.assertIn("- port 9443: X25519 (classical on purpose", check.details)
        self.assertIn("list it in 'classical-ports' in the server: section", check.details)

    def test_stale_classical_ports(self):
        probes = {"9443": tls("X25519MLKEM768"), "8080": tls(None, ok=False)}
        check = pq_ports.check_other_ports("server", 8443, ["8080", "9443"], probes, False,
                                           ("9443", "8080", "9999"))
        self.assertEqual(check.status, "pass")
        self.assertIn("Some classical-ports entries are stale", check.summary)
        self.assertIn("Stale classical-ports entries in the server: section of pqassay.yml",
                      check.details)
        self.assertIn("8080: it does not answer TLS; 9443: it gives a post-quantum key "
                      "exchange now; 9999: the application does not listen on it.",
                      check.details)
        # Only stale entries, nothing else listening: still reported.
        check = pq_ports.check_other_ports("server", 8443, [], {}, False, ("9443",))
        self.assertEqual((check.status, check.probe), ("pass", {}))
        self.assertIn("no other TLS port", check.summary)
        # A listed port past the probe limit is not called stale.
        ports = [str(p) for p in range(9000, 9000 + pq_ports.MAX_OTHER_PORTS + 1)]
        probes = {p: tls("X25519MLKEM768") for p in ports[:pq_ports.MAX_OTHER_PORTS]}
        check = pq_ports.check_other_ports("server", 8443, ports, probes, False, (ports[-1],))
        self.assertNotIn("Stale", check.details)

    def test_unread_sockets_ignore_classical_ports(self):
        app_probe = mock.patch.object(pq_ports, "probe_other_ports", return_value=(None, {}))
        with app_probe, mock.patch.object(dockerops, "log"):
            self.assertEqual(pq_server_role.other_tls_ports(
                "net", "ref", "app", "host", 8443, False, None, {}, ("9443",)), [])
            self.assertEqual(ssh_kex.other_ssh_ports(
                "net", "ref", "app", "host", 2222, False, {}, ("2200",)), [])

    def test_post_quantum_ports_pass(self):
        check = pq_ports.check_other_ports(
            "server", 8443, ["9443", "9444"],
            {"9443": tls("X25519MLKEM768"), "9444": tls("SecP256r1MLKEM768")}, True)
        self.assertEqual(check.status, "pass")

    def test_ports_past_the_limit_are_listed(self):
        ports = [str(p) for p in range(9000, 9000 + pq_ports.MAX_OTHER_PORTS + 2)]
        probes = {p: tls("X25519MLKEM768") for p in ports[:pq_ports.MAX_OTHER_PORTS]}
        check = pq_ports.check_other_ports("server", 8443, ports, probes, False)
        self.assertIn(f"not probed (more than {pq_ports.MAX_OTHER_PORTS} ports): 9010, 9011",
                      check.details)
        self.assertIn(f"9010 (not probed: more than {pq_ports.MAX_OTHER_PORTS} ports)",
                      pq_ports.other_ports_summary(ports, probes))

    def test_ssh_ports(self):
        classical = SshProbe(peer="openssh-10", peer_args=[], handshake_ok=True,
                             group="curve25519-sha256", server_kex=["curve25519-sha256"])
        no_common = SshProbe(peer="openssh-10", peer_args=[], server_kex=["diffie-hellman-group1-sha1"])
        not_ssh = SshProbe(peer="openssh-10", peer_args=[])
        check = pq_ports.check_other_ports("ssh-server", 2222, ["2223", "2224", "8080"],
                                           {"2223": classical, "2224": no_common,
                                            "8080": not_ssh}, False)
        self.assertEqual((check.id, check.status), ("ssh-server.other-ports", "warn"))
        self.assertIn("- port 2223: curve25519-sha256 (no post-quantum key exchange method)",
                      check.details)
        self.assertIn("- port 2224: no key exchange method in common", check.details)
        self.assertIn("mlkem768x25519-sha256 first", check.details)
        self.assertEqual(pq_ports.other_ports_summary(["2223", "8080"], {"2223": classical,
                                                                         "8080": not_ssh}),
                         "2223 (curve25519-sha256), 8080 (not SSH); listening sockets read "
                         "once, after the probes: a port opened later or only on demand is "
                         "not seen")

    def test_summary_says_what_was_not_seen(self):
        self.assertTrue(pq_ports.other_ports_summary(None, {}).startswith(
            "not judged: the application's listening sockets could not be read"))
        self.assertTrue(pq_ports.other_ports_summary([], {}).startswith("none; "))
        silent = Probe(peer="reference-quic", peer_args=[])
        self.assertIn("8443/udp (not QUIC)", pq_ports.other_ports_summary(
            ["8443/udp"], {"8443/udp": silent}))
        self.assertIn("43182/udp (not QUIC; an ephemeral port, perhaps a client socket)",
                      pq_ports.other_ports_summary(["43182/udp"], {"43182/udp": silent}))

    def test_udp_ports_in_the_ephemeral_range_come_last(self):
        # An unconnected client socket (sendto) looks like a listener.
        seen = []
        with mock.patch.object(pq_ports, "listening_sockets",
                               return_value=([], [43182, 443, 5353])):
            ports, _ = pq_ports.probe_other_ports(
                "app", "ref", 8443, lambda p: None,
                quic_probe=lambda p: seen.append(p) or Probe(peer="q", peer_args=[]))
        self.assertEqual(ports, ["443/udp", "5353/udp", "43182/udp"])

    def test_a_port_that_asks_for_a_client_certificate_is_judged_by_its_group(self):
        # The key exchange is chosen before the certificate is asked for
        # (TLS 1.3): its clients get that group.
        probe = tls("prime256v1")
        probe.client_certificate_requested = True
        check = pq_ports.check_other_ports("server", 8443, ["9443"], {"9443": probe}, False)
        self.assertEqual(check.status, "warn")
        self.assertIn("- port 9443: prime256v1 (no post-quantum group); it asks for a client "
                      "certificate", check.details)
        self.assertIn("9443 (prime256v1, asks for a client certificate)",
                      pq_ports.other_ports_summary(["9443"], {"9443": probe}))


class TlsPortProbeTest(unittest.TestCase):
    def test_bounded_handshake(self):
        out = ("CONNECTED(00000003)\nNegotiated TLS1.3 group: X25519\n"
               "New, TLSv1.3, Cipher is TLS_AES_256_GCM_SHA384\n")
        done = subprocess.CompletedProcess([], 0, out, "")
        with mock.patch.object(dockerops, "docker_run_probe", return_value=done) as run:
            probe = pq_ports.run_tls_port_probe("net", "ref", "app-under-test", 9443)
        self.assertEqual((probe.handshake_ok, probe.group), (True, "X25519"))
        args = run.call_args.args
        self.assertEqual(args[args.index("--entrypoint") + 1:args.index("s_client")],
                         ("timeout", "ref", str(pq_ports.TLS_PORT_TIMEOUT_S), "openssl"))
        self.assertIn("app-under-test:9443", args)


    def test_starttls_upgrade_after_no_tls(self):
        ok = subprocess.CompletedProcess([], 0, (
            "CONNECTED(00000003)\nNegotiated TLS1.3 group: X25519\n"
            "New, TLSv1.3, Cipher is TLS_AES_256_GCM_SHA384\n"), "")
        # An SMTP server answers a ClientHello with its greeting, not TLS.
        no_tls = subprocess.CompletedProcess([], 1, "CONNECTED(00000003)\n", (
            "error:0A00010B:SSL routines:ssl3_get_record:wrong version number\n"))

        def greeting(raw):
            # What the greeting container prints: the server's raw first
            # line, quoted by the real server_greeting.
            return subprocess.CompletedProcess([], 0, raw, "")

        def run(outcomes, port=25, starttls="smtp"):
            with mock.patch.object(dockerops, "docker_run_probe",
                                   side_effect=outcomes) as docker_run:
                probe = pq_ports.run_tls_port_probe("net", "ref", "mail", port, starttls)
            return probe, [c.args for c in docker_run.call_args_list]

        probe, calls = run([no_tls, greeting("220 mail.example.com ESMTP\r\n"), ok])
        self.assertEqual((probe.handshake_ok, probe.group), (True, "X25519"))
        self.assertEqual(probe.peer_args, ["-starttls", "smtp"])
        self.assertNotIn("-starttls", calls[0])
        self.assertEqual(calls[2][-2:], ("-starttls", "smtp"))
        probe, _ = run([no_tls, greeting("220-mx.example.com ESMTP postscreen\r\n"), ok])
        self.assertEqual(probe.peer_args, ["-starttls", "smtp"])
        # Dovecot's IMAP greeting, whose "*" and "[" the quoting replaces.
        probe, _ = run([no_tls, greeting("* OK [CAPABILITY IMAP4rev1 STARTTLS] Dovecot ready."
                                         "\r\n"), ok], 143, "imap")
        self.assertEqual(probe.peer_args, ["-starttls", "imap"])
        # A port that speaks TLS from the first byte gets nothing more.
        probe, calls = run([ok])
        self.assertEqual((len(calls), probe.peer_args), (1, []))
        # Another protocol's greeting: no second handshake.
        probe, calls = run([no_tls, greeting("SSH-2.0-OpenSSH_10.2\r\n")], port=2222)
        self.assertEqual((len(calls), probe.peer_args, probe.handshake_ok), (2, [], False))
        # No greeting within the read (a server that greets late on purpose,
        # or an HTTP or silent port): the upgrade is still tried.
        probe, calls = run([no_tls, greeting(""), ok])
        self.assertEqual((len(calls), probe.peer_args), (3, ["-starttls", "smtp"]))
        # The upgrade fails too: the first probe is kept ("not TLS").
        probe, calls = run([no_tls, greeting(""), no_tls], port=8080)
        self.assertEqual((len(calls), probe.peer_args), (3, []))
        # PostgreSQL waits for the client: upgraded without reading a greeting.
        probe, calls = run([no_tls, ok], 5433, "postgres")
        self.assertEqual((len(calls), probe.peer_args), (2, ["-starttls", "postgres"]))
        # Without starttls no upgrade is tried.
        probe, calls = run([no_tls], starttls=None)
        self.assertEqual(len(calls), 1)

    def test_upgraded_port_is_labelled(self):
        probe = Probe(peer="reference", peer_args=["-starttls", "smtp"], handshake_ok=True,
                      group="X25519")
        check = pq_ports.check_other_ports("server", 587, ["25"], {"25": probe}, False)
        self.assertEqual(check.status, "warn")
        self.assertIn("- port 25 (STARTTLS smtp): X25519 (no post-quantum group)",
                      check.details)
        self.assertTrue(pq_ports.other_ports_summary(["25"], {"25": probe}).startswith(
            "25 (X25519, STARTTLS smtp); "))


class RoleTest(unittest.TestCase):
    def test_server_role_probes_every_other_port_with_its_name(self):
        seen = []

        def probe(network, image, host, port, starttls=None):
            self.assertEqual(starttls, "smtp")
            seen.append((network, host, port))
            return tls("X25519" if port == 9443 else None, ok=port == 9443)

        def quic(network, image, host, port, args):
            seen.append(("quic", host, port))
            return Probe(peer="reference-quic", peer_args=["-quic"], handshake_ok=True,
                         group="X25519MLKEM768")

        with mock.patch.object(pq_ports, "listening_sockets",
                               return_value=([8443, 9443, 9901], [8443, 9443])), \
                mock.patch.object(pq_ports, "run_tls_port_probe", side_effect=probe), \
                mock.patch.object(pq_probes, "run_quic_probe", side_effect=quic), \
                mock.patch.object(dockerops, "log"):
            environment: dict = {}
            [check] = pq_server_role.other_tls_ports("net", "ref", "app", "app.example.com",
                                                     8443, False, quic_port=9443,
                                                     environment=environment, starttls="smtp")
        # UDP 8443 is not the quic-port, so it is probed with QUIC.
        self.assertEqual(sorted(seen, key=str), sorted([
            ("net", "app.example.com", 9443), ("net", "app.example.com", 9901),
            ("quic", "app.example.com", 8443)], key=str))
        self.assertEqual(check.status, "warn")
        self.assertIn("- port 8443/udp (QUIC): X25519MLKEM768\n", check.details)
        self.assertIn("set 'quic-port: 8443'", check.details)
        self.assertTrue(environment["server_other_ports"].startswith(
            "9443 (X25519), 9901 (not TLS), 8443/udp (X25519MLKEM768); "))
        # Sockets that could not be read: no check, but the report says so.
        with mock.patch.object(pq_ports, "listening_sockets", return_value=None), \
                mock.patch.object(dockerops, "log"):
            self.assertEqual(pq_server_role.other_tls_ports("net", "ref", "app", "h", 8443,
                                                            False, environment=environment), [])
        self.assertTrue(environment["server_other_ports"].startswith("not judged"))

    def test_ssh_server_role_probes_other_ports(self):
        seen = []

        def probe(network, image, peer, host, port, args):
            seen.append((image, host, port, args))
            return SshProbe(peer=peer, peer_args=args, handshake_ok=True,
                            group="curve25519-sha256", server_kex=["curve25519-sha256"])

        with mock.patch.object(pq_ports, "listening_sockets", return_value=([22, 2222], [68])), \
                mock.patch.object(ssh_kex, "run_ssh_probe", side_effect=probe), \
                mock.patch.object(dockerops, "log"):
            environment: dict = {}
            [check] = ssh_kex.other_ssh_ports("net", "modern", "app", "host", 2222, True,
                                              environment)
        self.assertEqual(seen, [("modern", "host", 22, [])])
        self.assertIn("22 (curve25519-sha256)", environment["ssh_server_other_ports"])
        self.assertEqual((check.id, check.status), ("ssh-server.other-ports", "fail"))


if __name__ == "__main__":
    unittest.main()
