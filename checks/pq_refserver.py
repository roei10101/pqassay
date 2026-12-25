"""Reference servers for client-role probes: the OpenSSL s_server with
-trace and the peer matrix servers, waiting until they listen, and the
throwaway CA, server and client certificates they and mTLS mode use.

Moved out of pqassay.py unchanged. pqassay.py re-exports every name; tests
patch wait_for_listening_server and make_server_certificate as
pq_refserver.<name>.
"""

from __future__ import annotations

import os
import tempfile
import time
from pathlib import Path

import dockerops
from pq_constants import READY_TIMEOUT_S, SERVER_HOST, SERVER_PORT, PeerProfile
from pq_errors import InfraError
from pq_probes import MTLS_IDENTITIES, peer_image_tag

__all__ = [
    "wait_for_listening_server",
    "reference_aliases",
    "start_openssl_trace_server",
    "start_peer_server",
    "EC_P256_KEY",
    "make_server_certificate",
    "mtls_server_args",
    "make_client_certificates",
]


def wait_for_listening_server(name: str) -> None:
    """Wait until s_server prints ACCEPT, without opening a connection to it.

    A TCP readiness probe would show up in the trace as a broken handshake.
    """
    deadline = time.monotonic() + READY_TIMEOUT_S
    while time.monotonic() < deadline:
        logs = dockerops.docker("logs", name, check=False)
        if "ACCEPT" in logs.stdout + logs.stderr:
            return
        state = dockerops.docker("inspect", "--format", "{{.State.Running}}", name, check=False)
        if state.stdout.strip() != "true":
            raise InfraError("the reference server exited during start-up:\n"
                             + (logs.stdout + logs.stderr).strip()[-2000:])
        time.sleep(0.2)
    raise InfraError(f"the reference server did not start within {READY_TIMEOUT_S} seconds")


def reference_aliases(host: str = SERVER_HOST) -> list[str]:
    """docker run arguments that name a client-role reference server on its
    network: SERVER_HOST, and host when the client section's server-name
    sets another one."""
    names = [SERVER_HOST, *([host] if host != SERVER_HOST else [])]
    return [arg for name in names for arg in ("--network-alias", name)]


def start_openssl_trace_server(network: str, name: str, peer_image: str,
                               server_args: list[str], server_dir: Path,
                               host: str = SERVER_HOST) -> None:
    """Start the OpenSSL reference server of a client-role probe (s_server
    with -trace, so that the offered and negotiated groups can be read from
    its logs) and wait until it listens."""
    dockerops.docker("run", "--detach", "--name", name, "--network", network,
                     *reference_aliases(host), "--cap-drop", "ALL",
                     "--security-opt", "no-new-privileges",
                     "--volume", f"{server_dir}:/pqassay:ro",
                     # s_server writes its trace through stdio; without stdbuf the end of
                     # the handshake stays in the buffer and never reaches the logs.
                     "--entrypoint", "stdbuf", peer_image, "-o0", "-e0", "openssl",
                     "s_server", "-accept", str(SERVER_PORT), "-www", "-trace",
                     "-cert", "/pqassay/cert.pem", "-key", "/pqassay/key.pem", *server_args,
                     timeout=60)
    wait_for_listening_server(name)


def start_peer_server(network: str, name: str, profile: PeerProfile, server_dir: Path,
                      host: str = SERVER_HOST) -> None:
    """Start the peer matrix server of a client-role probe (it prints one
    JSON line per connection) and wait until it listens."""
    env_args = [arg for pair in profile.env for arg in ("--env", pair)]
    dockerops.docker("run", "--detach", "--name", name, "--network", network,
                     *reference_aliases(host), "--cap-drop", "ALL",
                     "--security-opt", "no-new-privileges", "--read-only", "--tmpfs", "/tmp",
                     "--volume", f"{server_dir}:/pqassay:ro", *env_args,
                     peer_image_tag(profile.image), "-accept", str(SERVER_PORT),
                     "-cert", "/pqassay/cert.pem", "-key", "/pqassay/key.pem", *profile.args,
                     timeout=60)
    wait_for_listening_server(name)


EC_P256_KEY = ("ec", "-pkeyopt", "ec_paramgen_curve:P-256")


def make_server_certificate(ref_image: str, server_dir: Path, ca_dir: Path,
                            host: str = SERVER_HOST,
                            key: tuple[str, ...] = EC_P256_KEY) -> None:
    """Create a throwaway CA and a server certificate for host it signed,
    both with the key type in key (`openssl req -newkey` arguments; P-256 by
    default).

    The client trusts the CA (ca_dir/ca.pem); the reference servers use the
    server certificate (server_dir/cert.pem, key.pem). A single self-signed
    certificate would be simpler, but webpki (rustls) rightly rejects a CA
    certificate used as the server's own ("CaUsedAsEndEntity"), and OpenSSL
    marks a self-signed `req -x509` certificate as a CA.
    """
    with tempfile.TemporaryDirectory(prefix="pqassay-ca-") as tmp:
        # The CA key stays out of every container but these two.
        run_as = ["run", "--rm", "--network", "none", "--user", f"{os.getuid()}:{os.getgid()}",
                  "--volume", f"{tmp}:/ca", "--volume", f"{server_dir}:/out", ref_image]
        dockerops.docker(*run_as, "req", "-x509", "-newkey", *key,
                         "-nodes", "-keyout", "/ca/ca-key.pem", "-out", "/ca/ca.pem", "-days", "2",
                         "-subj", "/CN=pqassay throwaway test CA",
                         # Python 3.13+ verifies with VERIFY_X509_STRICT by default,
                         # which rejects a CA certificate without a key usage
                         # extension ("CA cert does not include key usage extension").
                         "-addext", "basicConstraints=critical,CA:TRUE",
                         "-addext", "keyUsage=critical,keyCertSign,cRLSign", timeout=60)
        dockerops.docker(*run_as, "req", "-x509", "-CA", "/ca/ca.pem",
                         "-CAkey", "/ca/ca-key.pem", "-newkey", *key, "-nodes",
                         "-keyout", "/out/key.pem", "-out", "/out/cert.pem", "-days", "2",
                         "-subj", f"/CN={host}", "-addext", f"subjectAltName=DNS:{host}",
                         "-addext", "basicConstraints=critical,CA:FALSE",
                         "-addext", "keyUsage=critical,digitalSignature",
                         "-addext", "extendedKeyUsage=serverAuth", timeout=60)
        (ca_dir / "ca.pem").write_bytes((Path(tmp) / "ca.pem").read_bytes())
    (server_dir / "key.pem").chmod(0o644)  # read by the peer containers' own users


def mtls_server_args(identity: str) -> list[str]:
    """s_server arguments that require a client certificate from the
    throwaway client CA of identity (see make_client_certificates)."""
    return ["-Verify", "1", "-verify_return_error",
            "-CAfile", f"/pqassay/client-ca-{identity}.pem"]


def make_client_certificates(ref_image: str, client_dir: Path, app_dir: Path) -> None:
    """Create the throwaway client certificates for mTLS mode.

    For each MTLS_IDENTITIES entry: a CA and a client certificate it signed,
    both with that key type, in client_dir/<identity>/{cert,key}.pem. The
    application gets every CA in app_dir/client-ca.pem
    ($PQASSAY_CLIENT_CA_FILE), so a server that rejects the ML-DSA client
    does so by choice (or for lack of support), not for want of a trust
    anchor. Each CA is also written alone, as app_dir/client-ca-<identity>.pem
    (the client role's reference servers trust one at a time).
    """
    cas = []
    for identity, key in MTLS_IDENTITIES.items():
        out = client_dir / identity
        out.mkdir()
        with tempfile.TemporaryDirectory(prefix="pqassay-client-ca-") as tmp:
            run_as = ["run", "--rm", "--network", "none",
                      "--user", f"{os.getuid()}:{os.getgid()}",
                      "--volume", f"{tmp}:/ca", "--volume", f"{out}:/out", ref_image]
            dockerops.docker(*run_as, "req", "-x509", "-newkey", *key, "-nodes",
                             "-keyout", "/ca/ca-key.pem", "-out", "/ca/ca.pem", "-days", "2",
                             "-subj", f"/CN=pqassay throwaway client CA ({identity})", timeout=60)
            dockerops.docker(*run_as, "req", "-x509", "-CA", "/ca/ca.pem",
                             "-CAkey", "/ca/ca-key.pem", "-newkey", *key, "-nodes",
                             "-keyout", "/out/key.pem", "-out", "/out/cert.pem", "-days", "2",
                             "-subj", f"/CN=pqassay test client ({identity})",
                             "-addext", "basicConstraints=critical,CA:FALSE",
                             "-addext", "extendedKeyUsage=clientAuth", timeout=60)
            cas.append((Path(tmp) / "ca.pem").read_bytes())
        (app_dir / f"client-ca-{identity}.pem").write_bytes(cas[-1])
        (out / "key.pem").chmod(0o644)  # read by the probe containers' own users
    (app_dir / "client-ca.pem").write_bytes(b"".join(cas))
    (app_dir / "client-ca.pem").chmod(0o644)
