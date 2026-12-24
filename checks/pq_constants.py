"""Constants shared by pqassay's checks: the post-quantum and classical
groups, the reference peer images, the TLS peer matrices, the time limits,
the patterns that find configuration lines, and the name and port of the
reference server that client-role applications connect to.

Moved out of pqassay.py unchanged; pqassay.py re-exports every name, so
`pqassay.HYBRID_GROUP` and the other names keep working. Nothing here is
changed at run time: code that needs a different value takes it as an
argument, so tests patch the functions that use these names, not the names.
"""

from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path

__all__ = [
    "APP_MEMORY_LIMIT_MB",
    "MAX_MEMORY_MB",
    "MAX_TOTAL_MEMORY_MB",
    "HYBRID_GROUP",
    "OTHER_HYBRID_GROUPS",
    "PURE_MLKEM_GROUPS",
    "POLICY_GROUPS",
    "POLICY_SIGNATURES",
    "CLASSICAL_SIGALGS",
    "CLASSICAL_GROUPS",
    "REPO_ROOT",
    "REPORT_MARKER",
    "REFERENCE_REGISTRY",
    "ReferenceImage",
    "REFERENCE_IMAGES",
    "SSH_PEER_NAMES",
    "PEER_IMAGE_PREFIX",
    "PeerProfile",
    "SERVER_PEER_PROFILES",
    "CLIENT_PEER_PROFILES",
    "PROBE_TIMEOUT_S",
    "READY_TIMEOUT_S",
    "READY_ATTEMPT_TIMEOUT_S",
    "MAX_STARTUP_TIMEOUT_S",
    "CONFIG_HINT_PATTERNS",
    "CONTEXT_HINT_PATTERNS",
    "HINT_FILE_NAMES",
    "HINT_FILE_SUFFIXES",
    "SERVER_HOST",
    "SERVER_PORT",
    "APP_TIMED_OUT",
]

HYBRID_GROUP = "X25519MLKEM768"
# Other post-quantum groups OpenSSL 3.5 implements. When the application does
# not accept HYBRID_GROUP, pqassay tries each of these to explain why.
OTHER_HYBRID_GROUPS = ("SecP256r1MLKEM768", "SecP384r1MLKEM1024")
PURE_MLKEM_GROUPS = ("MLKEM768", "MLKEM1024")
# Groups a policy may require (pqassay.yml "require-group"). HYBRID_GROUP is
# checked anyway; the others are what policies such as CNSA 2.0 (ML-KEM-1024)
# or a FIPS-only stack (NIST curves) ask for.
POLICY_GROUPS = (HYBRID_GROUP, *OTHER_HYBRID_GROUPS, *PURE_MLKEM_GROUPS)
# Handshake signatures a policy may require (pqassay.yml "require-signature"),
# by their TLS 1.3 SignatureScheme names (draft-ietf-tls-mldsa), which are
# also OpenSSL's names. CNSA 2.0 asks for ML-DSA-87.
POLICY_SIGNATURES = ("mldsa44", "mldsa65", "mldsa87")
# TLS 1.3 signature algorithms without ML-DSA, for the certificate fallback
# probe: an OpenSSL 3.5 client that cannot verify ML-DSA signatures.
CLASSICAL_SIGALGS = ":".join((
    "ECDSA+SHA256", "ECDSA+SHA384", "ECDSA+SHA512", "ed25519", "ed448",
    "rsa_pss_rsae_sha256", "rsa_pss_rsae_sha384", "rsa_pss_rsae_sha512",
    "rsa_pss_pss_sha256", "rsa_pss_pss_sha384", "rsa_pss_pss_sha512",
    "RSA+SHA256", "RSA+SHA384", "RSA+SHA512",
))
# Groups a TLS stack may legitimately use for a classical fallback.
CLASSICAL_GROUPS = {
    "X25519", "X448", "secp256r1", "prime256v1", "P-256", "secp384r1",
    "P-384", "secp521r1", "P-521", "ffdhe2048", "ffdhe3072", "ffdhe4096",
    "ffdhe6144", "ffdhe8192", "brainpoolP256r1tls13", "brainpoolP384r1tls13",
    "brainpoolP512r1tls13",
}
REPO_ROOT = Path(__file__).resolve().parent.parent
REPORT_MARKER = "<!-- pqassay-report -->"
# Prebuilt reference images, published by .github/workflows/publish-reference.yml.
# The tag is derived from the build directory's content, so a pulled image
# always matches the Dockerfile in this checkout; if no such tag exists, the image is
# built locally instead.
REFERENCE_REGISTRY = "ghcr.io/roei10101/pqassay"


@dataclass(frozen=True)
class ReferenceImage:
    """A reference peer image: built from reference/<directory>, optionally
    from one named stage (target) of a multi-stage Dockerfile."""

    directory: str
    target: str | None = None

    @property
    def name(self) -> str:
        """Image name in the registry (the target, or else the directory)."""
        return self.target or self.directory


REFERENCE_IMAGES = {
    "reference": ReferenceImage("openssl-3.5"),
    "legacy": ReferenceImage("legacy"),
    # Peer matrix: TLS stacks other than OpenSSL, each wrapped in a small
    # "tls-probe" program that prints one JSON line per handshake.
    "go-tls": ReferenceImage("go-tls"),
    "rustls": ReferenceImage("rustls"),
    "java27": ReferenceImage("java", "java27"),
    "java21": ReferenceImage("java", "java21"),
    "boringssl": ReferenceImage("boringssl"),
    "openssl-4.1": ReferenceImage("openssl-4.1"),
    # QUIC (HTTP/3): quic-go, used only when pqassay.yml sets quic-port.
    "quic-go": ReferenceImage("quic-go"),
    # gRPC client role (pqassay.yml client "grpc: true"): grpc-go server.
    "grpc-go": ReferenceImage("grpc-go"),
    # SSH: OpenSSH clients (and, for the SSH client role, servers).
    "openssh-10": ReferenceImage("openssh-10"),
    "openssh-9.6": ReferenceImage("openssh-9.6"),
    "openssh-8.9": ReferenceImage("openssh-8.9"),
    "go-ssh": ReferenceImage("go-ssh"),
    "dropbear-2025": ReferenceImage("ssh-relay", "dropbear-2025"),
    "dropbear-2020": ReferenceImage("ssh-relay", "dropbear-2020"),
    "putty-0.83": ReferenceImage("ssh-relay", "putty-0.83"),
    "libssh-0.12": ReferenceImage("libssh", "libssh-0.12"),
    "libssh-0.11": ReferenceImage("libssh", "libssh-0.11"),
}
SSH_PEER_NAMES = ("openssh-10", "openssh-9.6", "openssh-8.9", "go-ssh", "dropbear-2025",
                  "dropbear-2020", "putty-0.83", "libssh-0.12", "libssh-0.11")
# Local tag prefix for the peer matrix images ("pqassay/peer:go-tls", ...).
PEER_IMAGE_PREFIX = "pqassay/peer:"


@dataclass(frozen=True)
class PeerProfile:
    """One peer of the matrix: a TLS stack and how it is configured.

    In SERVER_PEER_PROFILES the peer is a client and the application is the
    server; in CLIENT_PEER_PROFILES the peer is a server. expects is what a
    correctly migrated application must end up with against this peer:
    "hybrid" (the peer supports X25519MLKEM768, so it must be used) or
    "classical" (the peer has no post-quantum support, so the application
    must still connect, over TLS 1.3 with a classical group).
    """

    id: str
    image: str                   # key in REFERENCE_IMAGES
    label: str
    expects: str                 # "hybrid" or "classical"
    why: str                     # why this client is in the matrix
    args: tuple[str, ...] = ()
    env: tuple[str, ...] = ()    # KEY=VALUE pairs for the peer container


# The server-role peer matrix. A single reference client cannot soundly
# gate a migration: TLS stacks differ in the groups they implement, the key
# shares they send first and how they handle a HelloRetryRequest. Each
# profile below is here because it behaves differently from the OpenSSL
# peers in at least one of these ways.
SERVER_PEER_PROFILES = [
    PeerProfile(
        id="go-default", image="go-tls", expects="hybrid",
        label="Go crypto/tls client, default settings",
        why="Go has offered X25519MLKEM768 by default since Go 1.24; much server-to-server "
            "and API traffic is Go."),
    PeerProfile(
        id="go-classical", image="go-tls", expects="classical",
        label="Go crypto/tls client without PQC (GODEBUG=tlsmlkem=0)",
        env=("GODEBUG=tlsmlkem=0",),
        why="A Go program that has not migrated. Go implements only X25519, P-256, P-384 "
            "and P-521, and its first key share is P-384."),
    PeerProfile(
        id="go-nist-only", image="go-tls", expects="classical",
        label="Go crypto/tls client with NIST curves only (P-256, P-384)",
        args=("-groups", "secp256r1:secp384r1"),
        why="Clients in FIPS mode and many embedded and hardware TLS stacks offer only NIST "
            "curves: X25519 was not approved for FIPS 140 before SP 800-186 (2023), and "
            "many validated modules still lack it. A server whose only classical group is "
            "X25519 locks them out."),
    PeerProfile(
        id="go-split-clienthello", image="go-tls", expects="hybrid",
        label="Go crypto/tls client, ClientHello in two TCP segments",
        args=("-split-first-write", "200"),
        why="A hybrid ClientHello is about 1.5 KB (1.8 KB from Chrome), so on real networks "
            "it often arrives in two TCP segments. Servers, proxies and SNI routers that "
            "expect the whole ClientHello from one read drop these clients (tldr.fail). "
            "This client sends its first 200 bytes, pauses 200 ms, then sends the rest."),
    PeerProfile(
        id="rustls-default", image="rustls", expects="hybrid",
        label="rustls client, default settings (aws-lc-rs)",
        why="rustls sends a key share for X25519MLKEM768 only, so a server without the "
            "hybrid group must complete a HelloRetryRequest."),
    PeerProfile(
        id="rustls-classical", image="rustls", expects="classical",
        label="rustls client without PQC (X25519, P-256, P-384)",
        args=("-groups", "X25519:secp256r1:secp384r1"),
        why="A rustls program that has not migrated. rustls implements no X448 or "
            "finite-field (ffdhe) groups."),
    PeerProfile(
        id="java27-default", image="java27", expects="hybrid",
        label="Java 27 client, default settings",
        why="Java 27 offers X25519MLKEM768 first by default (JEP 527)."),
    PeerProfile(
        id="java21-default", image="java21", expects="classical",
        label="Java 21 LTS client (no PQC)",
        why="Java 21 is the most widely deployed JDK and has no post-quantum TLS groups."),
    PeerProfile(
        id="boringssl-default", image="boringssl", expects="hybrid",
        label="BoringSSL client, default settings (as in Chrome)",
        why="BoringSSL is the TLS library of Chrome and Android. It sends key shares for "
            "X25519MLKEM768 and X25519."),
    PeerProfile(
        id="boringssl-classical", image="boringssl", expects="classical",
        label="BoringSSL client without PQC (X25519, P-256, P-384)",
        args=("-groups", "X25519:P-256:P-384"),
        why="BoringSSL's groups before post-quantum key exchange, as used by browsers that "
            "have not enabled it. BoringSSL implements no X448 or ffdhe groups."),
    PeerProfile(
        id="openssl41-default", image="openssl-4.1", expects="hybrid",
        label="OpenSSL 4.1 client, default settings",
        why="The newest OpenSSL series, built from the upstream release. The main reference "
            "stays on the 3.5 LTS; this client checks the application against defaults that "
            "will reach distributions and runtimes next."),
]

# The client-role peer matrix: the same TLS stacks as servers. They differ in
# whose preference wins and in when they send a HelloRetryRequest, which
# exercises paths of the application's TLS client that the OpenSSL servers
# do not.
CLIENT_PEER_PROFILES = [
    PeerProfile(
        id="go-default", image="go-tls", expects="hybrid",
        label="Go crypto/tls server, default settings",
        why="A Go server prefers X25519MLKEM768 over the client's order and asks for it "
            "with a HelloRetryRequest if the client sent no hybrid key share."),
    PeerProfile(
        id="go-classical", image="go-tls", expects="classical",
        label="Go crypto/tls server without PQC (GODEBUG=tlsmlkem=0)",
        env=("GODEBUG=tlsmlkem=0",),
        why="A Go server that has not migrated. It implements only X25519, P-256, P-384 "
            "and P-521."),
    PeerProfile(
        id="rustls-default", image="rustls", expects="hybrid",
        label="rustls server, default settings (aws-lc-rs)",
        why="rustls servers follow their own order (X25519MLKEM768, P-384, X25519, P-256) "
            "and use a HelloRetryRequest to get it."),
    PeerProfile(
        id="rustls-classical", image="rustls", expects="classical",
        label="rustls server without PQC (X25519, P-256, P-384)",
        args=("-groups", "X25519:secp256r1:secp384r1"),
        why="A rustls server that has not migrated. rustls implements no X448 or "
            "finite-field (ffdhe) groups."),
    PeerProfile(
        id="java27-default", image="java27", expects="hybrid",
        label="Java 27 server, default settings",
        why="A Java 27 server supports X25519MLKEM768 (JEP 527) and follows the client's "
            "order of groups."),
    PeerProfile(
        id="java21-default", image="java21", expects="classical",
        label="Java 21 LTS server (no PQC)",
        why="Java 21 is the most widely deployed JDK and has no post-quantum TLS groups."),
    PeerProfile(
        id="boringssl-default", image="boringssl", expects="hybrid",
        label="BoringSSL server, default settings",
        why="BoringSSL servers (Google front ends, Cloudflare and others use it) prefer "
            "X25519MLKEM768 and ask for it with a HelloRetryRequest."),
    PeerProfile(
        id="boringssl-classical", image="boringssl", expects="classical",
        label="BoringSSL server without PQC (X25519, P-256, P-384)",
        args=("-groups", "X25519:P-256:P-384"),
        why="A BoringSSL server that has not migrated. BoringSSL implements no X448 or "
            "ffdhe groups."),
    PeerProfile(
        id="openssl41-default", image="openssl-4.1", expects="hybrid",
        label="OpenSSL 4.1 server, default settings",
        why="The newest OpenSSL series, built from the upstream release. Like OpenSSL 3.5 it "
            "puts X25519MLKEM768 in its own preference tuple and asks for it with a "
            "HelloRetryRequest if the client sent no hybrid key share."),
]
PROBE_TIMEOUT_S = 30
# Default wait for a server to accept TCP connections (pqassay.yml
# "startup-timeout"). 30 s was too short on a busy shared runner: a MariaDB
# first-run initialisation, plus a container start for every readiness
# attempt, went past it while a large image built on the same machine. The
# checks start as soon as the port accepts connections, so a quick server
# loses nothing; only a server that never listens is reported later.
READY_TIMEOUT_S = 60
# One readiness attempt (a TCP connection from a throwaway container).
READY_ATTEMPT_TIMEOUT_S = 20
# Upper bound for pqassay.yml "startup-timeout": long enough for a JVM or a
# server that loads data on start, short enough that a server that never
# listens still fails within the job's time.
MAX_STARTUP_TIMEOUT_S = 600
# Memory of every application and service container (docker run --memory).
# /tmp is a tmpfs, so files written there count against it too.
APP_MEMORY_LIMIT_MB = 512
# Upper bounds for pqassay.yml "memory-mb", an explicit exception for a
# heavy application or service: one container, and the application and its
# services together. A standard GitHub-hosted runner for a private
# repository has 8 GB of memory (16 GB for a public one, checked
# 2026-12-24): 4 GB for the containers under test leaves the rest for the
# runner, Docker, the reference peers and pqassay itself.
MAX_MEMORY_MB = 2048
MAX_TOTAL_MEMORY_MB = 4096

# Source patterns that usually configure TLS key exchange groups or SSH key
# exchange methods. Used only to point the reader at likely relevant lines;
# never to decide pass/fail.
CONFIG_HINT_PATTERNS = [
    r"set1_groups", r"set1_curves", r"set_groups", r"Groups\s*=",
    r"supportedGroupsTLS13\s*=",
    r"Curves\s*=", r"-groups\b", r"-curves\b", r"ssl_ecdh_curve",
    r"ssl_conf_command\s+Groups", r"[Cc]urvePreferences", r"ecdh_curve", r"ecdhCurve",
    r"SSLOpenSSLConfCmd\s+(Groups|Curves)", r"SSL_OP_CIPHER_SERVER_PREFERENCE",
    r"ServerPreference", r"\bTLS_GROUPS\b",
    # Erlang/OTP ssl (Elixir, Erlang): TLS 1.3 groups and TLS 1.2 curves.
    r"supported_groups", r"\beccs\b",
    # PostgreSQL 18+ postgresql.conf.
    r"\bssl_groups\b",
    # OpenLDAP slapd.conf / cn=config.
    r"\bTLSECName\b",
    # Dovecot ssl_curve_list.
    r"\bssl_curve_list\b",
    # A quoted OpenSSL group list in any language, e.g. "X25519:P-256".
    r'"[^"\n]*\b(?:X25519|X448|P-256|P-384|P-521|prime256v1|secp256r1|secp384r1)'
    r'\s*[:/]\s*[A-Za-z]',
    # Go's GODEBUG switch for its hybrid group.
    r"\btlsmlkem\b",
    # Redis / Valkey redis.conf.
    r"^\s*tls-protocols\s",
    # Caddyfile "curves" subdirective and HAProxy "curves" bind option.
    r"^\s*curves\s", r"\scurves\s+[A-Za-z]",
    # SSH: OpenSSH/Dropbear config, Go x/crypto/ssh, libssh, paramiko, Apache MINA.
    r"KexAlgorithms", r"KeyExchanges", r"SSH_BIND_OPTIONS_KEY_EXCHANGE",
    r"SSH_OPTIONS_KEY_EXCHANGE", r"disabled_algorithms", r"setKeyExchangeFactories",
]
# Settings around the key exchange that a fix can change, listed after the
# key-exchange lines above: the first hint is where code scanning puts every
# alert, and "ssl_protocols TLSv1.3" next to a flat group list is not the
# line to fix.
CONTEXT_HINT_PATTERNS = [
    # Settings that cap TLS below 1.3, where post-quantum key exchange
    # cannot happen: nginx (also proxy_ssl_protocols), Apache, Go, Python
    # and OpenSSL.
    r"ssl_protocols\b", r"\bSSLProtocol\b", r"\bMaxVersion\b", r"\bmaximum_version\b",
    r"set_max_proto_version", r"\bMaxProtocol\b",
    # PostgreSQL turning ssl on (postgresql.conf "ssl = on", or "-c ssl=on" on
    # its command line): without ssl_groups next to it, its default list
    # leaves the hybrid out.
    r"\bssl\s*=\s*['\"]?(?:on|true|yes|1)\b",
    # lighttpd turning TLS on, and its OpenSSL command list: up to 1.4.82,
    # without a Curves command there, lighttpd sets a classical list.
    r'\bssl\.engine\s*=\s*"enable"', r"\bssl\.openssl\.ssl-conf-cmd\b",
    # nghttpx started from a Dockerfile, and its groups setting: without
    # one, nghttpx sets a classical list (X25519:P-256:P-384:P-521).
    r"^\s*(?:CMD|ENTRYPOINT)\s.*\bnghttpx\b", r"^\s*(?:groups|ecdh-curves)\s*=",
]
# Files without a suffix that are worth searching.
HINT_FILE_NAMES = {"Dockerfile", "sshd_config", "ssh_config", "Caddyfile"}
HINT_FILE_SUFFIXES = {
    ".c", ".h", ".cc", ".cpp", ".hpp", ".go", ".rs", ".py", ".java", ".kt",
    ".js", ".mjs", ".cjs", ".ts", ".rb", ".php", ".cs", ".ex", ".exs", ".erl",
    ".pl", ".pm", ".hs",
    ".conf", ".cnf", ".cfg", ".ini", ".ldif",
    ".yml", ".yaml", ".toml", ".json", ".sh", ".env",
}

# Name and port of the reference server that a client-role application
# connects to, on the run's internal network.
SERVER_HOST = "pqassay-server"
SERVER_PORT = 4433
# run_client_app's exit code for an application that was stopped because it
# did not exit within PROBE_TIMEOUT_S.
APP_TIMED_OUT = -1
