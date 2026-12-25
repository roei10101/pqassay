"""pqassay.yml: the role, endpoint and upstream data classes, the YAML
subset parser, every key's validation (sandbox exceptions, env, command,
image references, profiles, STARTTLS, hosts and paths) and load_config.

Moved out of pqassay.py unchanged; pqassay.py re-exports every name.
"""

from __future__ import annotations

import contextlib
import difflib
import os
import re
import shlex
import shutil
import tempfile
from dataclasses import dataclass, field, replace
from pathlib import Path

from dockerops import _LIVE_DIRS, _LIVE_LOCK
from pq_constants import (APP_MEMORY_LIMIT_MB, HYBRID_GROUP, MAX_MEMORY_MB,
                          MAX_STARTUP_TIMEOUT_S, MAX_TOTAL_MEMORY_MB, POLICY_GROUPS,
                          POLICY_SIGNATURES, READY_TIMEOUT_S)
import pq_dockerfile
from pq_errors import ConfigError, InfraError

__all__ = [
    "_load_services",
    "_load_service",
    "_is_service_key",
    "MAX_SERVICES",
    "SERVICE_KEYS",
    "SERVICE_SECTION_RE",
    "_startup_timeout",
    "ServiceConfig",
    "RoleConfig",
    "UpstreamConfig",
    "EndpointConfig",
    "Config",
    "_parse_scalar",
    "ONE_LINE_FORMS",
    "_nested_value_message",
    "_flow_collection",
    "parse_config_text",
    "_unknown_keys_message",
    "_inside",
    "_load_role",
    "ALLOWED_CAPABILITIES",
    "_cap_add",
    "_classical_ports",
    "_memory_mb",
    "_check_total_memory",
    "_bool_key",
    "sandbox_exceptions",
    "SANDBOX_ROLES",
    "role_sandboxes",
    "ENV_NAME_RE",
    "_load_env",
    "MAX_COMMAND_ARGS",
    "MAX_COMMAND_BYTES",
    "_load_command",
    "command_summary",
    "command_kept_out",
    "server_env_args",
    "env_summary",
    "IMAGE_RE",
    "STAGE_NAME_RE",
    "dockerfile_stages",
    "_load_target",
    "_load_build",
    "_budget",
    "TOP_LEVEL_KEYS",
    "PROFILES",
    "_apply_profile",
    "EXCLUSIVE_SCOPE",
    "_tls_scope",
    "_check_exclusive",
    "_load_profile",
    "ROLE_KEYS",
    "STARTTLS_PROTOCOLS",
    "HOST_RE",
    "_check_host",
    "APP_HOST",
    "RESERVED_HOSTS",
    "IPV4_RE",
    "_server_name",
    "_check_server_name",
    "network_aliases",
    "REQUEST_PATH_RE",
    "_load_upstream",
    "_check_require_group",
    "_quic_port",
    "_check_require_signature",
    "_load_endpoint",
    "parse_endpoint",
    "image_config",
    "load_config",
    "_load_load_balancers",
]


@dataclass
class RoleConfig:
    """How to build (and for servers, reach) the application in one role."""

    # Built from dockerfile and context, or, with image set (pqassay.yml
    # "image"), a prebuilt image is used as is and both are None.
    dockerfile: Path | None
    context: Path | None
    port: int | None = None
    # The stage of a multi-stage Dockerfile to build (pqassay.yml "target",
    # docker build --target); None builds the last stage.
    target: str | None = None
    # TLS roles only: a post-quantum group the team's policy requires
    # (pqassay.yml "require-group"), e.g. SecP384r1MLKEM1024 for CNSA 2.0.
    require_group: str | None = None
    # Where require_group came from, for reports: "require-group" or the
    # profile that set it ("profile: cnsa2").
    require_group_source: str = "require-group"
    # TLS roles only: an ML-DSA signature scheme the policy requires
    # (pqassay.yml "require-signature"), e.g. mldsa87.
    require_signature: str | None = None
    # Where require_signature came from, for reports: "require-signature" or
    # the profile that set it ("profile: cnsa2").
    require_signature_source: str = "require-signature"
    # TLS server role only: the server requires client certificates (mTLS),
    # pqassay.yml "client-certificate: required".
    client_certificate: bool = False
    # TLS roles: a TLS 1.3 cipher suite set by a profile (cnsa2:
    # TLS_AES_256_GCM_SHA384). A server must select it whenever the client
    # offers it (check_cipher_suite); a client must connect to a server that
    # accepts only it (check_client_cipher_suite).
    require_cipher_suite: str | None = None
    # TLS server role and endpoints only: profile: cnsa2-exclusive, the
    # server must refuse every client that is not CNSA 2.0
    # (checks/cnsa_exclusive.py) instead of serving them.
    exclusive: bool = False
    # TLS server role only: UDP port of the application's QUIC (HTTP/3)
    # listener, pqassay.yml "quic-port"; often the same number as port.
    quic_port: int | None = None
    # TLS client role only: the application is a QUIC (HTTP/3) client,
    # pqassay.yml "quic: true".
    quic: bool = False
    # TLS client role only: the application is a gRPC client, "grpc: true".
    grpc: bool = False
    # Server roles only: seconds to wait for the application to accept TCP
    # connections after its container starts (pqassay.yml "startup-timeout").
    startup_timeout: int = READY_TIMEOUT_S
    # Server role only: performance budget (pqassay.yml "max-handshake-bytes"
    # and "max-handshake-ms"), see check_performance.
    max_handshake_bytes: int | None = None
    max_handshake_ms: float | None = None
    image: str | None = None
    # TLS server role only: the application protocol that upgrades to TLS
    # (pqassay.yml "starttls"), e.g. "postgres"; None for TLS from the start.
    starttls: str | None = None
    # Server role only: explicit exceptions to the container restrictions
    # (see _hardened_run_args), for images that cannot be changed:
    # pqassay.yml "writable-root: true" and "cap-add: CHOWN SETUID ...".
    writable_root: bool = False
    # pqassay.yml "exec-tmp: true": /tmp may hold programs and shared
    # libraries (Java, Netty and JNA unpack native libraries there).
    exec_tmp: bool = False
    cap_add: tuple[str, ...] = ()
    # pqassay.yml "memory-mb": the container's memory limit, raised from
    # APP_MEMORY_LIMIT_MB for a heavy application (at most MAX_MEMORY_MB).
    memory_mb: int = APP_MEMORY_LIMIT_MB
    # Server role only: environment variables for the application container
    # (pqassay.yml "env"), as (name, value) pairs. Values are configuration,
    # never secrets, and are never written to the report.
    env: tuple[tuple[str, str], ...] = field(default=(), repr=False)
    # Server role only: the container's command (pqassay.yml "command"), as
    # an argument list that replaces the image's CMD; the ENTRYPOINT stays.
    # Never written to the report beyond its program and length.
    command: tuple[str, ...] = field(default=(), repr=False)
    # Server roles only: other ports of the application that are classical
    # on purpose (pqassay.yml "classical-ports"), as "9443" or "8443/udp":
    # server.other-ports and ssh-server.other-ports show them without a
    # warning (pq_ports.py).
    classical_ports: tuple[str, ...] = ()
    # TLS server role only: the host name clients use (pqassay.yml
    # "server-name"). The application's container answers to it on the
    # internal network, and every probe sends it as the TLS server name
    # (SNI) and HTTP Host, so that a server that picks its settings by name
    # is tested with the settings its real clients get. None: APP_HOST.
    server_name: str | None = None

    @property
    def host(self) -> str:
        """The name the probes connect to and send as the server name."""
        return self.server_name or APP_HOST


@dataclass
class UpstreamConfig:
    """The application behind a reverse proxy (pqassay.yml "upstream:"):
    the server role is then the proxy, which reaches this container by host
    on the same internal network."""

    role: RoleConfig
    host: str = "app"
    # HTTP path requested through the proxy by the check server.proxy-forwarding.
    path: str = "/"


@dataclass
class ServiceConfig:
    """A service the application needs at start-up, such as its database
    (pqassay.yml "service-NAME:"): a prebuilt image started on the same
    internal network under NAME, with the same restrictions as the
    application. Read from the trusted configuration only."""

    name: str
    image: str
    port: int
    startup_timeout: int = READY_TIMEOUT_S
    writable_root: bool = False
    exec_tmp: bool = False
    cap_add: tuple[str, ...] = ()
    memory_mb: int = APP_MEMORY_LIMIT_MB
    env: tuple[tuple[str, str], ...] = field(default=(), repr=False)
    command: tuple[str, ...] = field(default=(), repr=False)


@dataclass
class EndpointConfig:
    """A live TLS server to check (pqassay.yml "endpoint:" or --endpoint),
    for monitoring a deployment rather than testing a pull request."""

    host: str
    port: int = 443
    require_group: str | None = None
    require_group_source: str = "require-group"
    require_signature: str | None = None
    require_signature_source: str = "require-signature"
    require_cipher_suite: str | None = None
    exclusive: bool = False
    quic_port: int | None = None
    max_handshake_bytes: int | None = None
    max_handshake_ms: float | None = None
    starttls: str | None = None

    @property
    def address(self) -> str:
        return f"{self.host}:{self.port}"


@dataclass
class Config:
    server: RoleConfig | None
    client: RoleConfig | None
    # strict: findings that are warnings by default become failures.
    strict: bool = False
    # Directory that holds the code under test; report paths are relative to it.
    source_root: Path = field(default_factory=Path.cwd)
    # The application as an SSH server (key exchange checks, ssh_kex.py).
    ssh_server: RoleConfig | None = None
    # The application as an SSH client.
    ssh_client: RoleConfig | None = None
    # Known-answer test harness (kat.py).
    kat: RoleConfig | None = None
    # A live endpoint instead of an application built from source.
    endpoint: EndpointConfig | None = None
    # A named set of requirements (pqassay.yml "profile"), e.g. "cnsa2".
    profile: str | None = None
    # The application behind the server role when that is a reverse proxy.
    upstream: UpstreamConfig | None = None
    # Directory with infrastructure code whose AWS, Google Cloud, Azure Front Door and
    # Kubernetes ingress/gateway TLS key exchange settings are checked
    # (pqassay.yml "load-balancers", iac_lb.py).
    load_balancers: Path | None = None
    # Services started next to the application (pqassay.yml "service-NAME:").
    services: tuple[ServiceConfig, ...] = ()


def _parse_scalar(raw: str) -> str:
    raw = raw.strip()
    if len(raw) >= 2 and raw[0] == raw[-1] and raw[0] in "'\"":
        return raw[1:-1]
    return raw


# One-line forms of the keys that compose files write as a mapping or a list.
ONE_LINE_FORMS = {
    "env": "NAME=value pairs separated by spaces, for example "
           "'env: LISTEN_ADDR=:8443 CERT_FILE=/tls/cert.pem'",
    "command": "shell words, for example 'command: nginx -c /etc/nginx/pq.conf'",
}


def _nested_value_message(section: str, key: str) -> str:
    """The error for a key in a section with nothing after its colon: a
    mapping or list below it, which format version 0 does not read."""
    form = ONE_LINE_FORMS.get(key)
    if form:
        return (f"'{section}.{key}' must be on one line, as {form}. A mapping or list "
                "below it, as in a compose file, is not supported.")
    return (f"'{section}.{key}' has no value on its line; nesting deeper than one level "
            "is not supported")


def _flow_collection(text: str) -> bool:
    """A YAML flow list or mapping ([...] or {...}), as compose files write
    command and environment; read as words it would be split wrongly."""
    text = text.strip()
    if len(text) < 2 or (text[0], text[-1]) not in (("[", "]"), ("{", "}")):
        return False
    inner = text[1:-1].strip()
    # "[ -f /x ]" is the test program with its arguments, not a list: a
    # flow collection quotes its items, separates them with commas, or is
    # a single plain item.
    return text[0] == "{" or not inner or inner[0] in "\"'" or "," in inner \
        or not any(c.isspace() for c in inner)


def parse_config_text(text: str) -> dict:
    """Parse the small YAML subset used by pqassay.yml format version 0.

    Supported: comments, top-level "key: value", and one level of nested
    mappings indented by spaces. Anything else is rejected, so a config is
    never half-understood.
    """
    data: dict = {}
    current: dict | None = None
    section = ""
    for lineno, line in enumerate(text.splitlines(), start=1):
        stripped = line.split("#", 1)[0].rstrip() if "#" in line else line.rstrip()
        if not stripped.strip():
            continue
        if "\t" in line[: len(line) - len(line.lstrip())]:
            raise ConfigError(f"line {lineno}: tabs are not allowed for indentation")
        indent = len(stripped) - len(stripped.lstrip(" "))
        m = re.fullmatch(r"\s*([A-Za-z_][A-Za-z0-9_-]*)\s*:\s*(.*)", stripped)
        if not m:
            raise ConfigError(f"line {lineno}: expected 'key: value', got {line.strip()!r}")
        key, value = m.group(1), m.group(2)
        target = data if indent == 0 else current
        if target is not None and key in target:
            # YAML parsers keep only the last of two equal keys; a second
            # server: section must not silently replace the first.
            raise ConfigError(f"line {lineno}: duplicate key '{key}'")
        if indent == 0:
            if value == "":
                current = {}
                data[key] = current
                section = key
            else:
                data[key] = _parse_scalar(value)
                current = None
        else:
            if current is None:
                raise ConfigError(f"line {lineno}: unexpected indentation")
            if value == "":
                raise ConfigError(f"line {lineno}: " + _nested_value_message(section, key))
            current[key] = _parse_scalar(value)
    return data


def _unknown_keys_message(where: str, unknown: set[str], allowed: set[str]) -> str:
    parts = []
    for key in sorted(unknown):
        close = difflib.get_close_matches(key, sorted(allowed), n=1, cutoff=0.6)
        parts.append(f"'{key}'" + (f" (did you mean '{close[0]}'?)" if close else ""))
    return (f"unknown keys {where}: {', '.join(parts)}. "
            f"Allowed: {', '.join(sorted(allowed))}")


def _inside(path: Path, root: Path) -> bool:
    try:
        path.relative_to(root)
        return True
    except ValueError:
        return False


def _load_role(base: Path, root: Path, name: str, section: object,
               needs_port: bool) -> RoleConfig:
    if not isinstance(section, dict):
        raise ConfigError(f"'{name}' must be a section with indented keys")
    allowed = ROLE_KEYS[name]
    unknown = set(section) - allowed
    if unknown:
        raise ConfigError(_unknown_keys_message(f"in '{name}'", unknown, allowed))
    image = section.get("image")
    if image is not None:
        if "dockerfile" in section or "context" in section or "target" in section:
            raise ConfigError(f"'{name}': use either 'image' (a prebuilt image) or "
                              "'dockerfile'/'context'/'target' (pqassay builds it), not both")
        if not IMAGE_RE.fullmatch(image):
            raise ConfigError(f"'{name}.image' is not a Docker image reference: {image!r}")
        context = dockerfile = target = None
    else:
        context, dockerfile = _load_build(base, root, name, section)
        target = _load_target(name, section.get("target"), dockerfile)
    port = None
    if needs_port:
        try:
            port = int(section.get("port", ""))
        except ValueError:
            raise ConfigError(f"'{name}.port' must be an integer") from None
        if not 1 <= port <= 65535:
            raise ConfigError(f"'{name}.port' must be between 1 and 65535")
    require_group = section.get("require-group")
    _check_require_group(name, require_group)
    client_certificate = section.get("client-certificate")
    if client_certificate not in (None, "required"):
        raise ConfigError(f"'{name}.client-certificate' must be 'required' (mutual TLS), "
                          f"got {client_certificate!r}")
    require_signature = section.get("require-signature")
    _check_require_signature(name, require_signature)
    quic_port = _quic_port(section, name)
    quic_raw = str(section.get("quic", "false")).lower()
    if quic_raw not in ("true", "false"):
        raise ConfigError(f"'{name}.quic' must be true or false")
    quic = quic_raw == "true"
    grpc_raw = str(section.get("grpc", "false")).lower()
    if grpc_raw not in ("true", "false"):
        raise ConfigError(f"'{name}.grpc' must be true or false")
    grpc = grpc_raw == "true"
    for key, on in (("quic", quic), ("grpc", grpc)):
        if on and (require_group or require_signature or client_certificate):
            raise ConfigError(f"'{name}.{key}: true' cannot be combined with require-group, "
                              "require-signature or client-certificate yet")
    if quic and grpc:
        raise ConfigError(f"'{name}': quic and grpc cannot both be true (gRPC over HTTP/3 "
                          "is not covered)")
    startup_timeout = _startup_timeout(section, name)
    max_bytes = _budget(section, name, "max-handshake-bytes", int, 500, 1_000_000)
    max_ms = _budget(section, name, "max-handshake-ms", float, 0.1, 60_000)
    starttls = section.get("starttls")
    if starttls is not None:
        if starttls not in STARTTLS_PROTOCOLS:
            raise ConfigError(f"'{name}.starttls' must be one of "
                              f"{', '.join(STARTTLS_PROTOCOLS)}, got {starttls!r}")
        if max_ms is not None:
            raise ConfigError(f"'{name}.max-handshake-ms' cannot be combined with "
                              "'starttls': the handshake timing client speaks TLS only")
        if client_certificate is not None:
            raise ConfigError(f"'{name}.client-certificate' cannot be combined with "
                              "'starttls': the client certificate probes speak HTTP")
        if quic_port is not None:
            raise ConfigError(f"'{name}.quic-port' cannot be combined with 'starttls': "
                              "QUIC carries TLS in its own packets, with no upgrade step")
    writable_root_raw = str(section.get("writable-root", "false")).lower()
    if writable_root_raw not in ("true", "false"):
        raise ConfigError(f"'{name}.writable-root' must be true or false")
    cap_add = _cap_add(f"'{name}.cap-add'", section.get("cap-add"))
    return RoleConfig(dockerfile=dockerfile, context=context, port=port, target=target,
                      require_group=require_group, require_signature=require_signature,
                      client_certificate=client_certificate == "required",
                      quic_port=quic_port, quic=quic, grpc=grpc,
                      startup_timeout=startup_timeout,
                      max_handshake_bytes=max_bytes, max_handshake_ms=max_ms,
                      starttls=starttls, image=image,
                      writable_root=writable_root_raw == "true", cap_add=cap_add,
                      exec_tmp=_bool_key(section, name, "exec-tmp"),
                      memory_mb=_memory_mb(section, name),
                      env=_load_env(name, section.get("env")),
                      command=_load_command(name, section.get("command")),
                      server_name=_server_name(section, name),
                      classical_ports=_classical_ports(section, name, port, quic_port))


CLASSICAL_PORT_RE = re.compile(r"(\d{1,5})(/udp)?")


def _classical_ports(section: dict, name: str, port: int | None,
                     quic_port: int | None = None) -> tuple[str, ...]:
    """pqassay.yml "classical-ports": the application's other ports that
    keep a classical key exchange on purpose (old clients), separated by
    spaces or commas; "/udp" marks a QUIC port (server section only). The
    ports the checks test (port, and quic-port over UDP) cannot be listed."""
    raw = section.get("classical-ports")
    if raw is None:
        return ()
    ports = []
    for item in re.split(r"[\s,]+", str(raw).strip().strip("[]")):
        if not item:
            continue
        m = CLASSICAL_PORT_RE.fullmatch(item.lower())
        if not m or not 1 <= int(m.group(1)) <= 65535:
            raise ConfigError(f"'{name}.classical-ports': {item!r} is not a port such as 9443"
                              + (" or 8443/udp" if name == "server" else ""))
        if m.group(2) and name != "server":
            raise ConfigError(f"'{name}.classical-ports': {item!r}: only the server: section "
                              "has QUIC (UDP) ports")
        label = f"{int(m.group(1))}{m.group(2) or ''}"
        if not m.group(2) and int(m.group(1)) == port:
            raise ConfigError(f"'{name}.classical-ports' lists {label}, the port the checks "
                              "test: list only the application's other ports")
        if m.group(2) and int(m.group(1)) == quic_port:
            raise ConfigError(f"'{name}.classical-ports' lists {label}, the quic-port the QUIC "
                              "checks test: list only the application's other ports")
        if label not in ports:
            ports.append(label)
    if not ports:
        raise ConfigError(f"'{name}.classical-ports' names no port")
    return tuple(ports)


def _startup_timeout(section: dict, name: str) -> int:
    """pqassay.yml "startup-timeout": seconds to wait for the port."""
    if "startup-timeout" not in section:
        return READY_TIMEOUT_S
    raw = section["startup-timeout"]
    try:
        startup_timeout = int(raw)
    except ValueError:
        raise ConfigError(f"'{name}.startup-timeout' must be a whole number of seconds, "
                          f"got {raw!r}") from None
    if not 1 <= startup_timeout <= MAX_STARTUP_TIMEOUT_S:
        raise ConfigError(f"'{name}.startup-timeout' must be between 1 and "
                          f"{MAX_STARTUP_TIMEOUT_S} seconds, got {startup_timeout}")
    return startup_timeout


# Capabilities a server role may get back with "cap-add": the ones Docker
# grants every container by default that stock images use to start as root
# and drop privileges (change owners, switch users, bind low ports, chroot).
# NET_RAW (raw packets on the test network), MKNOD and everything outside
# Docker's default set are never granted.
ALLOWED_CAPABILITIES = ("AUDIT_WRITE", "CHOWN", "DAC_OVERRIDE", "FOWNER", "FSETID", "KILL",
                        "NET_BIND_SERVICE", "SETFCAP", "SETGID", "SETPCAP", "SETUID",
                        "SYS_CHROOT")


def _cap_add(where: str, raw: object) -> tuple[str, ...]:
    """pqassay.yml "cap-add" (or --cap-add, named by where in errors):
    capability names separated by spaces or commas, with or without the
    CAP_ prefix, in any case."""
    if raw is None:
        return ()
    caps = []
    for item in re.split(r"[\s,]+", str(raw).strip().strip("[]")):
        if not item:
            continue
        cap = item.upper().removeprefix("CAP_")
        if cap not in ALLOWED_CAPABILITIES:
            raise ConfigError(f"{where}: {item!r} cannot be granted; allowed: "
                              f"{', '.join(ALLOWED_CAPABILITIES)}")
        if cap not in caps:
            caps.append(cap)
    if not caps:
        raise ConfigError(f"{where} names no capability")
    return tuple(sorted(caps))


def _memory_mb(section: dict, name: str) -> int:
    """pqassay.yml "memory-mb": the container's memory limit in MB, from
    the default APP_MEMORY_LIMIT_MB up to MAX_MEMORY_MB."""
    if "memory-mb" not in section:
        return APP_MEMORY_LIMIT_MB
    raw = section["memory-mb"]
    try:
        memory = int(str(raw))
    except ValueError:
        raise ConfigError(f"'{name}.memory-mb' must be a whole number of megabytes, "
                          f"got {raw!r}") from None
    if not APP_MEMORY_LIMIT_MB <= memory <= MAX_MEMORY_MB:
        raise ConfigError(f"'{name}.memory-mb' must be between {APP_MEMORY_LIMIT_MB} (the "
                          f"default) and {MAX_MEMORY_MB}, got {memory}")
    return memory


def _bool_key(section: dict, name: str, key: str) -> bool:
    raw = str(section.get(key, "false")).lower()
    if raw not in ("true", "false"):
        raise ConfigError(f"'{name}.{key}' must be true or false")
    return raw == "true"


def sandbox_exceptions(role: "RoleConfig") -> str:
    """The restrictions a role's pqassay.yml lifts, in words; "" for none."""
    parts = []
    if role.writable_root:
        parts.append("writable container file system (writable-root)")
    if role.exec_tmp:
        parts.append("programs may run from /tmp (exec-tmp)")
    if role.cap_add:
        parts.append(f"capabilities {', '.join(role.cap_add)} (cap-add)")
    if role.memory_mb > APP_MEMORY_LIMIT_MB:
        parts.append(f"memory limit {role.memory_mb} MB instead of {APP_MEMORY_LIMIT_MB} MB "
                     "(memory-mb)")
    return "; ".join(parts)


# The sections that can lift container restrictions, with the environment
# key and the wording the report uses for them.
SANDBOX_ROLES = (("server", "server_sandbox", "the server"),
                 ("ssh-server", "ssh_server_sandbox", "the SSH server"))


def role_sandboxes(cfg: "Config") -> dict[str, str]:
    """{environment key: lifted restrictions} of every role that lifts some."""
    roles = {"server": cfg.server, "ssh-server": cfg.ssh_server}
    return {key: sandbox_exceptions(roles[name]) for name, key, _ in SANDBOX_ROLES
            if roles[name] is not None and sandbox_exceptions(roles[name])}



ENV_NAME_RE = re.compile(r"[A-Za-z_][A-Za-z0-9_]*")


def _load_env(name: str, raw: object) -> tuple[tuple[str, str], ...]:
    """pqassay.yml "env": NAME=value pairs separated by spaces, quoted like a
    shell word where a value has spaces. Error messages name the variable,
    never its value."""
    if raw is None:
        return ()
    if _flow_collection(str(raw)):
        raise ConfigError(f"'{name}.env' is a YAML list or mapping; write it as "
                          + ONE_LINE_FORMS["env"])
    try:
        words = shlex.split(str(raw))
    except ValueError as exc:
        raise ConfigError(f"'{name}.env' cannot be read as NAME=value pairs: {exc}") from None
    pairs: dict[str, str] = {}
    for word in words:
        key, eq, value = word.partition("=")
        if not eq or not ENV_NAME_RE.fullmatch(key):
            shown = key if ENV_NAME_RE.fullmatch(key) else "an entry"
            raise ConfigError(f"'{name}.env': {shown} is not NAME=value")
        if key.upper().startswith("PQASSAY_"):
            raise ConfigError(f"'{name}.env': {key} is reserved: pqassay sets the "
                              "PQASSAY_ variables itself")
        if key in pairs:
            raise ConfigError(f"'{name}.env': {key} is set twice")
        if "\n" in value or "\r" in value or "\0" in value:
            raise ConfigError(f"'{name}.env': the value of {key} has a line break")
        pairs[key] = value
    if not pairs:
        raise ConfigError(f"'{name}.env' names no variable")
    return tuple(pairs.items())


MAX_COMMAND_ARGS = 200
MAX_COMMAND_BYTES = 16 * 1024


def _load_command(name: str, raw: object) -> tuple[str, ...]:
    """pqassay.yml "command": the server container's arguments, split like
    shell words (quotes group words; nothing is expanded and no shell runs
    them). Error messages never show the text, which may be sensitive."""
    if raw is None:
        return ()
    text = str(raw)
    if len(text.encode("utf-8")) > MAX_COMMAND_BYTES:
        raise ConfigError(f"'{name}.command' is longer than {MAX_COMMAND_BYTES} bytes")
    if _flow_collection(text):
        raise ConfigError(f"'{name}.command' is a YAML list; write it as "
                          + ONE_LINE_FORMS["command"])
    try:
        words = shlex.split(text)
    except ValueError as exc:
        raise ConfigError(f"'{name}.command' cannot be split into arguments: {exc}") from None
    if not words:
        raise ConfigError(f"'{name}.command' is empty")
    if len(words) > MAX_COMMAND_ARGS:
        raise ConfigError(f"'{name}.command' has more than {MAX_COMMAND_ARGS} arguments")
    if any(ch in word for word in words for ch in "\n\r\0"):
        raise ConfigError(f"'{name}.command' has a line break or NUL character")
    return tuple(words)


def command_summary(role: "RoleConfig") -> str:
    """The server command for reports: the program it names and how many
    arguments follow, never the arguments (they can hold passwords or
    tokens). A command that starts with an option goes to the image's
    entrypoint, and only its length is shown."""
    if not role.command:
        return ""
    first, rest = role.command[0], len(role.command) - 1
    more = f"{rest} more argument{'s' if rest != 1 else ''}"
    if first.startswith("-") or not re.fullmatch(r"[\w./+-]{1,64}", first):
        return f"{len(role.command)} argument{'s' if len(role.command) != 1 else ''} for " \
               "the image's entrypoint (not shown)"
    return f"{Path(first).name} and {more} (not shown)" if rest else Path(first).name


def network_aliases(role: RoleConfig) -> list[str]:
    """docker run arguments that name the server role's container on its
    network: always APP_HOST, and the pqassay.yml "server-name" too."""
    names = [APP_HOST, *([role.server_name] if role.server_name else [])]
    return [arg for name in names for arg in ("--network-alias", name)]


@contextlib.contextmanager
def command_kept_out(role: "RoleConfig"):
    """Leave the pqassay.yml command out of a failing docker run's error:
    Docker quotes the program it could not start (exec: "<word>": ...),
    and the error reaches the report."""
    try:
        yield
    except InfraError as exc:
        message = str(exc)
        for word in sorted(set(role.command), key=len, reverse=True):
            if len(word) >= 3:
                message = message.replace(word, "<command argument>")
        if message == str(exc):
            raise
        raise InfraError(message) from None


@contextlib.contextmanager
def server_env_args(role: "RoleConfig"):
    """docker run arguments that give the server its pqassay.yml env: an env
    file rather than --env arguments, so that the values stay out of process
    lists and logged command lines. The file is 0600 in a private directory,
    removed on leaving the block, or by remove_live_resources when the run
    deadline ends the process first."""
    if not role.env:
        yield []
        return
    directory = tempfile.mkdtemp(prefix="pqassay-env-")
    with _LIVE_LOCK:
        _LIVE_DIRS.add(directory)
    try:
        env_file = Path(directory) / "server.env"
        fd = os.open(env_file, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            fh.write("".join(f"{key}={value}\n" for key, value in role.env))
        yield ["--env-file", str(env_file)]
    finally:
        shutil.rmtree(directory, ignore_errors=True)
        with _LIVE_LOCK:
            _LIVE_DIRS.discard(directory)


def env_summary(role: "RoleConfig") -> str:
    """The variables a role sets, for reports: names only, never values."""
    return ", ".join(key for key, _ in role.env) + " (values not shown)" if role.env else ""


# A Docker image reference: [registry[:port]/]name[:tag][@sha256:digest].
# Docker itself checks the details; this keeps out anything a shell or the
# docker CLI could read as an option or a second argument.
IMAGE_RE = re.compile(r"[A-Za-z0-9][A-Za-z0-9._/:@-]{0,511}")


# A stage name as Docker accepts it in "FROM image AS name".
STAGE_NAME_RE = re.compile(r"[A-Za-z][A-Za-z0-9_.-]*")


def dockerfile_stages(text: str) -> list[str]:
    """The names of a Dockerfile's named stages, in order, lower case
    (Docker compares stage names without regard to case)."""
    return [stage.name for stage in pq_dockerfile.stages(text) if stage.name]


def _load_target(name: str, target: object, dockerfile: Path) -> str | None:
    """The role's "target" stage, checked against the Dockerfile's stages so
    that a misspelt name fails here and not halfway through a build."""
    if target is None:
        return None
    if not isinstance(target, str) or not STAGE_NAME_RE.fullmatch(target):
        raise ConfigError(f"'{name}.target' must be the name of a build stage "
                          f"(FROM image AS name), got {target!r}")
    try:
        stages = dockerfile_stages(dockerfile.read_text(encoding="utf-8", errors="replace"))
    except OSError as exc:
        raise ConfigError(f"{name}: cannot read the Dockerfile {dockerfile}: {exc}") from None
    if target.lower() not in stages:
        found = (f"its stages are {', '.join(stages)}" if stages
                 else "it has no named stages (FROM image AS name)")
        raise ConfigError(f"'{name}.target': the Dockerfile {dockerfile.name} has no stage "
                          f"named {target!r}; {found}")
    return target.lower()


def _load_build(base: Path, root: Path, name: str, section: dict) -> tuple[Path, Path]:
    """The role's build context and Dockerfile, checked to be inside root."""
    context = (base / section.get("context", ".")).resolve()
    dockerfile = (base / section.get("dockerfile", "Dockerfile")).resolve()
    # resolve() follows symlinks, so a context that is (or passes through) a
    # symlink out of the source tree is caught here. Otherwise a pull request
    # could send arbitrary runner files to docker build as the build context.
    for label, target in (("build context", context), ("Dockerfile", dockerfile)):
        if not _inside(target, root):
            raise ConfigError(f"{name}: the {label} must be inside {root}, got {target}")
    if not context.is_dir():
        raise ConfigError(f"{name}: build context is not a directory: {context}")
    if not dockerfile.is_file():
        raise ConfigError(f"{name}: Dockerfile not found: {dockerfile}")
    return context, dockerfile


def _budget(section: dict, role: str, key: str, kind: type, low: float, high: float):
    if key not in section:
        return None
    raw = section[key]
    try:
        value = kind(raw)
    except ValueError:
        what = "a whole number" if kind is int else "a number"
        raise ConfigError(f"'{role}.{key}' must be {what}, got {raw!r}") from None
    if not low <= value <= high:
        raise ConfigError(f"'{role}.{key}' must be between {low:g} and {high:g}, got {raw}")
    return value


TOP_LEVEL_KEYS = {"version", "server", "client", "ssh-server", "ssh-client", "kat", "strict",
                  "endpoint", "upstream", "profile", "load-balancers"}

# Profiles (pqassay.yml "profile"): one word that sets the requirements of a
# standard. cnsa2 = NSA CNSA 2.0: ML-KEM-1024 key establishment. The default
# required group is pure MLKEM1024, as in NSA's TLS profile
# (draft-becker-cnsa2-tls-profile, section 7.2.1); a team that deploys the
# hybrid can set require-group: SecP384r1MLKEM1024 instead.
PROFILES = {"cnsa2": {"groups": ("MLKEM1024", "SecP384r1MLKEM1024"),
                      "default_group": "MLKEM1024",
                      # draft-becker-cnsa2-tls-profile, section 7.1.
                      "cipher_suite": "TLS_AES_256_GCM_SHA384",
                      # Section 8, and the CNSA 2.0 algorithm table.
                      "signature": "mldsa87",
                      "label": "CNSA 2.0 (ML-KEM-1024)"},
            # Exclusive use (CNSA 2.0 FAQ: web servers by 2033; TLS profile
            # section 7.2.1: a server accepts ML-KEM-1024 only). The server
            # must refuse every other client; see checks/cnsa_exclusive.py.
            "cnsa2-exclusive": {"groups": ("MLKEM1024",),
                                "default_group": "MLKEM1024",
                                "cipher_suite": "TLS_AES_256_GCM_SHA384",
                                "signature": "mldsa87",
                                "exclusive": True,
                                "label": "CNSA 2.0, exclusive (ML-KEM-1024 only)"}}


def _apply_profile(profile: str | None, name: str,
                   role: RoleConfig | EndpointConfig | None) -> None:
    """Give a TLS role the profile's required group and signature, or check
    that the ones it sets itself meet the profile."""
    if profile is None or role is None:
        return
    spec = PROFILES[profile]
    if spec.get("exclusive"):
        _check_exclusive(profile, name, role)
        role.exclusive = True
    role.require_cipher_suite = spec.get("cipher_suite")
    if role.require_group is None:
        role.require_group = spec["default_group"]
        role.require_group_source = f"profile: {profile}"
    elif role.require_group not in spec["groups"]:
        raise ConfigError(f"'profile: {profile}' requires ML-KEM-1024, but '{name}.require-group' "
                          f"is {role.require_group}; use {' or '.join(spec['groups'])}, or "
                          "remove require-group to get the profile's default "
                          f"({spec['default_group']})")
    if role.require_signature is None:
        role.require_signature = spec["signature"]
        role.require_signature_source = f"profile: {profile}"
    elif role.require_signature != spec["signature"]:
        raise ConfigError(f"'profile: {profile}' requires {spec['signature']}, but "
                          f"'{name}.require-signature' is {role.require_signature}; set "
                          f"{spec['signature']} or remove require-signature")


# What the TLS checks of a role are about, for the report's scope line.
EXCLUSIVE_SCOPE = ("exclusive CNSA 2.0 (ML-KEM-1024, TLS_AES_256_GCM_SHA384 and ML-DSA-87 "
                   "only; nothing else may be accepted or offered, no peer matrix)")


def _tls_scope(role: RoleConfig | EndpointConfig | None) -> str:
    return EXCLUSIVE_SCOPE if role is not None and role.exclusive else HYBRID_GROUP


def _check_exclusive(profile: str, name: str, role: RoleConfig | EndpointConfig) -> None:
    """Exclusive mode covers TLS over TCP, without client certificates."""
    for key, attr in (("client-certificate", "client_certificate"),
                      ("quic-port", "quic_port"), ("quic", "quic"), ("grpc", "grpc"),
                      ("max-handshake-bytes", "max_handshake_bytes"),
                      ("max-handshake-ms", "max_handshake_ms"),
                      # CNSA 2.0 exclusive leaves no port classical on purpose.
                      ("classical-ports", "classical_ports")):
        if getattr(role, attr, None):
            raise ConfigError(f"'profile: {profile}' cannot be combined with "
                              f"'{name}.{key}' yet")


def _load_profile(data: dict) -> str | None:
    if "profile" not in data:
        return None
    profile = str(data["profile"])
    if profile not in PROFILES:
        raise ConfigError(f"'profile' must be one of {', '.join(PROFILES)}, got {profile!r}")
    if not {"server", "client", "endpoint"} & set(data):
        raise ConfigError(f"'profile: {profile}' sets TLS requirements and needs a 'server:', "
                          "'client:' or 'endpoint:' section")
    return profile
# Keys of each section; schema/pqassay.schema.json must list the same.
ROLE_KEYS = {"server": {"dockerfile", "context", "target", "image", "port", "require-group",
                        "require-signature", "startup-timeout", "client-certificate",
                        "quic-port", "max-handshake-bytes", "max-handshake-ms", "starttls",
                        "writable-root", "cap-add", "exec-tmp", "memory-mb", "env",
                        "command", "server-name", "classical-ports"},
             "client": {"dockerfile", "context", "target", "image", "require-group", "require-signature",
                        "client-certificate", "quic", "grpc", "server-name"},
             "ssh-server": {"dockerfile", "context", "target", "image", "port", "startup-timeout",
                            "writable-root", "cap-add", "exec-tmp", "memory-mb",
                            "classical-ports"},
             "ssh-client": {"dockerfile", "context", "target", "image", "server-name"},
             "kat": {"dockerfile", "context", "target", "image"},
             "upstream": {"dockerfile", "context", "target", "port", "startup-timeout", "host", "path"},
             "load-balancers": {"path"},
             "endpoint": {"host", "port", "require-group", "require-signature", "quic-port",
                          "max-handshake-bytes", "max-handshake-ms"}}

# Application protocols whose upgrade to TLS pqassay performs before the
# handshake (openssl s_client -starttls). Only protocols tested end to end
# with a real server are listed.
STARTTLS_PROTOCOLS = ("postgres", "mysql", "ldap", "smtp", "imap")

# A DNS name or an IPv4 address; nothing a shell or docker could read as an
# option or a second argument.
HOST_RE = re.compile(r"(?=.{1,253}$)[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?"
                     r"(?:\.[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?)*\.?")


def _check_host(host: str, where: str) -> str:
    if not HOST_RE.fullmatch(host):
        raise ConfigError(f"{where} must be a host name or IPv4 address, got {host!r}")
    return host.rstrip(".")


# The application's name on its network when pqassay.yml sets no
# "server-name": the probes connect to it and send it as the server name.
APP_HOST = "app-under-test"
# Container names the server role already uses on its network.
RESERVED_HOSTS = {APP_HOST, "localhost"}
IPV4_RE = re.compile(r"[0-9.]+")


def _server_name(section: dict, name: str) -> str | None:
    """pqassay.yml "server-name" (server, client and ssh-client sections): a
    DNS name. The server role sends it as SNI, which TLS forbids for an IP
    address (RFC 6066, section 3); the client roles connect to it, so a
    client that picks its settings by the name it connects to uses the ones
    it has for that name."""
    if "server-name" not in section:
        return None
    value = str(section["server-name"])
    where = f"'{name}.server-name'"
    if not HOST_RE.fullmatch(value) or "*" in value:
        raise ConfigError(f"{where} must be a host name such as app.example.com, got {value!r}")
    host = value.rstrip(".").lower()
    if IPV4_RE.fullmatch(host):
        raise ConfigError(f"{where} must be a host name, not an IP address: TLS clients send "
                          f"no server name for an address (RFC 6066, section 3), got {value!r}")
    if host in RESERVED_HOSTS:
        raise ConfigError(f"{where} must be a name other than "
                          f"{', '.join(sorted(RESERVED_HOSTS))}, got {value!r}")
    return host


# An HTTP request path: no spaces, control characters or a second line.
REQUEST_PATH_RE = re.compile(r"/[A-Za-z0-9._~!$&'()*+,;=:@%/?-]{0,199}")


def _load_upstream(base: Path, root: Path, section: object) -> UpstreamConfig:
    role = _load_role(base, root, "upstream", section, True)
    host = _check_host(section.get("host", "app"), "'upstream.host'")
    if "." in host or host.lower() in RESERVED_HOSTS:
        raise ConfigError("'upstream.host' must be a single name other than "
                          f"{', '.join(sorted(RESERVED_HOSTS))}, got {host!r}")
    path = section.get("path", "/")
    if not REQUEST_PATH_RE.fullmatch(path):
        raise ConfigError(f"'upstream.path' must be an HTTP path starting with '/', got {path!r}")
    return UpstreamConfig(role=role, host=host, path=path)


# pqassay.yml "service-NAME:" sections: NAME is the service's host name on
# the application's network (one lowercase DNS label).
SERVICE_SECTION_RE = re.compile(r"service-([a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)")
SERVICE_KEYS = {"image", "port", "startup-timeout", "env", "command", "writable-root",
                "cap-add", "exec-tmp", "memory-mb"}
MAX_SERVICES = 3


def _is_service_key(key: str) -> bool:
    return key.startswith("service-")


def _load_service(key: str, section: object) -> ServiceConfig:
    m = SERVICE_SECTION_RE.fullmatch(key)
    if not m:
        raise ConfigError(f"'{key}': a service section is 'service-' followed by the "
                          "service's host name in lowercase letters, digits and '-', "
                          "for example 'service-db:'")
    name = m.group(1)
    if not isinstance(section, dict):
        raise ConfigError(f"'{key}' must be a section with indented keys")
    unknown = set(section) - SERVICE_KEYS
    if unknown:
        raise ConfigError(_unknown_keys_message(f"in '{key}'", unknown, SERVICE_KEYS))
    # The application reaches pqassay's reference servers and its own
    # probes by these names: a service under one of them would take their
    # place on the network.
    if name in RESERVED_HOSTS or name.startswith(("pqassay", "control-")):
        raise ConfigError(f"'{key}': {name!r} is a name pqassay uses itself, or starts like "
                          "one ('pqassay', 'control-'); choose another")
    image = section.get("image")
    if image is None:
        raise ConfigError(f"'{key}.image' is required: a service is started from a prebuilt "
                          "image (pqassay does not build services)")
    if not IMAGE_RE.fullmatch(image):
        raise ConfigError(f"'{key}.image' is not a Docker image reference: {image!r}")
    try:
        port = int(section.get("port", ""))
    except ValueError:
        raise ConfigError(f"'{key}.port' must be an integer: pqassay waits until the "
                          "service accepts connections on it") from None
    if not 1 <= port <= 65535:
        raise ConfigError(f"'{key}.port' must be between 1 and 65535")
    writable_root = _bool_key(section, key, "writable-root")
    return ServiceConfig(name=name, image=image, port=port,
                         startup_timeout=_startup_timeout(section, key),
                         writable_root=writable_root,
                         exec_tmp=_bool_key(section, key, "exec-tmp"),
                         cap_add=_cap_add(f"'{key}.cap-add'", section.get("cap-add")),
                         memory_mb=_memory_mb(section, key),
                         env=_load_env(key, section.get("env")),
                         command=_load_command(key, section.get("command")))


def _load_services(data: dict, upstream: "UpstreamConfig | None") -> tuple[ServiceConfig, ...]:
    services = tuple(_load_service(key, data[key]) for key in data if _is_service_key(key))
    if not services:
        return ()
    if len(services) > MAX_SERVICES:
        raise ConfigError(f"at most {MAX_SERVICES} service sections are supported, got "
                          f"{len(services)}")
    if "server" not in data and "client" not in data:
        raise ConfigError("service sections start next to the 'server:' or 'client:' "
                          "application; this configuration has neither")
    if upstream is not None and upstream.host.lower() in {s.name for s in services}:
        raise ConfigError(f"'service-{upstream.host.lower()}' and 'upstream.host' use the "
                          "same name; give one of them another")
    return services


def _check_server_name(server: RoleConfig | None, upstream: "UpstreamConfig | None",
                       services: tuple[ServiceConfig, ...],
                       clients: tuple[tuple[str, RoleConfig | None], ...] = ()) -> None:
    """A server-name must not be another container's name on its network,
    and the client roles support it only where pqassay can give the
    reference servers that name."""
    for section, role in (("server", server), *clients):
        name = role.server_name if role is not None else None
        if name is None:
            continue
        if section == "server" and upstream is not None and upstream.host.lower() == name:
            raise ConfigError("'server.server-name' and 'upstream.host' use the same name; "
                              "give one of them another")
        if name in {s.name for s in services}:
            raise ConfigError(f"'{section}.server-name' and 'service-{name}' use the same name; "
                              "give one of them another")
        if section == "client" and (role.quic or role.grpc or role.exclusive):
            raise ConfigError("'client.server-name' cannot be combined with quic, grpc or "
                              "profile: cnsa2-exclusive yet")


def _check_require_group(name: str, value: str | None) -> None:
    if value is not None and value not in POLICY_GROUPS:
        close = difflib.get_close_matches(value, POLICY_GROUPS, n=1, cutoff=0.6)
        raise ConfigError(f"'{name}.require-group' must be one of {', '.join(POLICY_GROUPS)}, "
                          f"got {value!r}"
                          + (f" (did you mean '{close[0]}'?)" if close else ""))


def _quic_port(section: dict, name: str) -> int | None:
    """The optional UDP port of a QUIC (HTTP/3) listener."""
    if "quic-port" not in section:
        return None
    raw = section["quic-port"]
    try:
        port = int(raw)
    except ValueError:
        port = 0
    if not 1 <= port <= 65535:
        raise ConfigError(f"'{name}.quic-port' must be a UDP port between 1 and 65535, "
                          f"got {raw!r}")
    return port


def _check_require_signature(name: str, value: str | None) -> None:
    if value is not None and value not in POLICY_SIGNATURES:
        close = difflib.get_close_matches(value.lower().replace("-", ""),
                                          POLICY_SIGNATURES, n=1, cutoff=0.6)
        raise ConfigError(f"'{name}.require-signature' must be one of "
                          f"{', '.join(POLICY_SIGNATURES)}, got {value!r}"
                          + (f" (did you mean '{close[0]}'?)" if close else ""))


def _load_endpoint(section: object) -> EndpointConfig:
    if not isinstance(section, dict):
        raise ConfigError("'endpoint' must be a section with indented keys")
    allowed = ROLE_KEYS["endpoint"]
    unknown = set(section) - allowed
    if unknown:
        raise ConfigError(_unknown_keys_message("in 'endpoint'", unknown, allowed))
    if "host" not in section:
        raise ConfigError("'endpoint.host' is required")
    host = _check_host(str(section["host"]), "'endpoint.host'")
    try:
        port = int(section.get("port", 443))
    except ValueError:
        raise ConfigError("'endpoint.port' must be an integer") from None
    if not 1 <= port <= 65535:
        raise ConfigError("'endpoint.port' must be between 1 and 65535")
    require_group = section.get("require-group")
    _check_require_group("endpoint", require_group)
    require_signature = section.get("require-signature")
    _check_require_signature("endpoint", require_signature)
    return EndpointConfig(
        host=host, port=port, require_group=require_group,
        require_signature=require_signature, quic_port=_quic_port(section, "endpoint"),
        max_handshake_bytes=_budget(section, "endpoint", "max-handshake-bytes", int, 500,
                                    1_000_000),
        max_handshake_ms=_budget(section, "endpoint", "max-handshake-ms", float, 0.1, 60_000))


def parse_endpoint(text: str) -> EndpointConfig:
    """--endpoint HOST[:PORT] (port 443 by default)."""
    host, port = text.rsplit(":", 1) if ":" in text else (text, "443")
    if not port.isdigit() or not 1 <= int(port) <= 65535:
        raise ConfigError(f"--endpoint port must be between 1 and 65535, got {port!r}")
    return EndpointConfig(host=_check_host(host, "--endpoint"), port=int(port))


def image_config(image: str, port: int | None, starttls: str | None,
                 writable_root: bool = False, cap_add: str | None = None,
                 exec_tmp: bool = False, memory_mb: int | None = None) -> Config:
    """--image REF --port N [--starttls PROTOCOL] [--writable-root]
    [--cap-add CAPS] [--exec-tmp] [--memory-mb MB]: the TLS server checks against a prebuilt
    image, without a pqassay.yml; the same as a configuration with only a
    'server:' section that has 'image:' and the same keys. The sandbox
    exceptions are as narrow, and as visible in the report, as there."""
    if not IMAGE_RE.fullmatch(image):
        raise ConfigError(f"--image is not a Docker image reference: {image!r}")
    if port is None:
        raise ConfigError("--image needs --port, the TCP port the image's TLS server "
                          "listens on inside the container")
    if not 1 <= port <= 65535:
        raise ConfigError(f"--port must be between 1 and 65535, got {port}")
    section: dict = {"image": image, "port": port}
    if starttls is not None:
        if starttls not in STARTTLS_PROTOCOLS:
            raise ConfigError(f"--starttls must be one of {', '.join(STARTTLS_PROTOCOLS)}, "
                              f"got {starttls!r}")
        section["starttls"] = starttls
    if memory_mb is not None:
        section["memory-mb"] = memory_mb
    cwd = Path.cwd().resolve()
    role = _load_role(cwd, cwd, "server", section, True)
    role = replace(role, writable_root=writable_root, exec_tmp=exec_tmp,
                   cap_add=_cap_add("--cap-add", cap_add) if cap_add is not None else ())
    return Config(server=role, client=None)


def load_config(path: Path, source_root: Path | None = None) -> Config:
    """Load pqassay.yml.

    Without source_root, paths in the file are relative to the file itself and
    must stay inside the current working directory (or, for a file outside it,
    inside the file's own directory).

    With source_root (secure mode), the configuration file comes from the
    trusted base revision, while the code under test is a separate checkout of
    the pull request at source_root. Paths are then resolved against the same
    relative directory inside source_root, and must stay inside it.
    """
    if not path.is_file():
        raise ConfigError(f"configuration file not found: {path}")
    data = parse_config_text(path.read_text(encoding="utf-8"))
    unknown = {k for k in data if not _is_service_key(k)} - TOP_LEVEL_KEYS
    if unknown:
        raise ConfigError(_unknown_keys_message("at the top level", unknown, TOP_LEVEL_KEYS))
    if str(data.get("version")) != "0":
        raise ConfigError("'version: 0' is required (only format version 0 exists)")
    strict_raw = str(data.get("strict", "false")).lower()
    if strict_raw not in ("true", "false"):
        raise ConfigError("'strict' must be true or false")
    profile = _load_profile(data)
    if "endpoint" in data:
        others = ({"server", "client", "ssh-server", "ssh-client", "kat", "upstream",
                   "load-balancers"} & set(data)) | {k for k in data if _is_service_key(k)}
        if others:
            raise ConfigError("'endpoint:' checks a live server and cannot be combined with "
                              f"{', '.join(sorted(others))}; use a separate configuration "
                              "file for monitoring")
        endpoint = _load_endpoint(data["endpoint"])
        _apply_profile(profile, "endpoint", endpoint)
        return Config(server=None, client=None, strict=strict_raw == "true",
                      endpoint=endpoint, profile=profile)
    if not {"server", "client", "ssh-server", "ssh-client", "kat", "load-balancers"} & set(data):
        raise ConfigError("at least one of the 'server:', 'client:', 'ssh-server:', "
                          "'ssh-client:', 'kat:', 'load-balancers:' or 'endpoint:' sections "
                          "is required")
    if source_root is None:
        base = path.resolve().parent
        root = Path.cwd().resolve()
        if not _inside(base, root):
            root = base
    else:
        root = source_root.resolve()
        if not root.is_dir():
            raise ConfigError(f"source directory not found: {source_root}")
        try:
            relative_dir = path.resolve().parent.relative_to(Path.cwd().resolve())
        except ValueError:
            raise ConfigError("with --source, the configuration file must be inside the "
                              "current working directory") from None
        base = root / relative_dir
    if not _inside(base.resolve(), root):
        raise ConfigError(f"the configuration file must be inside {root}")
    server = (_load_role(base, root, "server", data["server"], True)
              if "server" in data else None)
    client = (_load_role(base, root, "client", data["client"], False)
              if "client" in data else None)
    ssh_server = (_load_role(base, root, "ssh-server", data["ssh-server"], True)
                  if "ssh-server" in data else None)
    ssh_client = (_load_role(base, root, "ssh-client", data["ssh-client"], False)
                  if "ssh-client" in data else None)
    kat = _load_role(base, root, "kat", data["kat"], False) if "kat" in data else None
    _apply_profile(profile, "server", server)
    _apply_profile(profile, "client", client)
    upstream = None
    if "upstream" in data:
        if server is None:
            raise ConfigError("'upstream:' is the application behind a reverse proxy and "
                              "needs a 'server:' section for the proxy")
        upstream = _load_upstream(base, root, data["upstream"])
        if server.exclusive:
            raise ConfigError(f"'profile: {profile}' cannot be combined with 'upstream:' yet")
    load_balancers = (_load_load_balancers(base, root, data["load-balancers"])
                      if "load-balancers" in data else None)
    services = _load_services(data, upstream)
    _check_server_name(server, upstream, services,
                       (("client", client), ("ssh-client", ssh_client)))
    _check_total_memory(server, client, services, upstream)
    return Config(server=server, client=client, strict=strict_raw == "true",
                  source_root=root, ssh_server=ssh_server, ssh_client=ssh_client, kat=kat,
                  upstream=upstream, profile=profile, load_balancers=load_balancers,
                  services=services)


def _check_total_memory(server: "RoleConfig | None", client: "RoleConfig | None",
                        services: tuple[ServiceConfig, ...],
                        upstream: "UpstreamConfig | None" = None) -> None:
    """The application and its services run at the same time: together they
    may use at most MAX_TOTAL_MEMORY_MB, counting every container at its
    limit (the client role's container and the application behind a proxy
    have the default limit). The server and client roles run one after the
    other, so the larger of the two counts."""
    if not services:
        return
    app = server.memory_mb if server is not None else 0
    if server is not None and upstream is not None:
        app += APP_MEMORY_LIMIT_MB          # the application behind the proxy
    if client is not None:
        app = max(app, APP_MEMORY_LIMIT_MB)
    total = app + sum(s.memory_mb for s in services)
    if total > MAX_TOTAL_MEMORY_MB:
        raise ConfigError(f"the application and its services may use at most "
                          f"{MAX_TOTAL_MEMORY_MB} MB together (the limit of each container, "
                          f"'memory-mb' or {APP_MEMORY_LIMIT_MB} by default), got {total}: "
                          "lower 'memory-mb' in one of the sections")


def _load_load_balancers(base: Path, root: Path, section: object) -> Path:
    """load-balancers: path (default: the configuration file's directory),
    a directory with Terraform, CloudFormation or Kubernetes files."""
    if not isinstance(section, dict):
        raise ConfigError("'load-balancers:' must be a section, e.g. 'load-balancers:' "
                          "followed by an indented 'path: infra'")
    unknown = set(section) - ROLE_KEYS["load-balancers"]
    if unknown:
        raise ConfigError(_unknown_keys_message("in 'load-balancers'", unknown,
                                                ROLE_KEYS["load-balancers"]))
    path = (base / str(section.get("path", "."))).resolve()
    if not _inside(path, root):
        raise ConfigError(f"'load-balancers' path must be inside {root}")
    if not path.is_dir():
        raise ConfigError(f"'load-balancers' path is not a directory: {path}")
    return path
