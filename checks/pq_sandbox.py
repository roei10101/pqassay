"""The application container's sandbox: the docker run flags every
application container gets (no capabilities, read-only root, a noexec
/tmp, limits), waiting until the application accepts connections, and
the start-up hints that name the restriction that stopped a container
and the pqassay.yml setting that lifts it.

Moved out of pqassay.py unchanged; pqassay.py re-exports every name.
"""

from __future__ import annotations

import math
import re
import time
import uuid

import dockerops
import pq_text
from dockerops import DockerTimeout
from pq_constants import (APP_MEMORY_LIMIT_MB, MAX_MEMORY_MB, MAX_STARTUP_TIMEOUT_S,
                          READY_ATTEMPT_TIMEOUT_S, READY_TIMEOUT_S)
from pq_config import RESERVED_HOSTS, SERVICE_SECTION_RE
from pq_errors import InfraError

__all__ = [
    "READ_ONLY_RE",
    "NOT_PERMITTED_RE",
    "PERMISSION_DENIED_RE",
    "COMMAND_NOT_FOUND_RE",
    "DEPENDENCY_REFUSED_RE",
    "DEPENDENCY_DNS_RE",
    "DEPENDENCY_PORTS",
    "NGINX_UPSTREAM_RE",
    "missing_dependency",
    "LOOPBACK_HOSTS",
    "EXEC_PATH",
    "EXEC_NOT_PERMITTED_RE",
    "NOEXEC_TMP_RE",
    "POSTGRES_SOCKET_RE",
    "ROOT_IMAGE_NOTE",
    "SWITCH_USER_RE",
    "SSHD_PRIVSEP_RE",
    "CAPABILITY_HINTS",
    "SANDBOX_SECTIONS",
    "can_lift",
    "_lift",
    "runs_as_root",
    "startup_hints",
    "LIFTABLE",
    "LIFTED_FORMAT",
    "LIFTED_RE",
    "lifted_restrictions",
    "wait_until_ready",
    "READY_TIMEOUT_LOG_LINES",
    "EXIT_LOG_LINES",
    "EXIT_LOG_SCAN_LINES",
    "MAX_EARLIER_LINES",
    "exit_output",
    "exit_hints",
    "container_memory_mb",
    "memory_hint",
    "_hardened_run_args",
]


# Messages that a server prints when the container's restrictions stop it
# (see _hardened_run_args), and what to change.
READ_ONLY_RE = re.compile(r"Read-only file system", re.I)
# vsftpd reports only the call: "500 OOPS: setgroups".
NOT_PERMITTED_RE = re.compile(r"Operation not permitted|set(?:re|res)?[ug]id|setgroups|initgroups|"
                              r"chown\(", re.I)
PERMISSION_DENIED_RE = re.compile(r"Permission denied", re.I)
# Exit code 127 with this output: the shell or Docker could not find a
# program to run ("sh: 1: foo: not found", "exec: \"foo\": executable file
# not found in $PATH", "/start.sh: 4: /usr/lib/postgresql/16/bin/initdb:
# not found").
COMMAND_NOT_FOUND_RE = re.compile(r"\bnot found\b|No such file or directory", re.I)
# The application could not reach another service it depends on: a
# refused connection to a host and port (Go "dial tcp 127.0.0.1:5432:
# connect: connection refused", Node "connect ECONNREFUSED 127.0.0.1:6379",
# libpq "connection to server at "localhost" (::1), port 5432 failed:
# Connection refused") or a host name that does not resolve (a compose
# service name such as "db"; nginx resolves proxy_pass hosts at start-up:
# 'host not found in upstream "api"'). pqassay starts the application's own
# container and, next to it, only the services of pqassay.yml's service-NAME
# sections.
DEPENDENCY_REFUSED_RE = re.compile(
    r"(?:dial tcp|ECONNREFUSED|connect to|connection to server at)\s*"
    r"\[?(?P<host>[\w.:-]*?)\]?:(?P<port>\d{2,5})\b[^\n]*?(?:connection refused|$)"
    r"|port (?P<port2>\d{2,5}) failed: Connection refused", re.I | re.M)
# Go's resolver reports "server misbehaving" when Docker's embedded DNS
# (127.0.0.11) cannot answer: on pqassay's internal network it forwards a name
# it does not know and gets no answer (Mattermost 11 without its database,
# checked 2026-12-24: "lookup db on 127.0.0.11:53: server misbehaving"). Only
# a one-label name counts there: a name with dots is an Internet host, which
# the network blocks on purpose, and applications often only warn about it
# (Mattermost's product notices fetch, logged before it ran out of memory).
DEPENDENCY_DNS_RE = re.compile(
    r"\blookup (?P<host>[\w.-]+(?=[^\n]*no such host)"
    r"|[\w-]+(?= on [^\s:]+:\d+: server misbehaving))"
    r"|getaddrinfo (?:ENOTFOUND|EAI_AGAIN) "
    r"(?P<host2>[\w.-]+)|could not translate host name \"(?P<host3>[\w.-]+)\""
    r"|host not found in upstream \"(?P<host4>[\w.-]+)", re.I)
NGINX_UPSTREAM_RE = re.compile(r'host not found in upstream "([\w.-]+)')
# Services applications usually expect next to them, by their default port.
DEPENDENCY_PORTS = {5432: "PostgreSQL", 3306: "MySQL or MariaDB", 6379: "Redis",
                    27017: "MongoDB", 5672: "RabbitMQ", 9200: "Elasticsearch",
                    11211: "memcached", 9092: "Kafka", 2181: "ZooKeeper", 4222: "NATS"}


LOOPBACK_HOSTS = {"", "127.0.0.1", "localhost", "::1", "0.0.0.0"}


def _dependency(output: str) -> tuple[str, bool, str | None] | None:
    """(what the application could not reach, whether it was asked for on
    this container's own loopback address, the host name it asked for when
    that can be a service-NAME section's name), or None."""
    refused = DEPENDENCY_REFUSED_RE.search(output)
    if refused and re.search(r"connection refused|ECONNREFUSED", refused.group(0), re.I):
        port = int(refused.group("port") or refused.group("port2"))
        raw = refused.group("host") or ""
        host = pq_text._clean_line(raw)[:60]
        where = f"{host}:{port}" if host else f"port {port}"
        name = DEPENDENCY_PORTS.get(port)
        # libpq's "port 5432 failed" form names the host before the port.
        local = raw.lower() in LOOPBACK_HOSTS and (
            refused.group("port") is not None
            or re.search(r'at "(?:localhost|127\.0\.0\.1|::1)"', output) is not None)
        return (f"{name} at {where}" if name else where), local, _service_name(raw)
    dns = DEPENDENCY_DNS_RE.search(output)
    if dns:
        host = (dns.group("host") or dns.group("host2") or dns.group("host3")
                or dns.group("host4"))
        return f"the host {pq_text._clean_line(host)[:60]}", False, _service_name(host)
    return None


def _service_name(host: str) -> str | None:
    """host when a 'service-NAME:' section can give a service that name."""
    host = host.lower()
    if SERVICE_SECTION_RE.fullmatch(f"service-{host}") and host not in RESERVED_HOSTS:
        return host
    return None


# Sections whose application reaches the services of pqassay.yml: the
# server role (and the application behind it) and the client role.
SERVICE_SECTIONS = ("server", "client", "upstream")


def _settings_where(section: str, keys: str) -> str:
    """Where the application's settings go: only the server section has
    env and command; the client and upstream images carry their own."""
    if section == "server":
        return f"through {keys} in the server: section"
    return "in its image (ENV in its Dockerfile)"


def _service_advice(section: str, local: bool, name: str | None) -> str:
    """How a service-NAME section gives the application what it could not
    reach."""
    if local:
        return ("Describe the service in a 'service-NAME:' section (a prebuilt image and its "
                "port) and point the application at NAME instead of the loopback address, "
                + _settings_where(section, "'env'")
                + ": a service runs in a container of its own, never on the application's "
                "localhost.")
    if name:
        return (f"Describe it in a 'service-{name}:' section (a prebuilt image and its port): "
                f"pqassay then starts it next to the application under the name {name}.")
    return ("Describe it in a 'service-NAME:' section (a prebuilt image and its port), with "
            "NAME the host name the application uses for it.")


def missing_dependency(output: str) -> str | None:
    """What the start-up output says the application could not reach
    ("PostgreSQL at 127.0.0.1:5432", "the host db"), or None."""
    found = _dependency(output)
    return found[0] if found else None


# A program that could not be started at all: runc's message for the
# entrypoint, and bash's for a program a script runs. The path is quoted in
# the hint, and it comes from the image, so only plain path characters match
# (anything else gets the general capability hint, without the name).
EXEC_PATH = r"(/[A-Za-z0-9._+@/-]{1,200})"
EXEC_NOT_PERMITTED_RE = re.compile(rf"\bexec {EXEC_PATH}: operation not permitted"
                                   rf"|\bline \d+: {EXEC_PATH}: Operation not permitted", re.I)
# A shared library or program loaded from the noexec /tmp: glibc's dlopen
# error, and Java's when it unpacks native libraries to java.io.tmpdir.
NOEXEC_TMP_RE = re.compile(r"failed to map segment from shared object"
                           r"|UnsatisfiedLinkError[^\n]*/tmp/", re.I)
# The official postgres image keeps its socket and lock file in
# /var/run/postgresql, read-only here, and its entrypoint's psql looks for
# the socket there even when unix_socket_directories points elsewhere
# (PGHOST does not change that). Verified with postgres:18 (18.7): first
# 'could not create lock file "/var/run/postgresql/.s.PGSQL.5432.lock":
# Read-only file system', then, with the socket in /tmp, 'connection to
# server on socket "/var/run/postgresql/.s.PGSQL.5432" failed'. A symlink
# to /tmp in the image fixes both.
POSTGRES_SOCKET_RE = re.compile(r'/(?:var/)?run/postgresql/\.s\.PGSQL\.\d+')
# What a typical distribution image that starts as root and switches its
# workers to another user needs (verified with Ubuntu 26.04's nginx).
ROOT_IMAGE_NOTE = ("Images that start as root and switch to another user usually need "
                   "'writable-root: true' and 'cap-add: CHOWN DAC_OVERRIDE SETGID SETUID'.")
# Which capability the failing call in a "not permitted" message needs.
# Switching to another user takes both SETGID and SETUID, but tools stop
# at the first call that fails (setpriv in the redis 7 images reports
# setresgid without SETGID, setresuid without SETUID; checked 2026-12-22),
# so either one names both.
SWITCH_USER_RE = re.compile(r"\bset(?:re|res)?[ug]id|setgroups|initgroups", re.I)
# OpenSSH's privilege separation: for every connection, sshd chroots to
# its empty directory (/run/sshd on Debian and Ubuntu, /var/empty
# elsewhere) and switches to its own user. Verified with Ubuntu 26.04's
# OpenSSH 10.2 started as root: it needs exactly SYS_CHROOT, SETGID and
# SETUID, and the failure first shows as the chroot.
SSHD_PRIVSEP_RE = re.compile(r'\bchroot\("?/(?:run/sshd|var/run/sshd|var/empty)')
CAPABILITY_HINTS = (("CHOWN", re.compile(r"\bchown|changing ownership", re.I)),
                    ("SYS_CHROOT", re.compile(r"\bchroot\(")),
                    ("SETGID", re.compile(f"{SWITCH_USER_RE.pattern}|{SSHD_PRIVSEP_RE.pattern}",
                                          re.I)),
                    ("SETUID", re.compile(f"{SWITCH_USER_RE.pattern}|{SSHD_PRIVSEP_RE.pattern}",
                                          re.I)))


# Sections whose container restrictions pqassay.yml can lift
# (writable-root, cap-add, exec-tmp: _load_role).
SANDBOX_SECTIONS = ("server", "ssh-server")


def can_lift(section: str) -> bool:
    """Whether the section takes writable-root, cap-add and exec-tmp: the
    server roles and every service-NAME section."""
    return section in SANDBOX_SECTIONS or section.startswith("service-")


def _lift(section: str, setting: str) -> str:
    """How to lift one restriction for an image the user cannot change: the
    setting when the section has it, else that the image has to change."""
    if can_lift(section):
        kind = "a service" if section.startswith("service-") else "a server"
        return (f"For {kind} image you cannot change, {setting} in the {section}: section "
                "(the report then says so).")
    return (f"pqassay has no setting that lifts this for the {section}: section, so the "
            "image has to change.")


def memory_hint(section: str, memory_mb: int,
                cause: str = "the container was killed, most likely for running out of "
                             "memory") -> str:
    """Why a container killed for memory was killed, and the setting that
    raises the limit when its section has one and it is not at the top.
    cause is the opening sentence, before the limit."""
    text = (f"{cause}: pqassay limits "
            f"{'the service' if section.startswith('service-') else 'the application'} to "
            f"{memory_mb} MB, and files written to /tmp (a memory-backed tmpfs) count "
            "against that limit. ")
    if not can_lift(section):
        return text + (f"pqassay has no setting that raises it for the {section}: section, "
                       "so the image has to need less (smaller caches or buffers, fewer "
                       "workers).")
    if memory_mb >= MAX_MEMORY_MB:
        return text + (f"That is the highest limit pqassay allows ({MAX_MEMORY_MB} MB): make "
                       "it need less (smaller caches or buffers, fewer workers, optional "
                       "features off).")
    return text + ("Make it need less (smaller caches or buffers, fewer workers, optional "
                   f"features off), or raise the limit with 'memory-mb' in the {section}: "
                   f"section, at most {MAX_MEMORY_MB} (the report then says so).")


def container_memory_mb(container: str) -> int:
    """The container's memory limit in MB, as docker inspect gives it
    (APP_MEMORY_LIMIT_MB when docker does not say)."""
    state = dockerops.docker("inspect", "--format", "{{.HostConfig.Memory}}", container,
                             check=False)
    raw = state.stdout.strip()
    if state.returncode != 0 or not raw.isdigit() or int(raw) == 0:
        return APP_MEMORY_LIMIT_MB
    return int(raw) // (1024 * 1024)


def runs_as_root(user: str | None) -> bool:
    """Does a container with this Config.User run as root? None means unknown,
    which is treated as root (the advice for root then still applies)."""
    if user is None:
        return True
    name = user.strip().partition(":")[0]
    return name in ("", "root", "0")


def startup_hints(output: str, exit_code: str, oom_killed: bool,
                  section: str = "server", fallback: bool = True,
                  user: str | None = None,
                  memory_mb: int = APP_MEMORY_LIMIT_MB,
                  lifted: frozenset[str] = frozenset(),
                  services: tuple[tuple[str, int], ...] = ()) -> list[str]:
    """Why a container that exits during start-up may have been stopped by
    pqassay's restrictions rather than by a bug, so the report says what to
    change instead of leaving users to guess. section is the pqassay.yml
    section the container belongs to; fallback=False leaves out the general
    note for an output that names no restriction. user is the container's
    Config.User (the image's USER), when known. memory_mb is the
    container's memory limit (container_memory_mb). lifted names the
    restrictions pqassay.yml lifts for the container (lifted_restrictions).
    services are the (name, port) of the service-NAME sections that were
    running and accepting connections when the container started."""
    hints = []
    # The general note on root images does not fit OpenSSH, whose exact
    # needs the capability hint already names.
    root_note = (f" {ROOT_IMAGE_NOTE}"
                 if can_lift(section) and not SSHD_PRIVSEP_RE.search(output) else "")
    if oom_killed:
        hints.append(memory_hint(section, memory_mb))
    elif exit_code == "137":
        # SIGKILL without Docker's out-of-memory flag: a supervisor or
        # entrypoint can kill its own processes that way, and the kernel's
        # OOM killer can stop a process inside without Docker flagging the
        # container. Memory stays a likely cause, but not a certain one.
        hints.append(memory_hint(
            section, memory_mb,
            cause="the container was killed with SIGKILL (exit code 137), and Docker did not "
                  "report an out-of-memory kill. If the output does not show who killed it, "
                  "memory is still the likeliest cause"))
    if NOEXEC_TMP_RE.search(output):
        hints.append("a native library or program in /tmp could not be loaded: /tmp, the "
                     "only writable place, is mounted noexec. Load it from the image instead "
                     "(extract it at build time and point the loader at it). "
                     + _lift(section, "set 'exec-tmp: true'"))
    if POSTGRES_SOCKET_RE.search(output):
        hints.append("PostgreSQL's socket directory /var/run/postgresql is read-only here, "
                     "and the official image's entrypoint looks for the socket there even "
                     "when unix_socket_directories points elsewhere. In the Dockerfile, "
                     "replace it with a link to /tmp and keep the data in /tmp too: "
                     "'RUN rm -rf /var/run/postgresql && ln -s /tmp /var/run/postgresql' "
                     "and 'ENV PGDATA=/tmp/pgdata'. "
                     + _lift(section, "'writable-root: true' allows writes to the "
                                      "container's own file system; set it"))
    elif READ_ONLY_RE.search(output):
        hints.append("the root file system is read-only; only /tmp is writable. Point "
                     "pid, cache and temporary files to /tmp (for nginx: pid, "
                     "client_body_temp_path and the other *_temp_path directives). "
                     + _lift(section, "'writable-root: true' allows writes to the "
                                      "container's own file system; set it")
                     + root_note)
    exec_failed = EXEC_NOT_PERMITTED_RE.search(output)
    if exec_failed:
        # Verified with smallstep/step-ca 0.31.0, whose Dockerfile runs
        # `setcap CAP_NET_BIND_SERVICE=+eip` on the binary: it starts with
        # NET_BIND_SERVICE granted, and not without it.
        program = exec_failed.group(1) or exec_failed.group(2)
        hints.append(f"{program} could not be started at all (operation not permitted). This "
                     "usually means it carries file capabilities (setcap in the Dockerfile, "
                     "typically cap_net_bind_service to bind ports below 1024), and such a "
                     "program cannot start once every capability is dropped, even when it "
                     "runs as an unprivileged user. If the server listens on a port above "
                     "1024, drop the setcap. "
                     + _lift(section, "grant the capability it carries, usually 'cap-add: "
                                      "NET_BIND_SERVICE',"))
    elif NOT_PERMITTED_RE.search(output):
        caps = [cap for cap, pattern in CAPABILITY_HINTS if pattern.search(output)]
        hints.append("the container runs with every Linux capability dropped, so it "
                     "cannot switch users, change file owners or bind with special "
                     "privileges. Run the server as an unprivileged user from the start "
                     "(USER in the Dockerfile), e.g. the nginx-unprivileged image pattern. "
                     + _lift(section, "grant only what it needs, e.g. 'cap-add: "
                                      f"{' '.join(caps or ['CHOWN', 'SETGID', 'SETUID'])}',")
                     + root_note)
    elif PERMISSION_DENIED_RE.search(output) and not runs_as_root(user):
        # Found with ghostunnel: a key file owned by root with mode 0600,
        # read by USER 65534. A non-root user has no capabilities under a
        # plain `docker run` either, and a write to the read-only root
        # reports "Read-only file system", so this is the image's own file
        # permissions, not one of pqassay's restrictions.
        shown = pq_text._clean_line(user or "")[:40]
        hints.append(f"a file could not be opened (permission denied). The image runs as "
                     f"user {shown} (USER in the Dockerfile), so this is most likely the "
                     "image's own file permissions, not one of pqassay's restrictions: the "
                     "same failure happens with a plain `docker run`. Make the files the "
                     "server reads (keys and certificates, for example) readable by that "
                     "user, for example with COPY --chown or chmod in the Dockerfile.")
    elif PERMISSION_DENIED_RE.search(output):
        hints.append("a file could not be opened (permission denied). If the server runs as "
                     "root, it lacks DAC_OVERRIDE, which lets root use files owned by other "
                     "users. " + _lift(section, "add DAC_OVERRIDE to 'cap-add'") + root_note)
    # Whether a hint above names one of pqassay's restrictions.
    restricted = bool(oom_killed or exit_code == "137" or NOEXEC_TMP_RE.search(output)
                      or POSTGRES_SOCKET_RE.search(output) or READ_ONLY_RE.search(output)
                      or exec_failed or NOT_PERMITTED_RE.search(output)
                      or (PERMISSION_DENIED_RE.search(output) and runs_as_root(user)))
    if exit_code == "127" and COMMAND_NOT_FOUND_RE.search(output):
        # None of the restrictions makes a program disappear: a read-only
        # root or noexec /tmp gives "Read-only file system" or "Permission
        # denied" (exit code 126). Found when a fix moved a Dockerfile from
        # Ubuntu 24.04 to 26.04 and its start script still ran
        # /usr/lib/postgresql/16/bin/initdb (26.04 ships PostgreSQL 18).
        hints.append("a program the container runs was not found (exit code 127). That is "
                     "the image itself, not one of pqassay's restrictions: a plain `docker "
                     "run` fails the same way. Check the program paths in the entrypoint, the "
                     "command and the scripts they run. After a base image upgrade, paths "
                     "with a version in them (for example /usr/lib/postgresql/16/bin) change "
                     "with the packages.")
    found = _dependency(output)
    if found:
        # Found with miniflux 2.2 (needs PostgreSQL; its default DATABASE_URL
        # points at 127.0.0.1:5432). None of the restrictions refuses a
        # connection or breaks name lookup, so the general restriction note
        # would send the user the wrong way. A service on the container's own
        # loopback address can be one the image starts itself (supervisord,
        # an entrypoint that starts a database first): when a restriction
        # message is in the output too, that restriction may have stopped it.
        dependency, local, name = found
        with_services = section in SERVICE_SECTIONS
        # pqassay starts the services of pqassay.yml next to the server and
        # client roles (pq_services.py), and nothing else.
        alone = ("pqassay starts the application's own container on an internal network, "
                 "and next to it only the services that pqassay.yml names in 'service-NAME:' "
                 "sections" if with_services else
                 "pqassay starts only the application's own container, on an internal "
                 "network with nothing else on it")
        defined = dict(services)
        if name in defined:
            # pqassay.yml already has this service, and it was ready before
            # the application started: advising to add it would be wrong.
            hints.append(f"the application could not reach {dependency}, but 'service-{name}:' "
                         f"is in pqassay.yml and was accepting connections on port "
                         f"{defined[name]} before the application started. Check the port and "
                         "the address the application uses for it, and that it retries the "
                         "connection if the service needs a moment more after its port "
                         "opens (a database that still runs its first-start initialisation).")
        elif local and restricted:
            hints.append(f"the application could not reach {dependency}. If the image starts "
                         "that service itself, in the same container, the restriction named "
                         "above most likely stopped it, and the connection error follows "
                         "from that. If it is a separate service (one of a compose file), it "
                         f"is not there: {alone}."
                         + (" " + _service_advice(section, local, name)
                            if with_services else ""))
        elif with_services:
            hints.append(f"the application could not reach {dependency}, a service it needs "
                         f"at start-up. {alone}, so the databases, caches and other services "
                         "of a compose file are not there unless a section names them, and "
                         "none of pqassay's restrictions causes this. "
                         + _service_advice(section, local, name)
                         + " Or start the application in a mode that needs no other service "
                         "(an embedded store such as SQLite), set "
                         + _settings_where(section, "'env' or 'command'") + ".")
        else:
            hints.append(f"the application could not reach {dependency}, a service it needs "
                         f"at start-up. {alone}, so the databases, "
                         "caches and other services of a compose file are not there, and none "
                         "of pqassay's restrictions causes this. Start the server in a mode "
                         "that needs no other service (an embedded store such as SQLite, or a "
                         "setting that defers the connection), set through 'env' or 'command' "
                         f"in the {section}: section, or check an image that contains what it "
                         "needs.")
        proxied = NGINX_UPSTREAM_RE.search(output)
        if proxied and section == "server":
            host = pq_text._clean_line(proxied.group(1))[:60]
            hints.append(f"nginx resolves the host names of proxy_pass when it starts. If "
                         f"{host} is the application behind this proxy, describe it in an "
                         f"'upstream:' section with 'host: {host}' and its Dockerfile and "
                         "port: pqassay then starts it next to the proxy under that name "
                         "and also checks the second leg (docs/checks.md, Behind a reverse "
                         "proxy).")
    if exit_code == "0" and not hints:
        # nghttpx with Ubuntu's packaged nghttpx.conf (errorlog-syslog=yes)
        # exits with 0 after a listener error it logs only to syslog
        # (1.68.0, checked 2026-12-24); servers that go to the background
        # (nginx without "daemon off;", haproxy -D) exit with 0 too.
        hints.append("the program exited normally (exit code 0) instead of staying up. A "
                     "server that goes to the background (daemon mode) does that: pqassay "
                     "follows the container's main process, so run the server in the "
                     "foreground (for example nginx's 'daemon off;'). Some servers also exit "
                     "with 0 after an error they log elsewhere, such as syslog or a log file: "
                     "send their error log to standard error to see it here.")
    if not hints and fallback:
        # Many programs do not say why a write failed (SQLite: "unable to
        # open database file: no such file or directory"), so a start-up
        # failure under the restrictions can look like any other crash.
        hints.append(_restrictions_note(section, lifted, memory_mb))
    return hints


def _restrictions_note(section: str, lifted: frozenset[str],
                       memory_mb: int = APP_MEMORY_LIMIT_MB) -> str:
    """The general note for a start-up failure whose output names no
    restriction. It describes only the restrictions still in force and
    suggests only the settings pqassay.yml does not set yet: with
    writable-root already set (Mattermost 11, 2026-12-24), "try
    'writable-root: true' first" sent the user back to what they had."""
    writable, exec_tmp, caps = (name in lifted for name in LIFTABLE)
    restrictions = []
    if not writable:
        restrictions.append("the root file system is read-only (only /tmp is writable"
                            + ("" if exec_tmp else ", and noexec") + ")")
    elif not exec_tmp:
        restrictions.append("/tmp is noexec")
    restrictions.append("every Linux capability is dropped"
                        + (" except those in 'cap-add'" if caps else ""))
    restrictions.append(f"memory is limited to {memory_mb} MB")
    text = ("if the image starts with a plain `docker run`, one of pqassay's restrictions may "
            "have stopped it even though the output does not say so: "
            f"{', '.join(restrictions[:-1])} and {restrictions[-1]}.")
    if not writable:
        text += " A database, cache or pid file that cannot be created is the most common cause."
    if not can_lift(section):
        return (f"{text} pqassay has no setting that lifts these for the {section}: section, "
                "so the image has to write only to /tmp.")
    more_caps = "more capabilities in 'cap-add'" if caps else "'cap-add'"
    if not writable:
        steps = f"try 'writable-root: true' first, then {more_caps}" + (
            "" if exec_tmp else " or 'exec-tmp'") + ","
    else:
        steps = f"try {more_caps}" + ("" if exec_tmp else " or 'exec-tmp'") + ","
    already = [name for name in LIFTABLE if name in lifted and name != "cap-add"]
    if already:
        text += (f" The {section}: section already sets "
                 f"{' and '.join(repr(name) for name in already)}.")
    return f"{text} {_lift(section, steps)}"


# The settings that lift a restriction, in the order of _restrictions_note.
LIFTABLE = ("writable-root", "exec-tmp", "cap-add")
LIFTED_FORMAT = ("readonly={{.HostConfig.ReadonlyRootfs}} caps={{len .HostConfig.CapAdd}} "
                 'tmp={{index .HostConfig.Tmpfs "/tmp"}}')
LIFTED_RE = re.compile(r"readonly=(true|false) caps=(\d+) tmp=(\S*)")


def lifted_restrictions(container: str) -> frozenset[str]:
    """Which restrictions the container runs without, read from its own
    settings (_hardened_run_args): writable-root, exec-tmp, cap-add. Empty
    when docker does not say."""
    state = dockerops.docker("inspect", "--format", LIFTED_FORMAT, container, check=False)
    found = LIFTED_RE.fullmatch(state.stdout.strip()) if state.returncode == 0 else None
    if found is None:
        return frozenset()
    readonly, caps, tmp = found.groups()
    return frozenset(name for name, on in (("writable-root", readonly == "false"),
                                           ("exec-tmp", "exec" in tmp.split(",")),
                                           ("cap-add", caps != "0")) if on)


# Lines of an exited container's output shown, and lines read for the hints.
# A program can log the error that stopped it and then a long shutdown (Vault
# 2.2 in dev mode: "open /home/vault/.vault-token.tmp: read-only file system",
# then 40 lines about sealing), so the hints read further back than the
# lines shown, and the lines they found there are shown too.
EXIT_LOG_LINES = 30
EXIT_LOG_SCAN_LINES = 300
MAX_EARLIER_LINES = 5


def exit_output(stdout: str, stderr: str) -> tuple[str, str]:
    """(the last EXIT_LOG_LINES lines of each stream, as before the hints
    read further back; the earlier lines that a start-up hint recognises on
    their own, at most MAX_EARLIER_LINES, the latest kept)."""
    shown, earlier = [], []
    for stream in (stdout, stderr):
        lines = stream.strip().splitlines()
        shown += lines[-EXIT_LOG_LINES:]
        earlier += [line for line in lines[:-EXIT_LOG_LINES]
                    if startup_hints(line, "", False, fallback=False)]
    return "\n".join(shown), "\n".join(earlier[-MAX_EARLIER_LINES:])


def exit_hints(scanned: str, shown: str, exit_code: str, oom_killed: bool,
               section: str = "server", **kwargs) -> list[str]:
    """startup_hints for an exited container: the hints the lines shown
    support come first, so an earlier error the program recovered from (a
    database it reached on the second try) does not come before the cause
    at the end; hints found only in the earlier lines follow. The general
    note is added only when no line read names a restriction."""
    first = startup_hints(shown, exit_code, oom_killed, section, fallback=False, **kwargs)
    every = startup_hints(scanned, exit_code, oom_killed, section, **kwargs)
    return first + [hint for hint in every if hint not in first]


# What counts as ready, besides an accepted TCP connection (wait_until_ready
# answer=...). A port can accept connections before the server behind it
# answers: a launcher or supervisor that binds first and hands over later, an
# application still loading its certificates. Probed that early, every check
# failed and blamed the group list. Any answer in the protocol counts, a TLS
# alert or a refusal included, so a broken server is still judged by the
# checks rather than turned into a start-up timeout.
# - "tls": the reference client's ClientHello gets any TLS bytes back
#   (s_client reads more than 0 bytes: a ServerHello or an alert).
# - "ssh": the server sends its "SSH-" banner.
# - a STARTTLS protocol: the server's greeting (smtp, imap, mysql speak
#   first), or a reply to the protocol's upgrade request (postgres: SSLRequest,
#   answered "S" or "N"; ldap: the StartTLS extended request).
# The answer check sends no application data and completes at most one
# handshake, which no check measures (the probes start afterwards).
READY_ANSWER_TIMEOUT_S = 10
_TCP = 'exec 3<>"/dev/tcp/$H/$P" || exit 1\n'
_FIRST_BYTE = 'test "$(timeout {t} head -c1 <&3 | wc -c)" -ge 1 && exit 0; exit 2\n'
READY_SCRIPTS = {
    "tcp": _TCP + "exit 0\n",
    "tls": (_TCP + "exec 3>&-\n"
            'timeout {t} openssl s_client -connect "$H:$P" -servername "$H" </dev/null 2>&1 '
            "| grep -Eq '^SSL handshake has read [1-9]' && exit 0; exit 2\n"),
    "ssh": _TCP + 'test "$(timeout {t} head -c4 <&3)" = "SSH-" && exit 0; exit 2\n',
    "smtp": _TCP + _FIRST_BYTE,
    "imap": _TCP + _FIRST_BYTE,
    "mysql": _TCP + _FIRST_BYTE,
    "postgres": _TCP + "printf '\\000\\000\\000\\010\\004\\322\\026\\057' >&3\n" + _FIRST_BYTE,
    "ldap": (_TCP + "printf '\\060\\035\\002\\001\\001\\167\\030\\200\\026"
             "1.3.6.1.4.1.1466.20037' >&3\n" + _FIRST_BYTE),
}
READY_ANSWER_NAMES = {"tls": "TLS", "ssh": "SSH", "smtp": "SMTP", "imap": "IMAP",
                      "mysql": "MySQL", "postgres": "PostgreSQL", "ldap": "LDAP"}


def _raise_if_exited(app: str, section: str, what: str,
                     services: tuple[tuple[str, int], ...]) -> None:
    """InfraError with the start-up hints when the container no longer runs."""
    state = dockerops.docker("inspect", "--format", "{{.State.Running}} {{.State.ExitCode}} "
                             "{{.State.OOMKilled}} {{.Config.User}}", app, check=False)
    running, _, rest = state.stdout.strip().partition(" ")
    if running == "true":
        return
    logs = dockerops.docker("logs", "--tail", str(EXIT_LOG_SCAN_LINES), app, check=False)
    scanned = (logs.stdout + "\n" + logs.stderr).strip()
    output, earlier = exit_output(logs.stdout, logs.stderr)
    exit_code, _, rest = rest.partition(" ")
    oom, _, user = rest.partition(" ")
    hints = exit_hints(scanned, output, exit_code, oom == "true", section, user=user,
                       memory_mb=container_memory_mb(app),
                       lifted=lifted_restrictions(app), services=services)
    raise InfraError(f"{what} container exited during start-up "
                     f"(exit code {exit_code or 'unknown'}):\n"
                     + (f"[earlier in its output]\n{earlier}\n[...]\n" if earlier else "")
                     + output
                     + "".join(f"\n\nHint: {hint}" for hint in hints))


def wait_until_ready(network: str, probe_image: str, app: str, host: str, port: int,
                     timeout_s: int = READY_TIMEOUT_S, section: str = "server",
                     what: str = "the application",
                     services: tuple[tuple[str, int], ...] = (),
                     answer: str = "tcp") -> None:
    """Wait until host:port accepts a TCP connection and, unless answer is
    "tcp", answers in its protocol (READY_SCRIPTS); raise InfraError when the
    container exits, or when the deadline passes without an accepted
    connection. A port that accepted connections but never answered by the
    deadline is probed anyway: the checks then judge it as before this wait
    for an answer (a server that drops a ClientHello it does not expect, or
    waits for a PROXY protocol header, fails them with their own advice)."""
    deadline = time.monotonic() + timeout_s
    attempts = silent = 0
    while (now := time.monotonic()) < deadline:
        _raise_if_exited(app, section, what, services)
        name = f"pqassay-ready-{uuid.uuid4().hex[:12]}"
        attempts += 1
        # An attempt waits at most until the deadline for its answer, so the
        # wait stays within startup-timeout (plus the container start).
        wait_s = max(1, min(READY_ANSWER_TIMEOUT_S, math.ceil(deadline - now)))
        try:
            # Bounded until the attempt's process exits, not until its
            # container is removed (dockerops.run_once).
            proc = dockerops.run_once(name, "--network", network,
                                      "--env", f"H={host}", "--env", f"P={port}",
                                      "--entrypoint", "bash", probe_image, "-c",
                                      READY_SCRIPTS[answer].format(t=wait_s),
                                      timeout=READY_ATTEMPT_TIMEOUT_S)
        except DockerTimeout:
            # One attempt can stall on a loaded runner (a slow container
            # start, or a connection attempt the application does not answer
            # yet). That means "not ready yet", like a refused connection:
            # remove the attempt and try again until the deadline.
            dockerops.docker("rm", "--force", "--volumes", name, timeout=30, check=False)
            continue
        if proc.returncode == 0:
            return
        if proc.returncode == 2:
            silent += 1
        time.sleep(1)
    hint = ("" if timeout_s >= MAX_STARTUP_TIMEOUT_S else
            "; if it needs longer to start, raise 'startup-timeout' in pqassay.yml")
    # The container still runs: its own output says whether it was still
    # starting (a database initialising, for example) or waits on something
    # else, such as a different port or a missing setting.
    logs = dockerops.docker("logs", "--tail", str(READY_TIMEOUT_LOG_LINES), app, check=False)
    output = (logs.stdout + logs.stderr).strip()
    tried = f" ({attempts} connection attempt{'s' if attempts != 1 else ''})" if attempts else ""
    if silent:
        _raise_if_exited(app, section, what, services)
        dockerops.log(
            f"{what} accepted TCP connections on port {port} but did not answer in "
            f"{READY_ANSWER_NAMES[answer]} within {timeout_s} seconds ({silent} of {attempts} "
            "attempts connected, then got nothing back or saw the connection closed); "
            "probing it anyway")
        return
    raise InfraError(f"{what} did not accept TCP connections on port {port} "
                     f"within {timeout_s} seconds{tried}{hint}"
                     + (f":\n{output}" if output else ""))


# Lines of the application's output shown when it never accepted a connection.
READY_TIMEOUT_LOG_LINES = 30


def _hardened_run_args(role: "RoleConfig | None" = None) -> list[str]:
    """docker run flags applied to every application container. A server
    role may lift three of them explicitly (writable-root, cap-add,
    exec-tmp) and raise its memory limit (memory-mb, up to MAX_MEMORY_MB);
    the internal network, no-new-privileges and the process limit always
    apply. /tmp is a tmpfs, noexec unless exec-tmp is set."""
    memory = role.memory_mb if role is not None else APP_MEMORY_LIMIT_MB
    args = ["--cap-drop", "ALL", "--security-opt", "no-new-privileges",
            "--pids-limit", "256", "--memory", f"{memory}m"]
    if memory > APP_MEMORY_LIMIT_MB:
        # Docker lets a container with only --memory use as much swap again
        # where the host has swap (GitHub's runners do): a raised limit is
        # meant as the container's whole allowance, so it gets none on top.
        # The default keeps Docker's behaviour, as before memory-mb.
        args += ["--memory-swap", f"{memory}m"]
    for cap in role.cap_add if role is not None else ():
        args += ["--cap-add", cap]
    if role is None or not role.writable_root:
        args.append("--read-only")
    return args + ["--tmpfs", "/tmp:exec" if role is not None and role.exec_tmp else "/tmp"]
