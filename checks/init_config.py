"""pqassay init: write a starting pqassay.yml for a repository.

It looks at the Dockerfiles in the repository (it builds and runs nothing)
and guesses which one is the TLS or SSH server, which port it listens on,
and whether the protocol upgrades to TLS inside itself (PostgreSQL, MySQL,
LDAP, SMTP, IMAP). It also looks for cloud load balancer TLS settings in Terraform,
CloudFormation and Kubernetes files (iac_lb.py) and, when it finds any,
adds a 'load-balancers:' section for the directory that holds them. Every guess is written as a comment next to the setting, so the
file explains itself; the file is then loaded the same way a real run
loads it, so what init writes is always a valid configuration.
"""
from __future__ import annotations

import argparse
import os
import re
import shlex
import sys
import uuid
from dataclasses import dataclass, field
from pathlib import Path

import iac_lb
import init_upstream
from pq_config import _inside, load_config
from pq_dockerfile import instructions
from pq_errors import ConfigError

# Directories that hold dependencies or build output, not the application's
# own Dockerfiles.
SKIP_DIRS = {".git", "node_modules", "vendor", "target", "dist", "build", ".venv", "venv",
             "__pycache__", ".tox", "third_party"}
MAX_DEPTH = 3
MAX_DOCKERFILE_BYTES = 256 * 1024

# Ports that usually carry TLS, best first. A Dockerfile that exposes 80
# and 443 is checked on 443.
# 1636/1389 and 6360/3890 are the unprivileged LDAPS/LDAP ports of the
# Bitnami and osixia OpenLDAP images.
# 4433 is the default of `openssl s_server`; 50051 is the usual gRPC port;
# 2379 is etcd's client port, served over TLS in production.
TLS_PORTS = (443, 8443, 4443, 4433, 9443, 50051, 5671, 6380, 6379, 5432, 3306, 636, 1636, 6360, 389, 1389,
             3890, 3389, 27017,
             993, 995, 8883, 9093, 5223, 6443, 2376, 2379, 7000, 587, 143, 25, 1587, 1143)
SSH_PORTS = (22, 2222, 2022)
# Ports that usually serve plain HTTP: a Dockerfile that exposes only one of
# them most likely sets its TLS listener with a flag or a variable
# (traefik/whoami: EXPOSE 80, TLS from --port/--cert/--key).
PLAIN_HTTP_PORTS = (80, 8080, 8000, 3000, 5000)
# Protocols that upgrade to TLS inside their own protocol, by port or by
# the image or program the Dockerfile uses.
STARTTLS_BY_PORT = {5432: "postgres", 3306: "mysql", 389: "ldap", 1389: "ldap", 3890: "ldap",
                    3389: "ldap",
                    25: "smtp", 587: "smtp", 1587: "smtp", 143: "imap", 1143: "imap"}
STARTTLS_BY_WORD = (("postgres", re.compile(r"\bpostgres(?:ql)?\b", re.I)),
                    ("mysql", re.compile(r"\b(?:mysql|mariadb)\b", re.I)),
                    ("ldap", re.compile(r"\bslapd\b", re.I)))
SCHEMA_URL = ("https://raw.githubusercontent.com/roei10101/pqassay/main/"
              "schema/pqassay.schema.json")
SSHD_RE = re.compile(r"\bsshd\b|\bopenssh-server\b|\bdropbear\b", re.I)
# A comment such as "# SSH" or "# SFTP" right above an EXPOSE line marks
# its ports as SSH (Soft Serve: "# SSH" above EXPOSE 23231/tcp).
SSH_LABEL_RE = re.compile(r"\b(?:ssh|sftp)\b", re.I)
# SSH servers that are not sshd, found by the image or the program the
# Dockerfile starts, with the port they listen on by default.
SSH_SERVER_PROGRAMS = (
    ("SFTPGo", re.compile(r"\bsftpgo\b", re.I), 2022),          # sftpgo.json sftpd.bindings
    ("Soft Serve", re.compile(r"\bsoft-serve\b|\bsoft\b\W+\bserve\b", re.I), 23231),
)
FROM_RE = re.compile(r"^\s*FROM\s+(?:--\S+\s+)*(\S+)", re.I | re.M)
COPY_RE = re.compile(r"^\s*(?:COPY|ADD)\s+(?P<args>.+)$", re.I | re.M)


CLIENT_ROLES = ("client", "ssh-client")


@dataclass
class Candidate:
    dockerfile: Path            # relative to the repository root
    context: Path               # relative to the repository root
    role: str                   # "server", "ssh-server", "client" or "ssh-client"
    port: int | None
    starttls: str | None = None
    notes: list[str] = field(default_factory=list)
    # The comment init writes next to the port.
    port_comment: str = "guessed from EXPOSE"
    # The build stage to check when it is not the last one (pqassay.yml
    # "target"), and the comment init writes next to it.
    target: str | None = None
    target_comment: str = ""

    @property
    def score(self) -> int:
        """Higher is a more likely server under test."""
        if self.role in CLIENT_ROLES:
            return 50
        if self.port is None:
            return 0
        ports = SSH_PORTS if self.role == "ssh-server" else TLS_PORTS
        return 100 - ports.index(self.port) if self.port in ports else 10


# Variants that are copies kept aside, not files anyone builds.
BACKUP_VARIANTS = {"old", "bak", "backup", "orig", "save", "tmp", "swp"}
# Templates that a script turns into the real Dockerfiles: nginx's official
# repository (nginxinc/docker-nginx) has Dockerfile-alpine-slim.template
# with "FROM alpine:%%ALPINE_VERSION%%", and builds mainline/*/Dockerfile.
TEMPLATE_SUFFIXES = (".template", ".tmpl", ".tpl", ".j2", ".jinja", ".in", ".erb")
# Placeholders of common template tools in a FROM line: %%VAR%%, {{ var }},
# @VAR@ and <var>.
FROM_PLACEHOLDER_RE = re.compile(r"%%\w+%%|\{\{|@\w+@|<\w+>")


def is_dockerfile_name(name: str) -> bool:
    """Dockerfile, dockerfile, Dockerfile.<variant>, Dockerfile-<variant>,
    <variant>.dockerfile, and Podman's Containerfile, in any case: real
    repositories use all of them (pqassay.yml names the file, so the name
    need not be the default). Backup copies (Dockerfile.old, Dockerfile-bak)
    and templates (Dockerfile.template, Dockerfile.in) are left out."""
    lower = name.lower()
    if lower.endswith(TEMPLATE_SUFFIXES):
        return False
    for base in ("dockerfile", "containerfile"):
        if lower == base:
            return True
        if lower.endswith("." + base):
            return lower[:-len(base) - 1] not in BACKUP_VARIANTS
        if lower.startswith((base + ".", base + "-")):
            variant = lower[len(base) + 1:]
            return re.fullmatch(r"[a-z0-9][a-z0-9._-]*", variant) is not None \
                and variant not in BACKUP_VARIANTS
    return False


def find_dockerfiles(root: Path) -> list[Path]:
    """Dockerfiles under root, at most MAX_DEPTH directories deep, without
    following symbolic links or entering dependency directories."""
    found = []

    def walk(directory: Path, depth: int) -> None:
        try:
            entries = sorted(directory.iterdir())
        except OSError:
            return
        for entry in entries:
            if entry.is_symlink():
                continue
            if entry.is_dir():
                if depth < MAX_DEPTH and entry.name not in SKIP_DIRS:
                    walk(entry, depth + 1)
            elif entry.is_file() and is_dockerfile_name(entry.name):
                found.append(entry)

    walk(root, 0)
    return found


VARIABLE_RE = re.compile(r"\$(?:\{(?P<braced>[A-Za-z_][A-Za-z0-9_]*)"
                         r"(?:(?P<op>:?[-+])(?P<word>[^}]*))?\}|(?P<bare>[A-Za-z_][A-Za-z0-9_]*))")


def substitute(text: str, variables: dict[str, str]) -> tuple[str, list[str]]:
    """Docker's variable substitution ($X, ${X}, ${X:-word}, ${X:+word}) with
    the ARG and ENV values known at that point; returns the text and the
    names that had no value."""
    missing: list[str] = []

    def one(m: re.Match) -> str:
        name = m.group("braced") or m.group("bare")
        op, word = m.group("op"), m.group("word") or ""
        value = variables.get(name)
        if op in (":-", "-"):
            unset = value is None or (op == ":-" and value == "")
            return word if unset else value
        if op in (":+", "+"):
            set_ = value is not None and (op == "+" or value != "")
            return word if set_ else ""
        if value is None:
            missing.append(name)
            return m.group(0)
        return value

    return VARIABLE_RE.sub(one, text), missing


def _assignments(args: str, keyword: str) -> list[tuple[str, str | None]]:
    """name/value pairs of an ENV or ARG line (ENV's old 'ENV NAME value'
    form included); an ARG without a default has the value None."""
    try:
        tokens = shlex.split(args, posix=True)
    except ValueError:
        return []
    if keyword == "ENV" and tokens and "=" not in tokens[0]:
        return [(tokens[0], args.split(None, 1)[1].strip() if len(tokens) > 1 else "")]
    pairs = []
    for token in tokens:
        name, eq, value = token.partition("=")
        if re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]*", name):
            pairs.append((name, value if eq else None))
    return pairs


@dataclass
class Exposed:
    ports: list[int] = field(default_factory=list)
    # EXPOSE arguments whose variables have no value in the Dockerfile.
    unresolved: list[str] = field(default_factory=list)
    # The comment block above the EXPOSE line, by port.
    labels: dict[int, str] = field(default_factory=dict)


@dataclass
class Stages:
    last: Exposed                   # the last stage, what a plain build makes
    named: dict[str, Exposed]       # each named stage (lower case)
    # Named stages with an EXPOSE line of their own, in order.
    exposing: list[str]


def exposed(text: str, target: str | None = None) -> Exposed:
    """The ports the built image exposes: EXPOSE lines of the last stage
    (or of stage target) and of the earlier stages it is built FROM, with
    ARG and ENV variables substituted as Docker does (ENV values carry over
    to a stage built FROM another, ARG values do not; an ARG without a
    default inside a stage takes the default of the same ARG before the
    first FROM)."""
    stages = stage_exposure(text)
    return stages.named.get(target.lower(), Exposed()) if target else stages.last


def stage_exposure(text: str) -> Stages:
    """What exposed() reports, for every stage."""
    global_args: dict[str, str] = {}
    exposing: list[str] = []
    stage = ""
    stages: dict[str, tuple[dict[str, str], Exposed]] = {}
    env: dict[str, str] = {}          # this stage's ENV values
    args: dict[str, str] = {}         # this stage's ARG values
    current: Exposed | None = None
    for ins in instructions(text):
        if ins.keyword == "FROM":
            words = [w for w in ins.args.split() if not w.startswith("--")]
            base = words[0].lower() if words else ""
            parent_env, parent = stages.get(base, ({}, Exposed()))
            env, args = dict(parent_env), {}
            current = Exposed(list(parent.ports), list(parent.unresolved), dict(parent.labels))
            stage = words[2].lower() if len(words) >= 3 and words[1].lower() == "as" else ""
            if stage:
                stages[stage] = (env, current)
            continue
        if current is None:
            if ins.keyword == "ARG":
                global_args.update((n, v) for n, v in _assignments(ins.args, "ARG")
                                   if v is not None)
            continue
        # ENV wins over an ARG of the same name.
        values = {**args, **env}
        if ins.keyword in ("ARG", "ENV"):
            for name, value in _assignments(ins.args, ins.keyword):
                if value is None:
                    value = global_args.get(name)
                    if value is None:
                        continue
                else:
                    value, unset = substitute(value, values)
                    if unset:
                        # Built from a variable with no value here: unknown.
                        (env if ins.keyword == "ENV" else args).pop(name, None)
                        values = {**args, **env}
                        continue
                (env if ins.keyword == "ENV" else args)[name] = value
                values = {**args, **env}
        elif ins.keyword == "EXPOSE":
            if stage and stage not in exposing:
                exposing.append(stage)
            label = " ".join(ins.comments)
            for token in ins.args.split():
                resolved, missing = substitute(token, values)
                if missing:
                    current.unresolved.append(token)
                    continue
                for word in resolved.split():
                    m = re.fullmatch(r"(\d{1,5})(?:/tcp)?", word, re.I)
                    port = int(m.group(1)) if m else 0
                    if 0 < port < 65536 and port not in current.ports:
                        current.ports.append(port)
                        if label:
                            current.labels[port] = label
    return Stages(current or Exposed(), {n: ex for n, (_, ex) in stages.items()}, exposing)


# Stage names that say "this is the image that ships".
SHIPPING_STAGE_RE = re.compile(r"(?:release|prod|production|runtime|final|server|app)",
                               re.IGNORECASE)


def pick_stage(stages: Stages) -> tuple[str | None, str]:
    """The stage to check when the last stage exposes no port, as (name,
    reason), or (None, note) when the Dockerfile does not make it clear.
    A Dockerfile whose last stage exports files or runs tests (uptime-kuma's
    last stage uploads build artifacts; its server is the "release" stage)
    builds an image with no server in it. Only a clear sign picks a stage:
    the only stage with an EXPOSE line of its own, or the only one of those
    with a release-like name."""
    if stages.last.ports or stages.last.unresolved or not stages.exposing:
        return None, ""
    if len(stages.exposing) == 1:
        return stages.exposing[0], (f"guessed: the last stage exposes no port; stage "
                                    f"{stages.exposing[0]} is the only one that does")
    listed = ", ".join(stages.exposing)
    shipping = [n for n in stages.exposing if SHIPPING_STAGE_RE.fullmatch(n)]
    if len(shipping) == 1:
        return shipping[0], (f"guessed: the last stage exposes no port; of the stages that "
                             f"do ({listed}), {shipping[0]} is named like the image that ships")
    return None, (f"the last stage exposes no port, but stages {listed} do: set 'target:' "
                  "to the stage of the image you ship")


def _context_for(dockerfile: Path, text: str, root: Path) -> Path:
    """The Dockerfile's directory, unless its COPY/ADD sources exist only
    relative to the repository root (a docker/ directory built from the
    root, for example)."""
    here = dockerfile.parent
    if here == root:
        return root
    sources = []
    for args in COPY_RE.findall(text):
        parts = [p for p in args.split() if not p.startswith("--")]
        if "--from" in args.lower() or len(parts) < 2 or parts[0].startswith("["):
            continue
        sources += [p for p in parts[:-1] if not re.search(r"[*?$]", p) and p != "."]
    if sources and not any((here / s).exists() for s in sources) \
            and all((root / s).exists() for s in sources):
        return root
    # "COPY . ..." from a directory that holds nothing but Dockerfiles (a
    # packaging/docker/<variant>/ directory) would copy only the Dockerfile:
    # such a file is built from the repository root (miniflux:
    # docker build -f packaging/docker/alpine/Dockerfile .).
    if _copies_whole_context(text) and not _has_build_files(here):
        return root
    return here


def _copies_whole_context(text: str) -> bool:
    for args in COPY_RE.findall(text):
        parts = [p for p in args.split() if not p.startswith("--")]
        if "--from" in args.lower() or len(parts) < 2 or parts[0].startswith("["):
            continue
        if any(source in (".", "./") for source in parts[:-1]):
            return True
    return False


def _has_build_files(directory: Path) -> bool:
    """Whether directory holds anything a build could copy besides
    Dockerfiles and .dockerignore files."""
    try:
        return any(not is_dockerfile_name(entry.name)
                   and not entry.name.lower().endswith(".dockerignore")
                   and entry.name.lower() != ".dockerignore"
                   for entry in directory.iterdir())
    except OSError:
        return True


# The variables pqassay gives a client image (docs/usage.md): a program
# that reads them was written to be checked as a client.
CLIENT_VARS_RE = re.compile(r"\bPQASSAY_(?:HOST|CA_FILE)\b")
SSH_CLIENT_VARS_RE = re.compile(r"\bPQASSAY_(?:SSH_USER|SSH_KEY|KNOWN_HOSTS)\b")
MAX_CLIENT_FILES = 100
MAX_CLIENT_FILE_BYTES = 256 * 1024


def _copied_files(text: str, context: Path) -> list[Path]:
    """The files the Dockerfile copies from its build context (COPY and ADD
    sources without wildcards; a directory's files two levels down)."""
    files: list[Path] = []
    for args in COPY_RE.findall(text):
        parts = [p for p in args.split() if not p.startswith("--")]
        if "--from" in args.lower() or len(parts) < 2 or parts[0].startswith("["):
            continue
        for source in parts[:-1]:
            if re.search(r"[*?$]", source) or source.startswith(("http://", "https://")):
                continue
            path = context / source
            if not _inside(path.resolve(), context.resolve()) or path.is_symlink():
                continue
            if path.is_file():
                files.append(path)
            elif path.is_dir():
                # A link in a copied directory may point outside the
                # repository: only regular files are read, never a link.
                files += sorted(f for f in path.glob("*")
                                if f.is_file() and not f.is_symlink())
                files += sorted(f for f in path.glob("*/*")
                                if f.is_file() and not f.is_symlink()
                                and not f.parent.is_symlink())
            if len(files) >= MAX_CLIENT_FILES:
                return files[:MAX_CLIENT_FILES]
    return files


def client_role(text: str, context: Path) -> tuple[str, str] | None:
    """("client" or "ssh-client", where the evidence is) when the image's
    start command or a file it copies reads the variables pqassay gives a
    client image."""
    sources = [("the Dockerfile", text)]
    for path in _copied_files(text, context):
        try:
            if path.stat().st_size <= MAX_CLIENT_FILE_BYTES:
                sources.append((path.relative_to(context).as_posix(),
                                path.read_text(encoding="utf-8", errors="replace")))
        except OSError:
            continue
    for pattern, role in ((SSH_CLIENT_VARS_RE, "ssh-client"), (CLIENT_VARS_RE, "client")):
        found = next((name for name, body in sources if pattern.search(body)), None)
        if found:
            return role, found
    return None


def ssh_server_program(text: str) -> tuple[str, int] | None:
    """The SSH server (name, default port) that the Dockerfile's images or
    start command name, from SSH_SERVER_PROGRAMS."""
    started = " ".join(i.args for i in instructions(text)
                       if i.keyword in ("FROM", "CMD", "ENTRYPOINT"))
    for name, word, port in SSH_SERVER_PROGRAMS:
        if word.search(started):
            return name, port
    return None


def _no_port(cand: Candidate, ex: Exposed, what: str, assumed: int) -> None:
    cand.notes.append(_no_port_note(ex, what, assumed))
    cand.port_comment = ("guessed: EXPOSE uses a variable with no value here"
                         if ex.unresolved else "guessed: no EXPOSE line") \
        + "; set the port the server listens on"


def _no_port_note(ex: Exposed, what: str, assumed: int) -> str:
    if ex.unresolved:
        return (f"EXPOSE names {', '.join(ex.unresolved)}, which the Dockerfile gives no "
                f"value (a --build-arg or the base image sets it): {assumed} is assumed "
                f"for the {what} port")
    return f"no EXPOSE line names the {what} port: {assumed} is assumed"


def _not_a_tls_port(cand: Candidate, ports: list[int]) -> None:
    """EXPOSE names no usual TLS port: say so loudly, because a run on a
    plain port fails with "not a TLS port" and the real listener is often
    set by a command-line flag or an environment variable."""
    listed = ", ".join(map(str, ports))
    plain = cand.port in PLAIN_HTTP_PORTS
    cand.port_comment = ("guessed: usually plain HTTP" if plain else
                         "guessed: not a usual TLS port") + \
        "; set the port your TLS listener uses"
    cand.notes.append(
        f"EXPOSE lists {listed}, and none is a usual TLS port"
        + (f" ({cand.port} usually serves plain HTTP)" if plain else "")
        + f": {cand.port} is written, but set the port the TLS listener uses. If a "
          "command-line flag or an environment variable sets it, add it under 'command:' "
          "or 'env:' in the server section (docs/usage.md).")


def inspect(dockerfile: Path, root: Path) -> Candidate | None:
    try:
        if dockerfile.stat().st_size > MAX_DOCKERFILE_BYTES:
            return None
        text = dockerfile.read_text(encoding="utf-8", errors="replace")
    except OSError:
        return None
    if not FROM_RE.search(text) or any(FROM_PLACEHOLDER_RE.search(image)
                                       for image in FROM_RE.findall(text)):
        return None
    stages = stage_exposure(text)
    target, target_note = pick_stage(stages)
    ex = stages.named[target] if target else stages.last
    ports = ex.ports
    rel = dockerfile.relative_to(root)
    context = _context_for(dockerfile, text, root).relative_to(root)
    ssh_only_ports = bool(ports) and all(p in SSH_PORTS for p in ports)
    # A comment over several ports ("HTTPS and SSH") cannot say which is
    # which: a usual SSH port goes first.
    labelled = sorted((p for p in ports if SSH_LABEL_RE.search(ex.labels.get(p, ""))),
                      key=lambda p: p not in SSH_PORTS)
    # No port, and the image reads PQASSAY_HOST (or the SSH client
    # variables): written for the client contract, so a client section.
    client = client_role(text, root / context) if not ports and not ex.unresolved else None
    if client:
        role, where = client
        cand = Candidate(rel, context, role, None)
        variables, kind = (("the SSH client variables", "an SSH") if role == "ssh-client"
                           else ("PQASSAY_HOST or PQASSAY_CA_FILE", "a TLS"))
        cand.notes.append(f"{where} reads {variables} and EXPOSE names no port, so the "
                          f"image is checked as {kind} client that connects to pqassay's "
                          "reference servers")
        return _with_stage(cand, target, target_note)
    program = ssh_server_program(text)
    if ssh_only_ports or labelled or program or (
            SSHD_RE.search(text) and (not ports or any(p in SSH_PORTS for p in ports))):
        cand = Candidate(rel, context, "ssh-server", None)
        known = [p for p in ports if p in SSH_PORTS or (program and p == program[1])]
        if labelled:
            cand.port, cand.port_comment = labelled[0], \
                "guessed from EXPOSE and the comment above it"
        elif known:
            cand.port = known[0]
        elif program:
            cand.port = program[1]
            where = "no EXPOSE line" if not ports else "EXPOSE does not name it"
            cand.port_comment = f"guessed: {program[0]}'s default SSH port ({where})"
            cand.notes.append(f"{where}: {program[0]}'s default SSH port "
                              f"{program[1]} is assumed")
        if cand.port is None:
            _no_port(cand, ex, "SSH", 22)
        return _with_stage(cand, target, target_note)
    ranked = sorted(ports, key=lambda p: TLS_PORTS.index(p) if p in TLS_PORTS else len(TLS_PORTS))
    cand = Candidate(rel, context, "server", ranked[0] if ranked else None)
    if cand.port is None:
        _no_port(cand, ex, "TLS", 8443)
    elif cand.port not in TLS_PORTS:
        _not_a_tls_port(cand, ports)
    elif len(ports) > 1:
        cand.notes.append(f"EXPOSE lists {', '.join(map(str, ports))}; "
                          f"{cand.port} was picked as the TLS port")
    starttls = STARTTLS_BY_PORT.get(cand.port or 0)
    if starttls is None and cand.port not in (636, 1636, 6360, 443, 8443):
        image = " ".join(FROM_RE.findall(text))
        for protocol, word in STARTTLS_BY_WORD:
            if word.search(image) or (protocol == "ldap" and word.search(text)):
                starttls = protocol
                break
    cand.starttls = starttls
    return _with_stage(cand, target, target_note)


def _with_stage(cand: Candidate, target: str | None, note: str) -> Candidate:
    if target:
        cand.target, cand.target_comment = target, note
    elif note:
        cand.notes.append(note)
    return cand


def scan(root: Path) -> list[Candidate]:
    candidates = [c for c in (inspect(d, root) for d in find_dockerfiles(root)) if c]
    return sorted(candidates, key=lambda c: (-c.score, len(c.dockerfile.parts), str(c.dockerfile)))


@dataclass
class LoadBalancers:
    path: Path              # relative to the root: the directory that holds them all
    counts: dict[str, int]  # provider -> settings found


PROVIDER_WORDS = {"aws": ("AWS load balancer TLS listener", "AWS load balancer TLS listeners"),
                  "aws-classic": ("AWS Classic Load Balancer HTTPS/SSL listener",
                                  "AWS Classic Load Balancer HTTPS/SSL listeners"),
                  "apigateway": ("Amazon API Gateway API or domain name",
                                 "Amazon API Gateway APIs or domain names"),
                  "gcp": ("Google Cloud SSL policy", "Google Cloud SSL policies"),
                  "azure": ("Azure Front Door custom domain", "Azure Front Door custom domains"),
                  "ingress-nginx": ("ingress-nginx curve setting", "ingress-nginx curve settings"),
                  "envoy-gateway": ("Envoy Gateway curve list", "Envoy Gateway curve lists"),
                  "traefik": ("Traefik curvePreferences list", "Traefik curvePreferences lists"),
                  "istio": ("Istio ecdhCurves list", "Istio ecdhCurves lists")}


def find_load_balancers(root: Path) -> LoadBalancers | None:
    """The load balancer TLS settings under root and the deepest directory
    that holds all of them, or None when there are none."""
    listeners = iac_lb.scan(root)
    if not listeners:
        return None
    parents = [os.path.dirname(l.path) or "." for l in listeners]
    common = os.path.normpath(os.path.commonpath(parents)) if "." not in parents else "."
    path = Path(common)
    # iac_lb makes repository paths safe for reports; a changed name cannot
    # be found again, so fall back to the root.
    if not (root / path).is_dir() or not _inside((root / path).resolve(), root):
        path = Path(".")
    counts: dict[str, int] = {}
    for l in listeners:
        counts[l.provider] = counts.get(l.provider, 0) + 1
    return LoadBalancers(path, counts)


def _describe_counts(counts: dict[str, int]) -> str:
    return " and ".join(f"{n} {PROVIDER_WORDS[p][n != 1]}" for p, n in sorted(counts.items()))


def _yaml_path(path: Path) -> str:
    text = path.as_posix()
    return text if re.fullmatch(r"[A-Za-z0-9._/-]+", text) else '"' + text.replace('"', '\\"') + '"'


def render(chosen: list[Candidate], others: list[Candidate],
           load_balancers: LoadBalancers | None = None,
           upstream: init_upstream.Upstream | None = None) -> str:
    out = ["# yaml-language-server: $schema=" + SCHEMA_URL,
           "# pqassay configuration (format version 0), written by `pqassay init`.",
           "# Review every line marked \"guessed\"; docs/usage.md lists all settings.",
           "version: 0"]
    for cand in chosen:
        default_port = 22 if cand.role == "ssh-server" else 8443
        out.append(f"{cand.role}:")
        out.append(f"  dockerfile: {_yaml_path(cand.dockerfile)}")
        if cand.context != Path("."):
            out.append(f"  context: {_yaml_path(cand.context)}")
        if cand.target:
            out.append(f"  target: {cand.target}  # {cand.target_comment}")
        if cand.role in CLIENT_ROLES:
            continue
        out.append(f"  port: {cand.port or default_port}  # {cand.port_comment}")
        if cand.starttls:
            out.append(f"  starttls: {cand.starttls}  # guessed: the server upgrades to TLS "
                       "inside its protocol")
        if cand.role == "server" and upstream:
            out.append(f"upstream:  # {upstream.comment}")
            out.append(f"  dockerfile: {_yaml_path(upstream.dockerfile)}")
            if upstream.context != Path("."):
                out.append(f"  context: {_yaml_path(upstream.context)}")
            out.append(f"  port: {upstream.port}  # {upstream.port_comment}")
            out.append(f"  host: {upstream.host}")
            if upstream.path:
                out.append(f"  path: {upstream.path}  # a location that forwards to it")
    if load_balancers:
        out.append("load-balancers:")
        out.append(f"  path: {_yaml_path(load_balancers.path)}  # found "
                   f"{_describe_counts(load_balancers.counts)} here")
    if others:
        out.append("# Other Dockerfiles found (not checked; pqassay checks one server per role):")
        out += [f"#   {c.dockerfile.as_posix()}" for c in others]
    if not any(c.role == "client" for c in chosen):
        out += ["# To check what the application sends when it connects out as a TLS client,",
                "# add a 'client:' section (docs/usage.md)."]
    return "\n".join(out) + "\n"


def proxied_application(root: Path, chosen: list[Candidate],
                        candidates: list[Candidate]) -> init_upstream.Upstream | None:
    """The upstream: section for a chosen TLS server that is nginx in front of
    an application the repository builds (init_upstream.py)."""
    server = next((c for c in chosen if c.role == "server" and not c.starttls), None)
    if server is None or server.target:
        return None
    try:
        text = (root / server.dockerfile).read_text(encoding="utf-8", errors="replace")
    except OSError:
        return None
    copied = _copied_files(text, root / server.context)
    return init_upstream.find_upstream(copied, root, [c.dockerfile for c in candidates],
                                       server.dockerfile)


def choose(candidates: list[Candidate]) -> tuple[list[Candidate], list[Candidate]]:
    chosen, others = [], []
    for cand in candidates:
        if any(c.role == cand.role for c in chosen):
            others.append(cand)
        else:
            chosen.append(cand)
    return chosen, others


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(
        prog="pqassay.py init",
        description="Write a starting pqassay.yml from the repository's Dockerfiles.")
    ap.add_argument("directory", nargs="?", default=".", type=Path,
                    help="repository root (default: the current directory)")
    ap.add_argument("--force", action="store_true", help="overwrite an existing file")
    ap.add_argument("--stdout", action="store_true", help="print the file instead of writing it")
    args = ap.parse_args(argv)
    root = args.directory.resolve()
    if not root.is_dir():
        print(f"pqassay init: not a directory: {args.directory}", file=sys.stderr)
        return 2
    output = root / "pqassay.yml"
    if not args.stdout and output.exists() and not args.force:
        print(f"pqassay init: {output} exists; use --force to overwrite it", file=sys.stderr)
        return 2
    candidates = scan(root)
    load_balancers = find_load_balancers(root)
    if not candidates and not load_balancers:
        print("pqassay init: no Dockerfile found (looked "
              f"{MAX_DEPTH} directories deep) and no load balancer TLS settings in "
              "Terraform, CloudFormation or Kubernetes files. pqassay builds the application "
              "from a Dockerfile, or checks a prebuilt image ('image:', docs/usage.md) or a "
              "live server (--endpoint HOST:PORT).", file=sys.stderr)
        return 1
    chosen, others = choose(candidates)
    upstream = proxied_application(root, chosen, candidates)
    if upstream:
        others = [c for c in others if c.dockerfile != upstream.dockerfile]
    text = render(chosen, others, load_balancers, upstream)
    # Load what was written exactly as a run would, so init never leaves a
    # file that the next step rejects.
    check = root / f".pqassay-init-{uuid.uuid4().hex[:8]}.yml"
    try:
        check.write_text(text, encoding="utf-8")
        load_config(check)
    except ConfigError as exc:
        print(f"pqassay init: the generated configuration is not valid: {exc}", file=sys.stderr)
        return 1
    finally:
        check.unlink(missing_ok=True)
    if args.stdout:
        sys.stdout.write(text)
        return 0
    output.write_text(text, encoding="utf-8")
    print(f"Wrote {output}:")
    for cand in chosen:
        what = f"{cand.role} from {cand.dockerfile.as_posix()}"
        if cand.role not in CLIENT_ROLES:
            what += f", port {cand.port or 'unknown'}"
        if cand.starttls:
            what += f", STARTTLS {cand.starttls}"
        print(f"  {what}")
        for note in cand.notes:
            print(f"    note: {note}")
    if upstream:
        print(f"  upstream from {upstream.dockerfile.as_posix()} as '{upstream.host}', "
              f"port {upstream.port}" + (f", path {upstream.path}" if upstream.path else ""))
        for note in upstream.notes:
            print(f"    note: {note}")
    if load_balancers:
        print(f"  load-balancers in {load_balancers.path.as_posix()}: "
              f"{_describe_counts(load_balancers.counts)}")
    print("Next: run the checks from the repository root with Docker running "
          "(python3 <your pqassay checkout>/checks/pqassay.py --config pqassay.yml), "
          "then add the workflow from docs/usage.md.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
