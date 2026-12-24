"""pqassay init: the application behind a reverse proxy (pqassay.yml upstream:).

When the server init picked is nginx, its configuration names the
application it forwards to: `proxy_pass http://api:8000/` inside a
`location /api/` block. When that host is a service of the repository's
compose file with a build section (or, without a compose file, the only
Dockerfile in a directory of that name), init writes an `upstream:`
section for it: pqassay then starts the application under that name next
to the proxy, so the proxy can start at all (nginx resolves proxy_pass
hosts when it starts) and the second leg is checked too. The path is the
location that forwards, so the request through the proxy reaches the
application rather than a page the proxy answers itself.

Only nginx configurations are read. Nothing is built or run.
"""
from __future__ import annotations

import re
from dataclasses import dataclass, field
from pathlib import Path

import iac_lb
from pq_config import RESERVED_HOSTS, _inside

__all__ = [
    "Upstream",
    "ProxyTarget",
    "COMPOSE_FILES",
    "NGINX_TOKEN_RE",
    "PROXY_URL_RE",
    "nginx_targets",
    "compose_builds",
    "find_upstream",
]

COMPOSE_FILES = ("compose.yaml", "compose.yml", "docker-compose.yaml", "docker-compose.yml")
MAX_CONFIG_BYTES = 256 * 1024
# A host name that pqassay.yml accepts for upstream.host (one label).
HOST_LABEL_RE = re.compile(r"[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?")

# The nginx syntax init follows: blocks, the location a directive sits in,
# upstream blocks and their servers, and proxy_pass.
NGINX_TOKEN_RE = re.compile(
    r"(?P<location>\blocation\s+(?P<modifier>=|\^~|~\*?)?\s*(?P<path>[^\s{]+)\s*\{)"
    r"|(?P<upstream>\bupstream\s+(?P<name>[\w.-]+)\s*\{)"
    r"|(?P<open>\{)|(?P<close>\})"
    r"|(?P<server>\bserver\s+(?P<address>[^\s;{}]+)[^;{}]*;)"
    r"|(?P<proxy>\bproxy_pass\s+(?P<url>[^\s;]+)\s*;)")
PROXY_URL_RE = re.compile(r"(?P<scheme>https?)://(?P<host>[A-Za-z0-9_.-]+)(?::(?P<port>\d+))?")


@dataclass
class ProxyTarget:
    """One proxy_pass that names a host: where it forwards and from where."""
    config: Path               # relative to the repository root
    url: str
    host: str
    port: int
    location: str | None       # a prefix location path, None if not one


@dataclass
class Upstream:
    dockerfile: Path           # relative to the repository root
    context: Path              # relative to the repository root
    host: str
    port: int
    path: str | None           # None: the default "/"
    comment: str               # why init thinks this is the application
    port_comment: str
    notes: list[str] = field(default_factory=list)


def _strip_comments(text: str) -> str:
    return re.sub(r"#[^\n]*", "", text)


def nginx_targets(text: str, config: Path) -> list[ProxyTarget]:
    """The hosts that an nginx configuration forwards to, in order, with the
    prefix location of each proxy_pass. proxy_pass to an upstream block is
    followed to that block's first server."""
    text = _strip_comments(text)
    upstreams: dict[str, tuple[str, int | None]] = {}
    stack: list[tuple[str, str | None]] = []   # (kind, location path or upstream name)
    passes: list[tuple[str, str | None]] = []
    for m in NGINX_TOKEN_RE.finditer(text):
        if m.group("location"):
            prefix = m.group("modifier") in (None, "^~", "=")
            stack.append(("location", m.group("path") if prefix else None))
        elif m.group("upstream"):
            stack.append(("upstream", m.group("name")))
        elif m.group("open"):
            stack.append(("block", None))
        elif m.group("close"):
            if stack:
                stack.pop()
        elif m.group("server"):
            if stack and stack[-1][0] == "upstream" and stack[-1][1] not in upstreams:
                host, _, port = m.group("address").partition(":")
                upstreams[stack[-1][1]] = (host, int(port) if port.isdigit() else None)
        elif m.group("proxy"):
            location = next((name for kind, name in reversed(stack) if kind == "location"),
                            None)
            in_location = any(kind == "location" for kind, _ in stack)
            passes.append((m.group("url"), location if in_location else "/"))
    targets = []
    for url, location in passes:
        u = PROXY_URL_RE.match(url)
        if not u:
            continue
        host, port = u.group("host"), int(u.group("port")) if u.group("port") else None
        if host in upstreams:
            host, port = upstreams[host][0], upstreams[host][1] or port
        default = 443 if u.group("scheme") == "https" else 80
        targets.append(ProxyTarget(config, url, host, port or default, location))
    return targets


def compose_builds(root: Path) -> tuple[Path, dict[str, tuple[Path, Path]]] | None:
    """The first compose file at the root and, for each service with a build
    section, its Dockerfile and context relative to the root."""
    for name in COMPOSE_FILES:
        path = root / name
        if path.is_file() and not path.is_symlink():
            break
    else:
        return None
    try:
        text = path.read_text(encoding="utf-8", errors="replace")[:MAX_CONFIG_BYTES]
    except OSError:
        return None
    entries = list(iac_lb._yaml_entries(text))
    services: dict[str, dict[str, str]] = {}
    in_services, service_indent, current = False, None, None
    for _, indent, key, value in entries:
        if indent == 0:
            in_services, current = key == "services" and value == "", None
            continue
        if not in_services:
            continue
        if service_indent is None:
            service_indent = indent
        if indent == service_indent:
            current = services.setdefault(key, {}) if value == "" else None
        elif current is not None and key in ("build", "context", "dockerfile"):
            current.setdefault(key, value.strip("\"'"))
    builds = {}
    for service, keys in services.items():
        context = keys.get("context") or keys.get("build")
        if not context:
            continue
        context_dir = (root / context).resolve()
        dockerfile = (context_dir / keys.get("dockerfile", "Dockerfile")).resolve()
        if not (_inside(context_dir, root) and _inside(dockerfile, root)
                and dockerfile.is_file()):
            continue
        builds[service] = (dockerfile.relative_to(root), context_dir.relative_to(root))
    return path.relative_to(root), builds


def _proxy_configs(files: list[Path], root: Path) -> list[tuple[Path, str]]:
    found = []
    for path in files:
        try:
            if path.stat().st_size > MAX_CONFIG_BYTES:
                continue
            text = path.read_text(encoding="utf-8", errors="replace")
        except OSError:
            continue
        if "proxy_pass" in text:
            found.append((path.relative_to(root), text))
    return found


def find_upstream(copied: list[Path], root: Path, dockerfiles: list[Path],
                  server_dockerfile: Path) -> Upstream | None:
    """The application behind the server, when the server is nginx (a file
    it copies holds proxy_pass) and a proxied host is a service the
    repository builds. `copied` are the files the server's Dockerfile copies,
    `dockerfiles` every Dockerfile init found (relative to the root)."""
    root = root.resolve()
    targets = [t for path, text in _proxy_configs(copied, root)
               for t in nginx_targets(text, path)]
    if not targets:
        return None
    compose = compose_builds(root)
    chosen, others = None, []
    for target in targets:
        if not HOST_LABEL_RE.fullmatch(target.host) or target.host.lower() in RESERVED_HOSTS:
            continue
        build, why = None, ""
        if compose and target.host in compose[1]:
            build = compose[1][target.host]
            why = f"the service '{target.host}' in {compose[0].as_posix()}"
        elif compose is None:
            named = [d for d in dockerfiles if d.parent.name == target.host]
            if len(named) == 1:
                build = (named[0], named[0].parent)
                why = f"the Dockerfile in {named[0].parent.as_posix()}/"
        if build is None or build[0] == server_dockerfile:
            continue
        if chosen is None:
            chosen = (target, build, why)
        elif target.host != chosen[0].host and target.host not in others:
            others.append(target.host)
    if chosen is None:
        return None
    target, (dockerfile, context), why = chosen
    path = target.location if target.location not in (None, "/") else None
    up = Upstream(
        dockerfile, context, target.host, target.port, path,
        comment=(f"guessed: {target.config.as_posix()} forwards to {target.url}, which is "
                 f"{why}"),
        port_comment=f"from proxy_pass {target.url}")
    if target.location is None:
        up.notes.append(f"the proxy_pass to {target.url} is in a regular-expression or named "
                        "location, so 'path' stays '/'; set it to a path that the proxy "
                        "forwards to the application")
    if others:
        up.notes.append(f"{target.config.as_posix()} also forwards to "
                        f"{', '.join(others)}; pqassay checks one application behind the "
                        "proxy")
    return up
