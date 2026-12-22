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
import sys
import uuid
from dataclasses import dataclass, field
from pathlib import Path

import iac_lb
import pqassay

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
TLS_PORTS = (443, 8443, 4443, 9443, 5671, 6380, 6379, 5432, 3306, 636, 1636, 6360, 389, 1389,
             3890, 3389, 27017,
             993, 995, 8883, 9093, 5223, 6443, 2376, 7000, 587, 143, 25, 1587, 1143)
SSH_PORTS = (22, 2222, 2022)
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
EXPOSE_RE = re.compile(r"^\s*EXPOSE\s+(.+)$", re.I | re.M)
FROM_RE = re.compile(r"^\s*FROM\s+(?:--\S+\s+)*(\S+)", re.I | re.M)
COPY_RE = re.compile(r"^\s*(?:COPY|ADD)\s+(?P<args>.+)$", re.I | re.M)


@dataclass
class Candidate:
    dockerfile: Path            # relative to the repository root
    context: Path               # relative to the repository root
    role: str                   # "server" or "ssh-server"
    port: int | None
    starttls: str | None = None
    notes: list[str] = field(default_factory=list)

    @property
    def score(self) -> int:
        """Higher is a more likely server under test."""
        if self.port is None:
            return 0
        ports = SSH_PORTS if self.role == "ssh-server" else TLS_PORTS
        return 100 - ports.index(self.port) if self.port in ports else 10


# Variants that are copies kept aside, not files anyone builds.
BACKUP_VARIANTS = {"old", "bak", "backup", "orig", "save", "tmp", "swp"}


def is_dockerfile_name(name: str) -> bool:
    """Dockerfile, dockerfile, Dockerfile.<variant>, Dockerfile-<variant>,
    <variant>.dockerfile, and Podman's Containerfile, in any case: real
    repositories use all of them (pqassay.yml names the file, so the name
    need not be the default). Backup copies (Dockerfile.old, Dockerfile-bak)
    are left out."""
    lower = name.lower()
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


def exposed_ports(text: str) -> list[int]:
    ports = []
    for line in EXPOSE_RE.findall(text):
        for token in line.split():
            m = re.fullmatch(r"(\d{1,5})(?:/tcp)?", token, re.I)
            if m and 0 < int(m.group(1)) < 65536 and int(m.group(1)) not in ports:
                ports.append(int(m.group(1)))
    return ports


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
    return here


def inspect(dockerfile: Path, root: Path) -> Candidate | None:
    try:
        if dockerfile.stat().st_size > MAX_DOCKERFILE_BYTES:
            return None
        text = dockerfile.read_text(encoding="utf-8", errors="replace")
    except OSError:
        return None
    if not FROM_RE.search(text):
        return None
    ports = exposed_ports(text)
    rel = dockerfile.relative_to(root)
    context = _context_for(dockerfile, text, root).relative_to(root)
    ssh_only_ports = bool(ports) and all(p in SSH_PORTS for p in ports)
    if ssh_only_ports or (SSHD_RE.search(text) and (not ports or any(p in SSH_PORTS
                                                                      for p in ports))):
        ssh_ports = [p for p in ports if p in SSH_PORTS]
        cand = Candidate(rel, context, "ssh-server", ssh_ports[0] if ssh_ports else None)
        if cand.port is None:
            cand.notes.append("no EXPOSE line names the SSH port: 22 is assumed")
        return cand
    ranked = sorted(ports, key=lambda p: TLS_PORTS.index(p) if p in TLS_PORTS else len(TLS_PORTS))
    cand = Candidate(rel, context, "server", ranked[0] if ranked else None)
    if cand.port is None:
        cand.notes.append("no EXPOSE line names the TLS port: 8443 is assumed")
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
    return cand


def scan(root: Path) -> list[Candidate]:
    candidates = [c for c in (inspect(d, root) for d in find_dockerfiles(root)) if c]
    return sorted(candidates, key=lambda c: (-c.score, len(c.dockerfile.parts), str(c.dockerfile)))


@dataclass
class LoadBalancers:
    path: Path              # relative to the root: the directory that holds them all
    counts: dict[str, int]  # provider -> settings found


PROVIDER_WORDS = {"aws": ("AWS load balancer TLS listener", "AWS load balancer TLS listeners"),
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
    if not (root / path).is_dir() or not pqassay._inside((root / path).resolve(), root):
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
           load_balancers: LoadBalancers | None = None) -> str:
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
        port_note = ("guessed from EXPOSE" if cand.port is not None
                     else "guessed: no EXPOSE line; set the port the server listens on")
        out.append(f"  port: {cand.port or default_port}  # {port_note}")
        if cand.starttls:
            out.append(f"  starttls: {cand.starttls}  # guessed: the server upgrades to TLS "
                       "inside its protocol")
    if load_balancers:
        out.append("load-balancers:")
        out.append(f"  path: {_yaml_path(load_balancers.path)}  # found "
                   f"{_describe_counts(load_balancers.counts)} here")
    if others:
        out.append("# Other Dockerfiles found (not checked; pqassay checks one server per role):")
        out += [f"#   {c.dockerfile.as_posix()}" for c in others]
    out += ["# To check what the application sends when it connects out as a TLS client,",
            "# add a 'client:' section (docs/usage.md)."]
    return "\n".join(out) + "\n"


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
    text = render(chosen, others, load_balancers)
    # Load what was written exactly as a run would, so init never leaves a
    # file that the next step rejects.
    check = root / f".pqassay-init-{uuid.uuid4().hex[:8]}.yml"
    try:
        check.write_text(text, encoding="utf-8")
        pqassay.load_config(check)
    except pqassay.ConfigError as exc:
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
        what = f"{cand.role} from {cand.dockerfile.as_posix()}, port {cand.port or 'unknown'}"
        if cand.starttls:
            what += f", STARTTLS {cand.starttls}"
        print(f"  {what}")
        for note in cand.notes:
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
