"""Base image upgrades for verified fixes (used by autofix.py).

Some failures are not configuration: the TLS library in the base image is
too old (Debian bookworm ships OpenSSL 3.0, which has no post-quantum
groups). The fix is then a newer base image. This module finds the FROM
lines of an application's Dockerfile that an upgrade template knows, and
writes the upgraded reference.

A FROM line pinned by digest (name:tag@sha256:...) stays pinned: the new
line gets a placeholder that autofix.py replaces with the digest of the new
tag, looked up in the registry before the change is verified. If the digest
cannot be looked up, the change is dropped; pqassay never suggests an
unpinned line for a pinned one.
"""

from __future__ import annotations

import re
from dataclasses import dataclass
from typing import Callable

DIGEST_PLACEHOLDER = "sha256:<new digest>"
DIGEST_RE = re.compile(r"sha256:[0-9a-f]{64}")
FROM_RE = re.compile(
    r"^(?P<pre>\s*FROM\s+(?:--platform=\S+\s+)?)(?P<ref>\S+)(?P<post>(?:\s+AS\s+\S+)?\s*)$",
    re.IGNORECASE)
ARG_RE = re.compile(r"^\s*ARG\s+(?P<name>[A-Za-z_][A-Za-z0-9_]*)=(?P<value>\S+)\s*$")
VAR_RE = re.compile(r"\$\{(?P<a>[A-Za-z_][A-Za-z0-9_]*)\}|\$(?P<b>[A-Za-z_][A-Za-z0-9_]*)")


@dataclass
class ImageRef:
    name: str            # as written, may contain ${VAR}
    tag: str | None
    digest: str | None

    def text(self) -> str:
        return (self.name + (f":{self.tag}" if self.tag else "")
                + (f"@{self.digest}" if self.digest else ""))


def parse_ref(ref: str) -> ImageRef | None:
    name, _, digest = ref.partition("@")
    if digest and not DIGEST_RE.fullmatch(digest):
        return None
    tag = None
    last = name.rsplit("/", 1)[-1]
    if ":" in last:
        name, tag = name.rsplit(":", 1)
    if not name or (tag is not None and not re.fullmatch(r"[\w][\w.-]{0,127}", tag)):
        return None
    return ImageRef(name, tag, digest or None)


# --------------------------------------------------------------------------
# Upgrade templates: (image name without registry, tag) -> new tag or None
# --------------------------------------------------------------------------

def _repository(name: str) -> str:
    """The repository part of a name, without registry or variables:
    "${REG}/php" -> "php", "docker.io/library/ruby" -> "ruby"."""
    return name.rsplit("/", 1)[-1]


# Images whose runtime bundles its own TLS library, so the Debian release
# under it does not matter for the key exchange. OpenResty links its own
# openresty-openssl3 build, not the distribution's libssl.
BUNDLES_OPENSSL = {"openresty"}


def debian_trixie(name: str, tag: str) -> str | None:
    """Debian 12 "bookworm" tags of the Docker official images (php, ruby,
    python, node, ...) -> Debian 13 "trixie": OpenSSL 3.0 -> 3.5."""
    if name in BUNDLES_OPENSSL:
        return None  # the system OpenSSL is not what the runtime uses
    parts = tag.split("-")
    if "bookworm" not in parts:
        return None
    return "-".join("trixie" if p == "bookworm" else p for p in parts)


@dataclass(frozen=True)
class Upgrade:
    upgrade: Callable[[str, str], "str | None"]
    explanation: str


UPGRADES: dict[str, Upgrade] = {
    "image-debian-trixie": Upgrade(
        debian_trixie,
        "Debian bookworm images ship OpenSSL 3.0, which has no post-quantum groups. The "
        "trixie variant of the same image ships OpenSSL 3.5, which offers X25519MLKEM768 by "
        "default."),
}


def find_upgrades(lines: list[str]) -> list[tuple[int, str, str, str, ImageRef]]:
    """(line index, template id, new line, explanation, new image) for each
    FROM line of a Dockerfile that a template upgrades."""
    out = []
    for i, line in enumerate(lines):
        m = FROM_RE.match(line)
        if not m:
            continue
        ref = parse_ref(m.group("ref"))
        if ref is None or ref.tag is None:
            continue
        for template, up in UPGRADES.items():
            new_tag = up.upgrade(_repository(ref.name), ref.tag)
            if new_tag and new_tag != ref.tag:
                new = ImageRef(ref.name, new_tag, DIGEST_PLACEHOLDER if ref.digest else None)
                out.append((i, template, f"{m.group('pre')}{new.text()}{m.group('post')}",
                            up.explanation, new))
                break
    return out


def arg_defaults(lines: list[str]) -> dict[str, str]:
    """Default values of the ARG lines before the first FROM (the only ones
    FROM lines can use)."""
    defaults = {}
    for line in lines:
        if FROM_RE.match(line):
            break
        m = ARG_RE.match(line)
        if m:
            defaults[m.group("name")] = m.group("value").strip("\"'")
    return defaults


def lookup_names(name: str, defaults: dict[str, str],
                 registries: list[str]) -> list[str]:
    """Registry names to look the image up under, in order. Variables take
    their ARG defaults; PQASSAY_BASE_REGISTRY also every registry pqassay
    builds with. An official image without a registry ("php") is looked up
    on the mirrors too, as the build would pull it from Docker Hub."""
    names = []
    variables = {m.group("a") or m.group("b") for m in VAR_RE.finditer(name)}
    if "PQASSAY_BASE_REGISTRY" in variables:
        for registry in registries:
            names.append(_expand(name, {**defaults, "PQASSAY_BASE_REGISTRY": registry}))
    else:
        names.append(_expand(name, defaults))
    if not variables and "/" not in name:
        names += [f"{registry}/{name}" for registry in registries]
    return [n for n in dict.fromkeys(names) if n and "$" not in n]


def _expand(name: str, values: dict[str, str]) -> str:
    return VAR_RE.sub(lambda m: values.get(m.group("a") or m.group("b"), "$?"), name)
