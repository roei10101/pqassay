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

import pq_dockerfile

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
# Upgrade templates: (image name without registry, tag, whether the stage
# is one the application runs on: the final stage or a stage it is built
# FROM, see runtime_stages) -> new tag or None
# --------------------------------------------------------------------------

def _repository(name: str) -> str:
    """The repository part of a name, without registry or variables:
    "${REG}/php" -> "php", "docker.io/library/ruby" -> "ruby"."""
    return name.rsplit("/", 1)[-1]


# Images whose runtime bundles its own TLS library, so the Debian release
# under it does not matter for the key exchange. OpenResty links its own
# openresty-openssl3 build, not the distribution's libssl.
BUNDLES_OPENSSL = {"node", "deno", "bun", "openresty"}


def debian_trixie(name: str, tag: str, final: bool = True) -> str | None:
    """Debian 12 "bookworm" tags of the Docker official images (php, ruby,
    python, node, ...) -> Debian 13 "trixie": OpenSSL 3.0 -> 3.5."""
    if name in BUNDLES_OPENSSL:
        return None  # the system OpenSSL is not what the runtime uses
    parts = tag.split("-")
    if "bookworm" not in parts:
        return None
    return "-".join("trixie" if p == "bookworm" else p for p in parts)


# First Temurin release with X25519MLKEM768 enabled by default (JDK 25.0.5;
# 25.0.1-25.0.4 and 21 do not have it).
TEMURIN_HYBRID = (25, 0, 5)
TEMURIN_TAG_RE = re.compile(r"^(?P<version>\d+(?:\.\d+)*(?:_\d+)?)(?P<rest>-.*)?$")


def _java_version(version: str) -> tuple[int, ...]:
    return tuple(int(p) for p in re.split(r"[._]", version)[:3])


def temurin_25(name: str, tag: str, final: bool = True) -> str | None:
    """eclipse-temurin before 25.0.5 -> the 25 line of the same variant
    (jre/jdk, OS). Also the JDK or JRE in tomcat tags, and the JDK inside
    maven and gradle tags, the last two only for
    the final stage, which is what runs: a build stage's JDK does not
    change the application's TLS, and upgrading it could break the build."""
    if name == "eclipse-temurin":
        m = TEMURIN_TAG_RE.match(tag)
        if not m or _java_version(m.group("version")) >= TEMURIN_HYBRID:
            return None
        return "25" + (m.group("rest") or "")
    if name == "tomcat":
        # The official Tomcat images carry their Temurin JDK or JRE in the
        # tag (10.1-jdk21-temurin-noble, 9.0-jre17); the image is what
        # runs, so there is no build stage to leave alone.
        # Temurin only (the default when the tag names no vendor): other
        # vendors' 25.0.5 builds were not checked.
        m = re.search(r"(?<![\w.])(?:jdk|jre)(?P<major>\d+)(?:$|-temurin(?![\w.]))", tag)
        if m and int(m.group("major")) < 25:
            return tag[:m.start("major")] + "25" + tag[m.end("major"):]
        return None
    if name in ("maven", "gradle") and final:
        m = re.search(r"(?<![\w.])(?:eclipse-temurin-|jdk-?)(?P<major>\d+)(?![\w.])", tag)
        if m and int(m.group("major")) < 25:
            return tag[:m.start("major")] + "25" + tag[m.end("major"):]
    return None


def otp_29(name: str, tag: str, final: bool = True) -> str | None:
    """Erlang/OTP before 29 -> 29 in the official elixir
    ("1.20-otp-28-slim") and erlang ("28", "28.5-slim") images. OTP 28
    implements x25519mlkem768 but lists it last in its default groups;
    earlier releases do not implement it."""
    if name == "elixir":
        m = re.search(r"(?<=-otp-)(?P<major>\d+)(?:\.[\d.]+)?(?=-|$)", tag)
        if m and int(m.group("major")) < 29:
            return tag[:m.start()] + "29" + tag[m.end():]
    if name == "erlang":
        m = re.match(r"^(?P<major>\d+)(?:\.[\d.]+)?(?P<rest>-.*)?$", tag)
        if m and int(m.group("major")) < 29:
            return "29" + (m.group("rest") or "")
    return None


# First Envoy minor release whose default ecdh_curves include X25519MLKEM768.
ENVOY_HYBRID_MINOR = 40


def envoy_1_40(name: str, tag: str, final: bool = True) -> str | None:
    """envoyproxy/envoy before 1.40 ("v1.39.6", "distroless-v1.39-latest",
    "contrib-v1.38.2") -> the 1.40 release line of the same flavour."""
    if name != "envoy":
        return None
    m = re.match(r"^(?P<flavour>(?:[a-z]+-)*)v1\.(?P<minor>\d+)(?:\.\d+|-latest)$", tag)
    if not m or int(m.group("minor")) >= ENVOY_HYBRID_MINOR:
        return None
    return f"{m.group('flavour')}v1.{ENVOY_HYBRID_MINOR}-latest"


DOTNET_RUNTIME_IMAGES = {"aspnet", "runtime", "runtime-deps"}
DOTNET_TAG_RE = re.compile(
    r"^(?P<version>10\.0(?:\.\d+)?)"
    r"(?:-(?P<os>noble|jammy|bookworm-slim|trixie-slim|azurelinux3\.0))?"
    r"(?P<chiseled>-chiseled(?:-extra)?)?$")


def dotnet_resolute(name: str, tag: str, final: bool = True) -> str | None:
    """.NET on Linux uses the system OpenSSL. The 10.0 runtime images
    default to Ubuntu 24.04 (OpenSSL 3.0); the -resolute tags are Ubuntu
    26.04 (OpenSSL 3.5). Older .NET versions have no resolute images,
    Alpine tags are left alone (their packages differ, and Alpine 3.22+
    already ships OpenSSL 3.5), and so is the SDK image unless it is the
    final stage."""
    if name not in DOTNET_RUNTIME_IMAGES and not (name == "sdk" and final):
        return None
    m = DOTNET_TAG_RE.match(tag)
    if not m:
        return None
    if m.group("chiseled") and m.group("os") not in (None, "noble", "jammy"):
        return None  # chiseled images exist only for Ubuntu
    return "10.0-resolute" + (m.group("chiseled") or "")


# First Deno release whose TLS (rustls) offers X25519MLKEM768.
DENO_HYBRID = (2, 4, 2)


def deno_latest(name: str, tag: str, final: bool = True) -> str | None:
    """denoland/deno before 2.4.2 -> the current release of the same
    flavour ("2.4.1" -> "latest", "alpine-2.4.1" -> "alpine"). Deno has no
    setting for the key exchange groups, so only an upgrade helps."""
    if name != "deno":
        return None
    m = re.match(r"^(?:(?P<flavour>[a-z]+)-)?(?P<version>\d+\.\d+\.\d+)$", tag)
    if not m or tuple(int(p) for p in m.group("version").split(".")) >= DENO_HYBRID:
        return None
    return m.group("flavour") or "latest"


# Node.js bundles its own OpenSSL: 3.0 up to Node 20, 3.5 in Node 22 (in
# current 22.x releases, checked on 22.24.0) and 24. The fix goes to the
# Active LTS line.
NODE_TARGET_MAJOR = 24


def node_lts(name: str, tag: str, final: bool = True) -> str | None:
    """node before 22 ("20", "20-bookworm-slim", "18.20.4-alpine3.20") ->
    Node 24 with the same variant (an Alpine release number is dropped,
    as it differs between Node lines)."""
    if name != "node":
        return None
    m = re.match(r"^(?P<major>\d+)(?:\.\d+)*(?P<rest>-.*)?$", tag)
    if not m or int(m.group("major")) >= 22:
        return None
    rest = re.sub(r"^-alpine[\d.]+", "-alpine", m.group("rest") or "")
    return f"{NODE_TARGET_MAJOR}{rest}"


# First RabbitMQ minor release whose official images run Erlang/OTP 29
# (4.1 to 4.3 run OTP 27). RabbitMQ's TLS is Erlang's ssl application, so
# the OTP release decides, not the image's OpenSSL (3.5 in all of them).
RABBITMQ_HYBRID_MINOR = 4


def rabbitmq_4_4(name: str, tag: str, final: bool = True) -> str | None:
    """rabbitmq 4.x before 4.4 ("4.1", "4.2.3-management-alpine") -> the
    4.4 line of the same variant. RabbitMQ 3.x is left alone: moving to 4.x
    needs all stable feature flags enabled first and drops classic mirrored
    queues, which a changed FROM line cannot do safely."""
    if name != "rabbitmq":
        return None
    m = re.match(r"^4\.(?P<minor>\d+)(?:\.\d+)?(?P<rest>-.*)?$", tag)
    if not m or int(m.group("minor")) >= RABBITMQ_HYBRID_MINOR:
        return None
    return f"4.{RABBITMQ_HYBRID_MINOR}" + (m.group("rest") or "")


# First Redis major release whose default (Debian) images ship OpenSSL 3.5:
# Redis 8 is built on trixie, Redis 7 on bookworm (OpenSSL 3.0). Redis has
# no setting for the key exchange groups, so the system OpenSSL decides.
REDIS_HYBRID_MAJOR = 8


def redis_8(name: str, tag: str, final: bool = True) -> str | None:
    """Debian redis tags before 8 ("7.4", "7.4.7-bookworm") -> Redis 8 of
    the same variant ("8", "8-trixie": no 7.x trixie tags exist). Alpine
    tags are left alone: their OpenSSL follows the Alpine release
    (redis:7.4-alpine is Alpine 3.22 with OpenSSL 3.5), not the Redis
    version."""
    if name != "redis":
        return None
    m = re.match(r"^(?P<major>\d+)(?:\.\d+)*(?P<rest>-.*)?$", tag)
    if not m or int(m.group("major")) >= REDIS_HYBRID_MAJOR:
        return None
    rest = (m.group("rest") or "").split("-")
    if any(p.startswith("alpine") for p in rest):
        return None
    return str(REDIS_HYBRID_MAJOR) + "-".join("trixie" if p == "bookworm" else p for p in rest)


# Ubuntu LTS releases before 26.04 ship OpenSSL 3.0 (22.04, 24.04) or 1.1.1
# (20.04) and OpenSSH before 10.0; Ubuntu 26.04 "resolute" ships OpenSSL 3.5
# and OpenSSH 10.2 (checked: 3.5.5 and 10.2p1 in the 26.04 archive).
UBUNTU_OLD_LTS = {"20.04": "focal", "22.04": "jammy", "24.04": "noble"}


def ubuntu_resolute(name: str, tag: str, final: bool = True) -> str | None:
    """ubuntu LTS tags before 26.04 ("24.04", "jammy", "noble-20251013")
    -> 26.04 in the same spelling ("26.04", "resolute"). Only the ubuntu
    image itself: images built on Ubuntu have their own tags."""
    if name != "ubuntu":
        return None
    release, _, _ = tag.partition("-")
    if release in UBUNTU_OLD_LTS:
        return "26.04"
    if release in UBUNTU_OLD_LTS.values():
        return "resolute"
    return None

@dataclass(frozen=True)
class Upgrade:
    upgrade: Callable[[str, str, bool], "str | None"]
    explanation: str


# Tried in order; the first template that upgrades a FROM line wins.
UPGRADES: dict[str, Upgrade] = {
    "image-temurin-25": Upgrade(
        temurin_25,
        "Java's TLS stack (JSSE) enables X25519MLKEM768 by default from JDK 25.0.5; JDK 21 "
        "and earlier 25 releases do not offer it. This moves the image to the Temurin 25 "
        "line of the same variant (for a tomcat image, the same Tomcat line on Temurin 25). "
        "From Java 21 or older that is a major Java version upgrade: test the application "
        "and its libraries on it; the fix is verified for TLS only."),
    "image-otp-29": Upgrade(
        otp_29,
        "Erlang/OTP 28 implements x25519mlkem768 but lists it last among its default groups, "
        "so a client that also offers X25519 gets X25519, and earlier releases lack it. OTP "
        "29 prefers the hybrid group. This moves the image to OTP 29."),
    "image-envoy-1.40": Upgrade(
        envoy_1_40,
        "Envoy before 1.40 defaults to X25519 and P-256 only, although its BoringSSL "
        "implements X25519MLKEM768; 1.40 adds the hybrid group to the defaults. This moves "
        "the image to the latest 1.40 release. Check the Envoy release notes for other "
        "changes between the two versions."),
    "image-dotnet-resolute": Upgrade(
        dotnet_resolute,
        ".NET on Linux uses the system OpenSSL. The default .NET 10 images are Ubuntu 24.04 "
        "(OpenSSL 3.0, no post-quantum groups); the -resolute images are Ubuntu 26.04 with "
        "OpenSSL 3.5, which offers X25519MLKEM768 by default."),
    "image-deno-latest": Upgrade(
        deno_latest,
        "Deno before 2.4.2 offers no post-quantum key exchange and has no setting for it. "
        "This moves the image to the current Deno release of the same flavour, pinned to its "
        "digest; check the Deno release notes for other changes."),
    "image-node-lts": Upgrade(
        node_lts,
        "Node.js bundles its own OpenSSL, independent of the operating system: Node 20 and "
        "earlier have OpenSSL 3.0, which has no post-quantum groups. Node 24 (Active LTS) has "
        "OpenSSL 3.5 and offers X25519MLKEM768 by default."),
    "image-rabbitmq-4.4": Upgrade(
        rabbitmq_4_4,
        "RabbitMQ's TLS is Erlang's ssl application, so the Erlang/OTP release in the image "
        "decides the key exchange groups. RabbitMQ 4.1 to 4.3 images run OTP 27, which has "
        "no post-quantum groups; the 4.4 images run OTP 29, which offers X25519MLKEM768 by "
        "default. This moves the image to the 4.4 line of the same variant; check the "
        "RabbitMQ 4.4 release notes for other changes."),
    "image-redis-8": Upgrade(
        redis_8,
        "Redis has no setting for the key exchange groups, so the image's OpenSSL decides. "
        "The Redis 7 Debian images are bookworm with OpenSSL 3.0, which has no post-quantum "
        "groups. The Redis 8 Debian images are trixie with OpenSSL 3.5, which offers "
        "X25519MLKEM768 by default. This moves the image to Redis 8 of the same variant; "
        "check the Redis 8 release notes for other changes."),
    "image-ubuntu-26.04": Upgrade(
        ubuntu_resolute,
        "Ubuntu 22.04 and 24.04 ship OpenSSL 3.0 and OpenSSH 8.9 or 9.6 (20.04: OpenSSL "
        "1.1.1, OpenSSH 8.2): no post-quantum TLS groups and no ML-KEM SSH key exchange. "
        "Ubuntu 26.04 LTS ships OpenSSL 3.5 and OpenSSH 10.2, which offer X25519MLKEM768 "
        "and mlkem768x25519-sha256 by default. This moves the image to Ubuntu 26.04; "
        "package versions change with the release, so check that the packages the "
        "Dockerfile installs still behave the same."),
    # Generic, so last: a more specific template above wins for its images
    # (Node, for example, does not use the system OpenSSL at all).
    "image-debian-trixie": Upgrade(
        debian_trixie,
        "Debian bookworm images ship OpenSSL 3.0, which has no post-quantum groups. The "
        "trixie variant of the same image ships OpenSSL 3.5, which offers X25519MLKEM768 by "
        "default."),
}


def up_to_stage(lines: list[str], target: str | None) -> list[str]:
    """The lines of a Dockerfile that a build of stage target (docker build
    --target) can use: those up to the end of that stage. The stages after
    it are not built, so neither their FROM lines nor their images matter.
    All the lines when target is None or names no stage."""
    if target is None:
        return lines
    found = pq_dockerfile.stages("\n".join(lines))
    for stage, following in zip(found, found[1:]):
        if stage.name == target.lower():
            return lines[:following.line]
    return lines


def runtime_stages(lines: list[str]) -> set[int]:
    """Line indexes of the FROM lines whose image the built image runs on:
    the final stage, plus the stages it is built FROM by name, recursively.
    A stage whose files are only copied (COPY --from) is a build stage: its
    system TLS library is not the one the application uses."""
    stages: list[tuple[int, str, str]] = []  # (line index, base, stage name)
    for i, line in enumerate(lines):
        m = FROM_RE.match(line)
        if m:
            alias = m.group("post").split()
            stages.append((i, m.group("ref").lower(),
                           alias[1].lower() if len(alias) == 2 else ""))
    if not stages:
        return set()
    by_name = {name: (i, base) for i, base, name in stages if name}
    i, base, _ = stages[-1]
    chain = {i}
    while base in by_name and by_name[base][0] not in chain:
        i, base = by_name[base]
        chain.add(i)
    return chain


def find_upgrades(lines: list[str]) -> list[tuple[int, str, str, str, ImageRef]]:
    """(line index, template id, new line, explanation, new image) for each
    FROM line of a Dockerfile that a template upgrades.

    A build stage (one whose files are only copied into the image) is
    upgraded only together with a runtime stage under the same template, so
    the two stay on one distribution release (native extensions built in
    the one are loaded in the other). On its own its TLS library does not
    matter: a Haskell or Go build on bookworm copied onto another runtime
    image is not upgraded."""
    found = _candidate_upgrades(lines)
    runtime = runtime_stages(lines)
    runtime_templates = {template for i, template, *_ in found if i in runtime}
    return [u for u in found if u[0] in runtime or u[1] in runtime_templates]


def _candidate_upgrades(lines: list[str]) -> list[tuple[int, str, str, str, ImageRef]]:
    out = []
    runtime = runtime_stages(lines)
    for i, line in enumerate(lines):
        m = FROM_RE.match(line)
        if not m:
            continue
        final = i in runtime
        ref = parse_ref(m.group("ref"))
        if ref is None or ref.tag is None:
            continue
        for template, up in UPGRADES.items():
            new_tag = up.upgrade(_repository(ref.name), ref.tag, final)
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
