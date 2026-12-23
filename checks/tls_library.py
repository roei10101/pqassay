"""Find the system OpenSSL of an application image, to explain failures.

Post-quantum key exchange (ML-KEM, and X25519MLKEM768 in TLS) arrived in
OpenSSL 3.5.0 (OpenSSL 3.5 release notes, April 2025). An application that
links the system OpenSSL of an older base image cannot offer or accept it
whatever its own configuration says, and the fix is a newer base image, not
a configuration change. This module reads the package database of the
built image and names that version in the report.

The image is never run for this: the files are copied out of a created,
stopped container (`docker create` + `docker cp`), so it also works for
images without a shell (distroless). Package databases read:

* dpkg (Debian, Ubuntu): /var/lib/dpkg/status, and the per-package files in
  /var/lib/dpkg/status.d/ that distroless images use;
* apk (Alpine): /lib/apk/db/installed;
* rpm with its SQLite database (RPM 4.16 and later: Fedora, RHEL 9 and 10
  and their rebuilds, Amazon Linux 2023): rpmdb.sqlite in /var/lib/rpm or
  /usr/lib/sysimage/rpm, package openssl-libs. The older Berkeley DB
  database (RHEL 8, Amazon Linux 2) and SUSE's ndb are not read.

OpenSSL 3.5 is not enough on Fedora- and RHEL-family images: the
system-wide crypto policy (crypto-policies) writes the groups OpenSSL
offers and accepts by default, and the DEFAULT policy of RHEL 9, its
rebuilds and Amazon Linux 2023 leaves ML-KEM out; the PQ subpolicy
(`update-crypto-policies --set DEFAULT:PQ`) adds the hybrid groups. Fedora
43 and RHEL 10 rebuilds include them in DEFAULT. The policy name
(/etc/crypto-policies/config) and the OpenSSL groups it produces
(/etc/crypto-policies/back-ends/opensslcnf.config, a link that is followed
inside the image) are read as well.

Everything copied out of the image is untrusted: symbolic links are not
followed, and the SQLite database is opened read-only with untrusted schema
features off and only its header blobs read.

Images without a package database (scratch, static binaries) and runtimes
that bundle their own TLS library (Go, Node.js, Java, rustls, BoringSSL)
are not covered: the hint is only added when a system OpenSSL is found, and
it says that it applies if the application uses that library.
"""

from __future__ import annotations

import re
import sqlite3
import struct
import tempfile
from dataclasses import dataclass, replace
from pathlib import Path

import pqassay as q

# The first OpenSSL release with ML-KEM and X25519MLKEM768.
FIRST_PQ_OPENSSL = (3, 5, 0)
# Packages that carry libssl (the library applications link).
LIBSSL_PACKAGE_RE = re.compile(r"^libssl\d")
UPSTREAM_VERSION_RE = re.compile(r"^(?:\d+:)?(\d+)\.(\d+)\.(\d+)")
DATABASES = ("/var/lib/dpkg/status", "/var/lib/dpkg/status.d", "/lib/apk/db/installed",
             "/var/lib/rpm", "/usr/lib/sysimage/rpm")
# The rpm package that carries libssl on Fedora, RHEL and Amazon Linux.
RPM_LIBSSL_PACKAGES = {"openssl-libs"}
RPM_DIRECTORIES = ("var/lib/rpm", "usr/lib/sysimage/rpm")
MAX_RPMDB_BYTES = 512 * 1024 * 1024
# RPM header tags (rpmtag.h) and the string type.
RPM_TAG_NAME, RPM_TAG_VERSION, RPM_TAG_RELEASE, RPM_TAG_EPOCH = 1000, 1001, 1002, 1003
RPM_STRING, RPM_INT32 = 6, 4
# crypto-policies: the policy in effect and the OpenSSL settings it produces
# (the back-end file is a link into /usr/share/crypto-policies).
CRYPTO_POLICY_CONFIG = "/etc/crypto-policies/config"
CRYPTO_POLICY_OPENSSL = "/etc/crypto-policies/back-ends/opensslcnf.config"
# The command that switches policies, from crypto-policies-scripts, which
# minimal images (amazonlinux:2023, oraclelinux:9) do not install.
CRYPTO_POLICY_COMMAND = "/usr/bin/update-crypto-policies"
GROUPS_LINE_RE = re.compile(r"^\s*Groups\s*=\s*(\S.*?)\s*$", re.MULTILINE)


@dataclass(frozen=True)
class CryptoPolicy:
    name: str             # e.g. "DEFAULT" or "DEFAULT:PQ"
    groups: str | None    # the Groups line it writes for OpenSSL, if found
    command: bool = True  # whether update-crypto-policies is installed

    @property
    def has_pq(self) -> bool | None:
        """Whether the OpenSSL groups include an ML-KEM group."""
        return None if self.groups is None else "mlkem" in self.groups.lower()


@dataclass(frozen=True)
class SystemOpenSSL:
    package: str        # e.g. "libssl3t64"
    version: str        # the package version, e.g. "3.0.13-0ubuntu3.4"
    manager: str        # "dpkg", "apk" or "rpm"
    crypto_policy: CryptoPolicy | None = None

    @property
    def upstream(self) -> tuple[int, int, int] | None:
        m = UPSTREAM_VERSION_RE.match(self.version)
        return (int(m.group(1)), int(m.group(2)), int(m.group(3))) if m else None

    @property
    def has_pq(self) -> bool | None:
        upstream = self.upstream
        return None if upstream is None else upstream >= FIRST_PQ_OPENSSL

    @property
    def policy_blocks_pq(self) -> bool:
        """OpenSSL 3.5 or later whose system crypto policy leaves out ML-KEM."""
        return bool(self.has_pq and self.crypto_policy and self.crypto_policy.has_pq is False)

    def describe(self) -> str:
        upstream = ".".join(map(str, self.upstream)) if self.upstream else "unknown version"
        text = f"OpenSSL {upstream} ({self.manager} package {self.package} {self.version})"
        if self.crypto_policy is not None:
            text += f", crypto policy {self.crypto_policy.name}"
            if self.crypto_policy.has_pq is not None:
                text += (" with ML-KEM" if self.crypto_policy.has_pq
                         else " without ML-KEM groups")
        return text


def parse_dpkg(text: str) -> list[SystemOpenSSL]:
    found = []
    for stanza in re.split(r"\n\s*\n", text):
        fields = dict(re.findall(r"^([A-Za-z-]+): ?(.*)$", stanza, re.MULTILINE))
        package, version = fields.get("Package", ""), fields.get("Version", "")
        status = fields.get("Status", "install ok installed")
        if LIBSSL_PACKAGE_RE.match(package) and version and status.endswith(" installed"):
            found.append(SystemOpenSSL(package, version, "dpkg"))
    return found


def parse_apk(text: str) -> list[SystemOpenSSL]:
    found = []
    for stanza in re.split(r"\n\s*\n", text):
        fields = dict(re.findall(r"^([A-Za-z]):(.*)$", stanza, re.MULTILINE))
        if LIBSSL_PACKAGE_RE.match(fields.get("P", "")) and fields.get("V"):
            found.append(SystemOpenSSL(fields["P"], fields["V"], "apk"))
    return found


def rpm_header_fields(blob: bytes) -> dict[int, str]:
    """NAME, VERSION, RELEASE and EPOCH of one RPM header blob as stored in
    rpmdb.sqlite: a count of index entries and the data size (big endian),
    16-byte entries (tag, type, offset, count), then the data. Anything out
    of bounds is ignored."""
    if len(blob) < 8:
        return {}
    count, size = struct.unpack(">II", blob[:8])
    data_start = 8 + 16 * count
    if count > 100_000 or data_start + size > len(blob):
        return {}
    data = blob[data_start:data_start + size]
    fields = {}
    for i in range(count):
        tag, kind, offset, n = struct.unpack(">IIiI", blob[8 + 16 * i:24 + 16 * i])
        if tag not in (RPM_TAG_NAME, RPM_TAG_VERSION, RPM_TAG_RELEASE, RPM_TAG_EPOCH):
            continue
        if not 0 <= offset < len(data):
            continue
        if kind == RPM_STRING:
            end = data.find(b"\0", offset)
            if end >= 0:
                fields[tag] = data[offset:end].decode("utf-8", "replace")
        elif kind == RPM_INT32 and n >= 1 and offset + 4 <= len(data):
            fields[tag] = str(struct.unpack(">I", data[offset:offset + 4])[0])
    return fields


def parse_rpmdb(path: Path) -> list[SystemOpenSSL]:
    """openssl-libs in an rpmdb.sqlite (a copy taken from the image)."""
    try:
        if path.stat().st_size > MAX_RPMDB_BYTES:
            return []
        db = sqlite3.connect(f"file:{path}?mode=ro", uri=True)
    except (OSError, sqlite3.Error):
        return []
    found = []
    try:
        db.execute("PRAGMA trusted_schema = OFF")
        db.execute("PRAGMA cell_size_check = ON")
        for (blob,) in db.execute("SELECT blob FROM Packages"):
            if not isinstance(blob, bytes):
                continue
            fields = rpm_header_fields(blob)
            name = fields.get(RPM_TAG_NAME, "")
            if name not in RPM_LIBSSL_PACKAGES or RPM_TAG_VERSION not in fields:
                continue
            version = fields[RPM_TAG_VERSION]
            if RPM_TAG_RELEASE in fields:
                version += f"-{fields[RPM_TAG_RELEASE]}"
            if fields.get(RPM_TAG_EPOCH, "0") != "0":
                version = f"{fields[RPM_TAG_EPOCH]}:{version}"
            found.append(SystemOpenSSL(name, version, "rpm"))
    except sqlite3.Error:
        return []
    finally:
        db.close()
    return found


def _regular_file(path: Path) -> bool:
    """A file copied out of the image that is not a symbolic link (a link
    could point at a file of this machine)."""
    return path.is_file() and not path.is_symlink()


def parse_databases(root: Path) -> list[SystemOpenSSL]:
    """Parse the databases copied under root (same layout as in the image)."""
    found: list[SystemOpenSSL] = []
    status = root / "var/lib/dpkg/status"
    if _regular_file(status):
        found += parse_dpkg(status.read_text(errors="replace"))
    status_d = root / "var/lib/dpkg/status.d"
    if status_d.is_dir() and not status_d.is_symlink():
        for path in sorted(p for p in status_d.iterdir() if _regular_file(p)):
            found += parse_dpkg(path.read_text(errors="replace"))
    apk = root / "lib/apk/db/installed"
    if _regular_file(apk):
        found += parse_apk(apk.read_text(errors="replace"))
    for directory in RPM_DIRECTORIES:
        # Fedora's /var/lib/rpm is a link to /usr/lib/sysimage/rpm: read each
        # database once, from its real directory.
        rpmdb = root / directory / "rpmdb.sqlite"
        if not (root / directory).is_symlink() and _regular_file(rpmdb):
            found += parse_rpmdb(rpmdb)
    return found


def parse_crypto_policy(root: Path) -> CryptoPolicy | None:
    """The crypto policy copied under root, or None if the image has none."""
    config = root / CRYPTO_POLICY_CONFIG.lstrip("/")
    if not _regular_file(config):
        return None
    lines = [l.strip() for l in config.read_text(errors="replace").splitlines()
             if l.strip() and not l.lstrip().startswith("#")]
    name = re.sub(r"[^A-Za-z0-9:_.-]", "?", lines[0])[:80] if lines else "unknown"
    backend = root / CRYPTO_POLICY_OPENSSL.lstrip("/")
    groups = None
    if _regular_file(backend):
        m = GROUPS_LINE_RE.search(backend.read_text(errors="replace"))
        # Group names, separators (: /), and the * and ? prefixes; anything
        # else from the image is replaced before it reaches the report.
        groups = re.sub(r"[^A-Za-z0-9:_*?/.-]", "?", m.group(1))[:1000] if m else None
    command = (root / CRYPTO_POLICY_COMMAND.lstrip("/")).exists() or \
        (root / CRYPTO_POLICY_COMMAND.lstrip("/")).is_symlink()
    return CryptoPolicy(name, groups, command)


def newest(found: list[SystemOpenSSL]) -> SystemOpenSSL | None:
    """The libssl with the highest version (images can keep an old one for
    compatibility, e.g. libssl1.1 next to libssl3)."""
    known = [f for f in found if f.upstream is not None]
    return max(known, key=lambda f: f.upstream) if known else None


def system_openssl(image: str) -> SystemOpenSSL | None:
    """The newest system libssl in image, or None if there is none we can read."""
    created = q.docker("create", image, check=False)
    if created.returncode != 0:
        return None
    container = created.stdout.strip()
    try:
        with tempfile.TemporaryDirectory(prefix="pqassay-pkgdb-") as tmp:
            root = Path(tmp)
            for path in DATABASES:
                target = root / path.lstrip("/")
                target.parent.mkdir(parents=True, exist_ok=True)
                # A database the image does not have is simply skipped.
                q.docker("cp", f"{container}:{path}", str(target), check=False)
            for path in (CRYPTO_POLICY_CONFIG, CRYPTO_POLICY_OPENSSL, CRYPTO_POLICY_COMMAND):
                target = root / path.lstrip("/")
                target.parent.mkdir(parents=True, exist_ok=True)
                # -L: the back-end file is a link, resolved inside the image.
                q.docker("cp", "-L", f"{container}:{path}", str(target), check=False)
            found = newest(parse_databases(root))
            if found is None:
                return None
            return replace(found, crypto_policy=parse_crypto_policy(root))
    finally:
        q.docker("rm", "--force", container, check=False)


# The classical groups an OpenSSL 3.5 client with default settings offers
# (the downgrade check's client), in its order of preference.
DEFAULT_CLIENT_CLASSICAL = ("x25519", "secp256r1", "x448", "secp384r1", "secp521r1")
# OpenSSL reports some groups by their curve names.
GROUP_ALIASES = {"prime256v1": "secp256r1", "p-256": "secp256r1", "p-384": "secp384r1",
                 "p-521": "secp521r1"}


def _group_name(name: str) -> str:
    name = name.strip().lstrip("*?").lower()
    return GROUP_ALIASES.get(name, name)


def _display(group: str | None) -> str:
    """X25519 and X448 as OpenSSL reports them; other names unchanged."""
    return {"x25519": "X25519", "x448": "X448"}.get(group or "", group or "")


def policy_expected_group(policy_groups: str) -> str | None:
    """The group a server that uses the policy's default groups gives the
    default OpenSSL 3.5 client, when it does not depend on whose preference
    wins: the client's first classical group in the policy is also the
    policy's first group that the client offers. None when they differ, or
    for a policy with ML-KEM groups (the client would get one of them)."""
    groups = [_group_name(g) for g in re.split(r"[:/]", policy_groups) if g.strip()]
    if any("mlkem" in g for g in groups):
        return None
    client_pick = next((g for g in DEFAULT_CLIENT_CLASSICAL if g in groups), None)
    server_pick = next((g for g in groups if g in DEFAULT_CLIENT_CLASSICAL), None)
    return client_pick if client_pick == server_pick else None


def ignores_policy(found: SystemOpenSSL, negotiated: str | None) -> bool:
    """Whether the server's handshake with the default OpenSSL 3.5 client
    shows that it sets its own group list: it negotiated a classical group
    other than the one the crypto policy's default groups would give."""
    policy = found.crypto_policy
    if policy is None or not policy.groups or not negotiated:
        return False
    expected = policy_expected_group(policy.groups)
    group = _group_name(negotiated)
    return expected is not None and "mlkem" not in group and group != expected


def interop_cause(found: SystemOpenSSL, negotiated: str | None = None) -> str:
    """What the system OpenSSL says about a failed interop check:
    "old-openssl" (it predates post-quantum key exchange), "crypto-policy"
    (the system crypto policy leaves ML-KEM out of the default groups),
    "application-groups" (that policy is in place, but the server's handshake
    shows it sets its own group list), or "" (nothing found)."""
    if found.policy_blocks_pq:
        return "application-groups" if ignores_policy(found, negotiated) else "crypto-policy"
    return "old-openssl" if found.has_pq is False else ""


def interop_hint(found: SystemOpenSSL, negotiated: str | None = None) -> str:
    """Root cause note for a failed interop check, or "" when the system
    OpenSSL is new enough (then the cause is elsewhere). negotiated is the
    group the default OpenSSL 3.5 client got (the downgrade check)."""
    if interop_cause(found, negotiated) == "application-groups":
        return (f"The application image ships {found.describe()}, but that policy is not "
                f"what decides here: with the policy's default groups the server would "
                f"have given the default OpenSSL 3.5 client "
                f"{_display(policy_expected_group(found.crypto_policy.groups))}, and it gave "
                f"{negotiated}, so the application sets its own group list. Changing the "
                "crypto policy alone will not add X25519MLKEM768: find the group (or "
                "curve, key exchange) setting of the application, or a version of it "
                "that offers post-quantum groups.")
    if found.policy_blocks_pq:
        policy = found.crypto_policy
        command = ("`RUN update-crypto-policies --set DEFAULT:PQ`" if policy.command else
                   "`RUN dnf install -y crypto-policies-scripts && update-crypto-policies "
                   "--set DEFAULT:PQ` (the image does not have update-crypto-policies)")
        return (f"Root cause to check first: the application image ships {found.describe()}. "
                f"Its system-wide crypto policy ({policy.name}) sets OpenSSL's default groups "
                f"to {policy.groups}, so an application that uses OpenSSL's default groups "
                "neither offers nor accepts X25519MLKEM768. Add the PQ subpolicy in the "
                f"Dockerfile with {command}, or set the groups in the application's own TLS "
                "configuration.")
    if found.has_pq is not False:
        return ""
    return (f"Root cause to check first: the application image ships {found.describe()}. "
            "Post-quantum key exchange (X25519MLKEM768) needs OpenSSL 3.5 or later, so an "
            "application that uses the system OpenSSL cannot negotiate it whatever its "
            "configuration says. Move to a base image with OpenSSL 3.5 or later (for "
            "example Debian 13, Ubuntu 26.04, Fedora 43 or current AlmaLinux 9). Runtimes "
            "that bundle their own TLS library (Go, Node.js, Java, rustls) do not use it.")
