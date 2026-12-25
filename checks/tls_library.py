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

GnuTLS (GNU wget on Debian and Ubuntu, for example) is read too:
its package and whether its library knows the X25519-MLKEM768 group at all.
GnuTLS 3.8.12 has it on Fedora 43 and AlmaLinux 10, where the library is
built with a post-quantum backend, but not on Ubuntu 26.04 (checked
2026-12-22: the library has no X25519-MLKEM768 name and gnutls-cli rejects
+GROUP-X25519-MLKEM768); there no setting can add it.

Images without a package database (scratch, static binaries) and runtimes
that bundle their own TLS library (Go, Node.js, Java, rustls, BoringSSL)
are not covered: the hint is only added when a system OpenSSL is found, and
it says that it applies if the application uses that library.
"""

from __future__ import annotations

import json
import re
import shlex
import sqlite3
import struct
import tempfile
from dataclasses import dataclass, replace
from pathlib import Path

import dockerops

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
# GnuTLS: its packages, and where distributions put the library (the
# version-1 soname, a link that is followed inside the image).
DPKG_GNUTLS_RE = re.compile(r"^libgnutls30")
APK_RPM_GNUTLS_PACKAGES = {"gnutls"}
GNUTLS_LIBRARIES = ("/usr/lib/x86_64-linux-gnu/libgnutls.so.30",
                    "/usr/lib/aarch64-linux-gnu/libgnutls.so.30",
                    "/usr/lib64/libgnutls.so.30", "/usr/lib/libgnutls.so.30")
MAX_LIBRARY_BYTES = 64 * 1024 * 1024
# The group's name in GnuTLS's priority strings (GROUP-X25519-MLKEM768); a
# library built without a post-quantum backend does not contain it.
GNUTLS_HYBRID_NAME = b"X25519-MLKEM768"
# Java runtimes. Java's TLS stack (JSSE) does not use the system OpenSSL.
# Every OpenJDK package installs its headless runtime; Temurin images
# (eclipse-temurin, and maven/gradle on it) have no package, only the
# release file of the JDK.
JAVA_PACKAGE_RES = {"dpkg": re.compile(r"^openjdk-(\d+)-jre-headless$"),
                    "apk": re.compile(r"^openjdk(\d+)-jre-headless$"),
                    "rpm": re.compile(r"^java-(\d+)-openjdk-headless$")}
JAVA_RELEASE_FILES = ("/opt/java/openjdk/release",)
JAVA_RELEASE_RE = re.compile(r'^JAVA_VERSION="(\d+(?:\.\d+)*)"', re.MULTILINE)
# JSSE offers X25519MLKEM768 by default from JDK 25.0.5 (JDK 27 too); JDK 21
# (21.0.13 checked) and 25.0.1 to 25.0.4 have no post-quantum key exchange.
FIRST_PQ_JAVA_25 = (25, 0, 5)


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


@dataclass(frozen=True)
class SystemGnuTLS:
    package: str        # e.g. "libgnutls30t64"
    version: str        # the package version, e.g. "3.8.12-2ubuntu1.1"
    manager: str        # "dpkg", "apk" or "rpm"
    has_pq: bool | None = None  # whether the library knows X25519-MLKEM768
    # Installed programs (packages that are not libraries) that depend on
    # GnuTLS directly, e.g. ("wget",); None when the package database does
    # not say (rpm). Many images ship GnuTLS only as a dependency of other
    # libraries (nginx:1.29 through librtmp1) and never use it for TLS.
    users: tuple[str, ...] | None = None

    def describe(self) -> str:
        m = UPSTREAM_VERSION_RE.match(self.version)
        upstream = ".".join(m.groups()) if m else "unknown version"
        text = f"GnuTLS {upstream} ({self.manager} package {self.package} {self.version})"
        if self.has_pq is not None:
            text += ", with ML-KEM" if self.has_pq else ", built without ML-KEM"
        if self.users:
            text += f"; used by {', '.join(self.users)}"
        return text


@dataclass(frozen=True)
class JavaRuntime:
    version: str        # e.g. "21.0.13.1+2-1~24.04.1" or "25.0.5"
    source: str         # e.g. "dpkg package openjdk-21-jre-headless"

    @property
    def upstream(self) -> tuple[int, int, int] | None:
        m = re.match(r"^(?:\d+:)?(\d+)(?:\.(\d+))?(?:\.(\d+))?", self.version)
        return tuple(int(g or 0) for g in m.groups()) if m else None

    @property
    def has_pq(self) -> bool | None:
        upstream = self.upstream
        if upstream is None or upstream[0] == 26:
            return None  # JDK 26: not checked
        return upstream >= FIRST_PQ_JAVA_25 if upstream[0] <= 25 else True

    def describe(self) -> str:
        upstream = ".".join(map(str, self.upstream)) if self.upstream else "unknown version"
        text = f"Java {upstream} ({self.source} {self.version})"
        if self.has_pq is not None:
            text += (", with X25519MLKEM768 by default" if self.has_pq
                     else ", no post-quantum key exchange")
        return text


def parse_java(root: Path) -> JavaRuntime | None:
    """The newest Java runtime in the databases and release files copied
    under root, or None."""
    found: list[JavaRuntime] = []
    for manager, pattern in JAVA_PACKAGE_RES.items():
        for pkg in _parse_manager(root, manager, lambda name, p=pattern: bool(p.match(name))):
            found.append(JavaRuntime(pkg.version, f"{pkg.manager} package {pkg.package}"))
    for path in JAVA_RELEASE_FILES:
        release = root / path.lstrip("/")
        if _regular_file(release):
            m = JAVA_RELEASE_RE.search(release.read_text(errors="replace"))
            if m:
                found.append(JavaRuntime(m.group(1), f"release file {path}:"))
    known = [j for j in found if j.upstream is not None]
    return max(known, key=lambda j: j.upstream) if known else None


def _is_libssl(package: str) -> bool:
    return bool(LIBSSL_PACKAGE_RE.match(package))


def _is_gnutls(package: str) -> bool:
    return bool(DPKG_GNUTLS_RE.match(package)) or package in APK_RPM_GNUTLS_PACKAGES


def parse_dpkg(text: str, wanted=_is_libssl) -> list[SystemOpenSSL]:
    """Installed packages that wanted(name) accepts (libssl by default)."""
    found = []
    for stanza in re.split(r"\n\s*\n", text):
        fields = dict(re.findall(r"^([A-Za-z-]+): ?(.*)$", stanza, re.MULTILINE))
        package, version = fields.get("Package", ""), fields.get("Version", "")
        status = fields.get("Status", "install ok installed")
        if wanted(package) and version and status.endswith(" installed"):
            found.append(SystemOpenSSL(package, version, "dpkg"))
    return found


def parse_apk(text: str, wanted=_is_libssl) -> list[SystemOpenSSL]:
    found = []
    for stanza in re.split(r"\n\s*\n", text):
        fields = dict(re.findall(r"^([A-Za-z]):(.*)$", stanza, re.MULTILINE))
        if wanted(fields.get("P", "")) and fields.get("V"):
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


def parse_rpmdb(path: Path, wanted=lambda name: name in RPM_LIBSSL_PACKAGES
                ) -> list[SystemOpenSSL]:
    """openssl-libs (or the packages wanted accepts) in an rpmdb.sqlite (a
    copy taken from the image)."""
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
            if not wanted(name) or RPM_TAG_VERSION not in fields:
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


def parse_databases(root: Path, gnutls: bool = False) -> list[SystemOpenSSL]:
    """Parse the databases copied under root (same layout as in the image):
    the libssl packages, or with gnutls the GnuTLS ones."""
    dpkg_or_apk = _is_gnutls if gnutls else _is_libssl
    rpm = (lambda name: name in APK_RPM_GNUTLS_PACKAGES) if gnutls else \
        (lambda name: name in RPM_LIBSSL_PACKAGES)
    return (_parse_manager(root, "dpkg", dpkg_or_apk) + _parse_manager(root, "apk", dpkg_or_apk)
            + _parse_manager(root, "rpm", rpm))


def _parse_manager(root: Path, manager: str, wanted) -> list[SystemOpenSSL]:
    """The installed packages that wanted(name) accepts in one package
    manager's database copied under root."""
    found: list[SystemOpenSSL] = []
    if manager == "dpkg":
        status = root / "var/lib/dpkg/status"
        if _regular_file(status):
            found += parse_dpkg(status.read_text(errors="replace"), wanted)
        status_d = root / "var/lib/dpkg/status.d"
        if status_d.is_dir() and not status_d.is_symlink():
            for path in sorted(p for p in status_d.iterdir() if _regular_file(p)):
                found += parse_dpkg(path.read_text(errors="replace"), wanted)
    elif manager == "apk":
        apk = root / "lib/apk/db/installed"
        if _regular_file(apk):
            found += parse_apk(apk.read_text(errors="replace"), wanted)
    else:
        for directory in RPM_DIRECTORIES:
            # Fedora's /var/lib/rpm is a link to /usr/lib/sysimage/rpm: read
            # each database once, from its real directory.
            rpmdb = root / directory / "rpmdb.sqlite"
            if not (root / directory).is_symlink() and _regular_file(rpmdb):
                found += parse_rpmdb(rpmdb, wanted)
    return found


def gnutls_has_pq(root: Path) -> bool | None:
    """Whether the GnuTLS library copied under root knows X25519-MLKEM768,
    or None when no library was copied. The file is only searched as bytes,
    never loaded."""
    for path in GNUTLS_LIBRARIES:
        library = root / path.lstrip("/")
        if _regular_file(library) and library.stat().st_size <= MAX_LIBRARY_BYTES:
            return GNUTLS_HYBRID_NAME in library.read_bytes()
    return None


DPKG_DEPENDS_GNUTLS_RE = re.compile(r"^(?:Pre-)?Depends:.*\blibgnutls30", re.MULTILINE)
APK_DEPENDS_GNUTLS_RE = re.compile(r"^D:.*\bso:libgnutls\.so\.30\b", re.MULTILINE)


def gnutls_users(root: Path) -> tuple[str, ...] | None:
    """Installed packages that are not libraries and depend on GnuTLS
    directly, from the dpkg or apk database copied under root; None when
    neither database is there (rpm requirements are not read)."""
    texts, seen = [], False
    status = root / "var/lib/dpkg/status"
    status_d = root / "var/lib/dpkg/status.d"
    apk = root / "lib/apk/db/installed"
    for path in [status, *(sorted(p for p in status_d.iterdir() if _regular_file(p))
                           if status_d.is_dir() and not status_d.is_symlink() else [])]:
        if _regular_file(path):
            seen = True
            for stanza in re.split(r"\n\s*\n", path.read_text(errors="replace")):
                m = re.search(r"^Package: ?(\S+)", stanza, re.MULTILINE)
                status_line = re.search(r"^Status: ?(.*)$", stanza, re.MULTILINE)
                if (m and DPKG_DEPENDS_GNUTLS_RE.search(stanza)
                        and (not status_line or status_line.group(1).endswith(" installed"))):
                    texts.append(m.group(1))
    if _regular_file(apk):
        seen = True
        for stanza in re.split(r"\n\s*\n", apk.read_text(errors="replace")):
            m = re.search(r"^P:(\S+)", stanza, re.MULTILINE)
            if m and APK_DEPENDS_GNUTLS_RE.search(stanza):
                texts.append(m.group(1))
    if not seen:
        return None
    return tuple(sorted({name for name in texts if not name.startswith("lib")}))


def parse_gnutls(root: Path) -> SystemGnuTLS | None:
    """The GnuTLS package copied under root, what its library knows and
    which programs use it."""
    found = newest(parse_databases(root, gnutls=True))
    if found is None:
        return None
    return SystemGnuTLS(found.package, found.version, found.manager, gnutls_has_pq(root),
                        gnutls_users(root))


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
    return system_libraries(image)[0]


def system_libraries(image: str) -> tuple[SystemOpenSSL | None, SystemGnuTLS | None,
                                         JavaRuntime | None]:
    """The newest system libssl in image, its GnuTLS and its Java runtime,
    each None if the image has none we can read."""
    created = dockerops.docker("create", image, check=False)
    if created.returncode != 0:
        return None, None, None
    container = created.stdout.strip()
    try:
        with tempfile.TemporaryDirectory(prefix="pqassay-pkgdb-") as tmp:
            root = Path(tmp)
            for path in DATABASES:
                target = root / path.lstrip("/")
                target.parent.mkdir(parents=True, exist_ok=True)
                # A database the image does not have is simply skipped.
                dockerops.docker("cp", f"{container}:{path}", str(target), check=False)
            for path in JAVA_RELEASE_FILES:
                target = root / path.lstrip("/")
                target.parent.mkdir(parents=True, exist_ok=True)
                dockerops.docker("cp", "-L", f"{container}:{path}", str(target), check=False)
            for path in (CRYPTO_POLICY_CONFIG, CRYPTO_POLICY_OPENSSL, CRYPTO_POLICY_COMMAND):
                target = root / path.lstrip("/")
                target.parent.mkdir(parents=True, exist_ok=True)
                # -L: the back-end file is a link, resolved inside the image.
                dockerops.docker("cp", "-L", f"{container}:{path}", str(target), check=False)
            gnutls = None
            if newest(parse_databases(root, gnutls=True)) is not None:
                for path in GNUTLS_LIBRARIES:
                    target = root / path.lstrip("/")
                    target.parent.mkdir(parents=True, exist_ok=True)
                    dockerops.docker("cp", "-L", f"{container}:{path}", str(target), check=False)
                gnutls = parse_gnutls(root)
            found = newest(parse_databases(root))
            if found is not None:
                found = replace(found, crypto_policy=parse_crypto_policy(root))
            return found, gnutls, parse_java(root)
    finally:
        dockerops.docker("rm", "--force", container, check=False)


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


# The values a failed <role>.interop check's probe.root_cause can take
# (schema/result.schema.json lists the same; a unit test keeps them equal).
GO_TLSMLKEM_OFF = "go-tlsmlkem-off"
ROOT_CAUSES = ("old-openssl", "crypto-policy", "application-groups", GO_TLSMLKEM_OFF)


def interop_cause(found: SystemOpenSSL, negotiated: str | None = None) -> str:
    """What the system OpenSSL says about a failed interop check:
    "old-openssl" (it predates post-quantum key exchange), "crypto-policy"
    (the system crypto policy leaves ML-KEM out of the default groups),
    "application-groups" (that policy is in place, but the server's handshake
    shows it sets its own group list), or "" (nothing found)."""
    if found.policy_blocks_pq:
        return "application-groups" if ignores_policy(found, negotiated) else "crypto-policy"
    return "old-openssl" if found.has_pq is False else ""


def gnutls_hint(found: SystemGnuTLS | None) -> str:
    """Note for a failed interop check when the image's GnuTLS cannot do
    X25519MLKEM768 at all, or ""."""
    # Only with evidence that a program uses it: an image that ships
    # GnuTLS only for other libraries would otherwise get this note on
    # every failure, whatever the application uses.
    if found is None or found.has_pq is not False or not found.users:
        return ""
    users = ", ".join(found.users)
    return (f"The application image also ships {found.describe()}: its library does not "
            f"know X25519MLKEM768, so if the application is {users} or otherwise uses "
            "GnuTLS, no setting can add it. Use a distribution whose GnuTLS has ML-KEM "
            "(Fedora 43 and AlmaLinux 10 do; Ubuntu 26.04 does not, checked 2026-12-22), "
            "or a build of the application that uses OpenSSL 3.5 or later.")


def java_hint(found: JavaRuntime | None) -> str:
    """Note for a failed interop check when the image's Java runtime has no
    post-quantum key exchange, or ""."""
    if found is None or found.has_pq is not False:
        return ""
    return (f"Root cause to check first if the application runs on Java: the application image "
            f"has {found.describe()}. Java's TLS stack (JSSE) does not use the system "
            "OpenSSL, and it offers X25519MLKEM768 by default only from JDK 25.0.5; JDK 21 "
            "and 25.0.1 to 25.0.4 have no post-quantum key exchange, and no setting adds "
            "it. Move the application to JDK 25.0.5 or later, for example the openjdk-25 "
            "packages (25.0.5 on Ubuntu 24.04 and 26.04, checked 2026-12-23) or the "
            "eclipse-temurin:25 images. That is a major Java version upgrade: test the "
            "application and its libraries on it.")


# Erlang/OTP: its ssl application implements TLS itself (the crypto
# application gives it the primitives), so the system OpenSSL's groups do
# not apply. ssl 11.5 (Erlang/OTP 28.3, OTP-19767) added x25519mlkem768,
# ranked last in OTP 28 and first from OTP 29 (ssl 11.7, the elixir-ssl
# examples); Ubuntu 26.04 has Erlang/OTP 27.3.4 (ssl 11.2.12). Checked
# 2026-12-24 in the OTP 28.3 README. Debian and Ubuntu install it under /usr/lib/erlang,
# the official erlang and elixir images under /usr/local/lib/erlang, the
# official rabbitmq images under /opt/erlang/lib/erlang.
ERLANG_ROOTS = ("/usr/lib/erlang", "/usr/local/lib/erlang", "/opt/erlang/lib/erlang")
FIRST_PQ_ERLANG = (28, 3)
OTP_VERSION_RE = re.compile(r"^(\d+(?:\.\d+)*)\s*$")


@dataclass(frozen=True)
class ErlangRuntime:
    version: str        # contents of releases/<major>/OTP_VERSION, e.g. "27.3.4.6"
    path: str           # the OTP_VERSION file

    @property
    def upstream(self) -> tuple[int, ...]:
        return tuple(int(part) for part in self.version.split("."))

    @property
    def has_pq(self) -> bool:
        return self.upstream >= FIRST_PQ_ERLANG

    def describe(self) -> str:
        return (f"Erlang/OTP {self.version} ({self.path}), "
                + ("with X25519MLKEM768 in its ssl application" if self.has_pq
                   else "no post-quantum key exchange in its ssl application"))


def parse_erlang(root: Path) -> ErlangRuntime | None:
    """The newest Erlang/OTP whose releases directories were copied under
    root (same layout as in the image), or None."""
    found = []
    for base in ERLANG_ROOTS:
        releases = root / base.lstrip("/") / "releases"
        if not releases.is_dir() or releases.is_symlink():
            continue
        for path in releases.glob("*/OTP_VERSION"):
            if not _regular_file(path) or path.stat().st_size > 64:
                continue
            m = OTP_VERSION_RE.match(path.read_text(errors="replace"))
            if m:
                found.append(ErlangRuntime(m.group(1), f"{base}/releases/"
                                           f"{path.parent.name}/OTP_VERSION"))
    return max(found, key=lambda e: e.upstream) if found else None


def erlang_runtime(image: str) -> ErlangRuntime | None:
    """The Erlang/OTP installed in image (ERLANG_ROOTS), or None."""
    created = dockerops.docker("create", image, check=False)
    if created.returncode != 0:
        return None
    container = created.stdout.strip()
    try:
        with tempfile.TemporaryDirectory(prefix="pqassay-erlang-") as tmp:
            root = Path(tmp)
            for base in ERLANG_ROOTS:
                target = root / base.lstrip("/")
                target.mkdir(parents=True)
                # Only the small releases directory; one the image does not
                # have is simply skipped.
                dockerops.docker("cp", "-L", f"{container}:{base}/releases",
                                 str(target / "releases"), check=False)
            return parse_erlang(root)
    finally:
        dockerops.docker("rm", "--force", container, check=False)


def erlang_hint(found: ErlangRuntime | None) -> str:
    """Note for a failed interop check when the image's Erlang/OTP has no
    post-quantum key exchange, or ""."""
    if found is None or found.has_pq:
        return ""
    return (f"Root cause to check first if the application runs on Erlang or Elixir: the "
            f"application image has {found.describe()}. Erlang's ssl application does not "
            "take its groups from the system OpenSSL, and it added X25519MLKEM768 in ssl "
            "11.5 (Erlang/OTP 28.3): no option adds it to an older release. Erlang/OTP 28 "
            "ranks it last, so most clients still get a classical group; Erlang/OTP 29 "
            "(ssl 11.7) puts it first. Move the application to Erlang/OTP 29, and if it "
            "sets the ssl option supported_groups, add x25519mlkem768 there, first.")


def erlang_keyshare_note(found: ErlangRuntime, started: bool = True) -> str:
    """What to do about a classical key share an Erlang server took. started
    is whether the container is known to start Erlang (erlang_started): the
    note then replaces the OpenSSL group-tuple advice; otherwise it follows
    that advice as an alternative. Checked 2026-12-24 with RabbitMQ 4 on
    Erlang/OTP 29.2: with supported_groups [x25519mlkem768, x25519, ...] and
    honor_ecc_order true the server still took the client's X25519 key
    share; without x25519 in the list it asked for the hybrid."""
    what = ("Erlang's ssl server" if started else
            "If the TLS server is Erlang's ssl application instead, it")
    return (f" The application image has Erlang/OTP {found.version}. {what} took a client's "
            "X25519 key share even with x25519mlkem768 first in supported_groups and "
            "honor_ecc_order set to true (checked with Erlang/OTP 29.2), so OpenSSL's group "
            "tuples do not apply"
            + (" to it" if not started else "")
            + ". Leaving x25519 out of supported_groups made it ask for the hybrid group, at "
            "the cost of clients that offer only X25519.")


# Programs that start an Erlang VM as the container's server, and servers
# (or process supervisors) that mean the TLS server may be something else,
# such as nginx or HAProxy in front of RabbitMQ: erlang_started.
ERLANG_STARTERS = {"rabbitmq-server", "erl", "erlexec", "beam.smp", "iex", "elixir", "mix"}
OTHER_SERVERS = {"nginx", "openresty", "haproxy", "httpd", "apache2", "apache2ctl", "lighttpd",
                 "stunnel", "stunnel4", "envoy", "caddy", "traefik", "supervisord",
                 "s6-svscan", "runsvdir"}
COMMAND_SPLIT_RE = re.compile(r"[\s;&|()]+")


def erlang_started(image: str, command: tuple[str, ...] = ()) -> bool:
    """Whether the container's start command (ENTRYPOINT and CMD, or
    pqassay.yml's command) names a program that starts Erlang and no other
    server or process supervisor. RabbitMQ: docker-entrypoint.sh
    rabbitmq-server."""
    inspected = dockerops.docker("image", "inspect", "--format", "{{json .Config}}", image,
                                 check=False)
    if inspected.returncode != 0:
        return False
    try:
        config = json.loads(inspected.stdout) or {}
    except ValueError:
        return False
    names = {word.rsplit("/", 1)[-1] for arg in _program_argv(config, command)
             for word in COMMAND_SPLIT_RE.split(arg) if word}
    return bool(names & ERLANG_STARTERS) and not names & OTHER_SERVERS


# Go programs: crypto/tls offers X25519MLKEM768 by default from Go 1.24, but
# only when the program's main module declares go 1.24 or later in go.mod.
# A program whose go.mod declares an older version keeps that version's
# defaults, recorded in the binary as DefaultGODEBUG=...,tlsmlkem=0,...
# (Ubuntu 26.04's etcd 3.5.16: built with Go 1.25.0, go.mod "go 1.22",
# checked 2026-12-24). The GODEBUG environment variable overrides it.
GO_BUILDINFO_MAGIC = b"\xff Go buildinf:"
GO_FIRST_MLKEM = (1, 24)
# Settings whose default changed in Go 1.24 or earlier, with the old value
# (src/internal/godebugs/table.go). A build whose main module declares an
# older go line records some of them in DefaultGODEBUG next to tlsmlkem=0;
# a build that only sets tlsmlkem=0 itself (a godebug line in go.mod or a
# //go:debug directive) records none of them. Settings added in later
# security releases are left out: toolchains differ in whether they know them.
GO_OLD_LINE_DEFAULTS = {
    "panicnil": "1", "httplaxcontentlength": "1", "httpmuxgo121": "1",
    "tls10server": "1", "tlsrsakex": "1", "tlsunsafeekm": "1",
    "asynctimerchan": "1", "x509keypairleaf": "0", "x509negativeserial": "1",
    "randseednop": "0", "x509rsacrt": "0", "x509usepolicies": "0",
}
# Programs that start the real server and are not it.
INIT_WRAPPERS = {"tini", "tini-static", "dumb-init", "catatonit"}
# Programs that switch to a user and then run the server: "gosu USER cmd".
# gosu itself is a Go program, often built with an old go.mod.
USER_WRAPPERS = {"gosu", "su-exec", "s6-setuidgid"}
# Present in every Go program that uses crypto/tls, stripped or not: the
# function table (pclntab) keeps the names. A Go program without it (a
# wrapper, a supervisor) is not the TLS server.
GO_TLS_MARKER = b"crypto/tls.(*Conn)."
SHELLS = {"sh", "bash", "dash", "ash", "busybox"}
DEFAULT_PATH = "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin"
# Larger programs are not read.
MAX_PROGRAM_BYTES = 512 * 1024 * 1024


def _uvarint(data: bytes, pos: int) -> tuple[int, int]:
    value = shift = 0
    while pos < len(data) and shift < 64:
        byte = data[pos]
        pos += 1
        value |= (byte & 0x7F) << shift
        if not byte & 0x80:
            return value, pos
        shift += 7
    raise ValueError("bad varint")


def parse_go_buildinfo(data: bytes) -> tuple[str, str] | None:
    """(Go version, module info) from a Go executable's build information,
    or None if it has none in the format Go 1.18 and later write (the
    strings inline after a 32-byte header, flag bit 2)."""
    start = data.find(GO_BUILDINFO_MAGIC)
    while start >= 0 and start % 16:
        start = data.find(GO_BUILDINFO_MAGIC, start + 1)
    if start < 0 or len(data) < start + 32 or not data[start + 15] & 2:
        return None
    try:
        length, pos = _uvarint(data, start + 32)
        version = data[pos:pos + length].decode("utf-8")
        length, pos = _uvarint(data, pos + length)
        modinfo = data[pos:pos + length].decode("utf-8", errors="replace")
    except (ValueError, UnicodeDecodeError):
        return None
    if not re.fullmatch(r"go\d+(?:\.\d+)*\S*", version):
        return None
    # The module information is framed by two 16-byte sentinels.
    if len(modinfo) >= 33 and modinfo[-17] == "\n":
        modinfo = modinfo[16:-16]
    return version, modinfo


def _godebug_value(settings: str, name: str) -> str | None:
    """The last value of name in a comma-separated GODEBUG list."""
    value = None
    for item in settings.split(","):
        key, _, val = item.strip().partition("=")
        if key == name:
            value = val
    return value


@dataclass
class GoProgram:
    """The Go program a container starts, from its build information."""

    path: str
    go_version: str              # "go1.25.0"
    default_godebug: str         # the build's DefaultGODEBUG, may be ""
    env_godebug: str | None      # GODEBUG in the container's environment

    @property
    def version(self) -> tuple[int, ...]:
        return tuple(int(x) for x in re.findall(r"\d+", self.go_version)[:2])

    @property
    def tlsmlkem(self) -> str | None:
        """The effective tlsmlkem setting: the environment's, else the
        build's default (None: Go's own default, on)."""
        env = _godebug_value(self.env_godebug or "", "tlsmlkem")
        return env if env is not None else _godebug_value(self.default_godebug, "tlsmlkem")

    @property
    def old_go_line(self) -> bool:
        """Whether the build's defaults come from a go line older than 1.24
        (GO_OLD_LINE_DEFAULTS), rather than from a tlsmlkem=0 the module
        sets itself."""
        return any(_godebug_value(self.default_godebug, name) == value
                   for name, value in GO_OLD_LINE_DEFAULTS.items())

    @property
    def has_pq(self) -> bool:
        return self.version >= GO_FIRST_MLKEM and self.tlsmlkem != "0"

    def describe(self) -> str:
        state = "X25519MLKEM768 on" if self.has_pq else "no X25519MLKEM768"
        source = ""
        if self.version >= GO_FIRST_MLKEM and self.tlsmlkem == "0":
            source = (", GODEBUG in its environment sets tlsmlkem=0"
                      if _godebug_value(self.env_godebug or "", "tlsmlkem") == "0"
                      else ", built with tlsmlkem=0 as its default")
        return f"{self.path}, a Go program built with {self.go_version} ({state}{source})"


def _program_argv(config: dict, command: tuple[str, ...]) -> list[str]:
    """The arguments the container starts with: ENTRYPOINT, then the
    configured command or the image's CMD, init wrappers skipped."""
    argv = list(config.get("Entrypoint") or []) + list(command or config.get("Cmd") or [])
    while argv:
        name = argv[0].rsplit("/", 1)[-1]
        if name in USER_WRAPPERS:
            argv = argv[2:]
        elif name in INIT_WRAPPERS:
            argv = argv[1:]
            while argv and argv[0].startswith("-"):
                argv = argv[1:]
                if argv and argv[0] == "--":
                    argv = argv[1:]
                    break
        else:
            break
    return argv


# A start script is read up to this size, and scripts that start scripts
# are followed this many times.
MAX_SCRIPT_BYTES = 64 * 1024
MAX_SCRIPT_DEPTH = 3
ASSIGNMENT_RE = re.compile(r"[A-Za-z_][A-Za-z0-9_]*=")
REDIRECTION_RE = re.compile(r"\d*[<>]")


def _exec_words(line: str) -> list[str] | None:
    """The command words of a line that starts with `exec`, after the
    assignments, `env` and exec's own options before the program; [] for an
    `exec` that only redirects (`exec >log 2>&1`, the script goes on), None
    when the line cannot be split."""
    try:
        words = shlex.split(line, comments=True)[1:]
    except ValueError:
        return None
    while words and (words[0] in ("env", "-c", "-l") or ASSIGNMENT_RE.match(words[0])):
        words = words[1:]
    if words and words[0] == "-a":
        words = words[2:]
    if not words or REDIRECTION_RE.match(words[0]):
        return []
    return words


def script_handover(script: str, args: list[str]) -> list[str] | None:
    """The command a start script hands its process to: the arguments of
    its last `exec` line that starts a program (`exec "$@"` gives the
    script's own arguments). Variable assignments, `env` and exec's own
    options before the program are skipped.

    None when pqassay cannot be sure: there is no such line, the program is
    named through a variable, or an earlier `exec` line (another branch of
    an `if` or `case`) starts a different program, a variable or "$@"
    while the last one names a program. Earlier lines do not matter when
    the last one is `exec "$@"`: that is the docker-entrypoint.sh pattern,
    where earlier lines re-run the script as another user or start the
    default command when there are no arguments."""
    joined = re.sub(r"\\\r?\n", " ", script)   # continuation lines
    handovers: list[list[str]] = []
    for raw in joined.splitlines():
        line = raw.strip()
        if not line.startswith("exec "):
            continue
        words = _exec_words(line)
        if words is None:
            return None
        if words:
            handovers.append(words)
    if not handovers:
        return None
    last = handovers[-1]
    if last[0] in ("$@", "${@}"):
        return list(args) + last[1:]
    if "$" in last[0] or "`" in last[0]:
        return None
    if any(words[0] != last[0] for words in handovers[:-1]):
        return None
    return last


def _copy_out(container: str, candidates: list[str], tmp: str) -> tuple[str, bytes] | None:
    """(path, content) of the first of candidates that is a regular file in
    the container (a link is resolved inside the image), or None. A file
    over MAX_PROGRAM_BYTES ends the search."""
    for path in candidates:
        target = Path(tempfile.mkdtemp(dir=tmp)) / "file"
        dockerops.docker("cp", "-L", f"{container}:{path}", str(target), check=False)
        if not _regular_file(target):
            continue
        if target.stat().st_size > MAX_PROGRAM_BYTES:
            return None
        return path, target.read_bytes()
    return None


def _shebang_is_shell(data: bytes) -> bool:
    first = data[:256].split(b"\n", 1)[0].decode("latin-1")
    words = first[2:].split() if first.startswith("#!") else []
    if words and words[0].rsplit("/", 1)[-1] == "env":
        words = [w for w in words[1:] if not w.startswith("-")]
    return bool(words) and words[0].rsplit("/", 1)[-1] in SHELLS


def _started_binary(image: str, command: tuple[str, ...] = (),
                    env: tuple[tuple[str, str], ...] = ()
                    ) -> tuple[str, bytes, dict[str, str]] | None:
    """(path, contents, environment) of the program image starts (with
    command in place of its CMD and env added to its environment, as
    pqassay.yml does), or None if it cannot be found. A shell start script
    (`sh /start.sh`, `sh -c "exec prog"`, or a script with a shell #! line)
    is followed to the program its last `exec` line starts
    (script_handover)."""
    inspected = dockerops.docker("image", "inspect", "--format", "{{json .Config}}", image,
                                 check=False)
    if inspected.returncode != 0:
        return None
    try:
        config = json.loads(inspected.stdout) or {}
    except ValueError:
        return None
    argv = _program_argv(config, command)
    if not argv:
        return None
    environment = dict(item.partition("=")[::2] for item in config.get("Env") or [])
    environment.update(dict(env))
    workdir = config.get("WorkingDir") or "/"

    def where(program: str, search: bool) -> list[str]:
        if "/" in program or not search:
            return [program if program.startswith("/") else f"{workdir.rstrip('/')}/{program}"]
        return [f"{d.rstrip('/')}/{program}"
                for d in environment.get("PATH", DEFAULT_PATH).split(":") if d.startswith("/")]

    created = dockerops.docker("create", image, check=False)
    if created.returncode != 0:
        return None
    container = created.stdout.strip()
    try:
        with tempfile.TemporaryDirectory(prefix="pqassay-program-") as tmp:
            for _ in range(MAX_SCRIPT_DEPTH + 1):
                if not argv:
                    return None
                if argv[0].rsplit("/", 1)[-1] in SHELLS:
                    if len(argv) > 2 and argv[1] == "-c":
                        script, args = argv[2], argv[4:]
                    elif len(argv) > 1 and not argv[1].startswith("-"):
                        found = _copy_out(container, where(argv[1], False), tmp)
                        if found is None or len(found[1]) > MAX_SCRIPT_BYTES:
                            return None
                        script, args = found[1].decode("utf-8", "replace"), argv[2:]
                    else:
                        return None
                    argv = _program_argv({"Entrypoint": script_handover(script, args)}, ())
                    continue
                found = _copy_out(container, where(argv[0], True), tmp)
                if found is None:
                    return None
                path, data = found
                if _shebang_is_shell(data) and len(data) <= MAX_SCRIPT_BYTES:
                    argv = _program_argv({"Entrypoint": script_handover(
                        data.decode("utf-8", "replace"), argv[1:])}, ())
                    continue
                return path, data, environment
    finally:
        dockerops.docker("rm", "--force", container, check=False)
    return None


def go_program(image: str, command: tuple[str, ...] = (),
               env: tuple[tuple[str, str], ...] = ()) -> GoProgram | None:
    """The Go program image starts (_started_binary), or None if the
    program cannot be found or is not a Go program with build information
    that uses crypto/tls."""
    started = _started_binary(image, command, env)
    if started is None:
        return None
    path, data, environment = started
    info = parse_go_buildinfo(data)
    if info is None or GO_TLS_MARKER not in data:
        return None
    default = next((line.split("=", 1)[1] for line in info[1].splitlines()
                    if line.startswith("build\tDefaultGODEBUG=")), "")
    return GoProgram(path, info[0], default, environment.get("GODEBUG"))


# Cargo keeps each crate's source path (".../ring-0.17.14/src/...") in the
# panic locations of a release build, so a Rust program names the TLS crates
# it was built with. Checked 2026-12-24 with static-web-server (rustls
# 0.23.49 on ring 0.17.14). A program packed with UPX shows none of them.
RUSTLS_CRATE_RE = re.compile(rb"[/\\]rustls-(\d+)\.(\d+)\.(\d+)[/\\]")
RING_CRATE_RE = re.compile(rb"[/\\]ring-(\d+\.\d+\.\d+)[/\\]")
AWS_LC_CRATE_RE = re.compile(rb"[/\\](aws-lc-(?:rs|sys|fips-sys))-(\d+\.\d+\.\d+)[/\\]")
# Other TLS libraries a Rust program can serve TLS with. A program that
# links one of them as well as rustls (an OpenSSL server with a rustls HTTP
# client, say) gives no result: which library serves TLS is unknown.
OTHER_TLS_CRATE_RE = re.compile(
    rb"[/\\](?:openssl|openssl-sys|native-tls|boring|boring-sys|s2n-tls|s2n-tls-sys|"
    rb"wolfssl|wolfssl-sys|mbedtls|mbedtls-sys-auto)-\d+\.\d+\.\d+[/\\]")
# rustls versions (crate sources, checked 2026-12-24): the aws-lc-rs provider
# has X25519MLKEM768 in its default groups from 0.23.22, after the classical
# ones until 0.23.27 makes "prefer-post-quantum" a default feature. The ring
# provider has no ML-KEM in any version.
RUSTLS_FIRST_MLKEM = (0, 23, 22)


@dataclass
class RustProgram:
    """The Rust program a container starts, with the rustls version and the
    crypto providers its crate paths name."""

    path: str
    rustls: tuple[int, int, int]
    ring: str | None           # ring crate version, if linked
    aws_lc: str | None         # "aws-lc-rs 1.15.4" (else aws-lc-sys), if linked

    @property
    def version(self) -> str:
        return ".".join(map(str, self.rustls))

    @property
    def ring_only(self) -> bool:
        """rustls can only use ring: aws-lc is not in the program."""
        return self.ring is not None and self.aws_lc is None

    @property
    def has_pq(self) -> bool:
        """Whether rustls's default groups include X25519MLKEM768 (a program
        that sets its own groups is not seen here)."""
        return not self.ring_only and self.rustls >= RUSTLS_FIRST_MLKEM

    def describe(self) -> str:
        provider = (f"ring {self.ring}" if self.ring_only else
                    self.aws_lc if self.aws_lc else "provider not named")
        return f"{self.path}, a Rust program built with rustls {self.version} ({provider})"


def parse_rust_program(path: str, data: bytes) -> RustProgram | None:
    """The rustls version and providers of a Rust program's contents, or
    None when it names no rustls crate, several rustls versions, or another
    TLS library's crate as well (OTHER_TLS_CRATE_RE)."""
    versions = {tuple(int(x) for x in m.groups()) for m in RUSTLS_CRATE_RE.finditer(data)}
    if len(versions) != 1 or OTHER_TLS_CRATE_RE.search(data):
        return None
    ring = sorted({m.group(1).decode() for m in RING_CRATE_RE.finditer(data)}, key=_numeric)
    aws_lc = sorted({(m.group(1).decode(), m.group(2).decode())
                     for m in AWS_LC_CRATE_RE.finditer(data)},
                    key=lambda c: (c[0] != "aws-lc-rs", _numeric(c[1])))
    return RustProgram(path, versions.pop(), ring[-1] if ring else None,
                       " ".join(aws_lc[0]) if aws_lc else None)


def _numeric(version: str) -> tuple[int, ...]:
    return tuple(int(x) for x in version.split("."))


def rust_program(image: str, command: tuple[str, ...] = (),
                 env: tuple[tuple[str, str], ...] = ()) -> RustProgram | None:
    """The rustls-based Rust program image starts (_started_binary), or None."""
    started = _started_binary(image, command, env)
    return parse_rust_program(started[0], started[1]) if started else None


def rust_hint(found: RustProgram | None) -> str:
    """Note for a failed interop check when the container's Rust program
    cannot have X25519MLKEM768 from rustls's defaults, or ""."""
    if found is None or found.has_pq:
        return ""
    start = (f"Root cause to check first: the container runs {found.path}, a Rust program "
             f"built with rustls {found.version}")
    tail = (" rustls does not use the system OpenSSL, so the base image does not matter. "
            "For a program you build yourself, update rustls to 0.23.27 or later with its "
            "default aws-lc-rs provider (the default features, or the 'aws_lc_rs' and "
            "'prefer-post-quantum' features, and rustls::crypto::aws_lc_rs instead of "
            "rustls::crypto::ring); for someone else's program, a release built that way.")
    if found.ring_only:
        return (f"{start} on the ring crypto provider (ring {found.ring}), and no aws-lc. "
                "ring has no ML-KEM, so rustls cannot offer or accept X25519MLKEM768 "
                "whatever the program's configuration says." + tail)
    return (f"{start}. rustls has X25519MLKEM768 in its default groups only from 0.23.22 "
            "(with the aws-lc-rs provider), so this build does not offer or accept it "
            "unless the program adds it itself." + tail)


def go_hint(found: GoProgram | None) -> str:
    """Note for a failed interop check when the container's Go program has
    no post-quantum key exchange, or ""."""
    if found is None or found.has_pq:
        return ""
    if found.version < GO_FIRST_MLKEM:
        return (f"Root cause to check first: the container runs {found.path}, a Go program built with "
                f"{found.go_version}. Go's TLS stack (crypto/tls) does not use the system "
                "OpenSSL, and it has X25519MLKEM768 only from Go 1.24; no setting adds it to "
                "an older build. The program has to be built with Go 1.24 or later: a newer "
                "release of it, or of the distribution package.")
    if _godebug_value(found.env_godebug or "", "tlsmlkem") == "0":
        return (f"Root cause to check first: the container runs {found.path}, a Go program built with "
                f"{found.go_version}, and GODEBUG in its environment sets tlsmlkem=0, which "
                "removes X25519MLKEM768 from Go's default groups. Remove that setting or set "
                "tlsmlkem=1. If it was added for a middlebox that drops large ClientHellos, "
                "fix or test that path first.")
    if found.old_go_line:
        source = ("its main module declares a Go version older than 1.24 in go.mod, so Go "
                 "keeps that version's defaults (the build records DefaultGODEBUG tlsmlkem=0)")
        # The binary cannot show whether the module also sets tlsmlkem=0
        # itself; raising the go line alone would leave such a setting.
        own = ("raise the go line in go.mod to 1.24 or later or add `godebug tlsmlkem=1` "
               "there, and remove any `godebug tlsmlkem=0` line or `//go:debug tlsmlkem=0` "
               "directive the module has (the build information cannot show one next to an "
               "old go line)")
    else:
        source = ("its main module sets tlsmlkem=0 itself, with a `godebug tlsmlkem=0` line in "
                 "go.mod or a `//go:debug tlsmlkem=0` directive in its main package (the "
                 "build records DefaultGODEBUG tlsmlkem=0 and none of the older defaults "
                 "that a go line before 1.24 brings)")
        own = ("remove that setting or set it to 1; if it was added for a middlebox that "
               "drops large ClientHellos, fix or test that path first")
    return (f"Root cause to check first: the container runs {found.path}, a Go program built with "
            f"{found.go_version} but with X25519MLKEM768 off by default: {source}. Go's TLS "
            "stack does not use the system OpenSSL, so the base image does not matter. Set "
            "GODEBUG=tlsmlkem=1 in the program's environment, added to any GODEBUG settings "
            "it already has (in a Dockerfile: `ENV GODEBUG=${GODEBUG:+$GODEBUG,}tlsmlkem=1`); "
            f"for your own program, {own}.")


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
