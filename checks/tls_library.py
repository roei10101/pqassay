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
* apk (Alpine): /lib/apk/db/installed.

Images without a package database (scratch, static binaries) and runtimes
that bundle their own TLS library (Go, Node.js, Java, rustls, BoringSSL)
are not covered: the hint is only added when a system OpenSSL is found, and
it says that it applies if the application uses that library.
"""

from __future__ import annotations

import re
import tempfile
from dataclasses import dataclass
from pathlib import Path

import pqassay as q

# The first OpenSSL release with ML-KEM and X25519MLKEM768.
FIRST_PQ_OPENSSL = (3, 5, 0)
# Packages that carry libssl (the library applications link).
LIBSSL_PACKAGE_RE = re.compile(r"^libssl\d")
UPSTREAM_VERSION_RE = re.compile(r"^(?:\d+:)?(\d+)\.(\d+)\.(\d+)")
DATABASES = ("/var/lib/dpkg/status", "/var/lib/dpkg/status.d", "/lib/apk/db/installed")


@dataclass(frozen=True)
class SystemOpenSSL:
    package: str        # e.g. "libssl3t64"
    version: str        # the package version, e.g. "3.0.13-0ubuntu3.4"
    manager: str        # "dpkg" or "apk"

    @property
    def upstream(self) -> tuple[int, int, int] | None:
        m = UPSTREAM_VERSION_RE.match(self.version)
        return (int(m.group(1)), int(m.group(2)), int(m.group(3))) if m else None

    @property
    def has_pq(self) -> bool | None:
        upstream = self.upstream
        return None if upstream is None else upstream >= FIRST_PQ_OPENSSL

    def describe(self) -> str:
        upstream = ".".join(map(str, self.upstream)) if self.upstream else "unknown version"
        return f"OpenSSL {upstream} ({self.manager} package {self.package} {self.version})"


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


def parse_databases(root: Path) -> list[SystemOpenSSL]:
    """Parse the databases copied under root (same layout as in the image)."""
    found: list[SystemOpenSSL] = []
    status = root / "var/lib/dpkg/status"
    if status.is_file():
        found += parse_dpkg(status.read_text(errors="replace"))
    status_d = root / "var/lib/dpkg/status.d"
    if status_d.is_dir():
        for path in sorted(p for p in status_d.iterdir() if p.is_file()):
            found += parse_dpkg(path.read_text(errors="replace"))
    apk = root / "lib/apk/db/installed"
    if apk.is_file():
        found += parse_apk(apk.read_text(errors="replace"))
    return found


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
            return newest(parse_databases(root))
    finally:
        q.docker("rm", "--force", container, check=False)


def interop_hint(found: SystemOpenSSL) -> str:
    """Root cause note for a failed interop check, or "" when the system
    OpenSSL is new enough (then the cause is elsewhere)."""
    if found.has_pq is not False:
        return ""
    return (f"Root cause to check first: the application image ships {found.describe()}. "
            "Post-quantum key exchange (X25519MLKEM768) needs OpenSSL 3.5 or later, so an "
            "application that uses the system OpenSSL cannot negotiate it whatever its "
            "configuration says. Move to a base image with OpenSSL 3.5 or later (for "
            "example Debian 13 or Ubuntu 26.04). Runtimes that bundle their own TLS library "
            "(Go, Node.js, Java, rustls) do not use it.")
