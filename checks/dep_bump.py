"""Library upgrades for verified fixes (used by autofix.py).

Some failures come from a pinned library that predates post-quantum key
exchange: paramiko only offers mlkem768x25519-sha256 when the installed
cryptography (48 and later) implements ML-KEM, and with an older one it
leaves it out without any error. This module finds such pins in pip
requirements files and, before the change is verified, looks up the
newest release on PyPI.

Hash-pinned lines (pip --require-hashes) stay hash-pinned: for each hash
of the old pin, the file of the new release built for the same platform
is looked up, so the new line covers the same platforms. If an old hash
cannot be matched to a platform, every file of the new release is listed.
If PyPI cannot be asked, the change is dropped; pqassay never removes
hashes from a hash-pinned file.
"""

from __future__ import annotations

import json
import re
import urllib.error
import urllib.request
from dataclasses import dataclass

PYPI_URL = "https://pypi.org/pypi"
HASH_RE = re.compile(r"--hash[= ]sha256:(?P<hash>[0-9a-f]{64})")
PIN_RE = re.compile(
    r"^(?P<name>[A-Za-z0-9][A-Za-z0-9._-]*)(?P<extras>\[[A-Za-z0-9,._-]+\])?\s*==\s*"
    r"(?P<version>[0-9][0-9A-Za-z.+!-]*)(?P<hashes>(?:\s+--hash[= ]sha256:[0-9a-f]{64})*)"
    r"(?P<post>\s*(?:#.*)?)$")


@dataclass(frozen=True)
class Library:
    minimum: int                  # first major version with post-quantum support
    explanation: str


# Package name (normalized) -> what it needs. Template id: "pip-<package>".
LIBRARIES = {
    "cryptography": Library(
        48,
        "pyca/cryptography implements ML-KEM from version 48. paramiko (and other SSH and "
        "TLS code built on it) only offers mlkem768x25519-sha256 when the installed "
        "cryptography has it, and silently leaves it out otherwise. This pins the newest "
        "release."),
}
TEMPLATES = {f"pip-{name}" for name in LIBRARIES}


def normalize(name: str) -> str:
    return re.sub(r"[-_.]+", "-", name).lower()


def is_requirements_file(name: str) -> bool:
    return bool(re.fullmatch(r"(?:.*[-_.])?requirements(?:[-_.].*)?\.(?:txt|in)", name))


def find_pins(lines: list[str]) -> list[tuple[int, str, dict]]:
    """(line index, template id, pending lookup) for each pin to upgrade.
    Continuation lines (ending in a backslash) are left alone."""
    out = []
    for i, line in enumerate(lines):
        if line.rstrip().endswith("\\") or (i and lines[i - 1].rstrip().endswith("\\")):
            continue
        m = PIN_RE.match(line.strip())
        if not m:
            continue
        name = normalize(m.group("name"))
        library = LIBRARIES.get(name)
        if library is None:
            continue
        major = re.match(r"\d+", m.group("version"))
        if not major or int(major.group()) >= library.minimum:
            continue
        out.append((i, f"pip-{name}", {
            "package": name, "version": m.group("version"),
            "hashes": HASH_RE.findall(m.group("hashes")),
            "prefix": line[:len(line) - len(line.lstrip())] + m.group("name")
                      + (m.group("extras") or ""),
            "post": m.group("post")}))
    return out


def render_pin(pending: dict, version: str, hashes: list[str]) -> str:
    line = f"{pending['prefix']}=={version}"
    line += "".join(f" --hash=sha256:{h}" for h in hashes)
    return line + pending["post"]


# --------------------------------------------------------------------------
# PyPI
# --------------------------------------------------------------------------

def _get(url: str) -> dict:
    req = urllib.request.Request(url, headers={"Accept": "application/json",
                                               "User-Agent": "pqassay"})
    with urllib.request.urlopen(req, timeout=30) as resp:
        return json.loads(resp.read(5_000_000))


def _files(release: dict) -> list[tuple[str, str]]:
    return [(f["filename"], f["digests"]["sha256"]) for f in release.get("urls", [])
            if not f.get("yanked") and f.get("digests", {}).get("sha256")]


def _platform(filename: str, package: str, version: str) -> str | None:
    """The part of a distribution file name after "<package>-<version>-"."""
    for name in {package, package.replace("-", "_")}:
        if filename.lower() == f"{name}-{version}.tar.gz".lower():
            return "sdist"
        prefix = f"{name}-{version}-"
        if filename.lower().startswith(prefix.lower()):
            return filename[len(prefix):]
    return None


def newest_release(pending: dict, get=_get) -> tuple[str, list[str]] | None:
    """(version, hashes) of the newest release, or None. hashes is empty
    when the old pin had none."""
    library = LIBRARIES[pending["package"]]
    try:
        latest = get(f"{PYPI_URL}/{pending['package']}/json")
        version = latest["info"]["version"]
        major = re.match(r"\d+", version)
        if not major or int(major.group()) < library.minimum:
            return None
        if not pending["hashes"]:
            return version, []
        new_files = _files(latest)
        old_files = dict((h, f) for f, h in _files(
            get(f"{PYPI_URL}/{pending['package']}/{pending['version']}/json")))
    except (urllib.error.URLError, OSError, ValueError, KeyError, TypeError):
        return None
    by_platform = {_platform(f, pending["package"], version): h for f, h in new_files}
    hashes = []
    for old_hash in pending["hashes"]:
        old_name = old_files.get(old_hash)
        platform = old_name and _platform(old_name, pending["package"], pending["version"])
        if platform is None or platform not in by_platform:
            hashes = [h for _, h in new_files]  # cannot match: cover every file
            break
        if by_platform[platform] not in hashes:
            hashes.append(by_platform[platform])
    return (version, hashes) if hashes else None
