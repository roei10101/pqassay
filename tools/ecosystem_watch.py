#!/usr/bin/env python3
"""Ecosystem watch: are the pinned reference peers still the newest releases?

pqassay's verdicts are only as good as its reference peers. New releases of
Go, Java, rustls, libssh or BoringSSL can change defaults (for example the
groups offered first), so a stale pin means pqassay tests against clients
users no longer run. This script reads the versions pinned in reference/,
asks each project's official release feed for the newest one, and prints a
Markdown table. Exit code 0 if everything is current, 10 if updates exist,
2 if a feed could not be read and no update was found, and 12 if updates
exist and a feed could not be read. The table always lists what was
checked, so one feed that is down never hides the updates the others found.

OpenSSL is built from an upstream release and compared with the newest
release of the same series (3.5 LTS); the peer matrix's newest-OpenSSL peer
is compared with the newest release of any series. Components installed from Ubuntu
packages (OpenSSH, Dropbear, PuTTY) are pinned by base image digest; for them the table shows the newest
upstream release for information, because a new upstream release reaches
the reference images only through a newer distribution package.

Usage: python3 tools/ecosystem_watch.py [--markdown-out FILE]
Only the Python standard library is used. GITHUB_TOKEN, if set, is sent to
api.github.com only (higher rate limit).
"""

import argparse
import json
import os
import re
import sys
import urllib.request
from dataclasses import dataclass
from pathlib import Path
from typing import Callable

ROOT = Path(__file__).resolve().parent.parent
REF = ROOT / "reference"
USER_AGENT = "pqassay-ecosystem-watch (https://github.com/roei10101/pqassay)"
TIMEOUT_S = 30


def http_json(url: str):
    headers = {"User-Agent": USER_AGENT, "Accept": "application/json"}
    token = os.environ.get("GITHUB_TOKEN")
    if token and url.startswith("https://api.github.com/"):
        headers["Authorization"] = f"Bearer {token}"
    req = urllib.request.Request(url, headers=headers)
    with urllib.request.urlopen(req, timeout=TIMEOUT_S) as resp:
        body = resp.read().decode("utf-8")
    return json.loads(body) if body.lstrip()[:1] in "[{" else body


def version_key(version: str) -> tuple:
    """Numeric sort key: '1.27.5' < '1.27.10'; non-numeric parts sort first.

    Temurin Docker tags ('27.0.1_5', '27.0.1.1_4': version, then build after
    '_') get their version padded to four parts, so a respin '27.0.1.1_4'
    sorts after '27.0.1_5'.
    """
    build = None
    if "_" in version:
        version, build = version.split("_", 1)
    key = [int(p) if p.isdigit() else -1 for p in re.split(r"[.+-]", version)]
    if build is not None:
        key = key + [0] * (4 - len(key)) + [int(build) if build.isdigit() else -1]
    return tuple(key)


def newest(versions) -> str | None:
    versions = list(versions)
    return max(versions, key=version_key) if versions else None


# -------------------------------------------------------------------------
# Pinned versions, read from the files that pin them
# -------------------------------------------------------------------------

def _find(path: Path, pattern: str) -> str:
    m = re.search(pattern, path.read_text(encoding="utf-8"), re.M)
    if not m:
        raise ValueError(f"pinned version not found in {path.relative_to(ROOT)}: {pattern}")
    return m.group(1)


def pinned(root: Path = REF) -> dict[str, str]:
    java = root / "java" / "Dockerfile"
    return {
        "go": _find(root / "go-tls" / "Dockerfile", r"golang:(\d+\.\d+\.\d+)@"),
        "x-crypto": _find(root / "go-ssh" / "go.mod", r"golang\.org/x/crypto v(\S+)"),
        "rustls": _find(root / "rustls" / "Cargo.toml", r'^rustls\s*=\s*"=?([0-9.]+)"'),
        "java27": _find(java, r"eclipse-temurin:(27[0-9._]+)-jdk@"),
        "java21": _find(java, r"eclipse-temurin:(21[0-9._]+)-jdk@"),
        "libssh": _find(root / "libssh" / "Dockerfile", r"LIBSSH_TAG=libssh-(\S+)"),
        "boringssl": _find(root / "boringssl" / "Dockerfile", r"BORINGSSL_COMMIT=([0-9a-f]{40})"),
        "openssl": _find(root / "openssl-3.5" / "Dockerfile", r"OPENSSL_VERSION=(\d+\.\d+\.\d+)"),
        "openssl-newest": _find(root / "openssl-4.1" / "Dockerfile",
                                r"OPENSSL_VERSION=(\d+\.\d+\.\d+)"),
    }


# -------------------------------------------------------------------------
# Newest releases, from each project's official feed
# -------------------------------------------------------------------------

def latest_go(get=http_json) -> str:
    text = get("https://proxy.golang.org/golang.org/toolchain/@v/list")
    found = re.findall(r"^v0\.0\.1-go(\d+\.\d+\.\d+)\.linux-amd64$", text, re.M)
    return newest(found)


def latest_x_crypto(get=http_json) -> str:
    return get("https://proxy.golang.org/golang.org/x/crypto/@latest")["Version"].lstrip("v")


def latest_rustls(get=http_json) -> str:
    return get("https://crates.io/api/v1/crates/rustls")["crate"]["max_stable_version"]


def latest_temurin(major: int, get=http_json) -> str:
    data = get("https://api.adoptium.net/v3/info/release_versions?release_type=ga"
               f"&version=%5B{major}%2C{major + 1}%29&sort_order=DESC&page_size=20")
    # In the spelling of the eclipse-temurin Docker tags the reference pins:
    # major.minor.security[.patch]_build, e.g. 27.0.1.1_4.
    tags = []
    for v in data["versions"]:
        tag = f"{v['major']}.{v['minor']}.{v['security']}"
        if v.get("patch"):
            tag += f".{v['patch']}"
        tags.append(f"{tag}_{v['build']}")
    return newest(tags)


def latest_libssh(get=http_json) -> str:
    tags = get("https://gitlab.com/api/v4/projects/libssh%2Flibssh-mirror/repository/tags"
               "?per_page=50")
    return newest(t["name"].removeprefix("libssh-") for t in tags
                  if re.fullmatch(r"libssh-\d+\.\d+\.\d+", t["name"]))


def github_latest_tag(repo: str, pattern: str, get=http_json) -> str:
    tags = get(f"https://api.github.com/repos/{repo}/tags?per_page=100")
    found = []
    for t in tags:
        m = re.fullmatch(pattern, t["name"])
        if m:
            found.append(".".join(g for g in m.groups() if g))
    return newest(found)


def latest_openssl(series: str | None = None, get=http_json) -> str:
    """Newest OpenSSL release, or the newest of one series such as "3.5"."""
    releases = get("https://api.github.com/repos/openssl/openssl/releases?per_page=30")
    pattern = (re.escape(series) if series else r"\d+\.\d+") + r"\.\d+"
    return newest(r["tag_name"].removeprefix("openssl-") for r in releases
                  if not r.get("prerelease") and re.fullmatch(f"openssl-{pattern}", r["tag_name"]))


def boringssl_head(get=http_json) -> str:
    return get("https://api.github.com/repos/google/boringssl/commits/main")["sha"]


@dataclass
class Row:
    component: str
    pinned: str
    latest: str | None = None
    note: str = ""
    error: str = ""

    @property
    def status(self) -> str:
        if self.error:
            return "error"
        if self.latest is None or self.pinned == "-":
            return "info"
        if self.component == "BoringSSL":
            return "current" if self.latest == self.pinned else "update"
        return "update" if version_key(self.latest) > version_key(self.pinned) else "current"


def collect(get=http_json, pins: dict[str, str] | None = None) -> list[Row]:
    pins = pins or pinned()
    checks: list[tuple[str, str, Callable[[], str], str]] = [
        ("Go (crypto/tls, ssh-relay)", pins["go"], lambda: latest_go(get), "reference/go-tls, go-ssh, ssh-relay"),
        ("golang.org/x/crypto (SSH)", pins["x-crypto"], lambda: latest_x_crypto(get), "reference/go-ssh/go.mod"),
        ("rustls", pins["rustls"], lambda: latest_rustls(get), "reference/rustls/Cargo.toml"),
        ("Java 27 (Temurin)", pins["java27"], lambda: latest_temurin(27, get), "reference/java"),
        ("Java 21 LTS (Temurin)", pins["java21"], lambda: latest_temurin(21, get), "reference/java"),
        ("libssh", pins["libssh"], lambda: latest_libssh(get), "reference/libssh"),
        ("BoringSSL", pins["boringssl"], lambda: boringssl_head(get),
         "reference/boringssl; no releases, newest commit on main"),
        ("OpenSSL 3.5 LTS", pins["openssl"], lambda: latest_openssl("3.5", get),
         "reference/openssl-3.5, built from the upstream release"),
        ("OpenSSL (newest series)", pins["openssl-newest"], lambda: latest_openssl(get=get),
         "reference/openssl-4.1, the peer matrix's newest OpenSSL; a new series also "
         "needs a new directory and profile id"),
        ("OpenSSH (upstream)", "-", lambda: github_latest_tag(
            "openssh/openssh-portable", r"V_(\d+)_(\d+)_P(\d+)", get),
         "references use Ubuntu packages 10.2p1, 9.6p1, 8.9p1"),
        ("Dropbear (upstream)", "-", lambda: github_latest_tag(
            "mkj/dropbear", r"DROPBEAR_(\d+)\.(\d+)", get),
         "references use Ubuntu packages 2025.89, 2020.81"),
    ]
    rows = []
    for name, pin, fetch, note in checks:
        row = Row(name, pin, note=note)
        try:
            row.latest = fetch()
        except Exception as exc:  # noqa: BLE001 - one feed failing must not hide the rest
            row.error = f"{type(exc).__name__}: {exc}"[:200]
        rows.append(row)
    return rows


ICONS = {"current": "✅ current", "update": "⬆️ update available", "info": "ℹ️ upstream",
         "error": "⛔ could not check"}


def _short(component: str, version: str | None) -> str:
    if not version:
        return "-"
    return version[:12] if component == "BoringSSL" else version


def render(rows: list[Row]) -> str:
    updates = [r for r in rows if r.status == "update"]
    errors = [r for r in rows if r.status == "error"]
    out = ["## pqassay reference peers: ecosystem watch", ""]
    if errors:
        headline = (f"{len(updates)} update(s) available. " if updates else "")
        headline += (f"{len(errors)} release feed(s) could not be read, so those "
                     "peers may be out of date too.")
    elif updates:
        headline = f"{len(updates)} update(s) available."
    else:
        headline = "All pinned reference peers are current."
    out.append(headline)
    out += ["", "| Component | Pinned | Newest | Status | Where |", "| --- | --- | --- | --- | --- |"]
    for r in rows:
        newest_text = r.error.replace("|", "\\|") if r.error else _short(r.component, r.latest)
        out.append(f"| {r.component} | {_short(r.component, r.pinned)} | {newest_text} | "
                   f"{ICONS[r.status]} | {r.note} |")
    out += ["", "To update a peer: change the pin and its version check in the Dockerfile "
            "(and the digest), rebuild, and run `python3 tests/run_examples.py`; expected "
            "results that change are the news. Reference image tags change automatically "
            "with the build files.", ""]
    return "\n".join(out)


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--markdown-out", type=Path)
    args = ap.parse_args(argv)
    rows = collect()
    text = render(rows)
    sys.stdout.write(text)
    if args.markdown_out:
        args.markdown_out.write_text(text, encoding="utf-8")
    return exit_code(rows)


def exit_code(rows: list[Row]) -> int:
    """0 current, 10 updates, 2 a feed failed, 12 updates and a feed failed."""
    updates = any(r.status == "update" for r in rows)
    errors = any(r.status == "error" for r in rows)
    return (10 if updates else 0) + (2 if errors else 0)


if __name__ == "__main__":
    sys.exit(main())
