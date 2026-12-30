#!/usr/bin/env python3
"""Apply the reference peer updates that tools/ecosystem_watch.py found.

For every peer with a newer release, rewrite the files that pin it: the
version, and the checksum, commit or image digest that goes with it, each
read from the project's official source. Nothing is built or tested here;
the ecosystem watch workflow opens a pull request with the result, and the
self-test on that pull request shows what changed (tests/expected.json).

Bumped automatically:
- OpenSSL 3.5 LTS and the newest-series peer (within their series), with
  the release tarball's SHA-256 from openssl/openssl's GitHub release;
- BoringSSL (newest commit on main) and libssh (tag and its commit);
- Go and the two Temurin JDKs (image tag and its digest from mirror.gcr.io,
  the registry the reference Dockerfiles pull from by default).

Listed but left for a person, because they need a lock file rebuilt or a
new directory: golang.org/x/crypto (go.sum), rustls (Cargo.lock), a new
OpenSSL series.

The docs name the pinned versions too (docs/checks.md: the peer matrix
tables and the list of what the tests cover). A BoringSSL commit can mean
nothing else, so its short hash is rewritten in the docs as well. For the
other peers a version number may also be a past observation ("verified
with Go 1.27.5"), so the docs lines that still name the old version are
listed for a person instead of being rewritten.

Usage: python3 tools/bump_peers.py [--summary-out FILE]
Exit code 0 if files changed and 1 if nothing could be bumped. A feed that
could not be read does not stop the bumps the other feeds allow: the
watch job reports it. Only the Python standard library is used.
"""

from __future__ import annotations

import argparse
import re
import sys
import urllib.request
from pathlib import Path
from typing import Callable

sys.path.insert(0, str(Path(__file__).resolve().parent))
import ecosystem_watch as watch  # noqa: E402

ROOT = watch.ROOT
REF = watch.REF
REGISTRY = "https://mirror.gcr.io"
INDEX_TYPES = ("application/vnd.oci.image.index.v1+json, "
               "application/vnd.docker.distribution.manifest.list.v2+json")


def http_text(url: str, accept: str = "*/*") -> tuple[str, dict]:
    req = urllib.request.Request(url, headers={"User-Agent": watch.USER_AGENT, "Accept": accept})
    with urllib.request.urlopen(req, timeout=watch.TIMEOUT_S) as resp:
        return resp.read().decode("utf-8", "replace"), dict(resp.headers)


def openssl_sha256(version: str, get=http_text) -> str:
    text, _ = get(f"https://github.com/openssl/openssl/releases/download/openssl-{version}/"
                  f"openssl-{version}.tar.gz.sha256")
    m = re.match(r"\s*([0-9a-f]{64})\b", text)
    if not m:
        raise ValueError(f"no SHA-256 in the openssl-{version} checksum file")
    return m.group(1)


def libssh_commit(version: str, get=watch.http_json) -> str:
    tag = get("https://gitlab.com/api/v4/projects/libssh%2Flibssh-mirror/repository/tags/"
              f"libssh-{version}")
    commit = tag["commit"]["id"]
    if not re.fullmatch(r"[0-9a-f]{40}", commit):
        raise ValueError(f"unexpected commit id for libssh-{version}: {commit!r}")
    return commit


def image_digest(image: str, tag: str, get=http_text) -> str:
    """The multi-platform index digest of library/<image>:<tag>."""
    _, headers = get(f"{REGISTRY}/v2/library/{image}/manifests/{tag}", INDEX_TYPES)
    digest = {k.lower(): v for k, v in headers.items()}.get("docker-content-digest", "")
    if not re.fullmatch(r"sha256:[0-9a-f]{64}", digest):
        raise ValueError(f"no digest for {image}:{tag}")
    return digest


def replace(path: Path, pattern: str, new: str, count: int | None = None) -> None:
    """Replace every match of pattern in path; at least one must match."""
    text = path.read_text(encoding="utf-8")
    updated, n = re.subn(pattern, new, text, flags=re.M)
    if n == 0 or (count is not None and n != count):
        raise ValueError(f"{path.parent.name}/{path.name}: expected {count or 'some'} match(es) "
                         f"of {pattern!r}, found {n}")
    path.write_text(updated, encoding="utf-8")


def bump_openssl(directory: str, old: str, new: str, root: Path, sha=openssl_sha256) -> list[Path]:
    if old.rsplit(".", 1)[0] != new.rsplit(".", 1)[0]:
        raise ValueError(f"OpenSSL {new} is a new series; it needs a new reference directory")
    path = root / directory / "Dockerfile"
    replace(path, r"^ARG OPENSSL_VERSION=\S+$", f"ARG OPENSSL_VERSION={new}", 1)
    replace(path, r"^ARG OPENSSL_SHA256=[0-9a-f]{64}$", f"ARG OPENSSL_SHA256={sha(new)}", 1)
    return [path]


def bump_boringssl(old: str, new: str, root: Path) -> list[Path]:
    if not re.fullmatch(r"[0-9a-f]{40}", new):
        raise ValueError(f"unexpected BoringSSL commit {new!r}")
    path = root / "boringssl" / "Dockerfile"
    replace(path, r"^ARG BORINGSSL_COMMIT=[0-9a-f]{40}$", f"ARG BORINGSSL_COMMIT={new}", 1)
    return [path]


def bump_libssh(old: str, new: str, root: Path, commit=libssh_commit) -> list[Path]:
    path = root / "libssh" / "Dockerfile"
    replace(path, r"^ARG LIBSSH_TAG=libssh-\S+$", f"ARG LIBSSH_TAG=libssh-{new}", 1)
    replace(path, r"^ARG LIBSSH_COMMIT=[0-9a-f]{40}$", f"ARG LIBSSH_COMMIT={commit(new)}", 1)
    replace(path, re.escape(f"libssh {old}"), f"libssh {new}")
    return [path]


def bump_go(old: str, new: str, root: Path, digest=image_digest) -> list[Path]:
    pin = f"golang:{new}@{digest('golang', new)}"
    changed = []
    for path in sorted(root.glob("*/Dockerfile")):
        if f"golang:{old}@" in path.read_text(encoding="utf-8"):
            replace(path, re.escape(f"golang:{old}@") + r"sha256:[0-9a-f]{64}", pin)
            changed.append(path)
    for path in sorted(root.glob("**/go.mod")):
        text = path.read_text(encoding="utf-8")
        if re.search(rf"^go {re.escape(old)}$", text, re.M):
            replace(path, rf"^go {re.escape(old)}$", f"go {new}", 1)
            changed.append(path)
    if not changed:
        raise ValueError(f"golang:{old} is pinned nowhere under reference/")
    return changed


def bump_temurin(old: str, new: str, root: Path, digest=image_digest) -> list[Path]:
    path = root / "java" / "Dockerfile"
    tag = f"{new}-jdk"
    replace(path, re.escape(f"eclipse-temurin:{old}-jdk@") + r"sha256:[0-9a-f]{64}",
            f"eclipse-temurin:{tag}@{digest('eclipse-temurin', tag)}", 1)
    return [path]


# Watch row component name -> updater(old, new, root). Rows not listed here
# are reported for a person to update.
Updater = Callable[[str, str, Path], list[Path]]
UPDATERS: dict[str, Updater] = {
    "Go (crypto/tls, ssh-relay)": bump_go,
    "Java 27 (Temurin)": bump_temurin,
    "Java 21 LTS (Temurin)": bump_temurin,
    "libssh": bump_libssh,
    "BoringSSL": bump_boringssl,
    "OpenSSL 3.5 LTS": lambda o, n, r: bump_openssl("openssl-3.5", o, n, r),
    "OpenSSL (newest series)": lambda o, n, r: bump_openssl("openssl-4.1", o, n, r),
}


# Components whose short pinned version can only mean the pin, so the docs
# can be rewritten without a person (a 12-digit commit hash).
DOCS_REWRITTEN = {"BoringSSL"}


def doc_files(base: Path) -> list[Path]:
    return sorted((base / "docs").glob("*.md")) + [p for p in [base / "README.md"] if p.exists()]


def doc_mentions(text: str, base: Path) -> list[str]:
    """path:line of every docs line under base that contains text."""
    hits = []
    for path in doc_files(base):
        for n, line in enumerate(path.read_text(encoding="utf-8").splitlines(), 1):
            if text in line:
                hits.append(f"{path.relative_to(base)}:{n}")
    return hits


def rewrite_docs(old: str, new: str, base: Path) -> list[Path]:
    changed = []
    for path in doc_files(base):
        text = path.read_text(encoding="utf-8")
        if old in text:
            path.write_text(text.replace(old, new), encoding="utf-8")
            changed.append(path)
    return changed


def apply(rows: list[watch.Row], root: Path = REF,
          updaters: dict[str, Updater] = UPDATERS) -> tuple[list[str], list[str], list[Path]]:
    """(bumped lines, left-for-a-person lines, changed files). The docs are
    those of root's parent directory, the repository."""
    bumped, manual, files = [], [], []
    for row in rows:
        if row.status != "update":
            continue
        old, new = watch._short(row.component, row.pinned), watch._short(row.component, row.latest)
        updater = updaters.get(row.component)
        if updater is None:
            manual.append(f"- {row.component}: {old} -> {new} ({row.note}); needs a person")
            continue
        try:
            changed = updater(row.pinned, row.latest, root)
        except Exception as exc:  # noqa: BLE001 - one failed bump must not stop the others
            manual.append(f"- {row.component}: {old} -> {new} not bumped: "
                          f"{type(exc).__name__}: {exc}"[:300])
            continue
        if row.component in DOCS_REWRITTEN:
            changed += rewrite_docs(old, new, root.parent)
        else:
            stale = doc_mentions(old, root.parent)
            if stale:
                manual.append(f"- {row.component}: the docs still name {old} "
                              f"({', '.join(stale[:8])}{', ...' if len(stale) > 8 else ''}); "
                              "update each line that states the pin, keep past observations")
        files += [p for p in changed if p not in files]
        where = ", ".join(str(p.relative_to(root.parent)) for p in changed)
        bumped.append(f"- {row.component}: {old} -> {new} ({where})")
    return bumped, manual, files


def summary(bumped: list[str], manual: list[str], watch_table: str) -> str:
    out = ["Reference peer updates found by the weekly ecosystem watch.", ""]
    if bumped:
        out += ["Bumped in this pull request (version plus its checksum, commit or image "
                "digest from the official source):", "", *bumped, ""]
    if manual:
        out += ["Not bumped here, for a person:", "", *manual, ""]
    out += ["Review the self-test: a changed expected result in tests/expected.json is the "
            "news this pull request exists for. Reference image tags change with the build "
            "files, so the new images are published when this merges.", "",
            "<details><summary>Ecosystem watch</summary>", "", watch_table, "</details>", ""]
    return "\n".join(out)


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--summary-out", type=Path)
    args = ap.parse_args(argv)
    rows = watch.collect()
    bumped, manual, _ = apply(rows)
    text = summary(bumped, manual, watch.render(rows))
    sys.stdout.write(text)
    if args.summary_out:
        args.summary_out.write_text(text, encoding="utf-8")
    return 0 if bumped else 1


if __name__ == "__main__":
    sys.exit(main())
