"""Docker helpers: the bounded docker call every check goes through, the
cleanup of containers and networks a run leaves behind, image builds with
their retries, prebuilt and reference images, and the runner checks.

Moved out of pqassay.py unchanged. pqassay.py re-exports every name, but
code and tests that patch a helper (docker, log, build_image, ...) use it
as dockerops.<name>: a patch replaces one binding, and only this module's
binding is the one every caller reaches.
"""

from __future__ import annotations

import hashlib
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import threading
import time
import uuid
from pathlib import Path

from pq_constants import REFERENCE_IMAGES, REFERENCE_REGISTRY, REPO_ROOT
from pq_errors import InfraError
from pq_text import _clean_line

__all__ = [
    "DOCKER_DEFAULT_TIMEOUT_S",
    "BUILD_TIMEOUT_S",
    "TIMEOUT_TAIL_LINES",
    "DockerTimeout",
    "_LIVE_RESOURCES",
    "run_once",
    "remove_in_background",
    "_LIVE_LOCK",
    "_LIVE_DIRS",
    "_track_resources",
    "remove_live_resources",
    "docker",
    "check_docker",
    "RUNNER_COMMAND",
    "PSEUDO_FILESYSTEMS",
    "RUNTIME_DIRECTORIES",
    "_mount_points",
    "_is_mounted",
    "check_runner_mounts",
    "_partial_output_tail",
    "PROBE_ATTEMPTS",
    "MISSING_IMAGE_ERROR_RE",
    "UNABLE_TO_FIND_RE",
    "missing_image_error",
    "docker_run_probe",
    "log",
    "BASE_REGISTRIES",
    "REGISTRY_ERROR_RE",
    "MIRROR_SYNC_RE",
    "MIRROR_SYNC_RETRIES",
    "MIRROR_SYNC_WAIT_S",
    "BUILD_CRASH_RE",
    "BUILD_CRASH_RETRIES",
    "build_image",
    "_build_image_once",
    "use_prebuilt_image",
    "APP_IMAGE_SOURCES",
    "_repository",
    "prebuilt_image_source",
    "SLOW_BUILD_S",
    "SLOW_BUILD_STEPS",
    "BUILD_STEP_RE",
    "BUILD_DONE_RE",
    "slowest_build_steps",
    "reference_image_tag",
    "REFERENCE_SOURCES",
    "pulled_digest",
    "ensure_reference_image",
    "UPSTREAM_TAG_LABEL",
    "openssl_version",
]


# Every docker call is bounded, so nothing the application does can keep a
# job running indefinitely; calls that need longer pass their own timeout.
DOCKER_DEFAULT_TIMEOUT_S = 300
# One docker build (base image pulls included). The slowest example builds
# take about six minutes on a GitHub-hosted runner.
BUILD_TIMEOUT_S = 900
# Lines of a timed-out command's output to keep in the error, so that it
# shows where the command stopped.
TIMEOUT_TAIL_LINES = 40


class DockerTimeout(InfraError):
    """A docker command ran past its timeout. output is the end of what it
    wrote until then (see TIMEOUT_TAIL_LINES)."""

    def __init__(self, message: str, output: str = "") -> None:
        super().__init__(message)
        self.output = output


# Named containers and networks this process created and has not removed
# yet, so that the run deadline (see main) can clean them up.
_LIVE_RESOURCES: dict[str, set[str]] = {"container": set(), "network": set()}
_LIVE_LOCK = threading.Lock()
# Private directories (the server's env file) to delete as well: the
# deadline ends the process with os._exit, which skips every finally.
_LIVE_DIRS: set[str] = set()


def _track_resources(args: tuple[str, ...]) -> None:
    with _LIVE_LOCK:
        if args[:1] == ("run",) and "--name" in args:
            _LIVE_RESOURCES["container"].add(args[args.index("--name") + 1])
        elif args[:2] == ("network", "create"):
            _LIVE_RESOURCES["network"].add(args[-1])
        elif args[:2] == ("rm", "--force"):
            _LIVE_RESOURCES["container"].difference_update(
                a for a in args[2:] if not a.startswith("-"))
        elif args[:2] == ("network", "rm"):
            _LIVE_RESOURCES["network"].difference_update(args[2:])


def remove_live_resources() -> None:
    """Best effort: remove the containers and networks still running, and
    the private directories still on disk."""
    with _LIVE_LOCK:
        containers = sorted(_LIVE_RESOURCES["container"])
        networks = sorted(_LIVE_RESOURCES["network"])
        directories = sorted(_LIVE_DIRS)
    for directory in directories:
        shutil.rmtree(directory, ignore_errors=True)
    for kind, names, rm in (("container", containers, ["rm", "--force"]),
                            ("network", networks, ["network", "rm"])):
        if names:
            try:
                subprocess.run(["docker", *rm, *names], capture_output=True, timeout=60)
            except (OSError, subprocess.TimeoutExpired):
                log(f"could not remove {kind}s {', '.join(names)}")


def docker(*args: str, timeout: float | None = None, check: bool = True,
           stdin: str | None = None) -> subprocess.CompletedProcess:
    _track_resources(args)
    cmd = ["docker", *args]
    if timeout is None:
        timeout = DOCKER_DEFAULT_TIMEOUT_S
    try:
        # Output is decoded leniently: containers print what the code under
        # test sends, which is not always text (s_client prints the HTTP/2
        # frames a server sends once h2 is negotiated over ALPN).
        proc = subprocess.run(cmd, input=stdin, capture_output=True, text=True,
                              encoding="utf-8", errors="replace", timeout=timeout)
    except FileNotFoundError:
        raise InfraError("the docker CLI is not installed") from None
    except subprocess.TimeoutExpired as exc:
        message = f"docker command timed out after {timeout:g}s: {' '.join(cmd[:4])} ..."
        tail = _partial_output_tail(exc)
        if tail:
            message += "\nlast output before the timeout:\n" + tail
        raise DockerTimeout(message, tail) from exc
    if check and proc.returncode != 0:
        tail = (proc.stderr + proc.stdout).strip().splitlines()[-60:]
        raise InfraError(f"docker {args[0]} failed:\n" + "\n".join(tail))
    return proc


def check_docker() -> None:
    """Fail early, with a message that says what to fix, when Docker cannot
    be used: no CLI, or a daemon that is not running or not reachable.
    Without this the first build fails with "docker build failed" and the
    daemon's connection error, which reads like a problem with the
    application's Dockerfile."""
    try:
        proc = subprocess.run(["docker", "version", "--format", "{{.Server.Version}}"],
                              capture_output=True, text=True, timeout=30)
    except FileNotFoundError:
        raise InfraError("Docker is not installed: pqassay needs the docker CLI and a "
                         "running Docker daemon (GitHub's Ubuntu runners have both)") from None
    except subprocess.TimeoutExpired:
        raise InfraError("the Docker daemon did not answer within 30 seconds") from None
    if proc.returncode != 0 or not proc.stdout.strip():
        detail = (proc.stderr.strip().splitlines() or ["no output"])[-1]
        raise InfraError("cannot reach the Docker daemon; start Docker (or check "
                         f"DOCKER_HOST and your permissions) and run again: {detail}")
    if os.environ.get("PQASSAY_RUNNER_IMAGE"):
        check_runner_mounts()


RUNNER_COMMAND = ("docker run --rm -v /var/run/docker.sock:/var/run/docker.sock "
                  "-v /tmp/pqassay:/tmp/pqassay -v \"$PWD:/work\" IMAGE --config pqassay.yml")


# Kernel file systems a container gets from its runtime: a path on one of
# them never comes from the host's disk.
PSEUDO_FILESYSTEMS = {"proc", "sysfs", "devpts", "devtmpfs", "mqueue", "cgroup", "cgroup2",
                      "securityfs", "debugfs", "tracefs", "pstore", "bpf", "hugetlbfs",
                      "binfmt_misc", "configfs", "fusectl", "nsfs"}
# Directories the runtime fills itself (/dev and /dev/shm are tmpfs).
RUNTIME_DIRECTORIES = {"/proc", "/sys", "/dev"}


def _mount_points(mountinfo: str) -> set[str]:
    """Mount points listed in /proc/self/mountinfo (field 5; octal escapes
    such as \\040 for a space are decoded), other than the container's root
    file system and kernel file systems (type after the " - " separator)."""
    points = set()
    for line in mountinfo.splitlines():
        fields = line.split()
        if len(fields) <= 4:
            continue
        # Fields 0-5 are fixed, optional fields follow, then "-" and the type.
        fstype = fields[fields.index("-", 6) + 1] if "-" in fields[6:-1] else ""
        point = re.sub(r"\\([0-7]{3})", lambda m: chr(int(m.group(1), 8)), fields[4])
        if (point != "/" and fstype not in PSEUDO_FILESYSTEMS
                and not _is_mounted(point, RUNTIME_DIRECTORIES)):
            points.add(point)
    return points


def _is_mounted(path: str, points: set[str]) -> bool:
    """Whether path is a mount point or inside one. GitLab's Docker executor,
    for example, mounts one /builds volume and runs the job in
    /builds/<group>/<project>."""
    return any(path == point or path.startswith(point.rstrip("/") + "/") for point in points)


def check_runner_mounts(mountinfo_path: str = "/proc/self/mountinfo") -> None:
    """In the pqassay container image (Dockerfile at the repository root),
    the host's Docker daemon runs the test containers and resolves every
    --volume path on the host. pqassay mounts temporary directories, so
    TMPDIR must be a directory mounted from the host at the same path, and
    the checked-out code must be mounted at the working directory. Without
    this the first mounted container sees an empty directory and fails
    with an error that points at the wrong place."""
    # TMPDIR as set, not tempfile.gettempdir(): that falls back to /tmp
    # when TMPDIR does not exist, which is the mistake being reported.
    tmp = os.path.realpath(os.environ.get("TMPDIR") or tempfile.gettempdir())
    try:
        points = _mount_points(Path(mountinfo_path).read_text(encoding="utf-8"))
    except OSError:
        return  # not Linux /proc: nothing to check
    missing = [what for what, path in (("TMPDIR " + tmp, tmp), ("the working directory "
                                       + os.getcwd(), os.path.realpath(os.getcwd())))
               if not _is_mounted(path, points)]
    if missing:
        raise InfraError("pqassay runs in its container image, but "
                         + " and ".join(f"{what} is not mounted from the host"
                                        for what in missing)
                         + ". Run it as: " + RUNNER_COMMAND)


def _partial_output_tail(exc: subprocess.TimeoutExpired) -> str:
    """The last TIMEOUT_TAIL_LINES lines a timed-out command wrote, stderr
    first (docker build writes its progress there)."""
    parts = []
    for stream in (exc.stderr, exc.stdout):
        if isinstance(stream, bytes):
            stream = stream.decode(errors="replace")
        if stream:
            parts.append(stream)
    return "\n".join("\n".join(parts).strip().splitlines()[-TIMEOUT_TAIL_LINES:])


PROBE_ATTEMPTS = 2


# Docker's own messages (exit code 125: the container never started) when the
# image of a probe is neither local nor pullable: the daemon's error itself
# must say so. "Unable to find image ... locally" alone is not enough: Docker
# prints it before every pull, also one that succeeds and is followed by an
# unrelated error (a missing network, a refused limit).
MISSING_IMAGE_ERROR_RE = re.compile(
    r"Error response from daemon: (?:pull access denied for (?P<denied>\S+?),"
    r"|No such image: (?P<nosuch>\S+)"
    r"|manifest (?:for (?P<manifest>\S+) not found|unknown)"
    r"|(?:Get|Head) \"https?://)")
UNABLE_TO_FIND_RE = re.compile(r"Unable to find image '([^']+)' locally")


def missing_image_error(proc: subprocess.CompletedProcess) -> str | None:
    """The infrastructure error for a probe container whose image is
    missing, or None. Without this the probe counted as a failed handshake,
    and the report blamed the application for a peer that never ran."""
    stderr = proc.stderr or ""
    if proc.returncode != 125:
        return None
    m = MISSING_IMAGE_ERROR_RE.search(stderr)
    if not m:
        return None
    local = UNABLE_TO_FIND_RE.search(stderr)
    image = ((local.group(1) if local else None) or m.group("nosuch") or m.group("manifest")
             or m.group("denied") or "of a peer")
    detail = _clean_line(next(line for line in stderr.splitlines()
                              if "Error response from daemon" in line))
    detail = detail.removeprefix("docker: ")
    return (f"the probe image {image} is not available (docker: {detail}), so a peer "
            "could not run; this says nothing about the application. pqassay prepares "
            "its reference and peer images before the checks, so the image was left out "
            "or removed since (for example by pruning Docker's cache during the run): "
            "build or pull it, then run pqassay again.")


# How long a background removal of a finished container may take.
REMOVE_TIMEOUT_S = 120


def _remove(name: str) -> None:
    # --volumes, as --rm did: an anonymous volume (an image's VOLUME) is
    # removed with the container instead of left behind.
    try:
        proc = subprocess.run(["docker", "rm", "--force", "--volumes", name],
                              capture_output=True, text=True, errors="replace",
                              timeout=REMOVE_TIMEOUT_S)
    except (OSError, subprocess.TimeoutExpired):
        return  # still tracked: the run's cleanup removes it
    # "No such container": docker run never created it (a missing image).
    if proc.returncode == 0 or "No such container" in proc.stderr:
        with _LIVE_LOCK:
            _LIVE_RESOURCES["container"].discard(name)


def remove_in_background(name: str) -> None:
    """Remove a container whose process has exited, without waiting for it.
    It stays in _LIVE_RESOURCES until the removal succeeds, so the run's
    cleanup removes it if the background removal fails or is still going.
    Not a daemon thread: the interpreter waits for it (at most
    REMOVE_TIMEOUT_S) before it exits, after a normal end, an error or
    Ctrl-C, so the last probe's container is not left behind when pqassay
    ends right after it (seen with a daemon thread). The overall deadline
    ends the process with os._exit after remove_live_resources, which
    removes every container still tracked."""
    threading.Thread(target=_remove, args=(name,), name=f"remove {name}").start()


def run_once(name: str, *args: str, timeout: float, stdin: str | None = None
             ) -> subprocess.CompletedProcess:
    """`docker run --name NAME ARGS`, bounded by timeout from the start until
    the container's process exits, then removed in the background.

    Not --rm: with it, `docker run` returns only once the container is also
    removed (the docker CLI waits for the "removed" condition), so the
    timeout covered the removal too. On a loaded CI runner removing a
    container (unmounting its file system, releasing its network endpoint)
    has taken over 20 seconds, and probes whose output was already complete
    ended in DockerTimeout. A process that really hangs still does."""
    proc = docker("run", "--name", name, *args, timeout=timeout, check=False, stdin=stdin)
    remove_in_background(name)
    return proc


def docker_run_probe(*args: str, timeout: float, stdin: str | None = None
                     ) -> subprocess.CompletedProcess:
    """`docker run ARGS` for one probe container (run_once), retried once if
    it times out. On shared CI runners a single handshake occasionally
    stalls for the whole timeout (seen with a cold JVM under load); a second
    attempt tells such a stall from an application that always hangs, which
    still ends in DockerTimeout. The container gets a name so that a
    timed-out one is removed instead of left running."""
    for attempt in range(1, PROBE_ATTEMPTS + 1):
        name = f"pqassay-probe-{uuid.uuid4().hex[:12]}"
        try:
            proc = run_once(name, *args, timeout=timeout, stdin=stdin)
            missing = missing_image_error(proc)
            if missing:
                raise InfraError(missing)
            return proc
        except DockerTimeout:
            docker("rm", "--force", "--volumes", name, timeout=30, check=False)
            if attempt == PROBE_ATTEMPTS:
                raise
            log(f"a probe did not finish within {timeout:.0f}s; retrying it once")
    raise AssertionError("unreachable")

def log(message: str) -> None:
    """Progress output for CI logs; the report itself goes to stdout."""
    print(f"[pqassay] {message}", file=sys.stderr, flush=True)


# Registries that serve the Docker official images under the same digests.
# Dockerfiles that declare ARG PQASSAY_BASE_REGISTRY get the next one when a
# registry refuses or rate-limits the pull; digest pins keep the result
# identical.
BASE_REGISTRIES = ["mirror.gcr.io/library", "public.ecr.aws/docker/library",
                   "docker.io/library"]
REGISTRY_ERROR_RE = re.compile(
    r"toomanyrequests|429 Too Many Requests|failed to resolve source metadata|"
    r"failed to authorize|failed to fetch oauth token|unexpected status code|"
    r"i/o timeout|TLS handshake timeout|connection reset", re.I)


# apt fails with these while a distribution mirror is being updated; the
# same build usually works half a minute later. Acquire::Retries does not
# cover them, and they also hit the user's own Dockerfiles.
MIRROR_SYNC_RE = re.compile(
    r"Mirror sync in progress|Hash Sum mismatch|File has unexpected size", re.I)
MIRROR_SYNC_RETRIES = 2
MIRROR_SYNC_WAIT_S = 30

# A build step killed by SIGSEGV (exit code 139). Compilers and package
# managers occasionally crash on a loaded CI runner (swift-package crashed in
# libdispatch while two Swift images built side by side); a real build error
# exits with its own code. One retry tells the two apart.
BUILD_CRASH_RE = re.compile(r"did not complete successfully: exit code: 139\b")
BUILD_CRASH_RETRIES = 1


def build_image(tag: str, context: Path, dockerfile: Path | None = None,
                target: str | None = None, build_args: dict[str, str] | None = None,
                build_contexts: dict[str, Path] | None = None) -> None:
    """docker build, retrying on registry errors, package mirror syncs and a
    crashed build step. build_contexts are named contexts (docker build
    --build-context NAME=DIR); one with a stage's name replaces that stage."""
    sync_retries = crash_retries = 0
    while True:
        try:
            return _build_image_once(tag, context, dockerfile, target, build_args,
                                     build_contexts)
        except InfraError as exc:
            if MIRROR_SYNC_RE.search(str(exc)) and sync_retries < MIRROR_SYNC_RETRIES:
                sync_retries += 1
                log(f"a package mirror was mid-sync while building {tag}; retrying in "
                    f"{MIRROR_SYNC_WAIT_S}s ({sync_retries + 1}/{MIRROR_SYNC_RETRIES + 1})")
                time.sleep(MIRROR_SYNC_WAIT_S)
            elif BUILD_CRASH_RE.search(str(exc)) and crash_retries < BUILD_CRASH_RETRIES:
                crash_retries += 1
                log(f"a build step crashed (SIGSEGV) while building {tag}; retrying once")
            else:
                raise


def _build_image_once(tag: str, context: Path, dockerfile: Path | None,
                      target: str | None, build_args: dict[str, str] | None = None,
                      build_contexts: dict[str, Path] | None = None) -> None:
    """docker build, retrying with another base registry on registry errors."""
    started = time.monotonic()
    log(f"building {tag} from {context}")
    attempts = BASE_REGISTRIES + BASE_REGISTRIES[:1]
    for attempt, registry in enumerate(attempts, start=1):
        args = ["build", "--progress=plain", "--tag", tag,
                "--build-arg", f"PQASSAY_BASE_REGISTRY={registry}"]
        if dockerfile is not None:
            args += ["--file", str(dockerfile)]
        if target is not None:
            args += ["--target", target]
        for key, value in (build_args or {}).items():
            args += ["--build-arg", f"{key}={value}"]
        for name, path in (build_contexts or {}).items():
            args += ["--build-context", f"{name}={path}"]
        args.append(str(context))
        try:
            proc = docker(*args, timeout=BUILD_TIMEOUT_S)
        except InfraError as exc:
            if attempt == len(attempts) or not REGISTRY_ERROR_RE.search(str(exc)):
                raise
            log(f"registry error with {registry}; retrying with "
                f"{attempts[attempt]} (attempt {attempt + 1}/{len(attempts)})")
            time.sleep(5 * attempt)
            continue
        elapsed = time.monotonic() - started
        log(f"built {tag} in {elapsed:.1f}s")
        if elapsed >= SLOW_BUILD_S:
            for seconds, step in slowest_build_steps(proc.stderr + proc.stdout):
                log(f"  {seconds:7.1f}s  {step}")
        return


def use_prebuilt_image(tag: str, image: str, allow_pull: bool) -> None:
    """Make a prebuilt application image (pqassay.yml "image") available
    under tag: from the local Docker daemon, or pulled from its registry."""
    if docker("image", "inspect", "--format", "{{.Id}}", image, timeout=60,
              check=False).returncode != 0:
        if not allow_pull:
            raise InfraError(f"the image {image} is not on this Docker daemon (and pulling "
                             "is turned off)")
        log(f"pulling {image}")
        pulled = docker("pull", "--quiet", image, timeout=600, check=False)
        if pulled.returncode != 0:
            raise InfraError(f"the image {image} is not on this Docker daemon and could not "
                             f"be pulled: {(pulled.stderr or pulled.stdout).strip()[-500:]}")
    docker("tag", image, tag, timeout=60)
    proc = docker("image", "inspect", "--format", "{{.Id}} {{json .RepoDigests}}", image,
                  timeout=60)
    image_id, _, digests = proc.stdout.strip().partition(" ")
    log(f"using the prebuilt image {image} ({image_id[:19]})")
    APP_IMAGE_SOURCES[image] = prebuilt_image_source(image, image_id, digests)


# What each prebuilt application image of this run was, by its reference in
# pqassay.yml: see prebuilt_image_source. Reported under "How this was tested".
APP_IMAGE_SOURCES: dict[str, str] = {}


def _repository(image: str) -> str:
    """The repository of an image reference, without tag or digest, and
    without the Docker Hub prefixes Docker leaves out of RepoDigests:
    "registry:5000/team/app:1.2@sha256:..." -> "registry:5000/team/app",
    "docker.io/library/nginx:1.29" -> "nginx"."""
    name = image.split("@", 1)[0]
    slash = name.rfind("/")
    colon = name.rfind(":")
    if colon > slash:
        name = name[:colon]
    for prefix in ("docker.io/", "index.docker.io/"):
        if name.startswith(prefix):
            name = name[len(prefix):]
    if name.startswith("library/") and name.count("/") == 1:
        name = name[len("library/"):]
    return name


def prebuilt_image_source(image: str, image_id: str, repo_digests: str) -> str:
    """How the report names a prebuilt application image: the digest Docker
    records for the same repository (repository@sha256:...), which for a
    pulled image is the reference to pull exactly what was tested, otherwise
    the reference with the local image ID (the classic image store records
    no digest for an image built on the runner; the containerd store does)."""
    try:
        digests = json.loads(repo_digests) or []
    except json.JSONDecodeError:
        digests = []
    repository = _repository(image)
    for digest in digests:
        if isinstance(digest, str) and _repository(digest) == repository:
            return digest
    return f"{image} (image ID {image_id})" if image_id else image


# A build at least this slow logs its slowest steps, so that a slow CI run
# shows whether the time went to a base image pull, a package download or
# the build itself.
SLOW_BUILD_S = 120
SLOW_BUILD_STEPS = 3
BUILD_STEP_RE = re.compile(r"^#(\d+) (\[.*)$")
BUILD_DONE_RE = re.compile(r"^#(\d+) DONE (\d+(?:\.\d+)?)s$")


def slowest_build_steps(progress: str, count: int = SLOW_BUILD_STEPS) -> list[tuple[float, str]]:
    """The slowest steps of a `docker build --progress=plain` log, as
    (seconds, step) pairs, slowest first. A step is named by its first line,
    e.g. "[build 4/6] RUN mvn -q -B dependency:go-offline" (cut at 100
    characters); base image pulls are steps too."""
    names: dict[str, str] = {}
    done: dict[str, float] = {}
    for line in progress.splitlines():
        line = line.strip()
        if m := BUILD_STEP_RE.match(line):
            names.setdefault(m.group(1), m.group(2)[:100])
        elif m := BUILD_DONE_RE.match(line):
            done[m.group(1)] = float(m.group(2))
    steps = sorted(((secs, names[n]) for n, secs in done.items() if n in names),
                   key=lambda step: -step[0])
    return steps[:count]


def reference_image_tag(name: str) -> str:
    """Registry reference for a prebuilt reference image, e.g.
    ghcr.io/roei10101/pqassay/openssl-3.5:<16 hex digits>. The tag is a hash of
    every file in the image's build directory, names included, so images built
    from different targets of one directory share a tag but not a name."""
    image = REFERENCE_IMAGES[name]
    root = REPO_ROOT / "reference" / image.directory
    digest = hashlib.sha256()
    for path in sorted(p for p in root.rglob("*") if p.is_file()):
        digest.update(path.relative_to(root).as_posix().encode() + b"\0")
        digest.update(path.read_bytes() + b"\0")
    return f"{REFERENCE_REGISTRY}/{image.name}:{digest.hexdigest()[:16]}"


# Where each reference image of this run came from, by REFERENCE_IMAGES key:
# "<registry image>@sha256:..." when pulled, or the build directory when
# built locally. Reported under "How this was tested".
REFERENCE_SOURCES: dict[str, str] = {}


def pulled_digest(remote: str) -> str | None:
    """The registry digest reference (name@sha256:...) of a pulled image."""
    proc = docker("image", "inspect", "--format", "{{json .RepoDigests}}", remote,
                  timeout=60, check=False)
    try:
        digests = json.loads(proc.stdout) if proc.returncode == 0 else []
    except json.JSONDecodeError:
        return None
    name = remote.rsplit(":", 1)[0]
    return next((d for d in digests or [] if d.startswith(name + "@sha256:")), None)


def ensure_reference_image(name: str, local_tag: str, allow_pull: bool) -> None:
    """Pull the prebuilt image for this exact Dockerfile, or build it locally."""
    image = REFERENCE_IMAGES[name]
    if allow_pull:
        remote = reference_image_tag(name)
        started = time.monotonic()
        pulled = docker("pull", "--quiet", remote, timeout=300, check=False)
        if pulled.returncode == 0:
            docker("tag", remote, local_tag)
            log(f"pulled {remote} in {time.monotonic() - started:.1f}s")
            REFERENCE_SOURCES[name] = pulled_digest(remote) or remote
            return
        log(f"no prebuilt image {remote}; building it")
    build_image(local_tag, REPO_ROOT / "reference" / image.directory, target=image.target)
    REFERENCE_SOURCES[name] = "built locally from reference/" + image.directory + (
        f" (target {image.target})" if image.target else "")


# Image label naming the upstream release tag a reference image was built
# from (reference/openssl-3.5); images from distribution packages have none.
UPSTREAM_TAG_LABEL = "io.pqassay.upstream-tag"


def openssl_version(image: str) -> str:
    """`openssl version` of an image, e.g. "OpenSSL 3.5.10 1 Dec 2026", plus
    the upstream tag it was built from when the image carries one."""
    proc = docker("run", "--rm", "--network", "none", image, "version", timeout=60)
    version = proc.stdout.strip()
    inspect = docker("image", "inspect", "--format",
                     f'{{{{index .Config.Labels "{UPSTREAM_TAG_LABEL}"}}}}', image,
                     timeout=60, check=False)
    tag = inspect.stdout.strip() if inspect.returncode == 0 else ""
    if tag and tag != "<no value>":
        version += f" (built from upstream tag {tag})"
    return version
