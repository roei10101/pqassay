"""Services the application needs at start-up (pqassay.yml "service-NAME:"),
such as its database.

The services of a run phase (the pull request, the base branch, one
verification of a proposed fix) start once, fresh, before the application,
on an internal network of their own, with the same restrictions as the
application. Every network the application then runs on is connected to
them for as long as the application runs there, under each service's name
(reachable_from), so the many short-lived probe networks of the client role
need no service start of their own. A service that does not start is an
error of its own, never blamed on the application.
"""

from __future__ import annotations

import contextlib
import threading
import time
import uuid
from dataclasses import dataclass

import dockerops
from pq_config import ServiceConfig, command_kept_out, sandbox_exceptions, server_env_args
from pq_errors import InfraError
from pq_sandbox import _hardened_run_args, memory_hint, wait_until_ready

__all__ = [
    "RunningService",
    "RUNNING",
    "ServiceStartError",
    "ensure_service_image",
    "services_started",
    "reachable_from",
    "service_summary",
    "ready_services",
    "redact",
    "MIN_REDACTED_VALUE",
]


@dataclass
class RunningService:
    config: ServiceConfig
    container: str
    source: str            # what the image was (digest or local image ID)


# The services of the current run phase. Mutated in place, under _LOCK.
RUNNING: list[RunningService] = []
_LOCK = threading.Lock()


class ServiceStartError(InfraError):
    """A service from pqassay.yml did not start; the application did not run."""

    kind = "service error"


def ensure_service_image(image: str, allow_pull: bool) -> str:
    """Make a service image available and return what it is, for the report:
    the repository digest Docker records, otherwise the local image ID."""
    if dockerops.docker("image", "inspect", "--format", "{{.Id}}", image, timeout=60,
                        check=False).returncode != 0:
        if not allow_pull:
            raise ServiceStartError(f"the service image {image} is not on this Docker daemon "
                                    "(and pulling is turned off)")
        dockerops.log(f"pulling the service image {image}")
        pulled = dockerops.docker("pull", "--quiet", image, timeout=600, check=False)
        if pulled.returncode != 0:
            raise ServiceStartError(
                f"the service image {image} could not be pulled: "
                f"{(pulled.stderr or pulled.stdout).strip()[-500:]}")
    proc = dockerops.docker("image", "inspect", "--format", "{{.Id}} {{json .RepoDigests}}",
                            image, timeout=60)
    image_id, _, digests = proc.stdout.strip().partition(" ")
    return dockerops.prebuilt_image_source(image, image_id, digests)


def _start(service: ServiceConfig, network: str, probe_image: str, source: str) -> str:
    container = f"pqassay-service-{service.name}-{uuid.uuid4().hex[:8]}"
    with server_env_args(service) as env_args, command_kept_out(service):
        dockerops.docker("run", "--detach", "--name", container, "--network", network,
                         "--network-alias", service.name, *_hardened_run_args(service),
                         *env_args, service.image, *service.command, timeout=120)
    with _LOCK:
        RUNNING.append(RunningService(service, container, source))
    wait_until_ready(network, probe_image, container, service.name, service.port,
                     service.startup_timeout, section=f"service-{service.name}",
                     what=f"the service {service.name}")
    return container


# Values shorter than this are left in place: replacing "1" or "on"
# everywhere would garble the output and hides nothing worth hiding.
MIN_REDACTED_VALUE = 4


def redact(text: str, services: tuple[ServiceConfig, ...]) -> str:
    """text with every env value of the services replaced by its name: a
    service's start-up output (shown when it fails) can print its own
    settings, and pqassay never shows env values."""
    values = sorted({(value, name) for s in services for name, value in s.env
                     if len(value) >= MIN_REDACTED_VALUE}, key=lambda v: -len(v[0]))
    for value, name in values:
        text = text.replace(value, f"[value of {name} not shown]")
    return text


def _stopped(running: list[RunningService]) -> list[str]:
    """The services of the phase whose container is no longer running, each
    as "NAME (exit code N)", or "NAME (killed for memory)"."""
    stopped = []
    for r in running:
        state = dockerops.docker("inspect", "--format",
                                 "{{.State.Running}} {{.State.ExitCode}} {{.State.OOMKilled}}",
                                 r.container, timeout=60, check=False)
        running_flag, _, rest = state.stdout.strip().partition(" ")
        if state.returncode == 0 and running_flag == "true":
            continue
        code, _, oom = rest.partition(" ")
        how = ("killed for memory" if oom == "true" else
               f"exit code {code}" if state.returncode == 0 else "container gone")
        stopped.append(f"{r.config.name} ({how})")
    return stopped


def _stopped_error(stopped: list[str], running: list[RunningService]) -> ServiceStartError:
    names = {r.config.name: r for r in running}
    tails = []
    for entry in stopped:
        r = names.get(entry.split(" ", 1)[0])
        if r is None:
            continue
        logs = dockerops.docker("logs", "--tail", "20", r.container, timeout=60, check=False)
        output = (logs.stdout + logs.stderr).strip()
        if output:
            tails.append(f"service-{r.config.name}, last lines:\n"
                         + redact(output, tuple(x.config for x in running)))
        if entry.endswith("(killed for memory)"):
            tails.append("Hint: " + memory_hint(f"service-{r.config.name}", r.config.memory_mb))
    return ServiceStartError(
        f"the service {', '.join(stopped)} stopped while the checks ran, so their results "
        "were discarded: an application without its database or cache can fail, or pass, "
        "for reasons that have nothing to do with its TLS."
        + "".join(f"\n\n{tail}" for tail in tails))


@contextlib.contextmanager
def services_started(services: tuple[ServiceConfig, ...], probe_image: str,
                     allow_pull: bool = True):
    """Start the services of one run phase and remove them afterwards;
    yields {image: what it was} for the report."""
    if not services:
        yield {}
        return
    sources = {s.image: ensure_service_image(s.image, allow_pull) for s in services}
    network = f"pqassay-services-{uuid.uuid4().hex[:12]}"
    dockerops.docker("network", "create", "--internal", network)
    try:
        for service in services:
            started = time.monotonic()
            try:
                _start(service, network, probe_image, sources[service.image])
            except InfraError as exc:
                raise ServiceStartError(
                    f"service-{service.name} ({service.image}) did not start, so the "
                    f"application was not run: {redact(str(exc), services)}") from None
            dockerops.log(f"service {service.name} ready after "
                          f"{time.monotonic() - started:.1f}s")
        try:
            yield sources
        except InfraError as exc:
            # The application failed to start or a probe broke: a service that
            # stopped is the likelier cause, and it is named instead.
            with _LOCK:
                running = list(RUNNING)
            stopped = _stopped(running)
            if stopped and not isinstance(exc, ServiceStartError):
                raise _stopped_error(stopped, running) from None
            raise
        # The checks finished: they count only if every service was still up.
        with _LOCK:
            running = list(RUNNING)
        stopped = _stopped(running)
        if stopped:
            raise _stopped_error(stopped, running)
    finally:
        with _LOCK:
            containers = [r.container for r in RUNNING]
            RUNNING.clear()
        if containers:
            dockerops.docker("rm", "--force", *containers, check=False)
        dockerops.docker("network", "rm", network, check=False)


@contextlib.contextmanager
def reachable_from(network: str):
    """Connect the running services to network, each under its name, while
    the application runs there; disconnect them before the network goes."""
    with _LOCK:
        running = list(RUNNING)
    connected = []
    try:
        for r in running:
            dockerops.docker("network", "connect", "--alias", r.config.name, network,
                             r.container, timeout=60)
            connected.append(r.container)
        yield
    finally:
        for container in connected:
            dockerops.docker("network", "disconnect", "--force", network, container,
                             timeout=60, check=False)


def service_summary(services: tuple[ServiceConfig, ...], sources: dict[str, str]) -> str:
    """The services for "How this was tested": image, lifted restrictions and
    variable names, never values or command arguments."""
    parts = []
    for s in services:
        text = f"{s.name}: {sources.get(s.image, s.image)}"
        lifted = sandbox_exceptions(s)
        if lifted:
            text += f", restrictions lifted: {lifted}"
        if s.env:
            text += f", variables {', '.join(k for k, _ in s.env)} (values not shown)"
        if s.command:
            text += f", command with {len(s.command)} argument(s)"
        parts.append(text)
    return "; ".join(parts)


def ready_services() -> tuple[tuple[str, int], ...]:
    """(name, port) of the services of the current run phase: started and
    accepting connections, for the start-up hints of the application."""
    with _LOCK:
        return tuple((r.config.name, r.config.port) for r in RUNNING)
