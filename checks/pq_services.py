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
from pq_sandbox import _hardened_run_args, wait_until_ready

__all__ = [
    "RunningService",
    "RUNNING",
    "ServiceStartError",
    "ensure_service_image",
    "services_started",
    "reachable_from",
    "service_summary",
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
                    f"application was not run: {exc}") from None
            dockerops.log(f"service {service.name} ready after "
                          f"{time.monotonic() - started:.1f}s")
        yield sources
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
