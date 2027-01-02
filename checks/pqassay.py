#!/usr/bin/env python3
"""pqassay: post-quantum (ML-KEM hybrid) migration checks for TLS and SSH.

Builds the application under test from its pqassay.yml, starts it in an
isolated Docker network and runs TLS handshakes against it from reference
peers:

  * OpenSSL 3.5 LTS (reference/openssl-3.5), built from the upstream release,
    which supports X25519MLKEM768
  * OpenSSL 3.0 (reference/legacy), which has no post-quantum key exchange

`ssh-server:` and `ssh-client:` sections add SSH key exchange checks against
OpenSSH; see ssh_kex.py.

The result is written as JSON and as a Markdown report. Exit status:
0 = all checks passed (warnings allowed), 1 = at least one check failed,
2 = pqassay could not run the checks (configuration or infrastructure).

Only the Python standard library and the docker CLI are required.
"""

from __future__ import annotations

import argparse
import functools
import hashlib
import json
import os
import re
import shlex
import shutil
import subprocess
import sys
import tempfile
import threading
import time
import traceback
import uuid
from concurrent.futures import ThreadPoolExecutor
from dataclasses import asdict, replace
from pathlib import Path

# The modules of the optional sections. Like every module in checks/, they
# import the split modules below, never this one.
import autofix
import cnsa_exclusive
import controls
import dockerops
import iac_lb
import init_config
import kat
import pq_services
import ssh_kex
import tls_library

# Everything else lives in these modules, in dependency order, and is
# re-exported here so that pqassay.<name> keeps working. Code and tests
# that patch a name use the module that defines it (tests/test_patch_targets.py).
from pq_constants import *  # noqa: F401,F403  groups, peers, images, time limits
from pq_errors import *  # noqa: F401,F403  ConfigError, InfraError
from pq_text import *  # noqa: F401,F403  untrusted text made safe for the report
from dockerops import *  # noqa: F401,F403  the bounded docker call, builds, images
from pq_config import *  # noqa: F401,F403  pqassay.yml
from pq_probes import *  # noqa: F401,F403  TLS probes and their parsers
from pq_hints import *  # noqa: F401,F403  configuration-line hints
from pq_compare import *  # noqa: F401,F403  base-branch comparison
from pq_result import *  # noqa: F401,F403  CheckResult, shared helpers
from pq_starttls import *  # noqa: F401,F403  STARTTLS and not-TLS servers
from pq_session import *  # noqa: F401,F403  session resumption
from pq_chain import *  # noqa: F401,F403  certificate chain
from pq_perf import *  # noqa: F401,F403  performance budget
from pq_shares import *  # noqa: F401,F403  invalid hybrid key shares
from pq_alpn import *  # noqa: F401,F403  clients that send ALPN
from pq_split_records import *  # noqa: F401,F403  a ClientHello split across records
from pq_ports import *  # noqa: F401,F403  other TLS and SSH ports
from pq_server_checks import *  # noqa: F401,F403  server-role TLS checks
from pq_client_checks import *  # noqa: F401,F403  client-role TLS checks
from pq_matrix import *  # noqa: F401,F403  peer matrix verdict
from pq_sandbox import *  # noqa: F401,F403  application sandbox, start-up hints
from pq_refserver import *  # noqa: F401,F403  reference servers, certificates
from pq_proxy import *  # noqa: F401,F403  reverse proxy checks
from pq_server_role import *  # noqa: F401,F403  server role, live endpoints
from pq_client_role import *  # noqa: F401,F403  client role
from pq_go_client import *  # noqa: F401,F403  HTTP/3 and gRPC client roles
from pq_services import *  # noqa: F401,F403  services the application needs
from pq_report import *  # noqa: F401,F403  the Markdown report


# --------------------------------------------------------------------------
# Orchestration
# --------------------------------------------------------------------------

def ssh_peer_images(prefix: str) -> dict[str, str]:
    """Local tags of the SSH reference clients, e.g. pqassay/ssh:openssh-10."""
    return {name: f"{prefix}:{name}" for name in SSH_PEER_NAMES}


PREPARE_JOBS = 4


def _run_side_by_side(tasks: list[tuple]) -> None:
    """Run (function, *args) tasks in threads; re-raise the first error."""
    with ThreadPoolExecutor(max_workers=PREPARE_JOBS) as pool:
        futures = [pool.submit(func, *args) for func, *args in tasks]
        errors = [f.exception() for f in futures if f.exception() is not None]
    if errors:
        raise errors[0]


def required_reference_images(cfg: Config) -> list[str]:
    """Names (keys of REFERENCE_IMAGES) of the peers the configured roles use."""
    names = []
    if cfg.server is not None or cfg.client is not None or cfg.endpoint is not None:
        names += ["reference", "legacy"]
    profiles = server_peer_profiles(cfg.server or cfg.endpoint) + \
        (CLIENT_PEER_PROFILES if cfg.client is not None else [])
    names += sorted({prof.image for prof in profiles})
    server = cfg.server or cfg.endpoint
    if (server is not None and server.quic_port) or (cfg.client is not None
                                                      and cfg.client.quic):
        names += sorted({prof.image for prof in QUIC_PEER_PROFILES})
    if cfg.client is not None and cfg.client.grpc:
        names.append("grpc-go")
    if cfg.ssh_server is not None or cfg.ssh_client is not None:
        names += list(SSH_PEER_NAMES)
    return names


def explain_old_openssl(cfg: Config, app_images: dict[str, str],
                        checks: list[CheckResult], environment: dict) -> None:
    """Name the system OpenSSL of each TLS application image in the report,
    and point a failed interop check at it when it predates post-quantum
    key exchange (see tls_library.py)."""
    for role_name, role in (("server", cfg.server), ("client", cfg.client)):
        if role is None:
            continue
        found, gnutls, java = tls_library.system_libraries(app_images[role_name])
        if gnutls is not None:
            environment[f"{role_name}_app_gnutls"] = gnutls.describe()
        if java is not None:
            environment[f"{role_name}_app_java"] = java.describe()
        hints = [tls_library.gnutls_hint(gnutls)]
        cause = ""
        if found is not None:
            environment[f"{role_name}_app_openssl"] = found.describe()
            downgrade = next((c for c in checks if c.id == f"{role_name}.downgrade"), None)
            negotiated = (downgrade.probe.get("group") if role_name == "server" and downgrade
                          and downgrade.probe.get("handshake_ok") else None)
            hints.insert(0, tls_library.interop_hint(found, negotiated))
            cause = tls_library.interop_cause(found, negotiated)
        # A Java runtime without post-quantum key exchange is named first: a
        # Java server does not use the system OpenSSL the next note is about.
        hints.insert(0, tls_library.java_hint(java))
        # Erlang's ssl application does not use the system OpenSSL's
        # groups either.
        erlang = tls_library.erlang_runtime(app_images[role_name])
        if erlang is not None:
            environment[f"{role_name}_app_erlang"] = erlang.describe()
            hints.insert(0, tls_library.erlang_hint(erlang))
        # The Go program the container starts goes before both: it is known
        # to be the application, and Go does not use either library.
        go = tls_library.go_program(app_images[role_name], getattr(role, "command", ()),
                                    getattr(role, "env", ()))
        if go is not None:
            environment[f"{role_name}_app_go"] = go.describe()
            # The container starts a Go program, so Erlang's ssl application
            # is not the TLS stack under test.
            hints = [h for h in hints if h != tls_library.erlang_hint(erlang)]
            if not go.has_pq:
                hints = [tls_library.go_hint(go)] + [h for h in hints if h]
                if go.version >= tls_library.GO_FIRST_MLKEM:
                    cause = tls_library.GO_TLSMLKEM_OFF
        else:
            # A Rust program names its rustls version and crypto provider;
            # rustls does not use the system OpenSSL either.
            rust = tls_library.rust_program(app_images[role_name], getattr(role, "command", ()),
                                            getattr(role, "env", ()))
            if rust is not None:
                environment[f"{role_name}_app_rust"] = rust.describe()
                hints = [h for h in hints if h != tls_library.erlang_hint(erlang)]
                if not rust.has_pq:
                    hints = [tls_library.rust_hint(rust)] + [h for h in hints if h]
                    # The system OpenSSL is not the cause either, so a newer
                    # base image is not a fix to try (root_cause).
                    cause = ""
        hint = "\n\n".join(h for h in hints if h)
        if (role_name == "server" and erlang is not None and erlang.has_pq and go is None
                and f"{role_name}_app_rust" not in environment):
            # An Erlang server is not configured with OpenSSL's group tuples.
            # When the start command does not show that Erlang serves TLS
            # (nginx or HAProxy in front of it, a supervisor), both apply.
            started = tls_library.erlang_started(app_images[role_name],
                                                 getattr(role, "command", ()))
            note = tls_library.erlang_keyshare_note(erlang, started)
            for i, check in enumerate(checks):
                if check.id == "server.keyshare-preference" and \
                        KEYSHARE_OPENSSL_ADVICE in check.details:
                    checks[i] = replace(check, details=check.details.replace(
                        KEYSHARE_OPENSSL_ADVICE,
                        note if started else KEYSHARE_OPENSSL_ADVICE + note))
        if gnutls is not None and gnutls.users:
            # A program that uses GnuTLS points at its psk_ke setting.
            for i, check in enumerate(checks):
                if check.id == f"{role_name}.psk-modes":
                    checks[i] = replace(check, details=(
                        f"{check.details} The application image ships {gnutls.describe()}: "
                        "if the application is one of those programs, the GnuTLS priority "
                        "string is the setting to change.").strip())
        for i, check in enumerate(checks):
            if check.id == f"{role_name}.interop" and check.status == "fail":
                # root_cause tells suggest-fixes which changes can help.
                probe = {**check.probe, "root_cause": cause} if cause else check.probe
                details = f"{check.details}\n\n{hint}".strip() if hint else check.details
                checks[i] = replace(check, details=details, probe=probe)


# load-balancer.tls-policy: unread files named in the details and the probe.
UNREAD_FILES_SHOWN = 10


def check_load_balancers(root: Path, source_root: Path, strict: bool) -> CheckResult:
    """load-balancer.tls-policy: the AWS ALB/NLB listeners, Amazon API
    Gateway APIs and domain names, Google Cloud SSL policies, Azure
    Front Door custom domains and Kubernetes ingress or gateway key exchange
    lists configured under root (iac_lb.py) must allow
    post-quantum key exchange. Read from the files only: nothing is deployed or
    contacted."""
    listeners = iac_lb.scan(root)
    try:
        where = root.relative_to(source_root).as_posix() or "."
    except ValueError:
        where = str(root)
    unread = [f if f.startswith("the files after") else (Path(where) / f).as_posix()
              for f in iac_lb.unread_files(root)]
    # A repository decides how many files there are: name a few.
    shown = unread[:UNREAD_FILES_SHOWN] + (
        [f"{len(unread) - UNREAD_FILES_SHOWN} more"] if len(unread) > UNREAD_FILES_SHOWN else [])
    unread_note = ("\nNot read, so not in this verdict (files over "
                   f"{iac_lb.MAX_FILE_BYTES // 1024} KB that may hold a load balancer "
                   "setting, Terraform JSON that does not parse, or more files than pqassay "
                   "reads): " + ", ".join(shown) + ". Check their settings by hand, or point "
                   "'path' at a smaller directory." if unread else "")
    title = "Load balancers: TLS policy (from infrastructure code)"
    probe = {"peer": "none (read from infrastructure code)", "role": "load-balancer",
             "handshake_ok": False,
             "listeners": [{"path": (Path(where) / l.path).as_posix(), "line": l.line,
                            "kind": l.kind, "provider": l.provider, "policy": l.policy,
                            "explicit": l.explicit, "status": l.status,
                            **({"groups": list(l.groups)} if l.groups is not None else {}),
                            **({"endpoint": l.endpoint} if l.provider == "apigateway" else {})}
                           for l in listeners],
             **({"unread_files": shown} if unread else {})}
    if not listeners:
        return CheckResult("load-balancer.tls-policy", title, "fail" if strict else "warn",
                           f"No load balancer TLS setting found under {where}.",
                           "pqassay.yml has a 'load-balancers:' section, but no Terraform "
                           "aws_lb_listener, aws_api_gateway_rest_api or "
                           "google_compute_ssl_policy, CloudFormation "
                           "AWS::ElasticLoadBalancingV2::Listener or API Gateway API "
                           "(REST, HTTP or WebSocket, SAM included), AWS Load Balancer "
                           "Controller annotation with TLS, Azure Front Door custom "
                           "domain (ARM, Bicep, Terraform), or Kubernetes ingress or gateway "
                           f"key exchange list was found under {where}. Check "
                           "the 'path' setting." + unread_note, probe)
    lines = [f"- {(Path(where) / l.path).as_posix()}:{l.line} {l.kind}: {l.describe()}"
             for l in listeners]
    classical = [l for l in listeners if l.status == "classical"]
    unknown = [l for l in listeners if l.status == "unknown"]
    advice = "\n".join(iac_lb.ADVICE[p] for p in sorted({l.provider for l in classical + unknown}))
    if classical:
        status = "fail"
        summary = (f"{len(classical)} of {len(listeners)} load balancer TLS setting(s) "
                   "have no post-quantum key exchange.")
        details = ("Clients connect to the load balancer, so its policy decides the key "
                   "exchange whatever the application behind it supports.\n"
                   + "\n".join(lines) + "\n" + advice)
    elif unknown:
        status = "fail" if strict else "warn"
        summary = (f"{len(unknown)} of {len(listeners)} load balancer TLS setting(s) "
                   "come from a variable or expression that pqassay cannot read.")
        details = ("\n".join(lines) + "\nMake sure the value allows post-quantum key "
                   "exchange.\n" + advice)
    elif unread:
        status = "fail" if strict else "warn"
        summary = (f"All {len(listeners)} load balancer TLS setting(s) read allow "
                   f"post-quantum key exchange, but {len(unread)} file(s) were not read.")
        details = "\n".join(lines)
    else:
        status = "pass"
        summary = (f"All {len(listeners)} load balancer TLS setting(s) allow post-quantum "
                   "key exchange.")
        details = "\n".join(lines) + ("\nRead from the infrastructure code: a deployed load "
                                      "balancer can differ; check it with --endpoint.")
    details += unread_note
    return CheckResult("load-balancer.tls-policy", title, status, summary, details, probe)


def untested_server_names(cfg: Config, checks: list[CheckResult],
                          hints: list[str]) -> tuple[list[CheckResult], list[str]]:
    """(checks, the result's server_name_hints). Without 'server-name' every
    probe used pqassay's own name: a server that picks its settings by name
    (SNI) answers it with its defaults, and a client that picks its settings
    by the name it connects to (an ssh_config Host block) uses the ones it
    has for that name. A classical-only list left in the configuration may
    still apply to a real host name. Said on the role's interop check when it
    passed, where nothing else would point at it. Not said for a client
    whose no-classical-retry check warned or failed: that check already
    explains a classical-only list (the retry's)."""
    roles = (("server", cfg.server, "server.interop", None, classical_only_lines,
              lambda: untested_names_note(cfg.server.host)),
             ("client", cfg.client, "client.interop", "client.no-classical-retry",
              classical_only_lines,
              lambda: untested_client_names_note("client", SERVER_HOST, ssh=False)),
             ("ssh-client", cfg.ssh_client, "ssh-client.interop",
              "ssh-client.no-classical-retry", classical_only_kex_lines,
              lambda: untested_client_names_note("ssh-client", ssh_kex.SSH_SERVER_HOST,
                                                 ssh=True)))
    status = {c.id: c.status for c in checks}
    notes: dict[str, str] = {}
    untested: list[str] = []
    for _section, role, check_id, retry_id, lines_of, note in roles:
        if role is None or role.server_name is not None:
            continue
        if status.get(check_id) != "pass" or status.get(retry_id, "pass") != "pass":
            continue
        lines = lines_of(hints)
        if not lines:
            continue
        notes[check_id] = note()
        untested += [line for line in lines[:5] if line not in untested]
    checks = [replace(c, details=" ".join(filter(None, [c.details, notes[c.id]])))
              if c.id in notes else c for c in checks]
    return checks, untested


def run_checks(cfg: Config, ref_image: str, legacy_image: str,
               app_images: dict[str, str], build: bool, allow_pull: bool = True,
               ssh_images: dict[str, str] | None = None, ensure_peers: bool = True,
               build_contexts: dict[str, Path] | None = None) -> dict:
    """Build the application images, run every configured check and return the
    result. ensure_peers=False builds only the application images and uses
    reference images already present (the verification run of autofix.py).
    build_contexts go to every application build (docker build
    --build-context NAME=DIR)."""
    tls = cfg.server is not None or cfg.client is not None or cfg.endpoint is not None
    ssh_images = ssh_images or ssh_peer_images("pqassay/ssh")
    if build:
        # Pulling the peers and building the application are independent and
        # mostly wait on the network, so they run side by side. The
        # application builds start first: they usually take the longest.
        tasks = []
        build_app = functools.partial(dockerops.build_image, build_contexts=build_contexts)
        for role_name, role in (("server", cfg.server), ("client", cfg.client),
                                ("ssh-server", cfg.ssh_server),
                                ("ssh-client", cfg.ssh_client), ("kat", cfg.kat)):
            if role is not None and role.image is not None:
                tasks.append((use_prebuilt_image, app_images[role_name], role.image,
                              allow_pull))
            elif role is not None:
                tasks.append((build_app, app_images[role_name], role.context, role.dockerfile,
                              role.target))
        if cfg.upstream is not None:
            tasks.append((build_app, app_images["upstream"], cfg.upstream.role.context,
                          cfg.upstream.role.dockerfile, cfg.upstream.role.target))
        local_tags = {"reference": ref_image, "legacy": legacy_image, **ssh_images}
        if ensure_peers:
            for name in required_reference_images(cfg):
                tasks.append((ensure_reference_image, name,
                              local_tags.get(name) or peer_image_tag(name), allow_pull))
        _run_side_by_side(tasks)
        used_images = {name: REFERENCE_SOURCES[name] for name in required_reference_images(cfg)
                       if name in REFERENCE_SOURCES}
    else:
        used_images = {}

    checks: list[CheckResult] = []
    app_log = ""
    roles = []
    control_summaries = []
    # What a role could observe, for "How this was tested".
    role_environment: dict = {}
    if cfg.server is not None or cfg.endpoint is not None or cfg.client is not None:
        # Prove that the clients and servers that judge the application
        # answer correctly on this machine first (ControlError otherwise).
        if cfg.server is not None or cfg.endpoint is not None:
            control_summaries.append("server role: " + controls.run_controls(
                ref_image, legacy_image, server_peer_profiles(cfg.server or cfg.endpoint)))
        if cfg.client is not None:
            control_summaries.append(
                "client role: " + controls.run_client_controls(ref_image, legacy_image))
    # Services start once for this phase, before the application, and are
    # removed when its roles are done.
    alpn_found: str | None = None
    split_found: str | None = None
    with pq_services.services_started(cfg.services, ref_image, allow_pull) as service_sources:
        if cfg.server is not None:
            server_checks, app_log = run_server_role(cfg.server, ref_image, legacy_image,
                                                     app_images["server"], cfg.strict,
                                                     cfg.upstream, app_images.get("upstream"),
                                                     environment=role_environment)
            server_checks, alpn_found = split_alpn_route(server_checks)
            server_checks, split_found = split_reported(server_checks, SPLIT_CHECK_ID)
            checks += server_checks
            roles.append("server")
        if cfg.client is not None and (cfg.client.quic or cfg.client.grpc):
            checks += run_go_server_client_role("quic" if cfg.client.quic else "grpc",
                                                app_images["client"], ref_image)
            roles.append("client")
        elif cfg.client is not None and cfg.client.exclusive:
            checks += cnsa_exclusive.run_client(ref_image, app_images["client"])
            roles.append("client")
        elif cfg.client is not None:
            checks += run_client_role(ref_image, legacy_image, app_images["client"],
                                      cfg.client.require_group, cfg.strict,
                                      cfg.client.require_group_source,
                                      cfg.client.require_signature,
                                      cfg.client.client_certificate,
                                      cfg.client.require_signature_source,
                                      cfg.client.require_cipher_suite,
                                      environment=role_environment,
                                      server_name=cfg.client.server_name)
            roles.append("client")
    scope = []
    if cfg.endpoint is not None:
        endpoint_checks, alpn_found = split_alpn_route(
            run_endpoint(cfg.endpoint, ref_image, legacy_image, cfg.strict))
        endpoint_checks, split_found = split_reported(endpoint_checks, SPLIT_CHECK_ID)
        checks += endpoint_checks
        scope.append(f"TLS 1.3, {_tls_scope(cfg.endpoint)}, live endpoint "
                     f"{cfg.endpoint.address}")
    environment: dict = {}
    if alpn_found is not None:
        # What the client with ALPN got: also how a fix verification tells a
        # passed server.alpn-route from one that was not judged.
        environment["server_alpn"] = alpn_found
    if split_found is not None:
        # What the client with a ClientHello in several records got.
        environment["server_split_records"] = split_found
    if tls:
        environment["reference"] = openssl_version(ref_image)
        environment["legacy"] = openssl_version(legacy_image)
    if control_summaries:
        environment["controls"] = "; ".join(control_summaries)
    if cfg.services:
        environment["services"] = pq_services.service_summary(cfg.services, service_sources)
    # As reported by each peer matrix client or server itself.
    peers = {c.id: c.probe["peer_version"] for c in checks
             if ".peer." in c.id and c.probe["peer_version"]}
    if peers:
        environment["peers"] = peers
    if roles:
        scope.append(f"TLS 1.3, {_tls_scope(cfg.server or cfg.client)}, application as "
                     f"{' and '.join(roles)}")
        if cfg.server is not None:
            # A server can pick its TLS settings by name (SNI), so the name
            # tested is part of what a pass covers.
            scope.append(f"every server probe sent the server name {cfg.server.host}"
                         + ("" if cfg.server.server_name else
                            " (set server-name to the name clients use)"))
        if cfg.server is not None and cfg.server.starttls:
            scope.append(f"server reached over STARTTLS ({cfg.server.starttls}): OpenSSL "
                         "clients only, no peer matrix or invalid key share probes")
    ssh_roles = []
    if cfg.ssh_server is not None or cfg.ssh_client is not None:
        if cfg.ssh_server is not None:
            ssh_checks, ssh_log = ssh_kex.run_ssh_server_role(
                cfg.ssh_server, ssh_images, app_images["ssh-server"], cfg.strict,
                environment=role_environment)
            checks += ssh_checks
            app_log = "\n".join(filter(None, [app_log, ssh_log]))
            ssh_roles.append("SSH server")
        if cfg.ssh_client is not None:
            checks += ssh_kex.run_ssh_client_role(ssh_images, app_images["ssh-client"],
                                                 cfg.ssh_client.server_name, cfg.strict)
            ssh_roles.append("SSH client")
        for name in SSH_PEER_NAMES:
            if name.startswith("openssh-"):
                environment[name] = ssh_kex.openssh_version(ssh_images[name])
        ssh_peers = {c.probe["peer"]: c.probe["peer_version"] for c in checks
                     if ".peer." in c.id and c.id.startswith("ssh-")
                     and c.probe["peer_version"]}
        if ssh_peers:
            environment["ssh_peers"] = ssh_peers
        scope.append(f"SSH key exchange, {ssh_kex.MLKEM_KEX}, application as "
                     + " and ".join(ssh_roles))
    if cfg.load_balancers is not None:
        checks.append(check_load_balancers(cfg.load_balancers, cfg.source_root, cfg.strict))
        scope.append("AWS (load balancers and API Gateway), Google Cloud, Azure Front Door "
                     "and Kubernetes ingress load balancer TLS policies in infrastructure "
                     "code (not deployed)")
    if cfg.kat is not None:
        kat_checks = kat.run_kat(app_images["kat"])
        checks += kat_checks
        environment["kat_vectors"] = kat.vectors_label(kat_checks)
        scope.append("known-answer tests of ML-KEM-768 and X25519")
    if used_images:
        environment["reference_images"] = used_images
    app_sources = {name: APP_IMAGE_SOURCES[role.image]
                   for name, role in (("server", cfg.server), ("client", cfg.client),
                                      ("ssh-server", cfg.ssh_server),
                                      ("ssh-client", cfg.ssh_client), ("kat", cfg.kat))
                   if role is not None and role.image in APP_IMAGE_SOURCES}
    if app_sources:
        environment["app_images"] = app_sources
    environment.update(role_sandboxes(cfg))
    if cfg.server is not None and cfg.server.env:
        environment["server_env"] = env_summary(cfg.server)
    if cfg.server is not None and cfg.server.command:
        environment["server_command"] = command_summary(cfg.server)
    environment.update(role_environment)
    environment["pqassay"] = tool_version()
    explain_old_openssl(cfg, app_images, checks, environment)

    # The require-group and require-signature policy of each TLS role, for
    # reports that need to know what the policy checks asked for
    # (compliance.py). A monitored endpoint runs the server checks (server.*
    # ids).
    policy = {}
    for name, role in (("server", cfg.server or cfg.endpoint), ("client", cfg.client)):
        entry = {key: value for key, value in (("require_group", role.require_group),
                                               ("require_signature", role.require_signature))
                 if value} if role is not None else {}
        if entry:
            policy[name] = entry
    statuses = {c.status for c in checks}
    # Configuration lines can only be pointed out in a build context; a
    # prebuilt image (image:) has none in the checkout.
    upstream_role = cfg.upstream.role if cfg.upstream is not None else None
    contexts = sorted({r.context for r in (cfg.server, cfg.client, cfg.ssh_server,
                                           cfg.ssh_client, cfg.kat, upstream_role)
                       if r is not None and r.context is not None})
    found = [find_config_hints(context, cfg.source_root) for context in contexts]
    hints: list[str] = []
    # Key-exchange lines of every context before the settings around them.
    for h in sorted((h for per in found for h in per), key=hint_rank):
        if h not in hints:
            hints.append(h)
    checks, untested = untested_server_names(cfg, checks, hints)
    return {
        "schema_version": RESULT_SCHEMA_VERSION,
        "tool": "pqassay",
        "scope": "; ".join(scope),
        "strict": cfg.strict,
        **({"profile": cfg.profile} if cfg.profile else {}),
        "overall": "fail" if "fail" in statuses else "pass",
        "checks": [{**asdict(c), "level": parameter_level(c.probe)} for c in checks],
        "environment": environment,
        "config_hints": hints[:15],
        **({"server_name_hints": untested} if untested else {}),
        "app_log_tail": app_log[-4000:],
        **({"endpoint": cfg.endpoint.address} if cfg.endpoint is not None else {}),
        **({"policy": policy} if policy else {}),
    }



# --------------------------------------------------------------------------
# Tool identity, suggested fixes, outputs and main (the report itself is
# rendered by pq_report.py)
# --------------------------------------------------------------------------

TOOL_REPOSITORY = "roei10101/pqassay"
# Newest release; a test keeps it equal to the newest CHANGELOG version.
TOOL_VERSION = "0.4.0"
# Version of the JSON result format (schema/result.schema.json). Bump only
# when a field is removed or changes meaning.
RESULT_SCHEMA_VERSION = 1


def action_identity() -> tuple[str, str]:
    """The repository and ref of the running action, as in the workflow's
    uses: line, or ("", "") outside of an action.

    GITHUB_ACTION_REPOSITORY and GITHUB_ACTION_REF are empty inside the
    steps of a composite action (actions/runner#2473), so fall back to
    GITHUB_ACTION_PATH, which the runner lays out as
    <runner>/_actions/<owner>/<repo>/<ref>."""
    repo = os.environ.get("GITHUB_ACTION_REPOSITORY", "")
    ref = os.environ.get("GITHUB_ACTION_REF", "")
    if not (repo and ref):
        parts = Path(os.environ.get("GITHUB_ACTION_PATH", "")).parts
        if "_actions" in parts:
            i = len(parts) - 1 - parts[::-1].index("_actions")
            rest = parts[i + 1:]
            if len(rest) >= 3:
                repo, ref = f"{rest[0]}/{rest[1]}", "/".join(rest[2:])
    if re.fullmatch(r"[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+", repo) and \
            re.fullmatch(r"[A-Za-z0-9_./-]+", ref) and not ref.startswith("-"):
        return repo, ref
    return "", ""


def tool_version() -> str:
    """Which pqassay ran: the action's repository and ref (as in the
    workflow's uses: line), or "local checkout" outside of an action."""
    repo, ref = action_identity()
    return f"{repo}@{ref}" if repo else "local checkout"


def reproduce_command(config: Path, endpoint: str | None = None,
                      image_args: list[str] | None = None) -> str:
    """Shell commands that run the same checks on a developer machine."""
    # Empty when the action is used from the same repository (uses: ./) or
    # outside of an action: then point at the newest release.
    repo, ref = action_identity()
    if not repo:
        repo, ref = TOOL_REPOSITORY, f"v{TOOL_VERSION}"
    config_arg = config.as_posix()
    if not re.fullmatch(r"[A-Za-z0-9_./-]+", config_arg):
        config_arg = "'" + config_arg.replace("'", "'\\''") + "'"
    if re.fullmatch(r"[0-9a-f]{40}", ref):
        clone = (f"git clone https://github.com/{repo} /tmp/pqassay\n"
                 f"git -C /tmp/pqassay checkout {ref}")
    else:
        clone = f"git clone --depth 1 --branch {ref} https://github.com/{repo} /tmp/pqassay"
    if endpoint:
        try:
            target = parse_endpoint(endpoint).address
        except ConfigError:
            target = None
        if target:
            return f"{clone}\npython3 /tmp/pqassay/checks/pqassay.py --endpoint {target}"
    if image_args:
        return (f"{clone}\npython3 /tmp/pqassay/checks/pqassay.py "
                + " ".join(shlex.quote(a) for a in image_args))
    return f"{clone}\npython3 /tmp/pqassay/checks/pqassay.py --config {config_arg}"


def run_base_checks(args: argparse.Namespace, run_tag: str) -> dict:
    """Run the same checks on the base checkout. Never raises: a base branch
    that cannot be checked only disables the comparison."""
    dockerops.log("running the checks on the base branch for comparison")
    try:
        base_cfg = load_config(args.config)
        return run_checks(base_cfg, args.ref_image, args.legacy_image,
                          app_image_tags("base", run_tag),
                          build=True, allow_pull=not args.no_pull,
                          ssh_images=ssh_peer_images(args.ssh_image_prefix),
                          build_contexts=dict(args.build_contexts))
    except (ConfigError, InfraError) as exc:
        dockerops.log(f"base branch checks could not run: {str(exc).splitlines()[0]}")
        return {"overall": "error", "error": str(exc)}


def image_digest(ref: str) -> str | None:
    """The registry digest (sha256:...) of an image tag, without pulling it.
    For multi-platform images this is the digest of the index, the value a
    Dockerfile pins. None if the registry cannot be asked.

    The digest is computed from the manifest's exact bytes, as the registry
    does (a digest is the SHA-256 of the manifest), so nothing depends on
    the wording of a CLI's output. `imagetools inspect --raw` fetches only
    the top manifest, which keeps within registry rate limits.
    """
    try:
        proc = subprocess.run(["docker", "buildx", "imagetools", "inspect", "--raw", ref],
                              capture_output=True, timeout=60)
    except (OSError, subprocess.TimeoutExpired):
        return None
    if proc.returncode != 0 or not proc.stdout:
        return None
    try:
        manifest = json.loads(proc.stdout)
    except (json.JSONDecodeError, UnicodeDecodeError):
        return None
    if not isinstance(manifest, dict) or manifest.get("schemaVersion") != 2:
        return None
    return "sha256:" + hashlib.sha256(proc.stdout).hexdigest()


CARGO_LOCK_TIMEOUT_S = 300


def cargo_lock(pending: dict, edits: list[tuple[int, str]]) -> list[str] | None:
    """The Cargo.lock of a crate after the given Cargo.toml line edits
    (cargo_bump.py), or None. cargo updates the lock file minimally when it
    reads the changed manifest; `cargo metadata` does that and resolves
    dependencies without running any build script or other project code.
    It runs in the Rust image of the application's own Dockerfile, as the
    calling user, on a copy of the crate."""
    crate = Path(pending["dir"])
    with tempfile.TemporaryDirectory(prefix="pqassay-cargo-") as tmp:
        work = Path(tmp) / "crate"
        try:
            shutil.copytree(crate, work, symlinks=True,
                            ignore=shutil.ignore_patterns("target", ".git"))
            manifest = work / "Cargo.toml"
            lines = manifest.read_text(encoding="utf-8").splitlines()
            for line_no, new in edits:
                lines[line_no - 1] = new
            manifest.write_text("\n".join(lines) + "\n", encoding="utf-8")
        except (OSError, UnicodeDecodeError, IndexError, shutil.Error) as exc:
            dockerops.log(f"fix: could not prepare the crate for cargo: {exc}")
            return None
        for image in pending.get("images", []):
            cmd = ["docker", "run", "--rm", "--user", f"{os.getuid()}:{os.getgid()}",
                   "-e", "CARGO_HOME=/tmp/cargo-home", "-v", f"{work}:/crate", "-w", "/crate",
                   "--entrypoint", "cargo", image,
                   "metadata", "--format-version", "1", "--manifest-path", "/crate/Cargo.toml"]
            try:
                proc = subprocess.run(cmd, capture_output=True, timeout=CARGO_LOCK_TIMEOUT_S)
            except (OSError, subprocess.TimeoutExpired) as exc:
                dockerops.log(f"fix: cargo in {image} did not finish: {exc}")
                continue
            if proc.returncode != 0:
                last = proc.stderr.decode("utf-8", "replace").strip().splitlines()[-1:] or [""]
                dockerops.log(f"fix: cargo in {image} failed: {last[0][:300]}")
                continue
            try:
                return (work / "Cargo.lock").read_text(encoding="utf-8").splitlines()
            except (OSError, UnicodeDecodeError):
                return None
    return None


def build_context_arg(value: str) -> tuple[str, Path]:
    """--build-context NAME=DIR: (NAME, absolute DIR)."""
    name, sep, path = value.partition("=")
    if not sep or not re.fullmatch(r"[a-z0-9][a-z0-9._-]*", name) or not path:
        raise argparse.ArgumentTypeError(f"expected NAME=DIR, got {value!r}")
    directory = Path(path).resolve()
    if not directory.is_dir():
        raise argparse.ArgumentTypeError(f"{path} is not a directory")
    return name, directory


# Every image run_checks may build for the application, by role.
APP_IMAGE_ROLES = ("server", "client", "ssh-server", "ssh-client", "kat", "upstream")


def app_image_tags(prefix: str, run_tag: str) -> dict[str, str]:
    """Image tags for a separate build of the application (the base branch
    of compare-base, or a proposed fix), one per role in APP_IMAGE_ROLES."""
    return {role: f"pqassay/app-under-test:{prefix}-{role}-{run_tag}"
            for role in APP_IMAGE_ROLES}


def suggest_fixes(args: argparse.Namespace, cfg: Config, result: dict, run_tag: str,
                  started: float, head_run_s: float) -> dict:
    """Propose and verify a configuration fix (autofix.py). Never raises
    ConfigError or InfraError: a fix that cannot be verified is reported as such.

    The changed application is always built, also with --no-build (which
    only means the images of the unchanged application already exist); the
    reference images are the ones this run already used."""
    dockerops.log("looking for a verified configuration fix")

    def run_fixed(fixed_cfg: Config, suffix: str) -> dict:
        return run_checks(fixed_cfg, args.ref_image, args.legacy_image,
                          app_image_tags(suffix, run_tag), build=True,
                          allow_pull=not args.no_pull,
                          ssh_images=ssh_peer_images(args.ssh_image_prefix),
                          ensure_peers=False, build_contexts=dict(args.build_contexts))

    def time_left() -> float | None:
        if not args.timeout_minutes:
            return None
        return args.timeout_minutes * 60 - (time.monotonic() - started)

    import dep_bump
    fixes = autofix.propose(cfg, result, run_fixed, time_left, head_run_s,
                            resolve_digest=image_digest, resolve_pypi=dep_bump.newest_release,
                            resolve_cargo_lock=cargo_lock)
    dockerops.log(f"fix: {fixes['status']}")
    return fixes


def main(argv: list[str] | None = None) -> int:
    argv = sys.argv[1:] if argv is None else argv
    if argv[:1] == ["init"]:
        return init_config.main(argv[1:])
    ap = argparse.ArgumentParser(
        description=__doc__.splitlines()[0],
        epilog="'pqassay.py init' writes a first pqassay.yml from the repository's "
               "Dockerfiles (see 'pqassay.py init --help').")
    ap.add_argument("--config", default="pqassay.yml", type=Path,
                    help="path to pqassay.yml (default: ./pqassay.yml)")
    ap.add_argument("--endpoint", default=None, metavar="HOST[:PORT]",
                    help="monitor mode: check a live TLS server (port 443 by default) "
                         "instead of building an application; --config is not read")
    ap.add_argument("--image", default=None, metavar="IMAGE",
                    help="check the TLS server in a prebuilt image (local, or pulled from "
                         "its registry) instead of building one; needs --port; "
                         "--config is not read")
    ap.add_argument("--port", type=int, default=None,
                    help="with --image: the port its TLS server listens on in the container")
    ap.add_argument("--starttls", default=None, metavar="PROTOCOL",
                    help="with --image: the protocol that upgrades to TLS, e.g. postgres "
                         "(see the 'starttls' key in docs/usage.md)")
    ap.add_argument("--writable-root", action="store_true",
                    help="with --image: let the server write to its container's file "
                         "system (see 'writable-root' in docs/usage.md; the report says so)")
    ap.add_argument("--cap-add", default=None, metavar="CAPS",
                    help="with --image: give the server these Linux capabilities back, "
                         "e.g. 'SETGID,SETUID' (see 'cap-add' in docs/usage.md)")
    ap.add_argument("--exec-tmp", action="store_true",
                    help="with --image: let the server run programs from /tmp (see "
                         "'exec-tmp' in docs/usage.md)")
    ap.add_argument("--memory-mb", type=int, default=None, metavar="MB",
                    help="with --image: raise the server's memory limit from 512 MB, at "
                         "most 2048 (see 'memory-mb' in docs/usage.md)")
    ap.add_argument("--source", type=Path, default=None,
                    help="secure mode: directory with a checkout of the code under test; "
                         "the config file is read from the current (trusted) checkout")
    ap.add_argument("--compare-base", action="store_true",
                    help="with --source: also run the checks on the base checkout (the "
                         "current directory) and report what the pull request changed")
    ap.add_argument("--json-out", type=Path, help="write the JSON result here")
    ap.add_argument("--markdown-out", type=Path, help="write the Markdown report here")
    ap.add_argument("--cbom-out", type=Path,
                    help="write a CycloneDX 1.7 CBOM of the cryptography observed here")
    ap.add_argument("--sarif-out", type=Path,
                    help="write a SARIF 2.1.0 log of failed and warned checks here, "
                         "for GitHub code scanning")
    ap.add_argument("--junit-out", type=Path,
                    help="write a JUnit XML test report here (one test case per check), "
                         "for GitLab, Jenkins and other CI systems")
    ap.add_argument("--evidence-out", type=Path,
                    help="write an evidence pack for auditors into this directory "
                         "(evidence.md, result, report, CBOM, run metadata, SHA256SUMS)")
    ap.add_argument("--compliance", default="",
                    help="with --evidence-out: add a compliance report mapping the checks to "
                         "these frameworks (comma-separated: cnsa2, omb, nist, ietf, eu, uk, "
                         "or all)")
    ap.add_argument("--compliance-pdf", action="store_true",
                    help="also print the compliance report to PDF (needs Chrome or Chromium)")
    ap.add_argument("--ref-image", default="pqassay/reference:openssl-3.5")
    ap.add_argument("--legacy-image", default="pqassay/legacy:openssl-3.0")
    ap.add_argument("--app-image", default=None,
                    help="tag for the server-role application image (or the only role)")
    ap.add_argument("--client-app-image", default=None,
                    help="tag for the client-role application image when both roles are set")
    ap.add_argument("--ssh-app-image", default=None,
                    help="tag for the ssh-server application image when other roles are set")
    ap.add_argument("--ssh-client-app-image", default=None,
                    help="tag for the ssh-client application image when other roles are set")
    ap.add_argument("--kat-app-image", default=None,
                    help="tag for the KAT harness image when other roles are set")
    ap.add_argument("--upstream-app-image", default=None,
                    help="tag for the image of the application behind the proxy "
                         "(pqassay.yml upstream:)")
    ap.add_argument("--ssh-image-prefix", default="pqassay/ssh",
                    help="local tag prefix of the SSH reference clients (<prefix>:openssh-10)")
    ap.add_argument("--no-build", action="store_true",
                    help="use existing images instead of building them")
    ap.add_argument("--no-pull", action="store_true",
                    help="always build the reference images instead of pulling prebuilt ones")
    ap.add_argument("--build-context", action="append", default=[], metavar="NAME=DIR",
                    type=build_context_arg, dest="build_contexts",
                    help="a named build context for every application build, including "
                         "the builds that verify a fix (docker build --build-context); "
                         "repeatable")
    ap.add_argument("--print-reference-tags", action="store_true",
                    help="print the registry tags of the reference images and exit")
    ap.add_argument("--suggest-fixes", action="store_true",
                    help="when checks fail, look for a key exchange setting to change, verify "
                         "the change by rebuilding and re-running every check, and put the "
                         "verified patch in the report (see checks/autofix.py)")
    ap.add_argument("--timeout-minutes", type=float, default=0,
                    help="stop with an error report if the whole run takes longer "
                         "(default: no limit; every single step is bounded anyway)")
    args = ap.parse_args(argv)
    args.compliance_frameworks = []
    if args.compliance.strip():
        import compliance  # checks/ is on sys.path when run as a script
        if not args.evidence_out:
            ap.error("--compliance needs --evidence-out: the report is part of the evidence pack")
        try:
            args.compliance_frameworks = compliance.resolve_frameworks(
                args.compliance, compliance.load_mapping())
        except compliance.MappingError as exc:
            args.compliance_error = str(exc)

    if args.print_reference_tags:
        # "<build directory> <registry tag> [<target>]", one image per line.
        try:
            for name, image in REFERENCE_IMAGES.items():
                print(" ".join(filter(None, [image.directory, reference_image_tag(name),
                                             image.target])))
        except BrokenPipeError:  # e.g. piped into head
            sys.stderr.close()
        return 0
    if args.no_build and not args.app_image:
        ap.error("--no-build requires --app-image")
    if args.compare_base and (args.source is None or args.no_build):
        ap.error("--compare-base requires --source and cannot be used with --no-build")
    if args.timeout_minutes < 0:
        ap.error("--timeout-minutes must not be negative")
    run_tag = uuid.uuid4().hex[:12]
    started = time.monotonic()
    deadline = None
    if args.timeout_minutes:
        deadline = threading.Timer(args.timeout_minutes * 60, _deadline_reached, (args,))
        deadline.daemon = True
        deadline.start()
    try:
        if getattr(args, "compliance_error", None):
            raise ConfigError(args.compliance_error)
        if (args.port is not None or args.starttls is not None or args.writable_root
                or args.cap_add is not None or args.exec_tmp
                or args.memory_mb is not None) and not args.image:
            raise ConfigError("--port, --starttls, --writable-root, --cap-add, --exec-tmp "
                              "and --memory-mb go with --image")
        if args.endpoint and args.image:
            raise ConfigError("use either --endpoint (a live server) or --image (a "
                              "prebuilt image), not both")
        if args.endpoint:
            if args.source or args.compare_base:
                raise ConfigError("--endpoint cannot be combined with --source or --compare-base")
            cfg = Config(server=None, client=None, endpoint=parse_endpoint(args.endpoint))
        elif args.image:
            if args.source or args.compare_base:
                raise ConfigError("--image cannot be combined with --source or --compare-base")
            cfg = image_config(args.image, args.port, args.starttls, args.writable_root,
                               args.cap_add, args.exec_tmp, args.memory_mb)
        else:
            cfg = load_config(args.config, args.source)
            if args.compare_base and any(
                    r is not None and r.image is not None
                    for r in (cfg.server, cfg.client, cfg.ssh_server, cfg.ssh_client, cfg.kat)):
                raise ConfigError("compare-base builds the base revision, which a prebuilt "
                                  "'image' cannot stand for; use dockerfile/context, or turn "
                                  "compare-base off")
        # Kept on args so that an error report, also one written by the
        # deadline timer, still names what the server was allowed.
        sandboxes = role_sandboxes(cfg)
        args.server_sandbox = sandboxes.get("server_sandbox", "")
        args.ssh_server_sandbox = sandboxes.get("ssh_server_sandbox", "")
        server_image = args.app_image or f"pqassay/app-under-test:server-{run_tag}"
        client_image = (args.client_app_image
                        or (args.app_image if cfg.server is None else None)
                        or f"pqassay/app-under-test:client-{run_tag}")
        ssh_image = (args.ssh_app_image
                     or (args.app_image if cfg.server is None and cfg.client is None else None)
                     or f"pqassay/app-under-test:ssh-server-{run_tag}")
        if args.no_build and cfg.server and cfg.client and not args.client_app_image:
            raise ConfigError("--no-build with both roles requires --client-app-image")
        only_ssh_client = not (cfg.server or cfg.client or cfg.ssh_server)
        ssh_client_image = (args.ssh_client_app_image
                            or (args.app_image if only_ssh_client else None)
                            or f"pqassay/app-under-test:ssh-client-{run_tag}")
        if (args.no_build and cfg.ssh_server and (cfg.server or cfg.client)
                and not args.ssh_app_image):
            raise ConfigError("--no-build with ssh-server and a TLS role requires "
                              "--ssh-app-image")
        if args.no_build and cfg.ssh_client and not only_ssh_client \
                and not args.ssh_client_app_image:
            raise ConfigError("--no-build with ssh-client and another role requires "
                              "--ssh-client-app-image")
        only_kat = not (cfg.server or cfg.client or cfg.ssh_server or cfg.ssh_client)
        kat_image = (args.kat_app_image or (args.app_image if only_kat else None)
                     or f"pqassay/app-under-test:kat-{run_tag}")
        if args.no_build and cfg.kat and not only_kat and not args.kat_app_image:
            raise ConfigError("--no-build with kat and another role requires --kat-app-image")
        upstream_image = (args.upstream_app_image
                          or f"pqassay/app-under-test:upstream-{run_tag}")
        if args.no_build and cfg.upstream and not args.upstream_app_image:
            raise ConfigError("--no-build with an upstream: section requires "
                              "--upstream-app-image")
        if any((cfg.server, cfg.client, cfg.ssh_server, cfg.ssh_client, cfg.kat, cfg.endpoint)):
            dockerops.check_docker()  # a load-balancers: section alone reads files only
        result = run_checks(cfg, args.ref_image, args.legacy_image,
                            {"server": server_image, "client": client_image,
                             "ssh-server": ssh_image, "ssh-client": ssh_client_image,
                             "kat": kat_image, "upstream": upstream_image},
                            build=not args.no_build, allow_pull=not args.no_pull,
                            ssh_images=ssh_peer_images(args.ssh_image_prefix),
                            build_contexts=dict(args.build_contexts))
        head_run_s = time.monotonic() - started
        code = 0 if result["overall"] == "pass" else 1
        if args.compare_base:
            result["comparison"] = compare_results(
                result, run_base_checks(args, run_tag))
        # A live endpoint (monitor mode) has no source to change.
        if args.suggest_fixes and code == 1 and cfg.endpoint is None:
            result["fixes"] = suggest_fixes(args, cfg, result, run_tag, started, head_run_s)
    except (ConfigError, InfraError) as exc:
        kind = ("configuration error" if isinstance(exc, ConfigError)
                else getattr(exc, "kind", "error"))
        result = {"schema_version": RESULT_SCHEMA_VERSION, "tool": "pqassay",
                  "overall": "error",
                  "scope": "",
                  "error": f"{kind}: {exc}", "checks": []}
        code = 2
        if args.endpoint:
            try:
                result["endpoint"] = parse_endpoint(args.endpoint).address
            except ConfigError:
                pass
    except Exception as exc:
        # An unexpected exception is a pqassay bug. Report it as an error
        # instead of ending without a result, so the pull request still
        # gets a report and the log keeps the traceback for the bug report.
        traceback.print_exc()
        dockerops.remove_live_resources()
        result = {"schema_version": RESULT_SCHEMA_VERSION, "tool": "pqassay",
                  "overall": "error", "scope": "", "checks": [],
                  "error": (f"internal error: {type(exc).__name__}: {exc}. This is a bug "
                            "in pqassay, not in the code under test; the log above has "
                            "the traceback to include in a bug report.")}
        code = 2

    with _OUTPUT_LOCK:
        if deadline is not None:
            deadline.cancel()
        write_outputs(args, result)
    return code


# Held while the outputs are written, so a run that finishes just as its
# deadline passes writes exactly one report.
_OUTPUT_LOCK = threading.Lock()


def image_arguments(args: argparse.Namespace) -> list[str]:
    """The --image, --port and --starttls arguments of this run, if any."""
    if not getattr(args, "image", None):
        return []
    out = ["--image", args.image]
    if args.port is not None:
        out += ["--port", str(args.port)]
    if args.starttls is not None:
        out += ["--starttls", args.starttls]
    if getattr(args, "writable_root", False):
        out.append("--writable-root")
    if getattr(args, "cap_add", None) is not None:
        out += ["--cap-add", args.cap_add]
    if getattr(args, "exec_tmp", False):
        out.append("--exec-tmp")
    if getattr(args, "memory_mb", None) is not None:
        out += ["--memory-mb", str(args.memory_mb)]
    return out


def write_outputs(args: argparse.Namespace, result: dict) -> None:
    for _, key, _ in SANDBOX_ROLES:
        sandbox = getattr(args, key, "")
        if sandbox and result["overall"] == "error":
            # The server may have run with these before the error.
            result.setdefault("environment", {})[key] = sandbox
    result["reproduce"] = reproduce_command(args.config, getattr(args, "endpoint", None),
                                            image_arguments(args))
    markdown = render_markdown(result)
    if args.json_out:
        args.json_out.write_text(json.dumps(result, indent=2) + "\n", encoding="utf-8")
    if args.markdown_out:
        args.markdown_out.write_text(markdown, encoding="utf-8")
    cbom_doc = None
    if args.cbom_out or args.evidence_out:
        import cbom  # checks/ is on sys.path when run as a script
        application = (os.environ.get("GITHUB_REPOSITORY") or getattr(args, "image", None)
                       or args.config.resolve().parent.name)
        cbom_doc = cbom.build_cbom(result, application)
    if args.cbom_out:
        args.cbom_out.write_text(json.dumps(cbom_doc, indent=2) + "\n", encoding="utf-8")
    if args.sarif_out:
        import sarif
        args.sarif_out.write_text(json.dumps(sarif.build_sarif(
            result, args.config.as_posix(), TOOL_VERSION), indent=2) + "\n", encoding="utf-8")
    if args.junit_out:
        import junit
        args.junit_out.write_text(junit.build_junit(result), encoding="utf-8")
    if args.evidence_out:
        import evidence
        env = dict(os.environ)
        # The action passes github.action_repository/action_ref, which are
        # empty inside composite actions (see action_identity).
        repo, ref = action_identity()
        if repo and not (env.get("PQASSAY_TOOL_REPOSITORY") and env.get("PQASSAY_TOOL_REF")):
            env["PQASSAY_TOOL_REPOSITORY"], env["PQASSAY_TOOL_REF"] = repo, ref
        evidence.write_pack(args.evidence_out, result, markdown, cbom_doc, env,
                            compliance_frameworks=getattr(args, "compliance_frameworks", None),
                            compliance_pdf=getattr(args, "compliance_pdf", False))
    sys.stdout.write(markdown)
    sys.stdout.flush()
    summary_path = os.environ.get("GITHUB_STEP_SUMMARY")
    if summary_path:
        with open(summary_path, "a", encoding="utf-8") as fh:
            fh.write(markdown)


def _deadline_reached(args: argparse.Namespace) -> None:
    """Timer thread: the whole run took longer than --timeout-minutes.

    Writes an error report, removes the containers and networks this run
    started and ends the process with exit code 2 (error), without waiting
    for the docker commands still in flight.
    """
    if not _OUTPUT_LOCK.acquire(blocking=False):
        return  # the run finished and is writing its own report
    dockerops.log(f"the run exceeded --timeout-minutes {args.timeout_minutes:g}; stopping")
    dockerops.remove_live_resources()
    result = {"schema_version": RESULT_SCHEMA_VERSION, "tool": "pqassay",
              "overall": "error", "scope": "", "checks": [],
              "error": (f"error: the run did not finish within {args.timeout_minutes:g} "
                        "minutes (timeout-minutes) and was stopped. This usually means a "
                        "slow image build or a hanging application; the log above shows "
                        "the last step that ran.")}
    try:
        write_outputs(args, result)
    finally:
        os._exit(2)


if __name__ == "__main__":
    sys.exit(main())
