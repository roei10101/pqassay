#!/usr/bin/env python3
"""pqproof MVP 0: TLS 1.3 X25519MLKEM768 migration checks.

Builds the application under test from its pqproof.yml, starts it in an
isolated Docker network and runs TLS handshakes against it from reference
peers:

  * OpenSSL 3.5 (reference/openssl-3.5), which supports X25519MLKEM768
  * OpenSSL 3.0 (reference/legacy), which has no post-quantum key exchange

The result is written as JSON and as a Markdown report. Exit status:
0 = all checks passed (warnings allowed), 1 = at least one check failed,
2 = pqproof could not run the checks (configuration or infrastructure).

Only the Python standard library and the docker CLI are required.
"""

from __future__ import annotations

import argparse
import json
import os
import re
import subprocess
import sys
import time
import uuid
from dataclasses import asdict, dataclass, field
from pathlib import Path

HYBRID_GROUP = "X25519MLKEM768"
# Groups a TLS stack may legitimately use for a classical fallback.
CLASSICAL_GROUPS = {
    "X25519", "X448", "secp256r1", "prime256v1", "P-256", "secp384r1",
    "P-384", "secp521r1", "P-521", "ffdhe2048", "ffdhe3072", "ffdhe4096",
    "ffdhe6144", "ffdhe8192", "brainpoolP256r1tls13", "brainpoolP384r1tls13",
    "brainpoolP512r1tls13",
}
REPO_ROOT = Path(__file__).resolve().parent.parent
REPORT_MARKER = "<!-- pqproof-report -->"
PROBE_TIMEOUT_S = 30
READY_TIMEOUT_S = 30

# Source patterns that usually configure TLS key exchange groups. Used only
# to point the reader at likely relevant lines; never to decide pass/fail.
CONFIG_HINT_PATTERNS = [
    r"set1_groups", r"set1_curves", r"set_groups", r"Groups\s*=",
    r"Curves\s*=", r"-groups\b", r"-curves\b", r"ssl_ecdh_curve",
    r"ssl_conf_command\s+Groups", r"CurvePreferences", r"ecdh_curve",
    r"SSLOpenSSLConfCmd\s+(Groups|Curves)", r"SSL_OP_CIPHER_SERVER_PREFERENCE",
    r"ServerPreference", r"\bTLS_GROUPS\b",
]
HINT_FILE_SUFFIXES = {
    ".c", ".h", ".cc", ".cpp", ".hpp", ".go", ".rs", ".py", ".java", ".kt",
    ".js", ".ts", ".rb", ".php", ".cs", ".conf", ".cnf", ".cfg", ".ini",
    ".yml", ".yaml", ".toml", ".json", ".sh", ".env",
}


class ConfigError(Exception):
    """The user's pqproof.yml is missing or invalid."""


class InfraError(Exception):
    """pqproof itself could not run (docker, build, app start-up...)."""


# --------------------------------------------------------------------------
# Configuration
# --------------------------------------------------------------------------

@dataclass
class ServerConfig:
    dockerfile: Path
    context: Path
    port: int
    # strict: findings that are warnings by default become failures.
    strict: bool = False


def _parse_scalar(raw: str) -> str:
    raw = raw.strip()
    if len(raw) >= 2 and raw[0] == raw[-1] and raw[0] in "'\"":
        return raw[1:-1]
    return raw


def parse_config_text(text: str) -> dict:
    """Parse the small YAML subset used by pqproof.yml format version 0.

    Supported: comments, top-level "key: value", and one level of nested
    mappings indented by spaces. Anything else is rejected, so a config is
    never half-understood.
    """
    data: dict = {}
    current: dict | None = None
    for lineno, line in enumerate(text.splitlines(), start=1):
        stripped = line.split("#", 1)[0].rstrip() if "#" in line else line.rstrip()
        if not stripped.strip():
            continue
        if "\t" in line[: len(line) - len(line.lstrip())]:
            raise ConfigError(f"line {lineno}: tabs are not allowed for indentation")
        indent = len(stripped) - len(stripped.lstrip(" "))
        m = re.fullmatch(r"\s*([A-Za-z_][A-Za-z0-9_-]*)\s*:\s*(.*)", stripped)
        if not m:
            raise ConfigError(f"line {lineno}: expected 'key: value', got {line.strip()!r}")
        key, value = m.group(1), m.group(2)
        if indent == 0:
            if value == "":
                current = {}
                data[key] = current
            else:
                data[key] = _parse_scalar(value)
                current = None
        else:
            if current is None:
                raise ConfigError(f"line {lineno}: unexpected indentation")
            if value == "":
                raise ConfigError(f"line {lineno}: nesting deeper than one level is not supported")
            current[key] = _parse_scalar(value)
    return data


def load_config(path: Path) -> ServerConfig:
    if not path.is_file():
        raise ConfigError(f"configuration file not found: {path}")
    data = parse_config_text(path.read_text(encoding="utf-8"))
    unknown = set(data) - {"version", "server", "strict"}
    if unknown:
        raise ConfigError(f"unknown top-level keys: {', '.join(sorted(unknown))}")
    if str(data.get("version")) != "0":
        raise ConfigError("'version: 0' is required (only format version 0 exists)")
    strict_raw = str(data.get("strict", "false")).lower()
    if strict_raw not in ("true", "false"):
        raise ConfigError("'strict' must be true or false")
    server = data.get("server")
    if not isinstance(server, dict):
        raise ConfigError("a 'server:' section is required")
    unknown = set(server) - {"dockerfile", "context", "port"}
    if unknown:
        raise ConfigError(f"unknown keys in 'server': {', '.join(sorted(unknown))}")
    base = path.resolve().parent
    context = (base / server.get("context", ".")).resolve()
    dockerfile = (base / server.get("dockerfile", "Dockerfile")).resolve()
    try:
        port = int(server.get("port", ""))
    except ValueError:
        raise ConfigError("'server.port' must be an integer") from None
    if not 1 <= port <= 65535:
        raise ConfigError("'server.port' must be between 1 and 65535")
    if not context.is_dir():
        raise ConfigError(f"build context is not a directory: {context}")
    if not dockerfile.is_file():
        raise ConfigError(f"Dockerfile not found: {dockerfile}")
    return ServerConfig(dockerfile=dockerfile, context=context, port=port,
                        strict=strict_raw == "true")


# --------------------------------------------------------------------------
# Docker helpers
# --------------------------------------------------------------------------

def docker(*args: str, timeout: float | None = None, check: bool = True,
           stdin: str | None = None) -> subprocess.CompletedProcess:
    cmd = ["docker", *args]
    try:
        proc = subprocess.run(cmd, input=stdin, capture_output=True, text=True,
                              timeout=timeout)
    except FileNotFoundError:
        raise InfraError("the docker CLI is not installed") from None
    except subprocess.TimeoutExpired as exc:
        raise InfraError(f"docker command timed out: {' '.join(cmd[:4])} ...") from exc
    if check and proc.returncode != 0:
        tail = (proc.stderr + proc.stdout).strip().splitlines()[-60:]
        raise InfraError(f"docker {args[0]} failed:\n" + "\n".join(tail))
    return proc


def log(message: str) -> None:
    """Progress output for CI logs; the report itself goes to stdout."""
    print(f"[pqproof] {message}", file=sys.stderr, flush=True)


def build_image(tag: str, context: Path, dockerfile: Path | None = None) -> None:
    started = time.monotonic()
    log(f"building {tag} from {context}")
    args = ["build", "--progress=plain", "--tag", tag]
    if dockerfile is not None:
        args += ["--file", str(dockerfile)]
    args.append(str(context))
    docker(*args, timeout=900)
    log(f"built {tag} in {time.monotonic() - started:.1f}s")


def openssl_version(image: str) -> str:
    proc = docker("run", "--rm", "--network", "none", image, "version", timeout=60)
    return proc.stdout.strip()


# --------------------------------------------------------------------------
# Probes
# --------------------------------------------------------------------------

@dataclass
class Probe:
    """One TLS handshake attempt from a reference peer against the app."""

    peer: str            # "reference" or "legacy"
    client_args: list[str]
    handshake_ok: bool = False
    protocol: str | None = None
    group: str | None = None
    cipher: str | None = None
    errors: list[str] = field(default_factory=list)
    raw_tail: str = ""

    def describe_client(self) -> str:
        args = " ".join(self.client_args) if self.client_args else "(default groups)"
        name = "OpenSSL 3.5" if self.peer == "reference" else "OpenSSL 3.0 (no PQC)"
        return f"{name} client {args}"


def parse_s_client(output: str, probe: Probe) -> None:
    """Fill a Probe from `openssl s_client` output.

    s_client prints "Protocol: TLSv1.3" even when the handshake fails, so the
    handshake is only considered successful when a real cipher was agreed.
    """
    m = re.search(r"^New, (\S+), Cipher is (\S+)", output, re.M)
    if m and m.group(2) != "(NONE)":
        probe.handshake_ok = True
        probe.protocol = m.group(1).rstrip(",")
        probe.cipher = m.group(2)
    m = re.search(r"^Negotiated TLS1\.3 group: (\S+)", output, re.M)
    if m and m.group(1) != "<NULL>":
        probe.group = m.group(1)
    if probe.group is None:
        m = re.search(r"^(?:Peer|Server) Temp Key: ([^,\s]+)", output, re.M)
        if m:
            probe.group = m.group(1)
    for line in output.splitlines():
        if re.search(r":error:|alert|handshake failure|connect:errno", line):
            probe.errors.append(line.strip())
    probe.raw_tail = "\n".join(output.strip().splitlines()[-25:])


def run_probe(network: str, image: str, peer: str, host: str, port: int,
              client_args: list[str]) -> Probe:
    probe = Probe(peer=peer, client_args=client_args)
    proc = docker(
        "run", "--rm", "-i", "--network", network, "--cap-drop", "ALL",
        "--security-opt", "no-new-privileges", image,
        "s_client", "-connect", f"{host}:{port}", "-servername", host,
        *client_args,
        timeout=PROBE_TIMEOUT_S, check=False, stdin="",
    )
    parse_s_client(proc.stdout + "\n" + proc.stderr, probe)
    return probe


# --------------------------------------------------------------------------
# Checks
# --------------------------------------------------------------------------

@dataclass
class CheckResult:
    id: str
    title: str
    status: str          # pass | fail | warn
    summary: str
    details: str
    probe: dict


def _is_hybrid(group: str | None) -> bool:
    return group == HYBRID_GROUP


def _is_pq(group: str | None) -> bool:
    return bool(group) and "MLKEM" in group.upper()


def check_interop(p: Probe) -> CheckResult:
    title = "Interoperability with OpenSSL 3.5 (hybrid only)"
    if not p.handshake_ok:
        status, summary = "fail", f"Handshake failed when the client offered only {HYBRID_GROUP}."
        details = (f"An OpenSSL 3.5 client that offers only {HYBRID_GROUP} could not complete "
                   "a TLS handshake with the application. The server does not accept the "
                   f"standard hybrid group {HYBRID_GROUP} (codepoint 0x11EC). Check that it is "
                   "enabled in the server's group list and that it is spelled exactly "
                   f"'{HYBRID_GROUP}' (pure 'MLKEM768' or draft Kyber groups are different "
                   "groups and do not interoperate with it).")
    elif p.protocol != "TLSv1.3":
        status, summary = "fail", f"Connected with {p.protocol}, not TLS 1.3."
        details = "Hybrid ML-KEM key exchange is only defined for TLS 1.3."
    elif not _is_hybrid(p.group):
        status, summary = "fail", f"Negotiated {p.group or 'an unknown group'} instead of {HYBRID_GROUP}."
        details = "The client offered only the hybrid group, but a different group was reported."
    else:
        status, summary = "pass", f"TLS 1.3 handshake completed with {HYBRID_GROUP}."
        details = ""
    return CheckResult("interop", title, status, summary, details, asdict(p))


def check_fallback(p: Probe) -> CheckResult:
    title = "Classic fallback for a client without PQC (OpenSSL 3.0)"
    if not p.handshake_ok:
        status = "fail"
        summary = "A client without post-quantum support cannot connect."
        details = ("An OpenSSL 3.0 client, which supports only classical key exchange, could not "
                   "complete a handshake. Clients that have not migrated yet are locked out. Keep "
                   f"a classical group (for example X25519) available after {HYBRID_GROUP}, "
                   f"e.g. the OpenSSL group list \"{HYBRID_GROUP} / X25519:P-256\".")
    elif _is_pq(p.group):
        status = "fail"
        summary = f"Legacy client reported a post-quantum group ({p.group})."
        details = "This should be impossible for OpenSSL 3.0; please report it as a pqproof bug."
    elif p.protocol != "TLSv1.3":
        status = "warn"
        summary = f"Legacy client connected, but with {p.protocol} and {p.group or 'an unknown group'}."
        details = ("The fallback works, but not over TLS 1.3. MVP 0 only covers TLS 1.3, so this "
                   "result is reported without being judged.")
    elif p.group not in CLASSICAL_GROUPS:
        status = "warn"
        summary = f"Legacy client connected with an unrecognised group ({p.group})."
        details = "The handshake succeeded, but pqproof does not recognise the reported group."
    else:
        status = "pass"
        summary = f"Legacy client connected over TLS 1.3 with {p.group}."
        details = ""
    return CheckResult("fallback", title, status, summary, details, asdict(p))


def check_downgrade(p: Probe) -> CheckResult:
    title = "No downgrade when both sides support the hybrid group"
    if not p.handshake_ok:
        status = "fail"
        summary = "Handshake failed for a default OpenSSL 3.5 client."
        details = "A client with the OpenSSL 3.5 default group list could not connect at all."
    elif not _is_hybrid(p.group):
        status = "fail"
        summary = f"Negotiated {p.group or 'an unknown group'} although both sides support {HYBRID_GROUP}."
        details = ("An OpenSSL 3.5 client with its default settings prefers and sends a key share "
                   f"for {HYBRID_GROUP}, and the server supports it, yet the connection used a "
                   "classical group. The usual cause is a server group order that lists a "
                   "classical group first while server preference is enabled "
                   "(SSL_OP_CIPHER_SERVER_PREFERENCE or equivalent). Put the hybrid group first, "
                   f"ideally in its own tuple: \"{HYBRID_GROUP} / X25519:P-256\".")
    else:
        status = "pass"
        summary = f"Default OpenSSL 3.5 client negotiated {HYBRID_GROUP}."
        details = ""
    return CheckResult("downgrade", title, status, summary, details, asdict(p))


def check_keyshare_preference(p: Probe, strict: bool = False) -> CheckResult:
    title = "Hybrid preferred when the client's first key share is classical"
    if p.handshake_ok and _is_hybrid(p.group):
        status = "pass"
        summary = f"Server selected {HYBRID_GROUP} although the client's only key share was X25519."
        details = ""
    elif p.handshake_ok:
        status = "warn"
        summary = f"Server accepted {p.group or 'an unknown group'} although the client also supports {HYBRID_GROUP}."
        if strict:
            status = "fail"
            severity = ("This repository sets 'strict: true' in pqproof.yml, so this is "
                        "reported as a failure.")
        else:
            severity = ("This respects the client's stated preference, so it is a warning, not "
                        "a failure. Set 'strict: true' in pqproof.yml to treat it as a failure.")
        details = ("The client listed X25519 first and sent only an X25519 key share, but also "
                   f"advertised {HYBRID_GROUP}. The server took the classical key share instead "
                   f"of requesting {HYBRID_GROUP} with a HelloRetryRequest. " + severity +
                   " With OpenSSL 3.5, putting the hybrid group in its own tuple "
                   f"(\"{HYBRID_GROUP} / X25519:P-256\") makes the server prefer it.")
    else:
        status = "fail" if strict else "warn"
        summary = "Handshake failed for a client preferring X25519 but supporting the hybrid group."
        details = "Unexpected: this client supports both a classical and the hybrid group."
    return CheckResult("keyshare-preference", title, status, summary, details, asdict(p))


# --------------------------------------------------------------------------
# Source hints
# --------------------------------------------------------------------------

def find_config_hints(root: Path, limit: int = 15) -> list[str]:
    pattern = re.compile("|".join(CONFIG_HINT_PATTERNS))
    hints: list[str] = []
    for path in sorted(root.rglob("*")):
        if len(hints) >= limit:
            break
        if not path.is_file() or ".git" in path.parts:
            continue
        if path.suffix.lower() not in HINT_FILE_SUFFIXES and path.name != "Dockerfile":
            continue
        try:
            if path.stat().st_size > 512 * 1024:
                continue
            lines = path.read_text(encoding="utf-8", errors="replace").splitlines()
        except OSError:
            continue
        for lineno, line in enumerate(lines, start=1):
            if pattern.search(line):
                # Paths relative to the working directory (the repository
                # root in CI) so they can be found in the pull request diff.
                try:
                    rel = path.relative_to(Path.cwd())
                except ValueError:
                    rel = path.relative_to(root)
                hints.append(f"{rel}:{lineno}: {line.strip()[:160]}")
                if len(hints) >= limit:
                    break
    return hints


# --------------------------------------------------------------------------
# Orchestration
# --------------------------------------------------------------------------

def wait_until_ready(network: str, probe_image: str, app: str, host: str, port: int) -> None:
    deadline = time.monotonic() + READY_TIMEOUT_S
    while time.monotonic() < deadline:
        state = docker("inspect", "--format", "{{.State.Running}}", app, check=False)
        if state.stdout.strip() != "true":
            logs = docker("logs", "--tail", "30", app, check=False)
            raise InfraError("the application container exited during start-up:\n"
                             + (logs.stdout + logs.stderr).strip())
        proc = docker("run", "--rm", "--network", network, "--entrypoint", "bash",
                      probe_image, "-c", f"exec 3<>/dev/tcp/{host}/{port}",
                      timeout=20, check=False)
        if proc.returncode == 0:
            return
        time.sleep(1)
    raise InfraError(f"the application did not accept TCP connections on port {port} "
                     f"within {READY_TIMEOUT_S} seconds")


def run_checks(cfg: ServerConfig, ref_image: str, legacy_image: str, app_image: str,
               build: bool) -> dict:
    if build:
        build_image(ref_image, REPO_ROOT / "reference" / "openssl-3.5")
        build_image(legacy_image, REPO_ROOT / "reference" / "legacy")
        build_image(app_image, cfg.context, cfg.dockerfile)

    run_id = uuid.uuid4().hex[:12]
    network = f"pqproof-{run_id}"
    app = f"pqproof-app-{run_id}"
    host = "app-under-test"
    # --internal: no route to the outside world. The app can only talk to the
    # reference peers on this network.
    docker("network", "create", "--internal", network)
    try:
        docker("run", "--detach", "--name", app, "--network", network,
               "--network-alias", host, "--cap-drop", "ALL",
               "--security-opt", "no-new-privileges", "--pids-limit", "256",
               "--memory", "512m", "--read-only", "--tmpfs", "/tmp", app_image,
               timeout=120)
        started = time.monotonic()
        wait_until_ready(network, ref_image, app, host, cfg.port)
        log(f"application ready after {time.monotonic() - started:.1f}s; running probes")
        started = time.monotonic()

        interop = run_probe(network, ref_image, "reference", host, cfg.port,
                            ["-groups", HYBRID_GROUP])
        fallback = run_probe(network, legacy_image, "legacy", host, cfg.port, [])
        downgrade = run_probe(network, ref_image, "reference", host, cfg.port, [])
        keyshare = run_probe(network, ref_image, "reference", host, cfg.port,
                             ["-groups", f"X25519:{HYBRID_GROUP}"])
        app_logs = docker("logs", "--tail", "50", app, check=False)
        log(f"probes finished in {time.monotonic() - started:.1f}s")
    finally:
        docker("rm", "--force", app, check=False)
        docker("network", "rm", network, check=False)

    checks = [check_interop(interop), check_fallback(fallback),
              check_downgrade(downgrade), check_keyshare_preference(keyshare, cfg.strict)]
    statuses = {c.status for c in checks}
    overall = "fail" if "fail" in statuses else "pass"
    return {
        "tool": "pqproof",
        "scope": "MVP 0: TLS 1.3, X25519MLKEM768, application as server",
        "strict": cfg.strict,
        "overall": overall,
        "checks": [asdict(c) for c in checks],
        "environment": {
            "reference": openssl_version(ref_image),
            "legacy": openssl_version(legacy_image),
        },
        "config_hints": find_config_hints(cfg.context),
        "app_log_tail": (app_logs.stdout + app_logs.stderr).strip()[-4000:],
    }


# --------------------------------------------------------------------------
# Report
# --------------------------------------------------------------------------

ICONS = {"pass": "✅ Pass", "fail": "❌ Fail", "warn": "⚠️ Warning", "error": "⛔ Error"}


def render_markdown(result: dict) -> str:
    out = [REPORT_MARKER, "## pqproof: post-quantum TLS migration check", ""]
    overall = result["overall"]
    if overall == "pass":
        out.append("**Result: ✅ all required checks passed.**")
    elif overall == "fail":
        out.append("**Result: ❌ the migration does not work as required.**")
    else:
        out.append("**Result: ⛔ pqproof could not run the checks.** Nothing was verified.")
    out.append("")
    out.append(f"Scope: {result['scope']}."
               + (" Strict mode is on." if result.get("strict") else ""))
    out.append("")

    if overall == "error":
        out += ["```", result.get("error", "unknown error"), "```", ""]
        return "\n".join(out) + "\n"

    out += ["| Check | Result | What happened |", "| --- | --- | --- |"]
    for c in result["checks"]:
        out.append(f"| {c['title']} | {ICONS[c['status']]} | {c['summary']} |")
    out.append("")

    problems = [c for c in result["checks"] if c["status"] != "pass"]
    for c in problems:
        p = c["probe"]
        client = " ".join(p["client_args"]) or "(default groups)"
        peer = "OpenSSL 3.5" if p["peer"] == "reference" else "OpenSSL 3.0, no PQC"
        out += [f"### {ICONS[c['status']]}: {c['title']}", "", c["details"], ""]
        out.append(f"- Client: {peer}, `s_client {client}`".rstrip())
        out.append(f"- Handshake: {'completed' if p['handshake_ok'] else 'failed'}"
                   + (f", {p['protocol']}, group {p['group']}" if p["handshake_ok"] else ""))
        if p["errors"]:
            out += ["", "<details><summary>Client errors</summary>", "", "```"]
            out += p["errors"][:10]
            out += ["```", "</details>"]
        out.append("")

    if problems and result.get("config_hints"):
        out += ["### Where to look", "",
                "Lines that look like TLS group configuration (found by a text search, so "
                "this list may be incomplete or include unrelated lines):", "", "```"]
        out += result["config_hints"]
        out += ["```", ""]

    env = result["environment"]
    out += [
        "<details><summary>How this was tested</summary>", "",
        f"- Reference peer: {env['reference']}",
        f"- Legacy peer: {env['legacy']}",
        "- The application ran in a container on an internal Docker network with no "
        "outside network access and no secrets.",
        "- The downgrade checks look at which group the server selects for honest clients. "
        "They do not simulate an active attacker on the network.",
        "- Not covered yet: the application as a TLS client, SSH, signatures, and "
        "known-answer tests of key derivation.",
        "", "</details>", "",
    ]
    return "\n".join(out) + "\n"


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--config", default="pqproof.yml", type=Path,
                    help="path to pqproof.yml (default: ./pqproof.yml)")
    ap.add_argument("--json-out", type=Path, help="write the JSON result here")
    ap.add_argument("--markdown-out", type=Path, help="write the Markdown report here")
    ap.add_argument("--ref-image", default="pqproof/reference:openssl-3.5")
    ap.add_argument("--legacy-image", default="pqproof/legacy:openssl-3.0")
    ap.add_argument("--app-image", default=None,
                    help="tag for the application image (default: derived from run)")
    ap.add_argument("--no-build", action="store_true",
                    help="use existing images instead of building them")
    args = ap.parse_args(argv)

    if args.no_build and not args.app_image:
        ap.error("--no-build requires --app-image")
    app_image = args.app_image or f"pqproof/app-under-test:{uuid.uuid4().hex[:12]}"
    try:
        cfg = load_config(args.config)
        result = run_checks(cfg, args.ref_image, args.legacy_image, app_image,
                            build=not args.no_build)
        code = 0 if result["overall"] == "pass" else 1
    except (ConfigError, InfraError) as exc:
        kind = "configuration error" if isinstance(exc, ConfigError) else "error"
        result = {"tool": "pqproof", "overall": "error",
                  "scope": "MVP 0: TLS 1.3, X25519MLKEM768, application as server",
                  "error": f"{kind}: {exc}", "checks": []}
        code = 2

    markdown = render_markdown(result)
    if args.json_out:
        args.json_out.write_text(json.dumps(result, indent=2) + "\n", encoding="utf-8")
    if args.markdown_out:
        args.markdown_out.write_text(markdown, encoding="utf-8")
    sys.stdout.write(markdown)
    summary_path = os.environ.get("GITHUB_STEP_SUMMARY")
    if summary_path:
        with open(summary_path, "a", encoding="utf-8") as fh:
            fh.write(markdown)
    return code


if __name__ == "__main__":
    sys.exit(main())
