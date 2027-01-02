"""The Markdown report posted on the pull request: the verdict and its
checks, the base-branch comparison, the handshake sizes, how the run was
tested and how to reproduce it. Text from the application only reaches it
through pq_text.code_block.

Moved out of pqassay.py unchanged; pqassay.py re-exports every name.
"""

from __future__ import annotations

import re

import autofix
from pq_config import PROFILES, SANDBOX_ROLES
from pq_constants import HYBRID_GROUP, REPORT_MARKER
from pq_result import _is_hybrid, _is_pq
from pq_text import code_block, wrap_hints

__all__ = [
    "ICONS",
    "SYSTEM_OPENSSL_NOTE",
    "CHANGE_NOTES",
    "GROUP_CHANGE_NOTES",
    "_md_text",
    "_comparison_headline",
    "_size_note",
    "_kex_list",
    "_reproduce_section",
    "_render_kat_problem",
    "_handshake_size_section",
    "render_markdown",
]


ICONS = {"pass": "✅ Pass", "fail": "❌ Fail", "warn": "⚠️ Warning", "error": "⛔ Error"}


CHANGE_NOTES = {"new-failure": " (new in this PR)", "fixed": " (fixed by this PR)",
                "new-warning": " (new in this PR)", "warning-cleared": " (fixed by this PR)"}
GROUP_CHANGE_NOTES = {"now-classical": " (now classical: {})",
                      "now-post-quantum": " (now post-quantum: {})",
                      "group-changed": " (now {})"}


def _md_text(name: str) -> str:
    """A group or method name for a table cell: plain name characters only."""
    clean = re.sub(r"[^A-Za-z0-9@._+-]", "", str(name))[:80]
    return f"`{clean}`" if clean else "?"


def _comparison_headline(comparison: dict) -> str:
    if comparison.get("base_overall") == "error":
        return ("Comparison with the base branch: not available, because the checks "
                "could not run on the base branch.")
    counts = comparison.get("counts", {})
    parts = []
    if counts.get("new-failure"):
        parts.append(f"introduces {counts['new-failure']} new failure(s)")
    if counts.get("fixed"):
        parts.append(f"fixes {counts['fixed']} failure(s)")
    if counts.get("still-failing"):
        parts.append(f"leaves {counts['still-failing']} failure(s) that already exist "
                     "on the base branch")
    if counts.get("new-warning"):
        parts.append(f"adds {counts['new-warning']} new warning(s)")
    if counts.get("warning-cleared"):
        parts.append(f"clears {counts['warning-cleared']} warning(s)")
    if counts.get("now-classical"):
        parts.append(f"moves {counts['now-classical']} peer(s) from a post-quantum to a "
                     "classical key exchange")
    if counts.get("now-post-quantum"):
        parts.append(f"moves {counts['now-post-quantum']} peer(s) to a post-quantum key "
                     "exchange")
    if not parts:
        if counts.get("group-changed"):
            return ("Compared with the base branch: no check changed its result; "
                    f"{counts['group-changed']} peer(s) now agree on a different group."
                    + _size_note(comparison))
        return "Compared with the base branch: no check changed its result." + _size_note(comparison)
    return ("Compared with the base branch, this PR " + ", ".join(parts) + "."
            + _size_note(comparison))


def _size_note(comparison: dict) -> str:
    size = comparison.get("handshake_bytes")
    if not size:
        return ""
    verb = "grows" if size["now"] > size["base"] else "shrinks"
    return (f" It {verb} the server's handshake from {size['base']:,} to {size['now']:,} "
            "bytes (OpenSSL 3.5 client, default settings).")


def _kex_list(names: list) -> str:
    """SSH algorithm names chosen by the application, made safe for a code
    span: only the characters SSH algorithm names use are kept."""
    return ",".join(re.sub(r"[^A-Za-z0-9@._+-]", "?", str(name))[:100] for name in names[:40])


def _reproduce_section(result: dict) -> list[str]:
    if not result.get("reproduce"):
        return []
    where = ("From any machine with Docker and Python 3.10 or later that can reach the "
             "endpoint:" if result.get("endpoint") else
             "From the root of your checkout of this pull request (needs Docker and "
             "Python 3.10 or later):")
    return ["<details><summary>Run these checks on your machine</summary>", "",
            where, "", *code_block(result["reproduce"]), "", "</details>", ""]


def _render_kat_problem(c: dict) -> list[str]:
    p = c["probe"]
    out = [f"### {ICONS[c['status']]}: {c['title']}", "", c["details"], "",
           f"- Test vectors: {p['peer_desc']}, {p['passed']} of {p['tested']} passed",
           f"- Harness exit code: {p['app_exit']}"]
    if p["errors"]:
        out += ["", "<details><summary>Failed test vectors</summary>", ""]
        out += code_block(p["errors"][:12])
        out += ["</details>"]
    if p["app_output"]:
        out += ["", "<details><summary>Harness output (stderr)</summary>", ""]
        out += code_block(p["app_output"].splitlines()[-15:])
        out += ["</details>"]
    return out + [""]


def _handshake_size_section(checks: list[dict]) -> list[str]:
    """A collapsed table of the bytes each side sent in the OpenSSL
    handshakes of the TLS server checks, and how much the hybrid key
    exchange adds over the classical one. Empty when no probe counted bytes
    (other roles, or every handshake failed). server.other-ports is left out:
    its probe is a handshake with another port of the application, whose
    certificate and settings can differ, so its size says nothing about the
    port the table describes."""
    rows = [c for c in checks
            if not c["id"].endswith(".other-ports")
            and c["probe"].get("handshake_bytes_written") is not None
            and c["probe"].get("handshake_bytes_read") is not None]
    if not rows:
        return []
    out = ["<details><summary>Handshake size</summary>", "",
           "Bytes of TLS records each side sent until the handshake completed, as the "
           "OpenSSL client counts them (`SSL handshake has read ... and written ...`). The "
           "server's share includes its certificate chain.", "",
           "| Check | Key exchange | Client sent | Server sent |", "| --- | --- | ---: | ---: |"]
    for c in rows:
        p = c["probe"]
        out.append(f"| {c['title']} | {_md_text(p.get('group') or 'unknown')} | "
                   f"{p['handshake_bytes_written']:,} | {p['handshake_bytes_read']:,} |")
    by_id = {c["id"]: c["probe"] for c in rows}
    hybrid, classical = by_id.get("server.interop"), by_id.get("server.fallback")
    if hybrid and classical and _is_hybrid(hybrid.get("group")) \
            and not _is_pq(classical.get("group")):
        out += ["", f"The hybrid handshake ({HYBRID_GROUP}) is "
                f"{hybrid['handshake_bytes_written'] - classical['handshake_bytes_written']:+,} "
                f"bytes from the client and "
                f"{hybrid['handshake_bytes_read'] - classical['handshake_bytes_read']:+,} bytes "
                f"from the server compared with the classical fallback handshake "
                f"({_md_text(classical.get('group') or 'unknown')}). That one comes from the "
                "OpenSSL 3.0 client, whose other extensions differ too, so the difference is "
                "mostly but not only the key shares. A hybrid ClientHello can exceed one TCP "
                "segment (about 1,460 bytes of payload on a 1,500-byte MTU path); the "
                "`go-split-clienthello` peer checks that the server copes with that."]
    out += ["", "</details>", ""]
    return out


# Under the system OpenSSL line: the version shown is only what programs
# that link the system libssl use (found with Caddy on Alpine, which shows
# OpenSSL 3.5.9 but uses Go's crypto/tls).
SYSTEM_OPENSSL_NOTE = ("- The system OpenSSL is what programs that link the system libssl use. "
                       "Go, Java and rustls programs, and the official Node.js builds, bring "
                       "their own TLS library and do not use it.")


def render_markdown(result: dict) -> str:
    endpoint = result.get("endpoint")
    heading = (f"## pqassay: post-quantum check of {endpoint}" if endpoint
               else "## pqassay: post-quantum migration check")
    out = [REPORT_MARKER, heading, ""]
    overall = result["overall"]
    if overall == "pass":
        out.append("**Result: ✅ all required checks passed.**")
    elif overall == "fail" and endpoint:
        out.append("**Result: ❌ the endpoint does not pass the post-quantum checks.**")
    elif overall == "fail":
        out.append("**Result: ❌ the migration does not work as required.**")
    else:
        out.append("**Result: ⛔ pqassay could not run the checks.** Nothing was verified.")
    out.append("")
    comparison = result.get("comparison")
    if comparison and overall != "error":
        out += [_comparison_headline(comparison), ""]
    if result.get("scope"):
        out.append(f"Scope: {result['scope']}."
                   + (" Strict mode is on." if result.get("strict") else "")
                   + (f" Profile: {PROFILES[result['profile']]['label']}."
                      if result.get("profile") in PROFILES else ""))
        out.append("")

    if overall == "error":
        out += [*code_block(wrap_hints(result.get("error", "unknown error"))), ""]
        for _, key, who in SANDBOX_ROLES:
            sandbox = result.get("environment", {}).get(key)
            if sandbox:
                out += [f"Container restrictions lifted for {who} by its configuration: "
                        f"{sandbox}.",
                        ""]
        out += _reproduce_section(result)
        return "\n".join(out) + "\n"

    changes = comparison.get("changes", {}) if comparison else {}
    if changes:
        out += ["| Check | Result | Base branch | Parameters | What happened |",
                "| --- | --- | --- | --- | --- |"]
        for c in result["checks"]:
            entry = changes.get(c["id"], {})
            before = ICONS.get(entry.get("base"), "not run")
            note = CHANGE_NOTES.get(entry.get("warning_change") or entry.get("change"), "")
            if entry.get("group_change"):
                # Group names come from the reference peers' own output.
                before += f", {_md_text(entry['base_group'])}"
                note += GROUP_CHANGE_NOTES[entry["group_change"]].format(
                    _md_text(entry["head_group"]))
            out.append(f"| {c['title']} | {ICONS[c['status']]}{note} | {before} | "
                       f"{c.get('level') or '-'} | {c['summary']} |")
    else:
        out += ["| Check | Result | Parameters | What happened |", "| --- | --- | --- | --- |"]
        for c in result["checks"]:
            out.append(f"| {c['title']} | {ICONS[c['status']]} | {c.get('level') or '-'} | "
                       f"{c['summary']} |")
    out.append("")

    problems = [c for c in result["checks"] if c["status"] != "pass"]
    for c in problems:
        p = c["probe"]
        if p["role"] == "kat":
            out += _render_kat_problem(c)
            continue
        if p["role"] == "load-balancer":
            out += [f"### {ICONS[c['status']]}: {c['title']}", "", c["details"], ""]
            continue
        app_is_client = p["role"] in ("client", "ssh-client")
        peer_kind = "Server" if app_is_client else "Client"
        ssh = p["role"].startswith("ssh-")
        out += [f"### {ICONS[c['status']]}: {c['title']}", "", c["details"], ""]
        out.append(f"- Reference {peer_kind.lower()}: {p['peer_desc']}")
        if ssh:
            if p["handshake_ok"]:
                out.append(f"- Key exchange: completed, {p['group']}")
            else:
                out.append("- Key exchange: failed"
                           + (f" after agreeing on {p['group']}" if p["group"] else ""))
            if p.get("server_kex"):
                out.append(f"- Server offered: `{_kex_list(p['server_kex'])}`")
            if p.get("client_kex"):
                out.append(f"- Application offered: `{_kex_list(p['client_kex'])}`")
        else:
            if p.get("peer_version"):
                out.append(f"- Peer version: {p['peer_version']}")
            out.append(f"- Handshake: {'completed' if p['handshake_ok'] else 'failed'}"
                       + (f", {p['protocol']}, group {p['group']}" if p["handshake_ok"] else ""))
        if app_is_client and p["app_exit"] is not None:
            out.append(f"- Application exit code: {p['app_exit']}")
        if p["errors"]:
            out += ["", f"<details><summary>{peer_kind} errors</summary>", ""]
            out += code_block(p["errors"][:10])
            out += ["</details>"]
        if app_is_client and p["app_output"]:
            out += ["", "<details><summary>Application output</summary>", ""]
            out += code_block(p["app_output"].splitlines()[-15:])
            out += ["</details>"]
        out.append("")

    if result.get("server_name_hints"):
        out += ["### Server names not tested", "",
                "These configuration lines list only classical key exchange, but every probe "
                "got a post-quantum one under the one server name tested. A server that picks "
                "its TLS settings by name (SNI), or a client that picks its settings by the "
                "name it connects to (an ssh_config Host block), may use them for real host "
                "names (found by a text search, so they may also be unrelated):", ""]
        out += code_block(result["server_name_hints"])
        out += [""]
    if problems and result.get("config_hints"):
        out += ["### Where to look", "",
                "Lines that look like key exchange configuration (found by a text search, so "
                "this list may be incomplete or include unrelated lines):", ""]
        out += code_block(result["config_hints"])
        out += [""]
    if problems:
        out += autofix.render(result.get("fixes"))

    out += _handshake_size_section(result["checks"])
    env = result["environment"]
    labels = {"reference": "Reference TLS peer", "legacy": "Legacy TLS peer",
              "openssh-10": "SSH client", "openssh-9.6": "SSH client",
              "openssh-8.9": "SSH client", "kat_vectors": "Known-answer test vectors",
              "pqassay": "pqassay version", "controls": "Known-answer controls",
              "server_app_openssl": "System OpenSSL in the application image (server)",
              "client_app_openssl": "System OpenSSL in the application image (client)",
              "server_sandbox": "Container restrictions lifted for the server by its "
                                "configuration",
              "ssh_server_sandbox": "Container restrictions lifted for the SSH server by "
                                    "its configuration",
              "server_env": "Environment variables set for the server by pqassay.yml",
              "services": "Services started next to the application by pqassay.yml",
              "server_command": "Server command set by pqassay.yml",
              "server_app_gnutls": "GnuTLS in the application image (server)",
              "client_app_gnutls": "GnuTLS in the application image (client)",
              "server_app_java": "Java runtime in the application image (server)",
              "client_app_java": "Java runtime in the application image (client)",
              "server_app_go": "Go program the application container starts (server)",
              "client_app_go": "Go program the application container starts (client)",
              "server_app_rust": "Rust program the application container starts (server)",
              "client_app_rust": "Rust program the application container starts (client)",
              "server_app_erlang": "Erlang/OTP in the application image (server)",
              "client_app_erlang": "Erlang/OTP in the application image (client)",
              "client_key_shares": "Client key shares",
              "server_alpn": "Client with ALPN (as browsers send it)",
              "server_split_records": "Client with the ClientHello in several TLS records",
              "server_other_ports": "Other listening ports (TLS server)",
              "ssh_server_other_ports": "Other listening ports (SSH server)"}
    out += ["<details><summary>How this was tested</summary>", ""]
    for key, value in env.items():
        if key == "peers":
            out.append(f"- Peer matrix: {', '.join(sorted(set(value.values())))}")
        elif key == "ssh_peers":
            out.append(f"- SSH peer matrix: {', '.join(sorted(set(value.values())))}")
        elif key == "reference_images":
            out.append("- Reference images: " + ", ".join(
                f"{name} `{source}`" for name, source in sorted(value.items())))
        elif key == "app_images":
            out.append("- Prebuilt application image: " + ", ".join(
                f"{name} `{source}`" for name, source in sorted(value.items())))
        else:
            out.append(f"- {labels.get(key, key)}: {value}")
    if any(key.endswith("_app_openssl") for key in env):
        out.append(SYSTEM_OPENSSL_NOTE)
    out += [
        (f"- The checks connected to the live endpoint {result['endpoint']} from the "
         "machine running pqassay. No malformed handshakes were sent, so the "
         "invalid-key-share check is left out." if result.get("endpoint") else
         "- The application ran in a container on an internal Docker network with no "
         "outside network access and no secrets."),
        "- The downgrade checks look at which key exchange honest peers end up with. "
        "They do not simulate an active attacker on the network.",
        "- Certificates: the chain the server sends to a client without ML-DSA is "
        "checked (expiry, weak keys and signatures, ECDSA P-256 CA keys), unless it is a "
        "single self-signed certificate. For ML-DSA, the handshake signature is "
        "checked; ML-DSA certificate chains are not validated. Client certificates are "
        "tested only with `client-certificate: required` (mutual TLS).",
    ]
    if "kat_vectors" not in env:
        out.append("- Known-answer tests of ML-KEM and X25519 run only when pqassay.yml "
                   "has a `kat:` harness.")
    out += ["", "</details>", ""]
    out += _reproduce_section(result)
    return "\n".join(out) + "\n"
