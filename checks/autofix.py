#!/usr/bin/env python3
"""Verified configuration fixes for a failed pqassay run.

When checks fail, this module looks for key exchange configuration lines it
knows how to rewrite (nginx ssl_ecdh_curve, Apache SSLOpenSSLConfCmd, HAProxy
curves, Caddy curves, Envoy ecdh_curves, Traefik/Go CurvePreferences, Node
ecdhCurve, Python set_ecdh_curve, Java jdk.tls.namedGroups, Erlang/Elixir
supported_groups, PostgreSQL ssl_groups, OpenSSL group lists in C and
openssl.cnf, OpenSSH KexAlgorithms), and proposes a change.

A change is only offered as a fix after it was verified: pqassay applies it to
a copy of the code under test, rebuilds the application and runs every check
again. The fix is "verified" only if the run then passes and no check that
passed before got worse. Otherwise the report says that no verified fix was
found. Nothing is ever committed; the result is a patch in the report and,
where the workflow may comment, GitHub suggested changes (suggest.py).

Rewrites are deliberately conservative: a value is only rewritten when every
name in it is a known group or algorithm name and it uses no advanced syntax
(OpenSSL "?", "*", "-" or DEFAULT, OpenSSH "+", "-", "^"). Anything else is
left alone, so the fix never drops a setting pqassay does not understand.
"""

from __future__ import annotations

import difflib
import json
import re
import shlex
import shutil
import tempfile
import time
from dataclasses import asdict, dataclass, replace
from pathlib import Path, PurePosixPath
from typing import Callable

import cargo_bump
import dep_bump
import image_bump
import tls_library
from dockerops import BASE_REGISTRIES
from pq_config import _inside
from pq_constants import HINT_FILE_NAMES, HINT_FILE_SUFFIXES
from pq_errors import ConfigError, InfraError
from pq_result import REPORTED_ONLY_ON_FAILURE, judged_absent
from pq_hints import is_pqassay_config
from pq_text import code_block, wrap_hints

# Most changes proposed in one run; more than this means pqassay is probably
# matching something it should not.
MAX_CHANGES = 8
# Never start a verification run unless at least this much of the overall
# time limit is left beyond the estimated run time.
SAFETY_MARGIN_S = 30


@dataclass
class Change:
    """Replace lines start_line..end_line (1-based, inclusive) of path."""

    path: str            # relative to the source root, "/" separated
    start_line: int
    end_line: int
    old: list[str]
    new: list[str]
    template: str        # id of the template that produced it
    explanation: str
    # Second choice, tried only if the change does not verify: the same
    # OpenSSL group list without group tuples, for stacks that parse the
    # list syntax but not tuples (BoringSSL).
    alternative: list[str] | None = None
    # The explanation that goes with the alternative, when it is not the
    # same change written another way (Python: remove set_ecdh_curve).
    alternative_explanation: str | None = None
    # Base image upgrades (image_bump.py): registry names to look the new
    # image up under, when the line pins a digest that must be replaced.
    lookup: list[str] | None = None
    # Library upgrades (dep_bump.py): the pin to look up on PyPI; new holds
    # a placeholder until then.
    pending: dict | None = None


# --------------------------------------------------------------------------
# Group name tables
# --------------------------------------------------------------------------

# OpenSSL TLS group names, lower-cased; aliases of P-256 etc. included.
OPENSSL_PQ = {"x25519mlkem768", "secp256r1mlkem768", "secp384r1mlkem1024",
              "x448mlkem1024", "mlkem512", "mlkem768", "mlkem1024"}
OPENSSL_CLASSICAL = {
    "x25519", "x448", "secp256r1", "prime256v1", "p-256", "secp384r1", "p-384",
    "secp521r1", "p-521", "ffdhe2048", "ffdhe3072", "ffdhe4096", "ffdhe6144",
    "ffdhe8192", "brainpoolp256r1tls13", "brainpoolp384r1tls13",
    "brainpoolp512r1tls13", "brainpoolp256r1", "brainpoolp384r1", "brainpoolp512r1",
}
P256_NAMES = {"secp256r1", "prime256v1", "p-256"}


HYBRID = "X25519MLKEM768"


def fix_openssl_groups(value: str, spaced: bool = True, prefer: str = HYBRID,
                       flat: bool = False) -> str | None:
    """A fixed OpenSSL group list ("X25519MLKEM768 / X25519:P-256" style),
    or None if the value is already fine or uses syntax pqassay leaves alone.

    The hybrid group goes first, in its own tuple, so servers prefer it and
    clients send its key share; the classical groups the list had stay in
    the second tuple, with X25519 and P-256 added if missing (most legacy
    clients offer one of the two). With a policy group (pqassay.yml
    require-group), that group goes first and X25519MLKEM768 follows it in
    the same tuple, so policy peers get the required group and everyone else
    still gets a hybrid one.
    """
    tokens = [t for t in re.split(r"\s*[:/]\s*", value.strip())]
    if not tokens or any(not t for t in tokens):
        return None
    lowered = [t.lower() for t in tokens]
    if any(t not in OPENSSL_PQ | OPENSSL_CLASSICAL for t in lowered):
        return None  # unknown name, DEFAULT, or ?/*/- prefixes
    pq = [t for t in tokens if t.lower() in OPENSSL_PQ]
    classical = [t for t in tokens if t.lower() in OPENSSL_CLASSICAL]
    first = [prefer]
    if prefer.lower() != HYBRID.lower():
        first.append(HYBRID)
    first += [t for t in pq if t.lower() not in {f.lower() for f in first}]
    second = list(classical)
    if "x25519" not in lowered:
        second.insert(0, "X25519")
    if not P256_NAMES & set(lowered):
        second.append("P-256")
    # flat: one plain list, for TLS stacks that take OpenSSL's list syntax
    # but not its group tuples (BoringSSL, so Bun, Envoy's string options).
    sep = ":" if flat else " / " if spaced else "/"
    fixed = ":".join(first) + sep + ":".join(second)
    if _norm(fixed) == _norm(value):
        return None
    return fixed


def _norm(value: str) -> str:
    return re.sub(r"\s+", "", value).lower()


# Go crypto/tls CurveID constants (also Traefik curvePreferences names).
GO_PQ = ["X25519MLKEM768", "SecP256r1MLKEM768", "SecP384r1MLKEM1024"]
GO_CLASSICAL = ["X25519", "CurveP256", "CurveP384", "CurveP521"]


def fix_name_list(names: list[str], known_pq: list[str], known_classical: list[str],
                  hybrid: str, x25519: str, p256: str,
                  case_insensitive: bool = False) -> list[str] | None:
    """Put the hybrid group first and keep X25519 and P-256 for fallback.

    Works on a flat list of names in the stack's own spelling. Returns None
    if the list already starts with the hybrid group and has both classical
    groups, or if it contains a name pqassay does not know."""
    key = (lambda s: s.lower()) if case_insensitive else (lambda s: s)
    known = {key(n) for n in known_pq + known_classical}
    if not names or any(key(n) not in known for n in names):
        return None
    rest = [n for n in names if key(n) != key(hybrid)]
    fixed = [hybrid] + rest
    keys = {key(n) for n in fixed}
    if key(x25519) not in keys:
        pq_count = sum(1 for n in fixed if key(n) in {key(p) for p in known_pq})
        fixed.insert(pq_count, x25519)
    if key(p256) not in {key(n) for n in fixed}:
        fixed.append(p256)
    if fixed == names:
        return None
    return fixed


# OpenSSH key exchange names.
SSH_HYBRID = "mlkem768x25519-sha256"
SSH_SNTRUP = "sntrup761x25519-sha512@openssh.com"
SSH_PQ = {"mlkem768x25519-sha256", "mlkem768nistp256-sha256", "mlkem1024nistp384-sha384",
          "sntrup761x25519-sha512", "sntrup761x25519-sha512@openssh.com"}
SSH_ECDH = {"curve25519-sha256", "curve25519-sha256@libssh.org", "ecdh-sha2-nistp256",
            "ecdh-sha2-nistp384", "ecdh-sha2-nistp521"}
SSH_NAME_RE = re.compile(r"[a-z0-9][a-z0-9@._-]*")


def fix_ssh_kex(value: str) -> str | None:
    """Hybrid ML-KEM first, then the other post-quantum methods (sntrup761
    added if missing), then the classical ones; curve25519-sha256 added when
    no ECDH fallback is left."""
    if not value or value[0] in "+-^":
        return None  # relative to the default list: leave alone
    names = value.split(",")
    if any(not SSH_NAME_RE.fullmatch(n) for n in names):
        return None
    pq = [n for n in names if n in SSH_PQ and n != SSH_HYBRID]
    if not any(n.startswith("sntrup761x25519-sha512") for n in pq):
        # Post-quantum for OpenSSH 8.5-9.8 clients, which lack ML-KEM. The
        # @openssh.com name is the one every OpenSSH since 8.5 knows.
        pq.append(SSH_SNTRUP)
    classical = [n for n in names if n not in SSH_PQ]
    if not any(n in SSH_ECDH for n in classical):
        classical = ["curve25519-sha256", "curve25519-sha256@libssh.org"] + classical
    fixed = ",".join([SSH_HYBRID] + pq + classical)
    return None if fixed == value else fixed


# --------------------------------------------------------------------------
# Line templates
# --------------------------------------------------------------------------

# A template looks at one line (with the whole file for context) and returns
# (first line index, last line index, replacement lines, explanation) or None.
Match = tuple[int, int, list[str], str]
Template = Callable[..., "Match | None"]

COMMENT_PREFIXES = ("#", "//", "/*", "*", ";", "--", "%")


def _is_comment(line: str) -> bool:
    stripped = line.lstrip()
    if re.match(r"#\s*define\s", stripped):
        return False  # C preprocessor, not a shell or config comment
    if stripped.startswith("//go:debug "):
        return False  # a Go build directive, not a comment
    return stripped.startswith(COMMENT_PREFIXES)


def _openssl_value_line(regex: re.Pattern, explanation: str,
                        quote_always: bool = False, quote_char: str = '"') -> Template:
    """Lines of the form <prefix><optional quote><OpenSSL group list><same quote><rest>.
    With quote_always, an unquoted value gets quote_char quotes."""
    def template(lines: list[str], i: int, path: Path,
                 prefer: str = HYBRID, flat: bool = False) -> Match | None:
        m = regex.match(lines[i])
        if not m:
            return None
        quote = m.group("q") or ""
        fixed = fix_openssl_groups(m.group("v"), spaced=bool(quote) or quote_always,
                                   prefer=prefer, flat=flat)
        if fixed is None:
            return None
        if quote_always and not quote:
            quote = quote_char
        new = f"{m.group('pre')}{quote}{fixed}{quote}{m.group('post')}"
        return i, i, [new], explanation
    return template


EXPLAIN_OPENSSL = ("Put X25519MLKEM768 first in its own group tuple, so it is preferred and "
                   "its key share is sent, and keep the classical groups (with X25519 and "
                   "P-256) for clients without post-quantum support.")

NGINX = _openssl_value_line(re.compile(
    r'^(?P<pre>\s*ssl_ecdh_curve\s+)(?P<q>"?)(?P<v>[^";\s][^";]*?)(?P=q)(?P<post>\s*;.*)$'),
    "nginx: " + EXPLAIN_OPENSSL, quote_always=True)
NGINX_CONF_COMMAND = _openssl_value_line(re.compile(
    r'^(?P<pre>\s*ssl_conf_command\s+(?:Groups|Curves)\s+)(?P<q>"?)(?P<v>[^";\s][^";]*?)'
    r'(?P=q)(?P<post>\s*;.*)$'), "nginx: " + EXPLAIN_OPENSSL, quote_always=True)
# The groups nginx offers the application it proxies to (proxy_pass https://).
NGINX_PROXY_CONF_COMMAND = _openssl_value_line(re.compile(
    r'^(?P<pre>\s*proxy_ssl_conf_command\s+(?:Groups|Curves)\s+)(?P<q>"?)(?P<v>[^";\s][^";]*?)'
    r'(?P=q)(?P<post>\s*;.*)$'),
    "nginx (connections to the proxied application): "
    + EXPLAIN_OPENSSL.replace("for clients without", "for backend servers without"),
    quote_always=True)


# postgresql.conf (PostgreSQL 18+): ssl_groups = '<OpenSSL group list>'.
# String values with spaces need single quotes there.
_POSTGRES_SSL_GROUPS = _openssl_value_line(re.compile(
    r"^(?P<pre>\s*ssl_groups\s*=?\s*)(?P<q>'?)(?P<v>[^'#\s][^'#]*?)(?P=q)(?P<post>\s*(?:#.*)?)$"),
    "PostgreSQL (18+): " + EXPLAIN_OPENSSL, quote_always=True, quote_char="'")


def _postgres_ssl_groups(lines: list[str], i: int, path: Path,
                         prefer: str = HYBRID, flat: bool = False) -> Match | None:
    if path.suffix.lower() != ".conf" or path.name == "nginx.conf":
        return None
    return _POSTGRES_SSL_GROUPS(lines, i, path, prefer, flat)


# PostgreSQL 18's built-in ssl_groups (postgres --describe-config, 18.7). It
# replaces OpenSSL's defaults, so a server that never sets ssl_groups offers
# no hybrid group even on OpenSSL 3.5.
POSTGRES_DEFAULT_GROUPS = "X25519:prime256v1"
POSTGRES_SSL_ON_RE = re.compile(r"^\s*ssl\s*=?\s*'?(?:on|true|yes|1)'?\s*(?:#.*)?$", re.I)
# Settings only postgresql.conf has: a file with "ssl = on" (Dovecot has
# one too) is taken for postgresql.conf only by its name or one of these.
POSTGRES_CONF_RE = re.compile(
    r"^\s*(?:ssl_cert_file|ssl_key_file|ssl_min_protocol_version|listen_addresses|"
    r"shared_buffers|max_connections)\s*=", re.M)
POSTGRES_GROUPS_SET_RE = re.compile(r"^\s*(?:ssl_groups|ssl_ecdh_curve)\b", re.M)


def _postgres_ssl_groups_default(lines: list[str], i: int, path: Path,
                                 prefer: str = HYBRID, flat: bool = False) -> Match | None:
    """postgresql.conf with "ssl = on" and no ssl_groups -> add ssl_groups
    after the ssl line: PostgreSQL 18's default leaves the hybrid out. A
    file with ssl_ecdh_curve is PostgreSQL 17 or older, which has no
    ssl_groups, and is left alone."""
    if path.suffix.lower() != ".conf" or not POSTGRES_SSL_ON_RE.match(lines[i]):
        return None
    text = "\n".join(lines)
    if not (path.name.startswith("postgresql") or POSTGRES_CONF_RE.search(text)):
        return None
    if POSTGRES_GROUPS_SET_RE.search(text):
        return None
    fixed = fix_openssl_groups(POSTGRES_DEFAULT_GROUPS, spaced=True, prefer=prefer, flat=flat)
    if fixed is None:
        return None
    return i, i, [lines[i], f"ssl_groups = '{fixed}'"], (
        "PostgreSQL 18: ssl_groups is not set, and its default (X25519:prime256v1) replaces "
        "OpenSSL's own defaults, so the hybrid group is left out. Set it: " + EXPLAIN_OPENSSL)

# PostgreSQL settings given on the command line (postgres -c NAME=VALUE or
# --NAME=VALUE), as the official image's CMD and compose files often do.
POSTGRES_ARG_RE = re.compile(r"^(?:-c|--)?(?P<name>ssl|ssl_groups|ssl_ecdh_curve)=(?P<v>.*)$")
POSTGRES_ON_VALUES = {"on", "true", "yes", "1"}
# FROM the official postgres image (any registry or mirror), final stage or not.
POSTGRES_IMAGE_RE = re.compile(r"^\s*FROM\s+(?:--\S+\s+)*(?:\S*/)?postgres(?::|@|\s|$)",
                               re.IGNORECASE)
DOCKERFILE_EXEC_RE = re.compile(r"^(?P<pre>\s*(?:CMD|ENTRYPOINT)\s+)(?P<json>\[.*\])\s*$",
                                re.IGNORECASE)


def _postgres_settings(args: list[str]) -> dict[str, tuple[int, str]]:
    """{setting: (index of the argument holding its value, value)} for the
    ssl settings in a postgres argument list ("-c", "ssl=on" or
    "-cssl=on" or "--ssl=on")."""
    found = {}
    for i, arg in enumerate(args):
        text = arg[2:] if arg.startswith("-c") and arg != "-c" else arg
        if i > 0 and args[i - 1] == "-c":
            text = arg
        elif not (arg.startswith("--") or arg.startswith("-c")):
            continue
        m = POSTGRES_ARG_RE.match(text.strip("'\""))
        if m:
            found[m.group("name")] = (i, m.group("v"))
    return found


def _postgres_fixed_args(args: list[str], prefer: str, flat: bool,
                         from_postgres: bool = False) -> list[str] | None:
    """The postgres arguments with a hybrid ssl_groups, or None. Only for
    commands that run postgres with ssl on; ssl_ecdh_curve means PostgreSQL
    17 or older, which has no ssl_groups, and is left alone. from_postgres:
    the Dockerfile builds on the official postgres image, whose entrypoint
    runs postgres with a CMD that starts with an option ("-c", ...)."""
    if not any(Path(a).name == "postgres" for a in args) and not (
            from_postgres and args and args[0].startswith("-")):
        return None
    settings = _postgres_settings(args)
    ssl = settings.get("ssl")
    if ssl is None or ssl[1].strip("'\"").lower() not in POSTGRES_ON_VALUES:
        return None
    if "ssl_ecdh_curve" in settings:
        return None
    # No spaces: the value must stay one argument in a shell command too.
    if "ssl_groups" in settings:
        index, value = settings["ssl_groups"]
        fixed = fix_openssl_groups(value.strip("'\""), spaced=False, prefer=prefer, flat=flat)
        if fixed is None:
            return None
        out = list(args)
        out[index] = out[index].replace(value, fixed)
        return out
    fixed = fix_openssl_groups(POSTGRES_DEFAULT_GROUPS, spaced=False, prefer=prefer, flat=flat)
    if fixed is None:
        return None
    index = ssl[0] + 1
    return [*args[:index], "-c", f"ssl_groups={fixed}", *args[index:]]


EXPLAIN_POSTGRES_COMMAND = (
    "PostgreSQL 18: the command line turns ssl on, and ssl_groups (not set, or set "
    "without the hybrid) replaces OpenSSL's own defaults; its default, "
    "X25519:prime256v1, leaves the hybrid group out. " + EXPLAIN_OPENSSL)


def _postgres_command_ssl_groups(lines: list[str], i: int, path: Path,
                                 prefer: str = HYBRID, flat: bool = False) -> Match | None:
    """postgres started with -c ssl=on on its command line: a Dockerfile's
    exec-form CMD or ENTRYPOINT, or a one-line shell command (a shell form
    CMD, a script, a compose command) -> set ssl_groups there too."""
    line = lines[i]
    if "ssl" not in line:
        return None
    m = DOCKERFILE_EXEC_RE.match(line)
    if m and (path.name == "Dockerfile" or path.name.endswith(".Dockerfile")):
        try:
            args = json.loads(m.group("json"))
        except ValueError:
            return None
        if not isinstance(args, list) or not all(isinstance(a, str) for a in args):
            return None
        from_postgres = any(POSTGRES_IMAGE_RE.match(l) for l in lines[:i])
        fixed = _postgres_fixed_args(args, prefer, flat, from_postgres)
        if fixed is None:
            return None
        return i, i, [m.group("pre") + json.dumps(fixed)], EXPLAIN_POSTGRES_COMMAND
    dockerfile = path.name == "Dockerfile" or path.name.endswith(".Dockerfile")
    if not (dockerfile or path.suffix.lower() in (".sh", ".yml", ".yaml")):
        return None
    if line.rstrip().endswith("\\") or (i > 0 and lines[i - 1].rstrip().endswith("\\")):
        return None  # continued lines: left alone rather than half-parsed
    try:
        args = shlex.split(line, comments=True)
    except ValueError:
        return None
    fixed = _postgres_fixed_args(args, prefer, flat)
    if fixed is None:
        return None
    # Change only the setting's text, so quoting and spacing stay the
    # user's own.
    settings = _postgres_settings(args)
    if "ssl_groups" in settings:
        old = settings["ssl_groups"][1].strip("'\"")
        new_value = _postgres_settings(fixed)["ssl_groups"][1]
        if line.count(old) != 1:
            return None
        return i, i, [line.replace(old, new_value)], EXPLAIN_POSTGRES_COMMAND
    ssl_text = args[settings["ssl"][0]]
    at = line.find(ssl_text)
    if at < 0 or line.count(ssl_text) != 1:
        return None
    end = at + len(ssl_text)
    added = _postgres_settings(fixed)["ssl_groups"][1]
    return i, i, [f"{line[:end]} -c ssl_groups={added}{line[end:]}"], EXPLAIN_POSTGRES_COMMAND


# OpenLDAP: TLSECName (slapd.conf) and olcTLSECName (cn=config LDIF) hand
# their value to OpenSSL as the group list. slapd.conf splits arguments on
# spaces, so a value with spaces needs double quotes; an LDIF value runs to
# the end of the line ("olcTLSECName::" is base64 and left alone).
EXPLAIN_OPENLDAP = ("OpenLDAP: " + EXPLAIN_OPENSSL + " Removing it also works: OpenSSL 3.5's "
                    "defaults include the hybrid group.")
_SLAPD_TLS_ECNAME = _openssl_value_line(re.compile(
    r'^(?P<pre>\s*TLSECName\s+)(?P<q>"?)(?P<v>[^"#\s][^"#]*?)(?P=q)(?P<post>\s*)$'),
    EXPLAIN_OPENLDAP, quote_always=True)
_LDIF_TLS_ECNAME = _openssl_value_line(re.compile(
    r"^(?P<pre>olcTLSECName:[ \t]*)(?P<q>)(?P<v>[^:\s].*?)(?P<post>\s*)$"), EXPLAIN_OPENLDAP)


def _openldap_tls_ecname(lines: list[str], i: int, path: Path,
                         prefer: str = HYBRID, flat: bool = False) -> Match | None:
    suffix = path.suffix.lower()
    if suffix == ".conf" and path.name != "nginx.conf":
        return _SLAPD_TLS_ECNAME(lines, i, path, prefer, flat)
    if suffix == ".ldif":
        return _LDIF_TLS_ECNAME(lines, i, path, prefer, flat)
    return None


# Dovecot (2.3 and 2.4): ssl_curve_list = <OpenSSL group list>, which
# Dovecot hands to OpenSSL. A value runs to the end of the line or a "#";
# quotes are optional. Only .conf files (dovecot.conf, conf.d/10-ssl.conf).
EXPLAIN_DOVECOT = ("Dovecot: " + EXPLAIN_OPENSSL + " Removing ssl_curve_list also works: "
                   "OpenSSL 3.5's defaults include the hybrid group.")
_DOVECOT_CURVE_LIST = _openssl_value_line(re.compile(
    r'^(?P<pre>\s*ssl_curve_list\s*=\s*)(?P<q>"?)(?P<v>[^"#\s][^"#]*?)(?P=q)'
    r'(?P<post>\s*(?:#.*)?)$'), EXPLAIN_DOVECOT)


def _dovecot_curve_list(lines: list[str], i: int, path: Path,
                        prefer: str = HYBRID, flat: bool = False) -> Match | None:
    if path.suffix.lower() != ".conf" or path.name == "nginx.conf":
        return None
    return _DOVECOT_CURVE_LIST(lines, i, path, prefer, flat)


# Perl IO::Socket::SSL: SSL_ecdh_curve takes one curve name or, with a ":",
# an OpenSSL group list (SSL_CTX_set1_groups_list). The fixed value always
# has a ":", so it takes the list path.
PERL_ECDH_CURVE = _openssl_value_line(re.compile(
    r"""^(?P<pre>.*\bSSL_ecdh_curve['"]?\s*=>\s*)(?P<q>['"])(?P<v>[^'"\s][^'"]*?)(?P=q)"""
    r"(?P<post>.*)$"),
    "Perl IO::Socket::SSL: " + EXPLAIN_OPENSSL + " Removing SSL_ecdh_curve also works: "
    "OpenSSL 3.5's defaults include the hybrid group.")


NGINX_PROTOCOLS_RE = re.compile(
    r"^(?P<pre>\s*(?P<proxy>proxy_)?ssl_protocols\s+)(?P<v>[^;]*?)(?P<post>\s*;.*)$")


def _nginx_ssl_protocols(lines: list[str], i: int, path: Path,
                         prefer: str = HYBRID) -> Match | None:
    """nginx ssl_protocols (clients) or proxy_ssl_protocols (the proxied
    application) without TLSv1.3 -> add it, keep the rest."""
    m = NGINX_PROTOCOLS_RE.match(lines[i])
    if not m:
        return None
    protocols = m.group("v").split()
    if not protocols or "TLSv1.3" in protocols or any(
            not re.fullmatch(r"SSLv[23]|TLSv1(?:\.[0-3])?", p) for p in protocols):
        return None  # already there, or a variable/unknown token: leave it
    new = f"{m.group('pre')}{' '.join(protocols + ['TLSv1.3'])}{m.group('post')}"
    if m.group("proxy"):
        return i, i, [new], (
            "nginx: post-quantum key exchange exists only in TLS 1.3, and "
            "proxy_ssl_protocols leaves it out of the connections to the proxied "
            "application. Add TLSv1.3; the versions already listed keep working for older "
            "backend servers.")
    return i, i, [new], (
        "nginx: post-quantum key exchange exists only in TLS 1.3, and ssl_protocols leaves "
        "it out. Add TLSv1.3; the versions already listed keep working for older clients.")


# Redis / Valkey (redis.conf): tls-protocols lists the enabled versions,
# space-separated, quoted when there are several.
REDIS_PROTOCOLS_RE = re.compile(
    r'^(?P<pre>\s*tls-protocols\s+)(?P<q>"?)(?P<v>[^"#]*?)(?P=q)(?P<post>\s*(?:#.*)?)$')


def _redis_tls_protocols(lines: list[str], i: int, path: Path,
                         prefer: str = HYBRID) -> Match | None:
    """Redis/Valkey tls-protocols without TLSv1.3 -> add it, keep the rest."""
    if path.suffix.lower() != ".conf" or path.name == "nginx.conf":
        return None
    m = REDIS_PROTOCOLS_RE.match(lines[i])
    if not m:
        return None
    protocols = m.group("v").split()
    if not protocols or "TLSv1.3" in protocols or any(
            not re.fullmatch(r"TLSv1(?:\.[0-2])?", p) for p in protocols):
        return None
    return i, i, [f'{m.group("pre")}"{" ".join(protocols + ["TLSv1.3"])}"{m.group("post")}'], (
        "Redis/Valkey: post-quantum key exchange exists only in TLS 1.3, and tls-protocols "
        "leaves it out. Add TLSv1.3; the versions already listed keep working for older "
        "clients.")


# Hybrid key exchange needs TLS 1.3: a TLS 1.2 maximum turns it off for every
# client, whatever the group list says.
OPENSSL_MAX_PROTO_RE = re.compile(
    r"^(?P<pre>.*\bSSL(?:_CTX)?_set_max_proto_version\s*\(\s*[^,]+?,\s*)"
    r"(?:TLS1_2_VERSION|TLS1_1_VERSION|TLS1_VERSION)(?P<post>\s*\).*)$")
C_SOURCE_SUFFIXES = {".c", ".h", ".cc", ".cpp", ".hpp"}


def _openssl_max_proto_version(lines: list[str], i: int, path: Path,
                               prefer: str = HYBRID) -> Match | None:
    if path.suffix.lower() not in C_SOURCE_SUFFIXES:
        return None
    m = OPENSSL_MAX_PROTO_RE.match(lines[i])
    if not m:
        return None
    # A branch of a conditional expression sets one version picked by the
    # configuration, not a fixed cap: haproxy's ssl_sock.c has one setter
    # per 'ssl-min-ver'/'ssl-max-ver' value ("c == SET_MAX ? ..._max_...(v)
    # : ..._min_...(v)"), and rewriting them made every configured version
    # mean TLS 1.3. (A minimum and a maximum of TLS 1.2 in a row is a real
    # cap: examples/broken-tls12-only.)
    if re.search(r"\?|^\s*:", m.group("pre")):
        return None
    return i, i, [f"{m.group('pre')}TLS1_3_VERSION{m.group('post')}"], (
        "OpenSSL: post-quantum key exchange needs TLS 1.3, and this caps the connection at "
        "an older version. Allow TLS 1.3; the minimum version still lets TLS 1.2 clients in.")


def _apache(lines: list[str], i: int, path: Path,
            prefer: str = HYBRID, flat: bool = False) -> Match | None:
    m = re.match(r'^(?P<pre>\s*SSLOpenSSLConfCmd\s+(?:Groups|Curves)\s+)'
                 r'(?:"(?P<qv>[^"]+)"|(?P<v>[^\s"]+))(?P<post>.*)$', lines[i])
    if not m:
        return None
    fixed = fix_openssl_groups(m.group("qv") or m.group("v"), prefer=prefer, flat=flat)
    if fixed is None:
        return None
    return i, i, [f'{m.group("pre")}"{fixed}"{m.group("post")}'], \
        "Apache mod_ssl: " + EXPLAIN_OPENSSL


APACHE_PROTOCOL_RE = re.compile(r"^(?P<pre>\s*SSLProtocol\s+)(?P<v>[^#]*?)(?P<post>\s*(?:#.*)?)$",
                                re.IGNORECASE)
APACHE_PROTOCOL_TOKEN = re.compile(r"[+-]?(?:all|SSLv3|TLSv1(?:\.[0-3])?)", re.IGNORECASE)


def _apache_ssl_protocol(lines: list[str], i: int, path: Path,
                         prefer: str = HYBRID) -> Match | None:
    """mod_ssl SSLProtocol that excludes TLS 1.3 -> allow it, keep the rest.
    mod_ssl reads the words left to right: "+x" adds, "-x" removes and a bare
    "x" replaces the whole set; "all" includes TLSv1.3 (httpd 2.4.38+)."""
    m = APACHE_PROTOCOL_RE.match(lines[i])
    if not m:
        return None
    tokens = m.group("v").split()
    if not tokens or any(not APACHE_PROTOCOL_TOKEN.fullmatch(t) for t in tokens):
        return None  # a variable or something unknown: leave it
    every = {"sslv3", "tlsv1", "tlsv1.1", "tlsv1.2", "tlsv1.3"}
    enabled: set[str] = set()
    for t in tokens:
        sign, name = (t[0], t[1:].lower()) if t[0] in "+-" else ("", t.lower())
        names = every if name == "all" else {name}
        if sign == "+":
            enabled |= names
        elif sign == "-":
            enabled -= names
        else:
            enabled = set(names)
    if "tlsv1.3" in enabled:
        return None
    # Add "+TLSv1.3" last, where it always applies (a bare "TLSv1.3" would
    # replace the set and turn the older versions off). "-TLSv1.3" words are
    # dropped: with "+TLSv1.3" last they change nothing.
    fixed = [t for t in tokens if t.lower() != "-tlsv1.3"] + ["+TLSv1.3"]
    return i, i, [f"{m.group('pre')}{' '.join(fixed)}{m.group('post')}"], (
        "Apache mod_ssl: post-quantum key exchange exists only in TLS 1.3, and SSLProtocol "
        "leaves it out. Allow TLSv1.3; the versions already allowed keep working for older "
        "clients.")


def _haproxy(lines: list[str], i: int, path: Path,
             prefer: str = HYBRID, flat: bool = False) -> Match | None:
    line = lines[i]
    m = (re.match(r'^(?P<pre>\s*ssl-default-(?:bind|server)-curves\s+)(?P<v>\S+)(?P<post>.*)$',
                  line)
         or re.match(r'^(?P<pre>\s*(?:bind|server|default-server)\s.*?\scurves\s+)(?P<v>[^\s"]+)'
                     r'(?P<post>.*)$', line))
    if not m:
        return None
    fixed = fix_openssl_groups(m.group("v"), spaced=False, prefer=prefer, flat=flat)
    if fixed is None:
        return None
    explanation = EXPLAIN_OPENSSL
    if re.match(r"\s*(?:ssl-default-server-curves|server|default-server)\s", line):
        # Settings for HAProxy's connections to its backend servers.
        explanation = explanation.replace("for clients without", "for backend servers without")
    return i, i, [f"{m.group('pre')}{fixed}{m.group('post')}"], "HAProxy: " + explanation


STUNNEL_CURVES_RE = re.compile(r"^(?P<pre>\s*curves?\s*=\s*)(?P<v>[^\s#;]+)(?P<post>\s*(?:[#;].*)?)$",
                               re.IGNORECASE)
STUNNEL_ACCEPT_RE = re.compile(r"^\s*accept\s*=", re.IGNORECASE | re.MULTILINE)


# nghttpx (nghttp2's proxy) sets its own groups when none are configured:
# "X25519:P-256:P-384:P-521" (src/shrpx.cc, checked in 1.68.0, the Ubuntu
# 26.04 package, and on master 2026-12-24), which replaces OpenSSL's
# defaults, so it never offers a post-quantum group on its own.
NGHTTPX_DEFAULT_GROUPS = "X25519:P-256:P-384:P-521"
NGHTTPX_CONF_GROUPS_RE = re.compile(r"^(?P<pre>\s*(?:groups|ecdh-curves)\s*=\s*)(?P<v>[^\s#]+)"
                                    r"(?P<post>\s*(?:#.*)?)$")
NGHTTPX_CONF_FRONTEND_RE = re.compile(r"^\s*frontend\s*=", re.MULTILINE)
NGHTTPX_ARG_RE = re.compile(r"^(?P<opt>--(?:groups|ecdh-curves)=)(?P<v>.+)$")
EXPLAIN_NGHTTPX = (
    "nghttpx: --groups (ecdh-curves in older releases) replaces OpenSSL's default groups, "
    f"and when it is not set nghttpx uses its own list, {NGHTTPX_DEFAULT_GROUPS}, which has "
    "no post-quantum group even with OpenSSL 3.5. ")


def _nghttpx_conf_file(text: str) -> bool:
    """Whether a configuration file is nghttpx's: key=value lines with a
    frontend and a backend."""
    return bool(NGHTTPX_CONF_FRONTEND_RE.search(text)) and \
        bool(re.search(r"^\s*backend\s*=", text, re.MULTILINE))


def _nghttpx_conf(lines: list[str], i: int, path: Path,
                  prefer: str = HYBRID, flat: bool = False) -> Match | None:
    """nghttpx.conf: a groups= (or ecdh-curves=) line -> the hybrid list; no
    such line -> one after the first frontend= line."""
    if path.suffix != ".conf":
        return None
    text = "\n".join(lines)
    if not _nghttpx_conf_file(text):
        return None
    m = NGHTTPX_CONF_GROUPS_RE.match(lines[i])
    if m:
        fixed = fix_openssl_groups(m.group("v"), spaced=False, prefer=prefer, flat=flat)
        if fixed is None:
            return None
        return i, i, [f"{m.group('pre')}{fixed}{m.group('post')}"], EXPLAIN_NGHTTPX + EXPLAIN_OPENSSL
    first = next((j for j, line in enumerate(lines) if NGHTTPX_CONF_FRONTEND_RE.match(line)), None)
    if first != i or any(NGHTTPX_CONF_GROUPS_RE.match(line) for line in lines):
        return None
    fixed = fix_openssl_groups(NGHTTPX_DEFAULT_GROUPS, spaced=False, prefer=prefer, flat=flat)
    if fixed is None:
        return None
    return i, i, [lines[i], f"groups={fixed}"], EXPLAIN_NGHTTPX + EXPLAIN_OPENSSL


def _nghttpx_conf_elsewhere(path: Path) -> bool:
    """Whether there is an nghttpx configuration file next to the Dockerfile
    (or below its directory). nghttpx-groups-conf fixes its groups line, or
    adds one, so the command line gets no second list."""
    for other in sorted(path.parent.rglob("*.conf"))[:LIGHTTPD_INCLUDE_SCAN_LIMIT]:
        try:
            if other.is_symlink() or not other.is_file() or other.stat().st_size > 512 * 1024:
                continue
            text = other.read_text(errors="replace")
        except OSError:
            continue
        if _nghttpx_conf_file(text):
            return True
    return False


def _nghttpx_command(lines: list[str], i: int, path: Path,
                     prefer: str = HYBRID, flat: bool = False) -> Match | None:
    """A Dockerfile's exec-form CMD or ENTRYPOINT that runs nghttpx: its
    --groups (or --ecdh-curves) argument -> the hybrid list; none -> one
    added after the program. Command-line options override nghttpx.conf."""
    if path.name != "Dockerfile" and not path.name.endswith(".Dockerfile"):
        return None
    m = DOCKERFILE_EXEC_RE.match(lines[i])
    if not m or "nghttpx" not in lines[i]:
        return None
    try:
        args = json.loads(m.group("json"))
    except ValueError:
        return None
    if not isinstance(args, list) or not all(isinstance(a, str) for a in args):
        return None
    program = next((k for k, a in enumerate(args) if a.rsplit("/", 1)[-1] == "nghttpx"), None)
    if program is None:
        return None
    for k, arg in enumerate(args):
        opt = NGHTTPX_ARG_RE.match(arg)
        if opt:
            fixed = fix_openssl_groups(opt.group("v"), spaced=False, prefer=prefer, flat=flat)
            if fixed is None:
                return None
            new = [*args[:k], opt.group("opt") + fixed, *args[k + 1:]]
            return i, i, [m.group("pre") + json.dumps(new)], EXPLAIN_NGHTTPX + EXPLAIN_OPENSSL
        if arg in ("--groups", "--ecdh-curves"):
            return None   # the value in the next argument: left alone
    if any(("--groups" in line or "--ecdh-curves" in line) and not line.lstrip().startswith("#")
           for line in lines) or \
            _nghttpx_conf_elsewhere(path):
        return None
    fixed = fix_openssl_groups(NGHTTPX_DEFAULT_GROUPS, spaced=False, prefer=prefer, flat=flat)
    if fixed is None:
        return None
    new = [*args[:program + 1], f"--groups={fixed}", *args[program + 1:]]
    return i, i, [m.group("pre") + json.dumps(new)], EXPLAIN_NGHTTPX + EXPLAIN_OPENSSL


def _stunnel(lines: list[str], i: int, path: Path,
             prefer: str = HYBRID, flat: bool = False) -> Match | None:
    """stunnel: "curves = X25519:prime256v1" (or the older "curve") in a
    configuration with an "accept =" service line. stunnel hands the value
    to OpenSSL's SSL_CTX_set1_groups_list. Without the option, stunnel 5.76
    and later offer X25519MLKEM768 first on OpenSSL 3.5; an explicit list
    replaces that default."""
    m = STUNNEL_CURVES_RE.match(lines[i])
    if not m or not STUNNEL_ACCEPT_RE.search("\n".join(lines)):
        return None
    fixed = fix_openssl_groups(m.group("v"), spaced=False, prefer=prefer, flat=flat)
    if fixed is None:
        return None
    return i, i, [f"{m.group('pre')}{fixed}{m.group('post')}"], "stunnel: " + EXPLAIN_OPENSSL


LIGHTTPD_GROUPS_RE = re.compile(
    r'^(?P<pre>.*(?P<kq>["\'])(?:Curves|Groups)(?P=kq)\s*=>\s*)(?P<q>["\'])(?P<v>[^"\']+)(?P=q)'
    r'(?P<post>.*)$')


def _lighttpd(lines: list[str], i: int, path: Path,
              prefer: str = HYBRID, flat: bool = False) -> Match | None:
    """lighttpd mod_openssl: ssl.openssl.ssl-conf-cmd = ("Curves" => "...")
    (or "Groups"), also inside a list of several commands or over several
    lines. The command list goes to OpenSSL's SSL_CONF_cmd, so the value is
    an OpenSSL group list."""
    m = LIGHTTPD_GROUPS_RE.match(lines[i])
    if not m:
        return None
    # Inside the parentheses of an ssl-conf-cmd setting, which may start
    # on an earlier line.
    before = "\n".join(lines[max(0, i - 20):i] + [m.group("pre")])
    start = before.rfind("ssl-conf-cmd")
    if start < 0:
        return None
    tail = before[start:]
    if tail.count("(") <= tail.count(")"):
        return None
    fixed = fix_openssl_groups(m.group("v"), prefer=prefer, flat=flat)
    if fixed is None:
        return None
    q = m.group("q")
    return i, i, [f"{m.group('pre')}{q}{fixed}{q}{m.group('post')}"], \
        "lighttpd mod_openssl: " + EXPLAIN_OPENSSL


LIGHTTPD_ENGINE_RE = re.compile(r'^(?P<indent>\s*)ssl\.engine\s*=\s*"enable"\s*(?:#.*)?$')
LIGHTTPD_GROUPS_KEY_RE = re.compile(r'["\'](?:Curves|Groups)["\']\s*=>')
# The list lighttpd 1.4.82 and older set when none is configured
# (mod_openssl_ssl_conf_curves): it replaces OpenSSL's default groups,
# so even with OpenSSL 3.5 no post-quantum group is offered. lighttpd
# 1.4.83 puts X25519MLKEM768 in front when built with OpenSSL 3.5.
LIGHTTPD_DEFAULT_GROUPS = "X25519:P-256:P-384:X448"


def _lighttpd_anchor(lines: list[str]) -> tuple[int, str, str] | None:
    """Where to add a Curves command to a lighttpd config with TLS on: after
    the first ssl-conf-cmd setting, with +=, or else after the ssl.engine
    line, with =. lighttpd refuses a second = for the same setting, so the
    new line must come after an existing one, not before it."""
    engine = next((i for i, line in enumerate(lines) if LIGHTTPD_ENGINE_RE.match(line)), None)
    if engine is None:
        return None
    for i, line in enumerate(lines):
        m = re.match(r"^(\s*)ssl\.openssl\.ssl-conf-cmd\s*\+?=", line)
        if not m:
            continue
        depth = 0
        for j in range(i, min(len(lines), i + 50)):
            code = lines[j].split("#", 1)[0]
            depth += code.count("(") - code.count(")")
            if depth <= 0:
                return j, "+=", m.group(1)
        return None  # no closing parenthesis found: leave it
    return engine, "=", LIGHTTPD_ENGINE_RE.match(lines[engine]).group("indent")


# How many other .conf files _lighttpd_conf_cmd_elsewhere reads at most.
LIGHTTPD_INCLUDE_SCAN_LIMIT = 300


# Directories that hold lighttpd's included files, next to lighttpd.conf.
LIGHTTPD_INCLUDE_DIRS = {"conf.d", "conf-enabled", "conf-available"}


def _lighttpd_conf_cmd_elsewhere(path: Path) -> bool:
    """Whether another .conf file of the same lighttpd configuration (under
    path's directory; for a file in conf.d/ or conf-enabled/, under the
    directory of lighttpd.conf above it) sets ssl.openssl.ssl-conf-cmd. A
    Curves command added here could then replace a list set on purpose
    there, or repeat an = that lighttpd refuses; that file's own Curves
    line is fixed by lighttpd-ssl-conf-cmd."""
    base = path.parent.parent if path.parent.name in LIGHTTPD_INCLUDE_DIRS else path.parent
    seen = 0
    for other in sorted(base.rglob("*.conf")):
        if other == path or other.is_symlink() or not other.is_file():
            continue
        seen += 1
        if seen > LIGHTTPD_INCLUDE_SCAN_LIMIT:
            return True     # too many to read: do not guess
        try:
            if other.stat().st_size <= 512 * 1024 and \
                    "ssl.openssl.ssl-conf-cmd" in other.read_text(errors="replace"):
                return True
        except OSError:
            continue
    return False


def _lighttpd_default(lines: list[str], i: int, path: Path,
                      prefer: str = HYBRID, flat: bool = False) -> Match | None:
    """lighttpd with TLS on (ssl.engine = "enable") and no Curves or Groups
    command -> add one. Without it, lighttpd 1.4.82 and older (Ubuntu 26.04
    ships 1.4.82) use their own classical list."""
    if path.suffix != ".conf" or not (LIGHTTPD_ENGINE_RE.match(lines[i])
                                      or "ssl-conf-cmd" in "".join(lines[max(0, i - 50):i + 1])):
        return None
    if any(LIGHTTPD_GROUPS_KEY_RE.search(line) for line in lines):
        return None
    anchor = _lighttpd_anchor(lines)
    if anchor is not None and anchor[0] == i and _lighttpd_conf_cmd_elsewhere(path):
        return None
    if anchor is None or anchor[0] != i:
        return None
    _, op, indent = anchor
    fixed = fix_openssl_groups(LIGHTTPD_DEFAULT_GROUPS, prefer=prefer, flat=flat)
    if fixed is None:
        return None
    return i, i, [lines[i], f'{indent}ssl.openssl.ssl-conf-cmd {op} ("Curves" => "{fixed}")'], (
        "lighttpd mod_openssl: when no Curves or Groups command is set, lighttpd 1.4.82 and "
        f"older use their own list, {LIGHTTPD_DEFAULT_GROUPS}, instead of OpenSSL's "
        "defaults, so no post-quantum group is offered even with OpenSSL 3.5 (lighttpd "
        "1.4.83 adds X25519MLKEM768). This sets the list explicitly: "
        + EXPLAIN_OPENSSL[0].lower() + EXPLAIN_OPENSSL[1:])


def _openssl_cnf(lines: list[str], i: int, path: Path,
                 prefer: str = HYBRID, flat: bool = False) -> Match | None:
    if path.suffix.lower() not in (".cnf", ".conf", ".cfg") or path.name == "nginx.conf":
        return None
    m = re.match(r'^(?P<pre>\s*(?:Groups|Curves)\s*=\s*)(?P<v>[^#\s][^#]*?)(?P<post>\s*(?:#.*)?)$',
                 lines[i])
    if not m:
        return None
    fixed = fix_openssl_groups(m.group("v"), prefer=prefer, flat=flat)
    if fixed is None:
        return None
    return i, i, [f"{m.group('pre')}{fixed}{m.group('post')}"], \
        "OpenSSL configuration: " + EXPLAIN_OPENSSL


# A quoted OpenSSL group list in source code: C/C++ macros and
# SSL_CTX_set1_groups_list calls, Node's ecdhCurve, Python's set_groups,
# Ruby's ecdh_curves= and DEFAULT_ECDH_CURVE.
SOURCE_LIST_RE = re.compile(
    r'^(?P<pre>.*?(?:#define\s+\w*(?:GROUP|CURVE)\w*\s+'
    r'|set1_(?:groups|curves)_list\s*\([^,()]+,\s*'
    r'|\becdhCurve\s*[:=]\s*'
    r'|DEFAULT_ECDH_CURVE\s*=\s*'
    r'|\.set_groups\s*\(\s*'
    r'|\.ecdh_curves\s*=\s*))'
    r'(?P<q>["\'`])(?P<v>[^"\'`]+)(?P=q)(?P<post>.*)$')


def _source_list(lines: list[str], i: int, path: Path,
                 prefer: str = HYBRID, flat: bool = False) -> Match | None:
    m = SOURCE_LIST_RE.match(lines[i])
    if not m:
        return None
    fixed = fix_openssl_groups(m.group("v"), prefer=prefer, flat=flat)
    if fixed is None:
        return None
    q = m.group("q")
    return i, i, [f"{m.group('pre')}{q}{fixed}{q}{m.group('post')}"], EXPLAIN_OPENSSL


def _python_set_ecdh_curve(lines: list[str], i: int, path: Path,
                           prefer: str = HYBRID, flat: bool = False) -> Match | None:
    """ssl.SSLContext.set_ecdh_curve takes a single curve and replaces the
    whole group list; set_groups (Python 3.15) takes an OpenSSL list.

    Python 3.14 and older have no set_groups (Ubuntu 26.04 ships 3.14:
    the set_groups line stopped the application with AttributeError), so
    the second choice (flat=True) removes the call: OpenSSL's default
    groups then apply, and OpenSSL 3.5 offers X25519MLKEM768 first. A
    required policy group needs an explicit list, so it gets no second
    choice."""
    if path.suffix != ".py":
        return None
    m = re.match(r'^(?P<pre>.*?\.)set_ecdh_curve\(\s*(?P<q>["\'])(?P<v>[\w-]+)(?P=q)\s*\)'
                 r'(?P<post>.*)$', lines[i])
    if not m:
        return None
    if flat:
        return _python_remove_ecdh_curve(lines, i, m) if prefer == HYBRID else None
    fixed = fix_openssl_groups(m.group("v"), prefer=prefer)
    if fixed is None:
        return None
    q = m.group("q")
    return i, i, [f"{m.group('pre')}set_groups({q}{fixed}{q}){m.group('post')}"], (
        "Python ssl: set_ecdh_curve() replaces all groups with one curve. set_groups() "
        "(Python 3.15+) takes an OpenSSL group list; " + EXPLAIN_OPENSSL[0].lower()
        + EXPLAIN_OPENSSL[1:])


def _python_remove_ecdh_curve(lines: list[str], i: int, m: re.Match) -> Match | None:
    """Remove a set_ecdh_curve statement, or replace it with pass when it is
    the only statement of its block. None when the call is part of a larger
    statement."""
    if not re.fullmatch(r"\s*[A-Za-z_][\w.]*\.", m.group("pre")) or \
            not re.fullmatch(r"\s*(?:#.*)?", m.group("post")):
        return None
    indent = len(lines[i]) - len(lines[i].lstrip())

    def code(rows):
        return next((r for r in rows if r.strip() and not r.lstrip().startswith("#")), "")
    before, after = code(reversed(lines[:i])), code(lines[i + 1:])
    alone = before.rstrip().endswith(":") and \
        len(after) - len(after.lstrip()) < indent if after else before.rstrip().endswith(":")
    return i, i, [lines[i][:indent] + "pass"] if alone else [], (
        "Python ssl: set_ecdh_curve() replaces all groups with one curve and cannot name a "
        "hybrid group, and set_groups() needs Python 3.15 or later. Without the call, "
        "Python uses OpenSSL's default groups; OpenSSL 3.5 and later offer X25519MLKEM768 "
        "first and keep the classical groups for older clients.")


PYTHON_MAX_VERSION_RE = re.compile(
    r"^(?P<pre>.*\.maximum_version\s*=\s*(?:ssl\.)?TLSVersion\.)"
    r"(?:TLSv1_2|TLSv1_1|TLSv1)(?P<post>\b.*)$")


def _python_max_version(lines: list[str], i: int, path: Path,
                        prefer: str = HYBRID) -> Match | None:
    """ssl.SSLContext.maximum_version below TLS 1.3 -> TLSv1_3."""
    if path.suffix != ".py":
        return None
    m = PYTHON_MAX_VERSION_RE.match(lines[i])
    if not m:
        return None
    return i, i, [f"{m.group('pre')}TLSv1_3{m.group('post')}"], (
        "Python ssl: post-quantum key exchange exists only in TLS 1.3, and maximum_version "
        "caps the connection below it. Allow TLS 1.3, or leave maximum_version unset; "
        "minimum_version still lets older clients in.")


def _caddy(lines: list[str], i: int, path: Path,
           prefer: str = HYBRID) -> Match | None:
    if path.name != "Caddyfile" and path.suffix != ".caddyfile":
        return None
    m = re.match(r'^(?P<pre>\s*curves\s+)(?P<v>[a-z0-9_ \t]+?)(?P<post>\s*)$', lines[i])
    if not m:
        return None
    fixed = fix_name_list(m.group("v").split(), ["x25519mlkem768"],
                          ["x25519", "secp256r1", "secp384r1", "secp521r1"],
                          "x25519mlkem768", "x25519", "secp256r1")
    if fixed is None:
        return None
    return i, i, [f"{m.group('pre')}{' '.join(fixed)}{m.group('post')}"], (
        "Caddy: add x25519mlkem768 first and keep x25519 and secp256r1 for older clients. "
        "Deleting the curves line also works on Caddy 2.10 and later.")


ENVOY_NAMES = (["X25519MLKEM768"], ["X25519", "P-256", "P-384", "P-521"])


def _envoy(lines: list[str], i: int, path: Path,
           prefer: str = HYBRID) -> Match | None:
    if path.suffix.lower() not in (".yaml", ".yml", ".json"):
        return None
    m = re.match(r'^(?P<pre>\s*"?ecdh_curves"?\s*:\s*\[)(?P<v>[^\]]*)(?P<post>\].*)$', lines[i])
    if not m:
        return None
    raw = [t.strip() for t in m.group("v").split(",")]
    quote = '"' if any(t.startswith('"') for t in raw) else ""
    names = [t.strip('"\'') for t in raw]
    fixed = fix_name_list(names, *ENVOY_NAMES, "X25519MLKEM768", "X25519", "P-256")
    if fixed is None:
        return None
    body = ", ".join(f"{quote}{n}{quote}" for n in fixed)
    return i, i, [f"{m.group('pre')}{body}{m.group('post')}"], (
        "Envoy: add X25519MLKEM768 first (BoringSSL, Envoy 1.40+), keep X25519 and P-256. "
        "Removing ecdh_curves also works from Envoy 1.40, whose defaults include it.")


ENVOY_UPSTREAM_TLS_RE = re.compile(
    r'^(?P<ind>\s*)"?@type"?\s*:\s*"?type\.googleapis\.com/envoy\.extensions\.'
    r'transport_sockets\.tls\.v3\.UpstreamTlsContext"?\s*,?\s*$')
ENVOY_MAX_VERSION_RE = re.compile(
    r'^(?P<pre>\s*"?tls_maximum_protocol_version"?\s*:\s*"?)TLSv1_[012](?P<post>"?\s*,?\s*)$')
EXPLAIN_ENVOY_MAX = ("Envoy: post-quantum key exchange exists only in TLS 1.3. Allow it with "
                     "tls_maximum_protocol_version: TLSv1_3; TLS 1.2 stays available.")


def _indent(line: str) -> int:
    return len(line) - len(line.lstrip(" "))


def _yaml_children(lines: list[str], parent: int) -> list[int]:
    """Indexes of the lines nested under lines[parent] (more indented, up to
    the next line at the parent's indent or less), blank lines excluded."""
    depth = _indent(lines[parent])
    out = []
    for j in range(parent + 1, len(lines)):
        if not lines[j].strip() or lines[j].lstrip().startswith("#"):
            continue
        if _indent(lines[j]) <= depth:
            break
        out.append(j)
    return out


def _yaml_key(lines: list[str], indexes: list[int], key: str) -> int | None:
    """The first of indexes, at the shallowest indent among them, that is key:."""
    if not indexes:
        return None
    depth = min(_indent(lines[j]) for j in indexes)
    return next((j for j in indexes if _indent(lines[j]) == depth
                 and re.match(rf"^\s*{re.escape(key)}\s*:\s*$", lines[j])), None)


def _envoy_upstream_tls13(lines: list[str], i: int, path: Path,
                          prefer: str = HYBRID) -> Match | None:
    """Envoy YAML: an UpstreamTlsContext without tls_maximum_protocol_version
    gets TLSv1_3 (Envoy's default for upstream connections is TLSv1_2 in
    1.40); an explicit TLSv1_0..TLSv1_2 maximum anywhere becomes TLSv1_3.
    JSON configurations are left alone."""
    if path.suffix.lower() not in (".yaml", ".yml"):
        return None
    m = ENVOY_MAX_VERSION_RE.match(lines[i])
    if m:
        return i, i, [f"{m.group('pre')}TLSv1_3{m.group('post')}"], EXPLAIN_ENVOY_MAX
    m = ENVOY_UPSTREAM_TLS_RE.match(lines[i])
    if not m:
        return None
    ind = m.group("ind")
    # The typed_config's other keys are the lines after @type at its indent.
    block = []
    for j in range(i + 1, len(lines)):
        if not lines[j].strip() or lines[j].lstrip().startswith("#"):
            continue
        if _indent(lines[j]) < len(ind):
            break
        block.append(j)
    if any("tls_maximum_protocol_version" in lines[j] for j in block):
        return None  # set already (an old value is the line template's job)
    siblings = [j for j in block if _indent(lines[j]) == len(ind)]
    common = _yaml_key(lines, siblings, "common_tls_context")
    step = "  "
    if common is None:
        return i, i, [lines[i], f"{ind}common_tls_context:", f"{ind}{step}tls_params:",
                      f"{ind}{step * 2}tls_maximum_protocol_version: TLSv1_3"], \
            EXPLAIN_ENVOY_MAX + " Upstream connections default to TLSv1_2."
    children = _yaml_children(lines, common)
    params = _yaml_key(lines, children, "tls_params")
    if params is None:
        child = (" " * _indent(lines[children[0]])) if children else ind + step
        return common, common, [lines[common], f"{child}tls_params:",
                                f"{child}{step}tls_maximum_protocol_version: TLSv1_3"], \
            EXPLAIN_ENVOY_MAX + " Upstream connections default to TLSv1_2."
    grandchildren = _yaml_children(lines, params)
    child = (" " * _indent(lines[grandchildren[0]]) if grandchildren
             else " " * _indent(lines[params]) + step)
    return params, params, [lines[params], f"{child}tls_maximum_protocol_version: TLSv1_3"], \
        EXPLAIN_ENVOY_MAX + " Upstream connections default to TLSv1_2."


def _go_curve_preferences(lines: list[str], i: int, path: Path,
                          prefer: str = HYBRID) -> Match | None:
    if path.suffix != ".go":
        return None
    m = re.match(r'^(?P<pre>.*\bCurvePreferences\s*(?::|=)\s*\[\]tls\.CurveID\{)(?P<v>[^}]*)'
                 r'(?P<post>\}.*)$', lines[i])
    if not m:
        return None
    raw = [t.strip() for t in m.group("v").split(",") if t.strip()]
    if any(not t.startswith("tls.") for t in raw):
        return None
    fixed = fix_name_list([t[4:] for t in raw], GO_PQ, GO_CLASSICAL,
                          "X25519MLKEM768", "X25519", "CurveP256")
    if fixed is None:
        return None
    body = ", ".join(f"tls.{n}" for n in fixed)
    return i, i, [f"{m.group('pre')}{body}{m.group('post')}"], (
        "Go crypto/tls: add tls.X25519MLKEM768 first (Go 1.24+). Leaving CurvePreferences "
        "unset also works: Go's defaults include it.")


# Go takes its default GODEBUG settings from the main module's go line, not
# from the toolchain: tlsmlkem (X25519MLKEM768 in the default curves)
# defaults to 1 only for go 1.24 and later. https://go.dev/doc/godebug
GO_TLSMLKEM_SINCE = (1, 24)
GO_LINE_RE = re.compile(r"^go\s+(?P<major>\d+)\.(?P<minor>\d+)(?:\.\d+|rc\d+)?\s*(?://.*)?$")
GODEBUG_OFF_RE = re.compile(
    r"^(?P<pre>\s*(?:godebug\s+|//go:debug\s+)?(?:\S+=\S+\s*,\s*)*)tlsmlkem=0(?P<post>\b.*)$")
EXPLAIN_GO_MOD = (
    "Go crypto/tls: this module's go line is older than 1.24, so Go keeps tlsmlkem=0 and "
    "leaves X25519MLKEM768 out of the default curves even when built by a newer toolchain. "
    "The godebug line turns it on for this module only. Raising the go line to 1.24 or later "
    "also works, but changes every other GODEBUG default too.")
EXPLAIN_GO_DEBUG = (
    "Go crypto/tls: tlsmlkem=0 removes X25519MLKEM768 from the default curves (Go 1.24+). "
    "Set it to 1, or delete the setting.")


def _go_mod_tlsmlkem(lines: list[str], i: int, path: Path,
                     prefer: str = HYBRID) -> Match | None:
    """go.mod: a go line older than 1.24 with no tlsmlkem setting -> add
    "godebug tlsmlkem=1"; an explicit tlsmlkem=0 (go.mod godebug or a
    //go:debug directive in a .go file) -> tlsmlkem=1."""
    if path.name != "go.mod" and path.suffix != ".go":
        return None
    line = lines[i]
    off = GODEBUG_OFF_RE.match(line)
    if off and (path.name == "go.mod" or line.lstrip().startswith("//go:debug")):
        if path.name == "go.mod" and not _in_godebug(lines, i):
            return None
        return i, i, [f"{off.group('pre')}tlsmlkem=1{off.group('post')}"], EXPLAIN_GO_DEBUG
    if path.name != "go.mod":
        return None
    m = GO_LINE_RE.match(line.strip())
    if not m or (int(m.group("major")), int(m.group("minor"))) >= GO_TLSMLKEM_SINCE:
        return None
    if any("tlsmlkem" in other.split("//", 1)[0] for other in lines):
        return None  # an explicit setting wins over the go line; see above
    return i, i, [line, "", "// X25519MLKEM768 in crypto/tls defaults (on by default from go 1.24).",
                  "godebug tlsmlkem=1"], EXPLAIN_GO_MOD


DOCKERFILE_GODEBUG_RE = re.compile(
    r"""^(?P<pre>\s*ENV\s+(?:\S+=\S+\s+)*GODEBUG(?:=|\s+)["']?(?:[\w.-]+=[\w.-]+,)*)"""
    r"tlsmlkem=0(?P<post>(?:,[\w.-]+=[\w.-]+)*[\"']?(?:\s.*)?)$", re.IGNORECASE)


def _dockerfile_godebug(lines: list[str], i: int, path: Path,
                        prefer: str = HYBRID) -> Match | None:
    """Dockerfile ENV GODEBUG=...tlsmlkem=0... -> tlsmlkem=1."""
    if path.name != "Dockerfile" and not path.name.endswith(".Dockerfile"):
        return None
    m = DOCKERFILE_GODEBUG_RE.match(lines[i])
    if not m:
        return None
    return i, i, [f"{m.group('pre')}tlsmlkem=1{m.group('post')}"], (
        "Go crypto/tls: GODEBUG=tlsmlkem=0 removes X25519MLKEM768 from the default curves at "
        "run time (Go 1.24+). Set it to 1, or drop the setting. If it was added for a "
        "middlebox that drops large ClientHellos, fix or test that path first.")


# RHEL 9 rebuilds ship OpenSSL 3.5, but the system crypto policy DEFAULT
# leaves ML-KEM out of OpenSSL's default groups; the PQ subpolicy adds the
# hybrids (tls_library.py). Only images whose update-crypto-policies is
# installed and was run with DEFAULT:PQ are matched (checked 2026-12-21:
# almalinux:9 and rockylinux:9; amazonlinux:2023 and oraclelinux:9 lack the
# command, and AlmaLinux 10 and Fedora 43 already include the hybrids).
RHEL9_IMAGE_RE = re.compile(
    r"^\s*FROM\s+(?:--\S+\s+)*(?:\S*/)?(?:almalinux|rockylinux):9(?:[.-][\w.-]*)?(?:@\S+)?"
    r"(?:\s+AS\s+\S+)?\s*$", re.IGNORECASE)
DOCKERFILE_FROM_RE = re.compile(r"^\s*FROM\s", re.IGNORECASE)
CRYPTO_POLICY_PQ_LINE = "RUN update-crypto-policies --set DEFAULT:PQ"


def _dockerfile_crypto_policy_pq(lines: list[str], i: int, path: Path,
                                 prefer: str = HYBRID) -> Match | None:
    """The final FROM of a Dockerfile on AlmaLinux 9 or Rocky Linux 9 ->
    switch the system crypto policy to DEFAULT:PQ right after it, unless
    the Dockerfile already sets a crypto policy."""
    if path.name != "Dockerfile" and not path.name.endswith(".Dockerfile"):
        return None
    if not RHEL9_IMAGE_RE.match(lines[i]):
        return None
    if any(DOCKERFILE_FROM_RE.match(line) for line in lines[i + 1:]):
        return None  # an earlier build stage: the final image is another one
    if any("update-crypto-policies" in line for line in lines):
        return None
    return i, i, [lines[i], CRYPTO_POLICY_PQ_LINE], (
        "RHEL 9 family: the image's OpenSSL 3.5 supports X25519MLKEM768, but the system-wide "
        "crypto policy DEFAULT leaves ML-KEM out of OpenSSL's default groups. The PQ "
        "subpolicy adds the hybrid groups and keeps the classical ones for older clients.")


# OpenJDK packages without post-quantum key exchange on the Ubuntu releases
# that have OpenJDK 25.0.5 packages (24.04 and 26.04: openjdk-25 25.0.5.1,
# checked 2026-12-23). JSSE offers X25519MLKEM768 by default from 25.0.5.
# A pinned version (openjdk-21-jdk=21.0.9...) is left alone: it names a
# version of the old package that openjdk-25 does not have.
OLD_OPENJDK_VERSIONS = r"(?:8|11|17|21|22|23|24)"
OPENJDK_PACKAGE_RE = re.compile(rf"\bopenjdk-{OLD_OPENJDK_VERSIONS}-(?P<kind>jdk|jre)"
                                r"(?P<headless>-headless)?(?![\w.+=-])")
PINNED_OPENJDK_RE = re.compile(rf"\bopenjdk-{OLD_OPENJDK_VERSIONS}-(?:jdk|jre)(?:-headless)?=")
# The directory an Ubuntu OpenJDK package installs to, as JAVA_HOME or a
# path to its java binary names it: /usr/lib/jvm/java-21-openjdk-amd64.
OPENJDK_HOME_RE = re.compile(rf"\bjava-{OLD_OPENJDK_VERSIONS}-openjdk(?=-|/|\b)")
UBUNTU_OPENJDK_25_RE = re.compile(
    r"^\s*FROM\s+(?:--\S+\s+)*(?:\S*/)?ubuntu:(?:24\.04|26\.04|noble|resolute)\b", re.IGNORECASE)
OPENJDK_25_NOTE = (
    "This is a major Java version upgrade (to 25): code compiled for an older Java runs "
    "on 25, but the application and its libraries must be tested on it, and the fix was "
    "verified only for TLS.")


def _openjdk_25_stage(lines: list[str], i: int) -> bool:
    """Whether Dockerfile line i is in a runtime stage on Ubuntu 24.04 or
    26.04 that installs an OpenJDK package older than 25 in a RUN line, and
    pins none to a version (the stage would then keep the old Java)."""
    start = next((j for j in range(i, -1, -1) if DOCKERFILE_FROM_RE.match(lines[j])), None)
    if start is None or not UBUNTU_OPENJDK_25_RE.match(lines[start]) or \
            start not in image_bump.runtime_stages(lines):
        return False
    end = next((j for j in range(start + 1, len(lines)) if DOCKERFILE_FROM_RE.match(lines[j])),
               len(lines))
    stage = [j for j in range(start, end) if not _is_comment(lines[j]) and _in_run(lines, j)]
    return any(OPENJDK_PACKAGE_RE.search(lines[j]) for j in stage) and \
        not any(PINNED_OPENJDK_RE.search(lines[j]) for j in stage)


def _is_dockerfile(path: Path) -> bool:
    return path.name == "Dockerfile" or path.name.endswith(".Dockerfile")


def _dockerfile_openjdk_25(lines: list[str], i: int, path: Path,
                           prefer: str = HYBRID) -> Match | None:
    """An OpenJDK 21 (or older) package installed in the final stage of a
    Dockerfile on Ubuntu 24.04 or 26.04 -> the openjdk-25 package of the
    same kind. A Java server's TLS is JSSE, not the system OpenSSL, so a
    base image upgrade cannot help: Ubuntu 26.04 installs Java 21 too."""
    if not _is_dockerfile(path) or not OPENJDK_PACKAGE_RE.search(lines[i]) or \
            not _in_run(lines, i) or not _openjdk_25_stage(lines, i):
        return None
    new = OPENJDK_PACKAGE_RE.sub(lambda m: f"openjdk-25-{m.group('kind')}"
                                           f"{m.group('headless') or ''}", lines[i])
    new = OPENJDK_HOME_RE.sub("java-25-openjdk", new)
    return i, i, [new], (
        "Java's TLS stack (JSSE) does not use the system OpenSSL. It offers X25519MLKEM768 "
        "by default from JDK 25.0.5; JDK 21 and older have no post-quantum key exchange, "
        "and no setting adds it. Ubuntu 24.04 and 26.04 package OpenJDK 25.0.5 as "
        "openjdk-25; this installs it instead. " + OPENJDK_25_NOTE)


def _dockerfile_openjdk_25_home(lines: list[str], i: int, path: Path,
                                prefer: str = HYBRID) -> Match | None:
    """The old JDK's directory (JAVA_HOME=/usr/lib/jvm/java-21-openjdk-amd64,
    or a path to its java binary) in a stage whose package the
    dockerfile-openjdk-25 template replaces -> java-25-openjdk. Without
    it, the image would point at a directory that no longer exists."""
    if not _is_dockerfile(path) or not OPENJDK_HOME_RE.search(lines[i]) or \
            OPENJDK_PACKAGE_RE.search(lines[i]) or not _openjdk_25_stage(lines, i):
        return None
    return i, i, [OPENJDK_HOME_RE.sub("java-25-openjdk", lines[i])], (
        "The openjdk-25 packages install to /usr/lib/jvm/java-25-openjdk-<arch>; this line "
        "named the old JDK's directory, which the package change removes.")


def _in_run(lines: list[str], i: int) -> bool:
    """Whether Dockerfile line i belongs to a RUN instruction (it starts
    one, or continues one with backslashes)."""
    j = i
    while j > 0 and lines[j - 1].rstrip().endswith("\\"):
        j -= 1
    return bool(re.match(r"^\s*RUN\s", lines[j], re.IGNORECASE))


def _in_godebug(lines: list[str], i: int) -> bool:
    """Whether go.mod line i is a godebug directive or inside a godebug block."""
    if re.match(r"^\s*godebug\s+\S", lines[i]):
        return True
    for j in range(i - 1, -1, -1):
        stripped = lines[j].strip()
        if stripped.startswith(")"):
            return False
        if re.match(r"^godebug\s*\($", stripped):
            return True
    return False


GO_MAX_VERSION_RE = re.compile(
    r"^(?P<pre>.*\bMaxVersion\s*(?::|=)\s*tls\.)VersionTLS1[012](?P<post>\b.*)$")


def _go_max_version(lines: list[str], i: int, path: Path,
                    prefer: str = HYBRID) -> Match | None:
    """Go tls.Config MaxVersion below TLS 1.3 -> tls.VersionTLS13."""
    if path.suffix != ".go":
        return None
    m = GO_MAX_VERSION_RE.match(lines[i])
    if not m:
        return None
    return i, i, [f"{m.group('pre')}VersionTLS13{m.group('post')}"], (
        "Go crypto/tls: post-quantum key exchange exists only in TLS 1.3, and MaxVersion caps "
        "the connection below it. Allow TLS 1.3, or leave MaxVersion unset; MinVersion still "
        "lets older clients in.")


def _traefik(lines: list[str], i: int, path: Path,
             prefer: str = HYBRID) -> Match | None:
    """Traefik dynamic configuration: curvePreferences as a YAML block list,
    a YAML flow list or a TOML array."""
    if path.suffix.lower() not in (".yaml", ".yml", ".toml"):
        return None
    line = lines[i]
    m = re.match(r'^(?P<pre>\s*curvePreferences\s*(?::|=)\s*\[)(?P<v>[^\]]*)(?P<post>\].*)$', line)
    if m:
        raw = [t.strip() for t in m.group("v").split(",") if t.strip()]
        quote = '"' if any(t.startswith('"') for t in raw) else ""
        fixed = fix_name_list([t.strip('"\'') for t in raw], GO_PQ, GO_CLASSICAL,
                              "X25519MLKEM768", "X25519", "CurveP256")
        if fixed is None:
            return None
        body = ", ".join(f"{quote}{n}{quote}" for n in fixed)
        return i, i, [f"{m.group('pre')}{body}{m.group('post')}"], EXPLAIN_TRAEFIK
    m = re.match(r'^(?P<indent>\s*)curvePreferences\s*:\s*(#.*)?$', line)
    if not m:
        return None
    items = []
    j = i + 1
    item_re = re.compile(r'^(?P<indent>\s*)-\s+(?P<q>["\']?)(?P<v>\w+)(?P=q)\s*$')
    while j < len(lines):
        im = item_re.match(lines[j])
        if not im:
            break
        items.append(im)
        j += 1
    if not items:
        return None
    fixed = fix_name_list([im.group("v") for im in items], GO_PQ, GO_CLASSICAL,
                          "X25519MLKEM768", "X25519", "CurveP256")
    if fixed is None:
        return None
    indent, quote = items[0].group("indent"), items[0].group("q")
    new = [line] + [f"{indent}- {quote}{n}{quote}" for n in fixed]
    return i, j - 1, new, EXPLAIN_TRAEFIK


EXPLAIN_TRAEFIK = ("Traefik: add X25519MLKEM768 first and keep X25519 and CurveP256 for older "
                   "clients. Deleting curvePreferences also works: Go's defaults include it.")

JAVA_NAMES = (["X25519MLKEM768", "SecP256r1MLKEM768", "SecP384r1MLKEM1024"],
              ["x25519", "x448", "secp256r1", "secp384r1", "secp521r1", "ffdhe2048",
               "ffdhe3072", "ffdhe4096", "ffdhe6144", "ffdhe8192"])


def _java_named_groups(lines: list[str], i: int, path: Path,
                       prefer: str = HYBRID) -> Match | None:
    m = (re.match(r'^(?P<pre>.*-Djdk\.tls\.namedGroups=)(?P<q>["\']?)(?P<v>[\w,]+)(?P=q)'
                  r'(?P<post>.*)$', lines[i])
         or re.match(r'^(?P<pre>.*jdk\.tls\.namedGroups["\']\s*,\s*)(?P<q>["\'])(?P<v>[\w,\s]+)'
                     r'(?P=q)(?P<post>.*)$', lines[i])
         or re.match(r'^(?P<pre>\s*jdk\.tls\.namedGroups\s*=\s*)(?P<q>)(?P<v>[\w,\s]+?)(?P=q)'
                     r'(?P<post>\s*)$', lines[i]))
    if not m:
        return None
    names = [n.strip() for n in m.group("v").split(",") if n.strip()]
    fixed = fix_name_list(names, *JAVA_NAMES, "X25519MLKEM768", "x25519", "secp256r1",
                          case_insensitive=True)
    if fixed is None:
        return None
    q = m.group("q")
    return i, i, [f"{m.group('pre')}{q}{','.join(fixed)}{q}{m.group('post')}"], (
        "Java (JSSE): add X25519MLKEM768 first (JDK 25.0.5+ / 27) and keep x25519 and "
        "secp256r1. Removing jdk.tls.namedGroups also works on those JDKs.")


ERLANG_NAMES = (["x25519mlkem768", "secp256r1mlkem768", "secp384r1mlkem1024"],
                ["x25519", "x448", "secp256r1", "secp384r1", "secp521r1", "ffdhe2048",
                 "ffdhe3072", "ffdhe4096", "ffdhe6144", "ffdhe8192"])


def _erlang_supported_groups(lines: list[str], i: int, path: Path,
                             prefer: str = HYBRID) -> Match | None:
    if path.suffix not in (".ex", ".exs", ".erl", ".config", ".hrl"):
        return None
    m = re.match(r'^(?P<pre>.*\bsupported_groups(?::\s*|\s*,\s*)\[)(?P<v>[^\]]*)(?P<post>\].*)$',
                 lines[i])
    if not m:
        return None
    raw = [t.strip() for t in m.group("v").split(",") if t.strip()]
    colon = ":" if raw and raw[0].startswith(":") else ""
    fixed = fix_name_list([t.lstrip(":") for t in raw], *ERLANG_NAMES, "x25519mlkem768",
                          "x25519", "secp256r1")
    if fixed is None:
        return None
    body = ", ".join(f"{colon}{n}" for n in fixed)
    return i, i, [f"{m.group('pre')}{body}{m.group('post')}"], (
        "Erlang/OTP ssl: add x25519mlkem768 first (OTP 28+) and keep x25519 and secp256r1.")


def _ssh_kex(lines: list[str], i: int, path: Path,
             prefer: str = HYBRID) -> Match | None:
    m = (re.match(r'^(?P<pre>\s*KexAlgorithms(?:\s+|\s*=\s*))(?P<v>[^\s#"]+)(?P<post>.*)$',
                  lines[i])
         or re.match(r'^(?P<pre>.*-o\s*["\']?KexAlgorithms=)(?P<v>[^\s"\']+)(?P<post>.*)$',
                     lines[i]))
    if not m:
        return None
    fixed = fix_ssh_kex(m.group("v"))
    if fixed is None:
        return None
    return i, i, [f"{m.group('pre')}{fixed}{m.group('post')}"], (
        "OpenSSH: put mlkem768x25519-sha256 first (OpenSSH 9.9+), keep sntrup761x25519 "
        "for OpenSSH 8.5-9.8 peers and an ECDH method (curve25519-sha256) for peers "
        "without post-quantum key exchange.")


TLS_TEMPLATES: dict[str, Template] = {
    "nginx-ssl-ecdh-curve": NGINX,
    "nginx-ssl-conf-command": NGINX_CONF_COMMAND,
    "nginx-proxy-ssl-conf-command": NGINX_PROXY_CONF_COMMAND,
    "apache-sslopensslconfcmd": _apache,
    "apache-sslprotocol": _apache_ssl_protocol,
    "haproxy-curves": _haproxy,
    "stunnel-curves": _stunnel,
    "nghttpx-groups-conf": _nghttpx_conf,
    "nghttpx-groups-command": _nghttpx_command,
    "lighttpd-ssl-conf-cmd": _lighttpd,
    "lighttpd-default-groups": _lighttpd_default,
    "openssl-cnf-groups": _openssl_cnf,
    "openssl-source-group-list": _source_list,
    "python-set-ecdh-curve": _python_set_ecdh_curve,
    "python-max-version": _python_max_version,
    "perl-ssl-ecdh-curve": PERL_ECDH_CURVE,
    "openssl-max-proto-version": _openssl_max_proto_version,
    "nginx-ssl-protocols": _nginx_ssl_protocols,
    "redis-tls-protocols": _redis_tls_protocols,
    "caddy-curves": _caddy,
    "envoy-ecdh-curves": _envoy,
    "envoy-upstream-tls13": _envoy_upstream_tls13,
    "go-curve-preferences": _go_curve_preferences,
    "go-mod-tlsmlkem": _go_mod_tlsmlkem,
    "dockerfile-godebug-tlsmlkem": _dockerfile_godebug,
    "dockerfile-crypto-policy-pq": _dockerfile_crypto_policy_pq,
    "dockerfile-openjdk-25": _dockerfile_openjdk_25,
    "dockerfile-openjdk-25-home": _dockerfile_openjdk_25_home,
    "go-max-version": _go_max_version,
    "traefik-curve-preferences": _traefik,
    "java-named-groups": _java_named_groups,
    "erlang-supported-groups": _erlang_supported_groups,
    "postgres-ssl-groups": _postgres_ssl_groups,
    "postgres-ssl-groups-default": _postgres_ssl_groups_default,
    "postgres-command-ssl-groups": _postgres_command_ssl_groups,
    "openldap-tls-ecname": _openldap_tls_ecname,
    "dovecot-ssl-curve-list": _dovecot_curve_list,
}
SSH_TEMPLATES: dict[str, Template] = {"openssh-kexalgorithms": _ssh_kex}
# Templates that write an OpenSSL group list, which can put a policy group
# first (see fix_openssl_groups).
OPENSSL_LIST_TEMPLATES = {"nginx-ssl-ecdh-curve", "nginx-ssl-conf-command",
                          "nginx-proxy-ssl-conf-command",
                          "apache-sslopensslconfcmd", "haproxy-curves", "openssl-cnf-groups",
                          "stunnel-curves", "nghttpx-groups-conf", "nghttpx-groups-command",
                          "lighttpd-ssl-conf-cmd", "lighttpd-default-groups",
                          "openssl-source-group-list", "python-set-ecdh-curve",
                          "postgres-ssl-groups", "postgres-ssl-groups-default",
                          "postgres-command-ssl-groups",
                          "perl-ssl-ecdh-curve",
                          "openldap-tls-ecname", "dovecot-ssl-curve-list"}


# --------------------------------------------------------------------------
# Finding changes
# --------------------------------------------------------------------------

def _source_files(root: Path, extra: Callable[[Path], bool] = lambda path: False):
    """Files worth searching under root, like find_config_hints: no symlinks,
    nothing under .git, only known suffixes (or files extra accepts), at
    most 512 KiB."""
    for path in sorted(root.rglob("*")):
        if path.is_symlink() or not path.is_file() or ".git" in path.parts:
            continue
        if any(parent.is_symlink() for parent in path.parents if _inside(parent, root)):
            continue
        if (path.suffix.lower() not in HINT_FILE_SUFFIXES | {".config", ".hrl",
                                                                     ".caddyfile"}
                and path.name not in HINT_FILE_NAMES | {"go.mod"} and not extra(path)):
            continue
        try:
            if path.stat().st_size > 512 * 1024:
                continue
            text = path.read_text(encoding="utf-8", errors="replace")
        except OSError:
            continue
        # pqassay's own configuration: changing it is not a fix of the
        # application, and a diff would quote its server: env values.
        if is_pqassay_config(path, text):
            continue
        yield path


def find_changes_in_file(path: Path, rel: str, templates: dict[str, Template],
                         prefer: str = HYBRID, target: str | None = None) -> list[Change]:
    """Changes the templates propose for one file. prefer is the group a
    policy requires first; only OpenSSL group lists can express such a
    policy, so with one the other templates are not used. For a Dockerfile
    built with --target, target limits the search to that stage and the
    stages before it: the templates then see the target as the final stage."""
    if prefer != HYBRID:
        templates = {k: v for k, v in templates.items() if k in OPENSSL_LIST_TEMPLATES}
    try:
        text = path.read_text(encoding="utf-8")
    except (OSError, UnicodeDecodeError):
        return []
    lines = image_bump.up_to_stage(text.splitlines(), target)
    changes: list[Change] = []
    i = 0
    while i < len(lines):
        if _is_comment(lines[i]):
            i += 1
            continue
        for name, template in templates.items():
            found = template(lines, i, path, prefer=prefer)
            if found:
                start, end, new, explanation = found
                alternative = None
                alternative_explanation = None
                if name in OPENSSL_LIST_TEMPLATES:
                    flat = template(lines, i, path, prefer=prefer, flat=True)
                    if flat and flat[2] != new:
                        alternative = flat[2]
                        if flat[3] != explanation:
                            alternative_explanation = flat[3]
                changes.append(Change(rel, start + 1, end + 1, lines[start:end + 1], new,
                                      name, explanation, alternative,
                                      alternative_explanation=alternative_explanation))
                i = end
                break
        i += 1
    return changes


# Failing checks that no key exchange setting can fix: the certificate and
# its chain, the signature schemes, the cipher suite, handshake size or time,
# session resumption, and client certificates (mutual TLS).
# The templates only change key exchange settings, so these checks alone
# must not produce suggestions. The exclusive CNSA 2.0 checks
# (profile: cnsa2-exclusive) are here too: every template adds the hybrid
# group and a classical fallback, which an exclusive server must not have.
NOT_KEY_EXCHANGE = {"cert-fallback", "certificate-chain", "policy-signature", "cipher-suite",
                    "performance", "session-keys", "psk-modes", "key-shares",
                    "client-certificate", "client-certificate-required",
                    "mldsa-client-auth", "exclusive-interop", "exclusive-key-exchange",
                    "exclusive-cipher-suite", "exclusive-signature", "exclusive-tls13",
                    "exclusive-resumption", "split-records"}


def failing_kinds(result: dict) -> set[str]:
    """"tls" and/or "ssh": which protocol had failing checks that a key
    exchange setting can affect."""
    kinds = set()
    for c in result.get("checks", []):
        if c.get("status") != "fail":
            continue
        if c.get("id", "").split(".", 1)[-1] in NOT_KEY_EXCHANGE:
            continue
        role = c.get("probe", {}).get("role", "")
        kinds.add("ssh" if role.startswith("ssh-") else "kat" if role == "kat" else "tls")
    return kinds


def application_sets_groups(result: dict, role_name: str) -> bool:
    """Whether the run showed that the role's application sets its own group
    list despite a crypto policy without ML-KEM (tls_library.interop_cause):
    then changing the policy cannot fix it."""
    return any(c.get("id") == f"{role_name}.interop"
               and c.get("probe", {}).get("root_cause") == "application-groups"
               for c in result.get("checks", []))


# Test code is not part of the server that runs: Go never builds *_test.go
# or testdata/ into a binary, and test directories hold fixtures that set
# old protocol versions on purpose (ghostunnel: MaxVersion TLS 1.2 in
# certloader/session_generation_test.go and a Python test client).
TEST_DIRS = {"test", "tests", "testdata", "__tests__", "spec"}
TEST_FILE_RE = re.compile(r"(?:_test\.go|_test\.py|^test_[^/]*\.py|\.test\.[jt]s|"
                          r"\.spec\.[jt]s)$")


def is_test_source(rel: str, dockerfile_dir: str = ".") -> bool:
    """Whether a path relative to the build context is test code.

    dockerfile_dir is the Dockerfile's directory relative to the same
    context. Below it, only the directories under it count: an application
    built from tests/docker/Dockerfile keeps its configuration next to it,
    and that is not test code (tests/unit/ beside it still is).
    """
    parts = PurePosixPath(rel).parts
    built_from = PurePosixPath(dockerfile_dir).parts
    dirs = parts[:-1]
    if dirs[:len(built_from)] == built_from:
        dirs = dirs[len(built_from):]
    return any(part.lower() in TEST_DIRS for part in dirs) or \
        bool(TEST_FILE_RE.search(parts[-1]))


def _dockerfile_dir(role) -> str:
    """The role's Dockerfile directory relative to its build context, or "."
    when the Dockerfile is outside the context."""
    try:
        return role.dockerfile.parent.relative_to(role.context).as_posix()
    except (AttributeError, ValueError):
        return "."


def go_tlsmlkem_off(result: dict, role_name: str) -> bool:
    """Whether the run found that the role's container starts a Go program
    built with X25519MLKEM768 off by default (tls_library.go_program)."""
    return any(c.get("id") == f"{role_name}.interop"
               and c.get("probe", {}).get("root_cause") == tls_library.GO_TLSMLKEM_OFF
               for c in result.get("checks", []))


ENV_GODEBUG_RE = re.compile(r"""^(?P<pre>\s*ENV\s+GODEBUG(?:=|\s+))(?P<q>["']?)(?P<v>[\w.=,-]*)"""
                            r"""(?P=q)\s*$""", re.IGNORECASE)
EXPLAIN_GO_PROGRAM = (
    "Go crypto/tls: the program the container starts was built with X25519MLKEM768 off by "
    "default (recorded in the binary as DefaultGODEBUG tlsmlkem=0: its go.mod declares a Go "
    "version older than 1.24, or the module sets tlsmlkem=0 itself). GODEBUG=tlsmlkem=1 in "
    "its environment turns it on; nothing else changes. For a program you build yourself, a "
    "go line of 1.24 or later in go.mod and no tlsmlkem=0 setting do the same.")


# A new ENV line keeps a GODEBUG the stage inherits (from its base image or
# an earlier stage): ${GODEBUG:+$GODEBUG,} expands to that value and a
# comma, or to nothing when there is none (checked with BuildKit).
GODEBUG_ENV_LINE = "ENV GODEBUG=${GODEBUG:+$GODEBUG,}tlsmlkem=1"


def godebug_env_change(role, source_root: Path) -> Change | None:
    """GODEBUG=tlsmlkem=1 for the stage of the role's Dockerfile that is
    built: added to the last ENV GODEBUG line of that stage (the one in
    effect), or as a new ENV line after its FROM line that keeps any
    inherited value. Used only when the run found a Go program built with
    tlsmlkem=0, and not when pqassay.yml gives the server a GODEBUG of its
    own: that replaces the image's at run time, so no image change helps."""
    if any(name == "GODEBUG" for name, _ in getattr(role, "env", ())):
        return None
    dockerfile = role.dockerfile
    try:
        if dockerfile is None or dockerfile.is_symlink():
            return None
        rel = dockerfile.relative_to(source_root).as_posix()
        lines = image_bump.up_to_stage(dockerfile.read_text(encoding="utf-8").splitlines(),
                                       role.target)
    except (OSError, UnicodeDecodeError, ValueError):
        return None
    stage = next((i for i in range(len(lines) - 1, -1, -1)
                  if DOCKERFILE_FROM_RE.match(lines[i])), None)
    if stage is None or lines[stage].rstrip().endswith("\\"):
        return None
    for i in range(len(lines) - 1, stage, -1):
        if not re.match(r"^\s*ENV\s.*\bGODEBUG\b", lines[i], re.IGNORECASE):
            continue
        m = ENV_GODEBUG_RE.match(lines[i])
        if m is None or "tlsmlkem" in m.group("v"):
            return None   # another form, or tlsmlkem set: left to the templates
        value = f"{m.group('v')},tlsmlkem=1" if m.group("v") else "tlsmlkem=1"
        return Change(rel, i + 1, i + 1, [lines[i]],
                      [f"{m.group('pre')}{m.group('q')}{value}{m.group('q')}"],
                      "dockerfile-env-godebug-tlsmlkem", EXPLAIN_GO_PROGRAM)
    return Change(rel, stage + 1, stage + 1, [lines[stage]],
                  [lines[stage], GODEBUG_ENV_LINE],
                  "dockerfile-env-godebug-tlsmlkem", EXPLAIN_GO_PROGRAM)


def find_changes(cfg: "pqassay.Config", result: dict) -> list[Change]:
    kinds = failing_kinds(result)
    roles = []
    changes: list[Change] = []
    seen: set[tuple[str, int]] = set()
    if "tls" in kinds:
        for name, role in (("server", cfg.server), ("client", cfg.client)):
            if role is None:
                continue
            if role.context is not None and go_tlsmlkem_off(result, name):
                change = godebug_env_change(role, cfg.source_root)
                if change is not None:
                    seen.add((change.path, change.start_line))
                    changes.append(change)
            templates = TLS_TEMPLATES
            if application_sets_groups(result, name):
                templates = {k: v for k, v in templates.items()
                             if k != "dockerfile-crypto-policy-pq"}
            roles.append((role, templates))
    if "ssh" in kinds:
        roles += [(r, SSH_TEMPLATES) for r in (cfg.ssh_server, cfg.ssh_client) if r is not None]
    # A prebuilt image (image:) has no source in the checkout to change.
    roles = [(role, templates) for role, templates in roles if role.context is not None]
    for role, templates in roles:
        dockerfile_dir = _dockerfile_dir(role)
        for path in _source_files(role.context):
            try:
                rel = path.relative_to(cfg.source_root).as_posix()
            except ValueError:
                continue
            if is_test_source(path.relative_to(role.context).as_posix(), dockerfile_dir):
                continue
            prefer = getattr(role, "require_group", None) or HYBRID
            # In the role's Dockerfile, only the stage built and those before it.
            stage = role.target if path == role.dockerfile else None
            for change in find_changes_in_file(path, rel, templates, prefer, stage):
                key = (change.path, change.start_line)
                if key not in seen:
                    seen.add(key)
                    changes.append(change)
    # Upgrades are capped on their own: found after every setting, they
    # used to be cut off whenever the build context held MAX_CHANGES
    # setting-like lines (the haproxy source tree on Ubuntu 24.04: eight
    # lines of its own C sources, and the base image upgrade that fixes it
    # was never tried).
    upgrades: list[Change] = []
    for role, _ in roles:
        for change in image_changes(role.dockerfile, cfg.source_root, role.target) + \
                pin_changes(role.context, cfg.source_root) + \
                cargo_changes(role.context, role.dockerfile, cfg.source_root, role.target):
            key = (change.path, change.start_line)
            if key not in seen:
                seen.add(key)
                upgrades.append(change)
    # A tlsmlkem setting found in the sources (go.mod, //go:debug, ENV
    # GODEBUG) is the fix at its origin: the GODEBUG line for the built
    # program is then not needed.
    if any(c.template in ("go-mod-tlsmlkem", "dockerfile-godebug-tlsmlkem") for c in changes):
        changes = [c for c in changes if c.template != "dockerfile-env-godebug-tlsmlkem"]
    return changes[:MAX_CHANGES] + upgrades[:MAX_CHANGES]


def image_changes(dockerfile: Path, source_root: Path,
                  target: str | None = None) -> list[Change]:
    """Base image upgrades for the FROM lines of a role's Dockerfile: those
    of the stage that is built (target, else the last) and of the stages
    before it."""
    try:
        if dockerfile.is_symlink():
            return []
        rel = dockerfile.relative_to(source_root).as_posix()
        lines = dockerfile.read_text(encoding="utf-8").splitlines()
    except (OSError, UnicodeDecodeError, ValueError):
        return []
    defaults = image_bump.arg_defaults(lines)
    changes = []
    for i, template, new_line, explanation, image in image_bump.find_upgrades(
            image_bump.up_to_stage(lines, target)):
        lookup = None
        if image.digest:
            tagged = image_bump.ImageRef(image.name, image.tag, None)
            lookup = [f"{name}:{image.tag}" for name in image_bump.lookup_names(
                tagged.name, defaults, BASE_REGISTRIES)]
        changes.append(Change(rel, i + 1, i + 1, [lines[i]], [new_line], template,
                              explanation, lookup=lookup))
    return changes


def pin_changes(context: Path, source_root: Path) -> list[Change]:
    """Library upgrades in the pip requirements files of a build context."""
    changes = []
    for path in _source_files(context, lambda p: dep_bump.is_requirements_file(p.name)):
        if not dep_bump.is_requirements_file(path.name):
            continue
        try:
            rel = path.relative_to(source_root).as_posix()
            lines = path.read_text(encoding="utf-8").splitlines()
        except (OSError, UnicodeDecodeError, ValueError):
            continue
        for i, template, pending in dep_bump.find_pins(lines):
            library = dep_bump.LIBRARIES[pending["package"]]
            placeholder = dep_bump.render_pin(pending, "<newest>", [])
            changes.append(Change(rel, i + 1, i + 1, [lines[i]], [placeholder], template,
                                  library.explanation, pending=pending))
    return changes


def cargo_changes(context: Path, dockerfile: Path, source_root: Path,
                  target: str | None = None) -> list[Change]:
    """The rustls ring -> aws-lc-rs switch for each Cargo.toml of a build
    context that selects ring (cargo_bump.py): the manifest line, the
    rustls::crypto::ring paths of the crate's sources and, if the crate has
    a Cargo.lock, a pending lock file change resolved later."""
    try:
        docker_lines = image_bump.up_to_stage(
            dockerfile.read_text(encoding="utf-8").splitlines(), target) \
            if not dockerfile.is_symlink() else []
    except (OSError, UnicodeDecodeError):
        docker_lines = []
    changes = []
    for manifest in _source_files(context, cargo_bump.is_manifest):
        if not cargo_bump.is_manifest(manifest):
            continue
        try:
            rel = manifest.relative_to(source_root).as_posix()
            lines = manifest.read_text(encoding="utf-8").splitlines()
        except (OSError, UnicodeDecodeError, ValueError):
            continue
        found = cargo_bump.manifest_changes(lines)
        if not found:
            continue
        crate = manifest.parent
        group = [Change(rel, i + 1, i + 1, [lines[i]], [new], cargo_bump.TEMPLATE_MANIFEST,
                        cargo_bump.EXPLAIN_MANIFEST) for i, new in found]
        for path in _source_files(crate, lambda p: p.suffix == ".rs"):
            if path.suffix != ".rs":
                continue
            try:
                src_rel = path.relative_to(source_root).as_posix()
                src = path.read_text(encoding="utf-8").splitlines()
            except (OSError, UnicodeDecodeError, ValueError):
                continue
            group += [Change(src_rel, i + 1, i + 1, [src[i]], [new], cargo_bump.TEMPLATE_SOURCE,
                             cargo_bump.EXPLAIN_SOURCE) for i, new in cargo_bump.source_changes(src)]
        lock = crate / "Cargo.lock"
        if lock.is_file() and not lock.is_symlink():
            try:
                lock_lines = lock.read_text(encoding="utf-8").splitlines()
            except (OSError, UnicodeDecodeError):
                continue
            if not lock_lines:
                continue
            group.append(Change(
                lock.relative_to(source_root).as_posix(), 1, 1, [lock_lines[0]], [lock_lines[0]],
                cargo_bump.TEMPLATE_LOCK, cargo_bump.EXPLAIN_LOCK,
                pending={"kind": "cargo-lock", "manifest": rel, "dir": str(crate),
                         "old": lock_lines,
                         "images": cargo_bump.rust_image(docker_lines,
                                                         BASE_REGISTRIES)}))
        changes += group
    return changes


UPGRADE_TEMPLATES = set(image_bump.UPGRADES) | dep_bump.TEMPLATES | cargo_bump.TEMPLATES


def resolve_pins(changes: list[Change],
                 resolve_digest: "Callable[[str], str | None] | None",
                 resolve_pypi: "Callable[[dict], tuple[str, list[str]] | None] | None" = None,
                 resolve_cargo_lock: "Callable[[dict, list[str]], list[str] | None] | None"
                 = None) -> tuple[list[Change], list[str]]:
    """Fill in what upgrades need from a registry: the digest of a pinned
    image, the newest release (and its hashes) of a pinned library, the
    regenerated Cargo.lock of a crate. Returns the changes that could be
    completed and a note for each dropped one."""
    done, dropped = [], []
    failed_manifests: set[str] = set()
    for c in changes:
        if c.pending and c.pending.get("kind") == "cargo-lock":
            hunks = _resolve_cargo_lock(c, changes, resolve_cargo_lock)
            if hunks is None:
                failed_manifests.add(c.pending["manifest"])
                dropped.append(f"{c.path}: could not regenerate the lock file with cargo")
            else:
                done += hunks
            continue
        if c.pending:
            release = resolve_pypi(c.pending) if resolve_pypi else None
            if release:
                version, hashes = release
                done.append(replace(c, new=[dep_bump.render_pin(c.pending, version, hashes)],
                                    pending=None))
            else:
                dropped.append(f"{c.path}:{c.start_line}: could not look up the newest "
                               f"{c.pending['package']} release on PyPI")
            continue
        if not c.lookup:
            done.append(c)
            continue
        digest = None
        for ref in c.lookup:
            digest = resolve_digest(ref) if resolve_digest else None
            if digest:
                break
        if digest and image_bump.DIGEST_RE.fullmatch(digest):
            done.append(replace(c, new=[line.replace(image_bump.DIGEST_PLACEHOLDER, digest)
                                        for line in c.new], lookup=None))
        else:
            dropped.append(f"{c.path}:{c.start_line}: could not look up the digest of "
                           f"{c.lookup[0] if c.lookup else 'the new image'}")
    if failed_manifests:
        # The provider switch only builds with its lock file: drop the whole crate's switch.
        crates = {PurePosixPath(m).parent for m in failed_manifests}
        done = [c for c in done if c.template not in cargo_bump.TEMPLATES
                or not any(PurePosixPath(c.path).is_relative_to(crate) for crate in crates)]
    return done, dropped


def _resolve_cargo_lock(lock: Change, changes: list[Change],
                        resolve: "Callable[[dict, list[str]], list[str] | None] | None"
                        ) -> list[Change] | None:
    """The lock file change of a crate as line range changes, or None."""
    if resolve is None or not lock.pending.get("images"):
        return None
    manifest = lock.pending["manifest"]
    edits = {c.start_line: c.new[0] for c in changes
             if c.path == manifest and c.template == cargo_bump.TEMPLATE_MANIFEST}
    new_lock = resolve(lock.pending, sorted(edits.items()))
    if new_lock is None:
        return None
    old_lock = lock.pending.get("old")
    if old_lock is None:
        return None
    hunks = cargo_bump.lock_hunks(old_lock, new_lock)
    if not hunks:
        return None  # cargo added nothing: the switch would not take effect
    return [replace(lock, start_line=start, end_line=end, old=old, new=new, pending=None)
            for start, end, old, new in hunks]


# --------------------------------------------------------------------------
# Applying and verifying
# --------------------------------------------------------------------------

def apply_changes(root: Path, changes: list[Change]) -> None:
    """Apply changes to the files under root (a copy of the source tree)."""
    by_file: dict[str, list[Change]] = {}
    for c in changes:
        by_file.setdefault(c.path, []).append(c)
    for rel, file_changes in by_file.items():
        path = root / rel
        text = path.read_text(encoding="utf-8")
        lines = text.splitlines()
        # Bottom up, so earlier line numbers stay valid.
        for c in sorted(file_changes, key=lambda c: c.start_line, reverse=True):
            if lines[c.start_line - 1:c.end_line] != c.old:
                raise ValueError(f"{rel}:{c.start_line}: file changed under the fix")
            lines[c.start_line - 1:c.end_line] = c.new
        path.write_text("\n".join(lines) + ("\n" if text.endswith("\n") else ""),
                        encoding="utf-8")


def unified_diff(root: Path, changes: list[Change]) -> str:
    """A patch that `git apply` accepts, against the original files."""
    out: list[str] = []
    by_file: dict[str, list[Change]] = {}
    for c in changes:
        by_file.setdefault(c.path, []).append(c)
    for rel in sorted(by_file):
        old = (root / rel).read_text(encoding="utf-8").splitlines()
        new = list(old)
        for c in sorted(by_file[rel], key=lambda c: c.start_line, reverse=True):
            new[c.start_line - 1:c.end_line] = c.new
        out += difflib.unified_diff(old, new, f"a/{rel}", f"b/{rel}", n=2, lineterm="")
    return "\n".join(out) + "\n"


def _copy_sources(cfg: "pqassay.Config", dst: Path) -> None:
    """Copy what the builds use (each role's build context and Dockerfile) to
    the same relative paths under dst. Symlinks are copied as links, never
    followed; .git is left out."""
    # Roles with a prebuilt image (image:) have nothing to copy; the re-run
    # tests the same image again.
    roles = [r for r in (cfg.server, cfg.client, cfg.ssh_server, cfg.ssh_client, cfg.kat)
             if r is not None and r.context is not None]
    copied: list[Path] = []
    for context in sorted({r.context for r in roles}, key=lambda p: len(p.parts)):
        if any(_inside(context, done) for done in copied):
            continue
        shutil.copytree(context, dst / context.relative_to(cfg.source_root), symlinks=True,
                        ignore=shutil.ignore_patterns(".git"), dirs_exist_ok=True)
        copied.append(context)
    for role in roles:
        target = dst / role.dockerfile.relative_to(cfg.source_root)
        if not target.exists():
            target.parent.mkdir(parents=True, exist_ok=True)
            shutil.copy2(role.dockerfile, target, follow_symlinks=False)


def _relocate(cfg: "pqassay.Config", new_root: Path) -> "pqassay.Config":
    def move(role):
        if role is None or role.context is None:
            return role
        return replace(role, context=new_root / role.context.relative_to(cfg.source_root),
                       dockerfile=new_root / role.dockerfile.relative_to(cfg.source_root))
    return replace(cfg, source_root=new_root, server=move(cfg.server), client=move(cfg.client),
                   ssh_server=move(cfg.ssh_server), ssh_client=move(cfg.ssh_client),
                   kat=move(cfg.kat))


def judge(before: dict, after: dict) -> tuple[bool, list[dict]]:
    """Is the fix verified? It is if the run passes and no check that passed
    before is now worse. Returns (verified, per-check outcome)."""
    rank = {"pass": 0, "warn": 1, "fail": 2}
    before_status = {c["id"]: c["status"] for c in before.get("checks", [])}
    outcome = []
    regressed = False
    for c in after.get("checks", []):
        was = before_status.get(c["id"])
        if was is not None and rank.get(c["status"], 2) > rank.get(was, 2):
            regressed = True
        outcome.append({"id": c["id"], "before": was, "after": c["status"]})
    # A check can stop applying with the fix: for example the key share
    # validation checks run only when the client's first key share is
    # X25519MLKEM768. That is acceptable for a check that passed; a check
    # that failed or warned must be seen to pass.
    after_ids = {c["id"] for c in after.get("checks", [])}
    for cid, was in before_status.items():
        if cid not in after_ids and cid in REPORTED_ONLY_ON_FAILURE and \
                judged_absent(after, cid):
            # Reported only when it fails, so its absence is its pass, once
            # the run shows the route was judged (not a refused, broken or
            # inconsistent ALPN handshake).
            outcome.append({"id": cid, "before": was, "after": "pass"})
        elif cid not in after_ids:
            outcome.append({"id": cid, "before": was, "after": None})
            if was != "pass":
                regressed = True
    verified = after.get("overall") == "pass" and not regressed
    return verified, outcome


RunChecks = Callable[["pqassay.Config", str], dict]


def propose(cfg: "pqassay.Config", result: dict, run_checks: RunChecks,
            time_left: Callable[[], float | None] = lambda: None,
            estimated_run_s: float = 0.0,
            resolve_digest: Callable[[str], str | None] | None = None,
            resolve_pypi: Callable[[dict], tuple[str, list[str]] | None] | None = None,
            resolve_cargo_lock: Callable[[dict, list], list[str] | None] | None = None
            ) -> dict:
    """The "fixes" entry of the result.

    run_checks(config, tag_suffix) runs every check on a relocated config and
    returns the result; time_left() is the seconds left before the overall
    deadline, or None without one. resolve_digest(name:tag) returns the
    registry digest of an image, for upgraded base images that were pinned.

    Configuration changes are tried first, alone; then base image and
    library upgrades alone, and both together only if neither verifies.
    """
    if result.get("overall") != "fail":
        return {"status": "not-needed"}
    try:
        changes = find_changes(cfg, result)
    except OSError as exc:
        return {"status": "none", "message": f"could not search the sources: {exc}"}
    if not changes:
        if failing_kinds(result) == {"kat"}:
            return {"status": "none",
                    "message": "Known-answer test failures are bugs in the implementation, not "
                               "configuration; pqassay does not suggest fixes for them."}
        return {"status": "none",
                "message": "pqassay found no key exchange setting it knows how to change in "
                           "the application's build context. If the failure comes from the "
                           "TLS or SSH library itself (for example OpenSSL older than 3.5), "
                           "the fix is a newer library or base image."}
    config = [c for c in changes if c.template not in UPGRADE_TEMPLATES]
    images, dropped = resolve_pins([c for c in changes if c.template in UPGRADE_TEMPLATES],
                                   resolve_digest, resolve_pypi, resolve_cargo_lock)
    attempts = []
    if config:
        attempts.append(config)
        if any(c.alternative is not None for c in config):
            attempts.append([replace(c, new=c.alternative, alternative=None,
                                     alternative_explanation=None,
                                     explanation=(c.alternative_explanation
                                                  or c.explanation + FLAT_NOTE))
                             if c.alternative is not None else c for c in config])
    if images:
        # The upgrade alone first: when it is enough, the patch holds no
        # setting change that did not help on its own (in the haproxy source
        # tree those were lines of haproxy's C sources).
        if config:
            attempts.append(images)
        attempts.append(config + images)
    if not attempts:
        return {"status": "none", "message": "pqassay found an image or library to upgrade "
                "but " + "; ".join(dropped) + "."}
    fixes: dict = {}
    number = 0
    for attempt in attempts:
        if attempt is images and config and not _time_for_runs(time_left(), estimated_run_s, 2):
            # Without time for both, only the combined attempt is run: it
            # verifies whenever the upgrade alone would, and spending the
            # last run on the upgrade alone could lose a fix that needs both.
            continue
        number += 1
        fixes = _try(cfg, result, attempt, run_checks, time_left, estimated_run_s)
        fixes["attempt"] = number
        if fixes["status"] in ("verified", "skipped"):
            break
    return fixes


FLAT_NOTE = (" Written as one plain list: the version with group tuples did not pass the "
             "checks, and some TLS libraries, such as BoringSSL, do not accept tuples.")


# Lines of output kept from a changed application that could not be checked.
ERROR_OUTPUT_LINES = 15


def _time_for_runs(left: float | None, estimated_run_s: float, runs: int) -> bool:
    """Whether runs more verification runs fit in left seconds (None: no
    deadline)."""
    return left is None or left >= estimated_run_s * 1.2 * runs + SAFETY_MARGIN_S


def _try(cfg: "pqassay.Config", result: dict, changes: list[Change], run_checks: RunChecks,
         time_left: Callable[[], float | None], estimated_run_s: float) -> dict:
    """Verify one set of changes."""
    patch = unified_diff(cfg.source_root, changes)
    entry = {"changes": [{k: v for k, v in asdict(c).items()
                          if k not in ("alternative", "alternative_explanation", "lookup",
                                        "pending")} for c in changes],
             "patch": patch}
    left = time_left()
    if not _time_for_runs(left, estimated_run_s, 1):
        return {**entry, "status": "skipped",
                "message": (f"not enough time left to verify the change ({left:.0f}s left, "
                            f"a run took {estimated_run_s:.0f}s); raise timeout-minutes.")}
    started = time.monotonic()
    with tempfile.TemporaryDirectory(prefix="pqassay-fix-") as tmp:
        root = Path(tmp) / "src"
        try:
            _copy_sources(cfg, root)
            apply_changes(root, changes)
        except (OSError, ValueError, shutil.Error) as exc:
            return {**entry, "status": "none", "message": f"could not apply the change: {exc}"}
        try:
            after = run_checks(_relocate(cfg, root), "fix")
        except (ConfigError, InfraError) as exc:
            text = str(exc).strip()
            first, _, rest = text.partition("\n")
            first = first.rstrip(":").strip() or type(exc).__name__
            failed = {**entry, "status": "not-verified",
                      "message": f"the changed application could not be checked: {first[:300]}",
                      "verification": {"overall": "error", "checks": [],
                                       "seconds": round(time.monotonic() - started)}}
            # The rest is usually the application's own start-up output (a
            # setting it rejects, for example): it says why the change failed.
            details = [line for line in rest.splitlines() if line.strip()]
            if details:
                failed["error_output"] = details[-ERROR_OUTPUT_LINES:]
            return failed
    verified, outcome = judge(result, after)
    return {**entry, "status": "verified" if verified else "not-verified",
            "verification": {"overall": after.get("overall"), "checks": outcome,
                             "seconds": round(time.monotonic() - started)}}


# --------------------------------------------------------------------------
# Report
# --------------------------------------------------------------------------

def _tried(changes: list[dict]) -> tuple[str, str]:
    """What the unverified change was, and where the cause probably is
    instead, for the report. An image upgrade that did not help points away
    from the TLS library, not towards it."""
    templates = {c.get("template") for c in changes}
    upgrades = templates & UPGRADE_TEMPLATES
    if not upgrades:
        return ("a configuration change", "The cause is probably outside the configuration, "
                "for example a TLS library without post-quantum support.")
    if upgrades == templates:
        kind = ("a base image upgrade" if upgrades <= set(image_bump.UPGRADES)
                else "a library upgrade" if not upgrades & set(image_bump.UPGRADES)
                else "an image and library upgrade")
        # Found with lighttpd on Ubuntu 24.04: ssl-conf-cmd Curves listed
        # only classical groups, so Ubuntu 26.04's OpenSSL 3.5 still did
        # not negotiate a post-quantum group.
        return (kind, "The cause is probably not the TLS library version alone: look for a "
                "setting or code that lists the key exchange groups or curves without a "
                "post-quantum one, which pqassay has no fix for here, or a TLS library the "
                "upgrade does not replace (one built into the application).")
    return ("a configuration change together with an upgrade", "The cause is probably "
            "something neither touched, for example another setting that lists the key "
            "exchange groups, or a TLS library built into the application.")


def render(fixes: dict | None) -> list[str]:
    """Markdown lines for the report, or [] when there is nothing to say."""
    if not fixes or fixes.get("status") in (None, "not-needed"):
        return []
    status = fixes["status"]
    out: list[str] = []
    if status == "verified":
        outcome = fixes["verification"]["checks"]
        changed = sum(1 for c in outcome if c["before"] != "pass" and c["after"] == "pass")
        not_run = [c["id"] for c in outcome if c["after"] is None]
        out += ["### 🔧 Verified fix", "",
                "pqassay applied this change to a copy of the pull request, rebuilt the "
                f"application and ran every check again: all required checks passed "
                f"({changed} check(s) fixed, none got worse). Review it before applying; "
                "pqassay never commits."]
        if not_run:
            out[-1] += (" With the change, these checks no longer applied (they had passed): "
                        + ", ".join(f"`{_id_md(i)}`" for i in not_run[:8]) + ".")
        out.append("")
        # One bullet per file and explanation: a regenerated lock file can
        # change many places for one reason.
        groups: dict[tuple[str, str], list[int]] = {}
        for c in fixes["changes"]:
            groups.setdefault((c["path"], c["explanation"]), []).append(c["start_line"])
        for (path, explanation), starts in groups.items():
            out.append(f"- `{_path_md(path)}` {_lines_md(starts)}: {explanation}")
        out += ["", "Apply it with `git apply` (save the block below as `pqassay-fix.patch`):",
                ""]
        out += _diff_block(fixes["patch"])
        out.append("")
        return out
    out += ["### No verified fix", ""]
    if status == "none":
        out.append(fixes.get("message", "pqassay found nothing to change."))
    elif status == "skipped":
        out.append("pqassay found a change to try but did not verify it: "
                   + fixes.get("message", ""))
    else:
        still = [c["id"] for c in fixes.get("verification", {}).get("checks", [])
                 if c["after"] != "pass" and c["before"] not in ("pass", None)]
        worse = [c["id"] for c in fixes.get("verification", {}).get("checks", [])
                 if c["before"] == "pass" and c["after"] not in ("pass", None)]
        why = fixes.get("message") or "with it, the checks still did not pass"
        tried, cause = _tried(fixes.get("changes", []))
        if fixes.get("verification", {}).get("overall") == "error":
            # The change itself broke the application, so the output it
            # left says more than a guess about the TLS library.
            out.append(f"pqassay tried {tried}, but {why}.")
            if fixes.get("error_output"):
                out += ["", "Output with the change:", "",
                        *code_block(wrap_hints("\n".join(fixes["error_output"])))]
        else:
            details = []
            if still:
                details.append("still failing: "
                               + ", ".join(f"`{_id_md(i)}`" for i in still[:8]))
            if worse:
                details.append("got worse: " + ", ".join(f"`{_id_md(i)}`" for i in worse[:8]))
            out.append(f"pqassay tried {tried}, but {why}"
                       + (f" ({'; '.join(details)})" if details else "") + f". {cause}")
    if status in ("skipped", "not-verified") and fixes.get("patch"):
        out += ["", "<details><summary>The change pqassay tried (not verified as a fix; do "
                "not apply blindly)</summary>", ""]
        out += _diff_block(fixes["patch"])
        out.append("</details>")
    out.append("")
    return out


def _lines_md(starts: list[int]) -> str:
    starts = sorted(starts)
    if len(starts) == 1:
        return f"line {starts[0]}"
    if len(starts) <= 4:
        return "lines " + ", ".join(map(str, starts[:-1])) + f" and {starts[-1]}"
    return f"lines {starts[0]} to {starts[-1]} ({len(starts)} places)"


def _diff_block(patch: str) -> list[str]:
    block = code_block(patch.splitlines())
    return [block[0] + "diff", *block[1:]]


def _path_md(path: str) -> str:
    return re.sub(r"[^A-Za-z0-9._/@+-]", "?", path)[:200]


def _id_md(check_id: str) -> str:
    return re.sub(r"[^a-z0-9.-]", "?", check_id)[:100]
