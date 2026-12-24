"""Source hints: the configuration lines of the application under test
that set or surround its TLS key exchange, for the report's "where to
look" list. pqassay's own configuration files are never quoted.

Moved out of pqassay.py unchanged; pqassay.py re-exports every name.
"""

from __future__ import annotations

import re
from pathlib import Path

from pq_config import TOP_LEVEL_KEYS, _inside, parse_config_text
from pq_constants import (CONFIG_HINT_PATTERNS, CONTEXT_HINT_PATTERNS, HINT_FILE_NAMES,
                          HINT_FILE_SUFFIXES)
from pq_errors import ConfigError

__all__ = [
    "COMMENT_LINE_RE",
    "hint_rank",
    "PQASSAY_CONFIG_NAME_RE",
    "is_pqassay_config",
    "find_config_hints",
    "CLASSICAL_GROUP_RE",
    "PQ_GROUP_RE",
    "classical_only_lines",
    "untested_names_note",
    "SSH_KEX_SETTING_RE",
    "CLASSICAL_KEX_RE",
    "PQ_KEX_RE",
    "classical_only_kex_lines",
    "untested_client_names_note",
]


# A whole-line comment (#, //, /*, *, ;, --, %): it may name a group list
# (an example in prose, a disabled setting) but is not the line to change.
# C preprocessor lines ("#define TLS_GROUPS ...") are settings, not comments.
COMMENT_LINE_RE = re.compile(r"\s*(?:#(?!\s*(?:define|undef|if|ifdef|ifndef|elif|else|endif|"
                             r"include|pragma)\b)|//|/\*|\*|;|--|%)")


def hint_rank(hint: str) -> int:
    """Where a find_config_hints line sorts: 0 for a key-exchange setting,
    1 for a setting around it, 2 for a comment."""
    text = hint.split(": ", 1)[1] if ": " in hint else hint
    if COMMENT_LINE_RE.match(text):
        return 2
    return 0 if re.search("|".join(CONFIG_HINT_PATTERNS), text) else 1


PQASSAY_CONFIG_NAME_RE = re.compile(r"pqassay(?:\.[\w-]+)?\.ya?ml", re.I)


def is_pqassay_config(path: Path, text: str) -> bool:
    """Whether a file is a pqassay configuration, whatever its name (the
    action's config input can name any file): a pqassay*.yml name, or YAML
    that pqassay itself parses as version 0 with a section. Such a file is
    not the application's configuration, and its server: env values must
    stay out of reports."""
    if PQASSAY_CONFIG_NAME_RE.fullmatch(path.name):
        return True
    if path.suffix.lower() not in (".yml", ".yaml"):
        return False
    try:
        data = parse_config_text(text)
    except ConfigError:
        return False
    return str(data.get("version")) == "0" and bool(set(data) & (TOP_LEVEL_KEYS - {"version"}))


def find_config_hints(root: Path, source_root: Path, limit: int = 15) -> list[str]:
    """Configuration lines to look at, "path:line: text": key-exchange lines
    (CONFIG_HINT_PATTERNS) first, then the settings around them
    (CONTEXT_HINT_PATTERNS), then whole-line comments that mention either,
    each in file order, at most limit."""
    key_exchange = re.compile("|".join(CONFIG_HINT_PATTERNS))
    context = re.compile("|".join(CONTEXT_HINT_PATTERNS))
    hints: list[str] = []
    around: list[str] = []
    comments: list[str] = []
    for path in sorted(root.rglob("*")):
        if len(hints) >= limit:
            break
        # Never follow symlinks: in secure mode the tree comes from the pull
        # request and a link could point at files of the runner.
        if path.is_symlink() or not path.is_file() or ".git" in path.parts:
            continue
        if any(parent.is_symlink() for parent in path.parents if _inside(parent, root)):
            continue
        if path.suffix.lower() not in HINT_FILE_SUFFIXES and path.name not in HINT_FILE_NAMES:
            continue
        try:
            if path.stat().st_size > 512 * 1024:
                continue
            text = path.read_text(encoding="utf-8", errors="replace")
        except OSError:
            continue
        if is_pqassay_config(path, text):
            continue
        lines = text.splitlines()
        # Paths relative to the repository root, as they appear in the pull
        # request diff.
        try:
            rel = path.relative_to(source_root)
        except ValueError:
            rel = path.relative_to(root)
        for lineno, line in enumerate(lines, start=1):
            if not (key_exchange.search(line) or context.search(line)):
                continue
            hint = f"{rel}:{lineno}: {line.strip()[:160]}"
            if COMMENT_LINE_RE.match(line):
                if len(comments) < limit:
                    comments.append(hint)
            elif key_exchange.search(line):
                hints.append(hint)
                if len(hints) >= limit:
                    break
            elif len(around) < limit:
                around.append(hint)
    return (hints + around + comments)[:limit]


# Group names of the classical key exchanges, as OpenSSL, Go (Traefik,
# Caddy), Java, Erlang and the servers' own settings spell them, and of the
# post-quantum ones.
CLASSICAL_GROUP_RE = re.compile(r"\b(?:X25519|X448|P-?(?:256|384|521)|prime256v1|"
                                r"secp(?:256|384|521)r1|CurveP(?:256|384|521)|"
                                r"x25519|x448)\b")
PQ_GROUP_RE = re.compile(r"mlkem|kyber", re.I)
# Key-exchange lines that are not about a TLS server's groups: SSH, Go's
# switch, and nginx's settings for its own connections to an upstream.
NOT_TLS_GROUPS_RE = re.compile(r"KexAlgorithms|KeyExchanges|SSH_|disabled_algorithms|"
                               r"setKeyExchangeFactories|tlsmlkem|\b(?:proxy|grpc|uwsgi)_ssl_",
                               re.I)


def classical_only_lines(hints: list[str]) -> list[str]:
    """The find_config_hints lines that set a TLS group list naming only
    classical groups (no ML-KEM hybrid), comments left out."""
    found = []
    for hint in hints:
        text = hint.split(": ", 1)[1] if ": " in hint else hint
        if (hint_rank(hint) == 0 and CLASSICAL_GROUP_RE.search(text)
                and not PQ_GROUP_RE.search(text) and not NOT_TLS_GROUPS_RE.search(text)):
            found.append(hint)
    return found


def untested_names_note(host: str) -> str:
    """Note for a server that passed under pqassay's own name while its
    configuration still lists only classical groups somewhere (the lines
    are in the result's server_name_hints, shown in a code block): settings
    for a host name (SNI) are not used for a name that matches none."""
    return (f"Only the server name {host} was tested, and the configuration still lists only "
            "classical groups (the lines under \"Server names not tested\"). If that setting "
            "belongs to a host name (an nginx server block, a Traefik router's TLS options, an "
            "HAProxy crt-list line, an Envoy filter chain), its clients still get a classical "
            "group, which these checks do not see: set 'server-name' in the server: section to "
            "the name clients use, to test that name instead.")


# SSH key exchange settings (OpenSSH and Dropbear config, Go x/crypto/ssh,
# libssh, paramiko, Apache MINA) and the method names in them.
SSH_KEX_SETTING_RE = re.compile(r"KexAlgorithms|KeyExchanges|SSH_BIND_OPTIONS_KEY_EXCHANGE|"
                                r"disabled_algorithms|setKeyExchangeFactories")
CLASSICAL_KEX_RE = re.compile(r"curve25519-sha256|curve448-sha512|ecdh-sha2-nistp\d+|"
                              r"diffie-hellman-group[\w-]*|KexAlgoCurve25519|"
                              r"KeyExchangeCurve25519|ECDH_|DH_", re.I)
PQ_KEX_RE = re.compile(r"mlkem|sntrup", re.I)


def classical_only_kex_lines(hints: list[str]) -> list[str]:
    """The find_config_hints lines that set an SSH key exchange list naming
    only classical methods, or that remove the post-quantum ones (OpenSSH:
    a list after "-" is taken out of the defaults), comments left out."""
    found = []
    for hint in hints:
        text = hint.split(": ", 1)[1] if ": " in hint else hint
        if hint_rank(hint) != 0 or not SSH_KEX_SETTING_RE.search(text):
            continue
        removes_pq = bool(re.search(r"KexAlgorithms\W+-\S*(?:mlkem|sntrup)", text, re.I))
        if removes_pq or (CLASSICAL_KEX_RE.search(text) and not PQ_KEX_RE.search(text)):
            found.append(hint)
    return found


def untested_client_names_note(section: str, host: str, ssh: bool) -> str:
    """Note for a client that passed while connecting to pqassay's own name,
    while its configuration still lists only classical key exchange
    somewhere: settings for another host name (an ssh_config Host block, a
    per-host TLS setting) are not used for the name tested."""
    what = "key exchange methods" if ssh else "groups"
    example = ("an ssh_config Host block, a per-host option of an SSH library" if ssh else
               "a TLS setting the application picks for one host")
    return (f"The application connected only to the name {host}, and its configuration still "
            f"lists only classical {what} (the lines under \"Server names not tested\"). If that "
            f"setting belongs to another host name ({example}), the application still uses a "
            "classical key exchange with that host, which these checks do not see: set "
            f"'server-name' in the {section}: section to the name it connects to, to test that "
            "name instead.")
