"""Reading a Dockerfile the way Docker does: instructions with their
continuation lines joined, heredoc bodies skipped, and the build stages
they start. Shared by the configuration (pq_config.py, which checks a
role's target stage), init (init_config.py) and the image upgrades of
verified fixes (image_bump.py), so all three agree on what a stage is.
"""
from __future__ import annotations

import re
from dataclasses import dataclass

__all__ = [
    "Instruction",
    "instructions",
    "HEREDOC_KEYWORDS",
    "HEREDOC_RE",
    "Stage",
    "stages",
]


@dataclass
class Instruction:
    keyword: str                # upper case: FROM, ENV, EXPOSE, ...
    args: str                   # continuation lines joined
    comments: list[str]         # the comment lines right above it
    line: int = 0               # index of its first line in the file


def instructions(text: str, read_heredocs: bool = True) -> list[Instruction]:
    """The Dockerfile's instructions, with continuation lines joined and
    each one's comment block (comment lines directly above it, no blank
    line between). Heredoc bodies (RUN <<EOF ... EOF) are skipped; parser
    directives are read as comments."""
    out: list[Instruction] = []
    comments: list[str] = []
    pending: list[str] = []
    start = 0
    heredocs: list[str] = []
    # BuildKit ignores a UTF-8 byte order mark at the start of the file.
    for index, raw in enumerate(text.removeprefix("\ufeff").splitlines()):
        line = raw.strip()
        if heredocs:
            if (raw if not raw.startswith("\t") else raw.lstrip("\t")) == heredocs[0]:
                heredocs.pop(0)
            continue
        if pending:
            if not line or line.startswith("#"):
                continue            # Docker drops these inside a continuation
            if line.endswith("\\"):
                pending.append(line[:-1].strip())
                continue
            pending.append(line)
            line = " ".join(pending)
            pending = []
        elif not line:
            comments = []
            continue
        elif line.startswith("#"):
            comments.append(line.lstrip("#").strip())
            continue
        elif line.endswith("\\"):
            pending = [line[:-1].strip()]
            start = index
            continue
        else:
            start = index
        keyword, args = (line.split(None, 1) + [""])[:2]
        out.append(Instruction(keyword.upper(), args.strip(), comments, start))
        comments = []
        if read_heredocs and keyword.upper() in HEREDOC_KEYWORDS:
            heredocs = HEREDOC_RE.findall(args)
    if pending:
        keyword, args = (" ".join(pending).split(None, 1) + [""])[:2]
        out.append(Instruction(keyword.upper(), args.strip(), comments, start))
    if heredocs:
        # A heredoc that never ends was not one (a "<<" Docker does not
        # read as a heredoc): read the file again without skipping, rather
        # than lose every instruction after it.
        return instructions(text, read_heredocs=False)
    return out


# Only RUN, COPY and ADD take heredocs, and only as a word of their own:
# not a shell here-string (<<<word) or "<<" inside a word.
HEREDOC_KEYWORDS = {"RUN", "COPY", "ADD"}
HEREDOC_RE = re.compile(r"(?:^|(?<=\s))<<-?[\"']?([A-Za-z_][A-Za-z0-9_]*)[\"']?")


@dataclass
class Stage:
    line: int                   # index of the line its FROM instruction starts on
    base: str                   # the image or earlier stage it is built FROM
    name: str | None            # "FROM image AS name", lower case; None if unnamed


def stages(text: str) -> list[Stage]:
    """The build stages, in order. Docker compares stage names without
    regard to case, so names are lower case. FROM flags (--platform=...)
    are skipped."""
    out = []
    for ins in instructions(text):
        if ins.keyword != "FROM":
            continue
        words = [w for w in ins.args.split() if not w.startswith("--")]
        name = words[2].lower() if len(words) == 3 and words[1].lower() == "as" else None
        out.append(Stage(ins.line, words[0] if words else "", name))
    return out
