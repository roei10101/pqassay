"""Making untrusted text safe for the report: the output, build log and
source lines of the application under test only ever reach the PR comment
through code_block, which strips terminal escapes and control characters,
caps line length and count, and picks a fence the text cannot close.

Moved out of pqassay.py unchanged; pqassay.py re-exports every name.
"""

from __future__ import annotations

import re
import textwrap

__all__ = [
    "_ANSI_RE",
    "_CONTROL_RE",
    "MAX_LINE_CHARS",
    "MAX_BLOCK_LINES",
    "_clean_line",
    "code_block",
    "HINT_WIDTH",
    "wrap_hints",
]


# Text from the application under test (its output, build log and source
# lines) is untrusted. It only ever goes into fenced code blocks, with a
# fence longer than any backtick run in the text so it cannot close the
# block early and inject Markdown, HTML or links into the comment. Terminal
# escape sequences and other control characters are removed, and lines are
# capped so one long line cannot push the comment past GitHub's size limit.
_ANSI_RE = re.compile(r"\x1b\[[0-?]*[ -/]*[@-~]|\x1b[@-_]")
_CONTROL_RE = re.compile(r"[\x00-\x08\x0b-\x1f\x7f]")
MAX_LINE_CHARS = 400
MAX_BLOCK_LINES = 60


def _clean_line(line: str) -> str:
    line = _CONTROL_RE.sub("", _ANSI_RE.sub("", line.rstrip("\r")))
    if len(line) > MAX_LINE_CHARS:
        line = line[:MAX_LINE_CHARS] + " [line truncated]"
    return line


def code_block(lines) -> list[str]:
    """A fenced code block that untrusted text cannot break out of."""
    if isinstance(lines, str):
        lines = lines.splitlines()
    lines = [_clean_line(str(l)) for l in lines]
    if len(lines) > MAX_BLOCK_LINES:
        # Logs end with the part that matters, so keep the tail.
        lines = [f"[{len(lines) - MAX_BLOCK_LINES} earlier lines omitted]"] + lines[-MAX_BLOCK_LINES:]
    longest = max((len(run) for l in lines for run in re.findall(r"`+", l)), default=0)
    fence = "`" * max(3, longest + 1)
    return [fence, *lines, fence]


# pqassay's own hints ("Hint: ..." paragraphs after an error) are often
# longer than MAX_LINE_CHARS, which cut them off mid-sentence in the report.
# They are wrapped instead; the block's line cap still keeps the size
# bounded, and keeps the end, where the hints are.
HINT_WIDTH = 100


def wrap_hints(text: str) -> str:
    """text with each line that starts with "Hint: " wrapped at HINT_WIDTH,
    the continuation lines indented, so code_block shows the whole hint."""
    lines = []
    for line in text.splitlines():
        if line.startswith("Hint: ") and len(line) > HINT_WIDTH:
            lines += textwrap.wrap(line, HINT_WIDTH, subsequent_indent="  ",
                                   break_on_hyphens=False)
        else:
            lines.append(line)
    return "\n".join(lines)
