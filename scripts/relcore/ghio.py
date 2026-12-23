"""GitHub Actions I/O: step outputs, the step summary and annotations.

Outside Actions (no GITHUB_OUTPUT / GITHUB_STEP_SUMMARY) outputs go to stdout as name=value and the summary to
stderr, so every command runs locally. Untrusted text (commit and PR titles, logins, file paths from the app, API
messages) is never printed: it goes to the summary only, through md_escape() (rule 4.3).
"""
from __future__ import annotations

import os
import sys

from .errors import Refusal, UNEXPECTED, one_line

MAX_VALUE = 1024
MD_SPECIAL = "\\`*_[]<>|#!~"
MD_LINE = 200
MD_LINES = 300
TRUNCATED = "… truncated"


def _check(name: str, value: object, allowed: tuple) -> str:
    """Rule 4.2: NAME in the command's fixed allow-list; VALUE printable ASCII, 1..1024 characters; else exit 10."""
    if name not in allowed:
        raise Refusal("output %s is not in this command's allow-list" % one_line(name)[:64], UNEXPECTED)
    if isinstance(value, bool) or not isinstance(value, (str, int)):
        raise Refusal("output %s is neither a string nor an integer" % name, UNEXPECTED)
    text = str(value)
    if not text or len(text) > MAX_VALUE or any(not 0x20 <= ord(c) <= 0x7E for c in text):
        raise Refusal("output %s is empty, longer than %d characters or not printable ASCII" % (name, MAX_VALUE),
                      UNEXPECTED)
    return text


def set_output(name: str, value: object, allowed: tuple) -> None:
    """The one output writer (with set_outputs)."""
    set_outputs({name: value}, allowed)


def set_outputs(values: dict, allowed: tuple) -> None:
    lines = ["%s=%s\n" % (name, _check(name, value, allowed)) for name, value in values.items()]
    path = os.environ.get("GITHUB_OUTPUT")
    if path:
        with open(path, "a", encoding="ascii") as f:
            f.write("".join(lines))
    else:
        sys.stdout.write("".join(lines))
        sys.stdout.flush()


def md_escape(text: object) -> str:
    """Untrusted text for the summary: control characters and U+2028/U+2029 removed, markdown specials
    backslash-escaped, each line at most 200 characters, at most 300 lines (then a truncation line)."""
    lines = []
    for raw in str(text).split("\n"):
        out, size = [], 0
        for ch in raw:
            o = ord(ch)
            if o < 0x20 or 0x7F <= o <= 0x9F or o in (0x2028, 0x2029):
                continue
            piece = "\\" + ch if ch in MD_SPECIAL else ch
            if size + len(piece) > MD_LINE:
                break
            out.append(piece)
            size += len(piece)
        lines.append("".join(out))
    if len(lines) > MD_LINES:
        lines = lines[:MD_LINES] + [TRUNCATED]
    return "\n".join(lines)


def summary(markdown: str) -> None:
    """Append our own markdown (untrusted parts already passed through md_escape)."""
    text = markdown if markdown.endswith("\n") else markdown + "\n"
    path = os.environ.get("GITHUB_STEP_SUMMARY")
    if path:
        with open(path, "a", encoding="utf-8") as f:
            f.write(text)
    else:
        sys.stderr.write(text)
        sys.stderr.flush()


def error(message: str) -> None:
    sys.stdout.write("::error::%s\n" % one_line(message))
    sys.stdout.flush()


def info(message: str) -> None:
    sys.stdout.write(one_line(message) + "\n")
    sys.stdout.flush()
