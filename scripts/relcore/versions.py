"""Input validation and the app's SemVer comparison."""
from __future__ import annotations

import re

from .errors import usage

VERSION_RE = re.compile(r"(0|[1-9][0-9]{0,3})(\.(0|[1-9][0-9]{0,3})){2,3}")
COMMIT_RE = re.compile(r"[0-9a-f]{40}")
BUILD_RE = re.compile(r"[1-9][0-9]{0,8}")
VERSION_MAX = 19


def _plain(value: object) -> bool:
    return isinstance(value, str) and value.isascii()


def is_version(value: object) -> bool:
    return _plain(value) and len(value) <= VERSION_MAX and VERSION_RE.fullmatch(value) is not None


def is_commit(value: object) -> bool:
    return _plain(value) and COMMIT_RE.fullmatch(value) is not None


def is_build(value: object) -> bool:
    return _plain(value) and BUILD_RE.fullmatch(value) is not None


# The messages never echo the value: it may hold an injection payload.
def check_version(value: object, what: str = "version") -> str:
    if not is_version(value):
        raise usage("%s is not a version of three or four dot-separated numbers (value not shown)" % what)
    return value  # type: ignore[return-value]


def check_commit(value: object, what: str = "commit") -> str:
    if not is_commit(value):
        raise usage("%s is not 40 lower-case hex characters (value not shown)" % what)
    return value  # type: ignore[return-value]


def check_build(value: object, what: str = "build") -> str:
    if not is_build(value):
        raise usage("%s is not a build number made of digits (value not shown)" % what)
    return value  # type: ignore[return-value]


def semver_parts(version: str) -> list:
    """SemVer.compare in the core: the part before the first '-', split on '.',
    each part an integer (non-numbers count as 0)."""
    head = version.split("-", 1)[0]
    parts = []
    for piece in head.split("."):
        parts.append(int(piece) if piece.isascii() and piece.isdigit() else 0)
    return parts


def semver_compare(a: str, b: str) -> int:
    pa, pb = semver_parts(a), semver_parts(b)
    n = max(len(pa), len(pb))
    pa += [0] * (n - len(pa))
    pb += [0] * (n - len(pb))
    for x, y in zip(pa, pb):
        if x != y:
            return -1 if x < y else 1
    return 0


# release.yml's run-name: "release <version> run <run_number> @ <commit>" (the delta's
# ^release (\S+) run ([0-9]+) @ ([0-9a-f]{40})$, applied with fullmatch so a trailing newline does not pass).
RUN_TITLE = re.compile(r"release (\S+) run ([0-9]+) @ ([0-9a-f]{40})")


def parse_run_title(title: object) -> tuple | None:
    """(version, run_number, commit) of a release.yml run title, or None if it does not parse."""
    m = RUN_TITLE.fullmatch(title) if isinstance(title, str) else None
    if not m or not is_version(m.group(1)):
        return None
    return m.group(1), int(m.group(2)), m.group(3)
