"""The member-name rules (delta 5.1 step 2), shared by the parts.tar check and pins.json's symlinks_allowed."""
from __future__ import annotations

_BAD = (0x7F, 0x2028, 0x2029)


def problem(name: object, limits: dict) -> str | None:
    """None if `name` is a safe relative member name, else the reason it is not."""
    if not isinstance(name, str):
        return "name is not a string"
    if not name:
        return "empty name"
    try:
        raw = name.encode("utf-8")
    except UnicodeEncodeError:
        return "name is not valid UTF-8"
    if len(raw) > limits["name_bytes"]:
        return "name longer than %d UTF-8 bytes" % limits["name_bytes"]
    if any(ord(c) < 0x20 or ord(c) in _BAD for c in name):
        return "name with a control or line-separator character"
    if name.startswith("/"):
        return "absolute name"
    comps = name.split("/")
    if len(comps) > limits["path_depth"]:
        return "name deeper than %d components" % limits["path_depth"]
    if any(c in ("", ".", "..") for c in comps):
        return "name with an empty, '.' or '..' component"
    return None
