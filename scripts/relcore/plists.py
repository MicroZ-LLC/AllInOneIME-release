"""Info.plist and entitlements checks (always parsed with plistlib, never compared as bytes).

Dictionaries with a duplicate key are refused (XML and binary plists alike), and comparisons are type-strict:
`True` is not `1`, dict key sets must be equal and lists equal in order (delta 5.3)."""
from __future__ import annotations

import os
import plistlib

from .errors import Refusal

BUNDLE_KEYS = ("ime", "settings", "installer")


class _NoDuplicates(dict):
    def __setitem__(self, key, value):
        if key in self:
            raise ValueError("duplicate key")
        super().__setitem__(key, value)


def _plain(value):
    if isinstance(value, dict):
        return {k: _plain(v) for k, v in value.items()}
    if isinstance(value, list):
        return [_plain(v) for v in value]
    return value


def parse(data: bytes, what: str, allow_empty: bool = False) -> dict:
    if allow_empty and not data.strip():
        return {}
    try:
        value = plistlib.loads(data, dict_type=_NoDuplicates)
    except Exception:  # plistlib raises several types (InvalidFileException, ExpatError, ValueError)
        raise Refusal("%s is not a valid property list (or has a duplicate key)" % what)
    if not isinstance(value, dict):
        raise Refusal("%s is not a dictionary property list" % what)
    return _plain(value)


def load(path: str, what: str, max_bytes: int, allow_empty: bool = False) -> dict:
    if os.path.islink(path) or not os.path.isfile(path):
        raise Refusal("%s is missing or not a regular file" % what)
    if os.path.getsize(path) > max_bytes:
        raise Refusal("%s is larger than %d bytes" % (what, max_bytes))
    with open(path, "rb") as f:
        return parse(f.read(), what, allow_empty)


def strict_equal(a, b) -> bool:
    """Type-strict recursive equality."""
    if type(a) is not type(b):
        return False
    if isinstance(a, dict):
        return set(a) == set(b) and all(strict_equal(a[k], b[k]) for k in a)
    if isinstance(a, list):
        return len(a) == len(b) and all(strict_equal(x, y) for x, y in zip(a, b))
    return a == b


def entitlements_check(actual: bytes, expected_path: str | None, forbidden: list, max_bytes: int) -> None:
    """Type-strict equality. expected_path None means: must be empty or absent."""
    if len(actual) > max_bytes:
        raise Refusal("the signed entitlements are larger than %d bytes" % max_bytes)
    got = parse(actual, "the signed entitlements", allow_empty=True)
    bad = sorted(k for k in got if k in forbidden)
    if bad:
        raise Refusal("forbidden entitlement(s) present: %s" % ", ".join(bad))
    want = {} if expected_path is None else load(expected_path, "the expected entitlements", max_bytes)
    if not strict_equal(got, want):
        extra = sorted(set(got) - set(want))
        missing = sorted(set(want) - set(got))
        changed = sorted(k for k in set(got) & set(want) if not strict_equal(got[k], want[k]))
        raise Refusal("entitlements differ: extra %s; missing %s; changed %s"
                      % (extra or "none", missing or "none", changed or "none"))


def check_info(info: dict, bundle: dict, version: str, build: str, forbidden: list, what: str) -> list:
    """Problems with one Info.plist against pins and V/B (empty list = fine). Values must be strings."""
    problems = []
    for key, want in (("CFBundleIdentifier", bundle["bundle_id"]), ("CFBundleExecutable", bundle["executable"]),
                      ("CFBundleShortVersionString", version), ("CFBundleVersion", build)):
        if type(info.get(key)) is not str or info[key] != want:
            problems.append("%s: %s is not %s" % (what, key, want))
    for key in forbidden:
        if key in info:
            problems.append("%s: forbidden key %s present" % (what, key))
    return problems


def info_check(parts_dir: str, version: str, build: str, pins: dict, keys: tuple = BUNDLE_KEYS) -> dict:
    """The bundles' Info.plists in a parts (or verify) tree. Returns the parsed plists."""
    problems = []
    out = {}
    for name in keys:
        bundle = pins["bundles"][name]
        path = os.path.join(parts_dir, *bundle["path"].split("/"), "Contents", "Info.plist")
        info = load(path, "%s Info.plist" % name, pins["limits"]["plist_bytes"])
        out[name] = info
        problems += check_info(info, bundle, version, build, pins["forbidden_info_keys"], "%s Info.plist" % name)
    if problems:
        raise Refusal("; ".join(problems))
    return out
