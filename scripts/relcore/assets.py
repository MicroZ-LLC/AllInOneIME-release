"""The release asset allow-list and digest checks."""
from __future__ import annotations


def check(expected: dict, assets: list) -> tuple:
    """expected: name -> {"size": int, "sha256": hex}. Returns (wrong, stray):
    wrong = problems with expected assets (missing, duplicated, not uploaded, size, digest);
    stray = names of assets that are not expected."""
    wrong, stray = [], []
    by_name = {}
    for a in assets:
        by_name.setdefault(a.get("name"), []).append(a)
    for name, want in sorted(expected.items()):
        found = by_name.get(name, [])
        if len(found) != 1:
            wrong.append("%s: %s" % (name, "missing" if not found else "present %d times" % len(found)))
            continue
        a = found[0]
        if a.get("state") != "uploaded":
            wrong.append("%s: not in state uploaded" % name)
        if a.get("size") != want["size"]:
            wrong.append("%s: size differs" % name)
        if a.get("digest") != "sha256:" + want["sha256"]:
            wrong.append("%s: digest differs" % name)
    for name in sorted((n for n in by_name if n not in expected), key=str):
        stray.append(str(name))
    return wrong, stray


def matches(asset: dict, want: dict) -> bool:
    return asset.get("state") == "uploaded" and asset.get("size") == want["size"] \
        and asset.get("digest") == "sha256:" + want["sha256"]
