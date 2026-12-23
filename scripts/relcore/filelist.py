"""File lists, build-info.json, sign-info.json and the file-list diff."""
from __future__ import annotations

import hashlib
import json
import os
import stat

from . import macho, strictjson
from .errors import Refusal, usage

SIGN_INFO_MAX = 20000000

BUF = 1 << 20


def sha256_file(path: str) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as f:
        while True:
            chunk = f.read(BUF)
            if not chunk:
                break
            h.update(chunk)
    return h.hexdigest()


def sort_key(path: str) -> bytes:
    return path.encode("utf-8", "surrogateescape")


def scan(root: str, tops: list | None = None, with_macho: bool = False, skip: tuple = ("build-info.json",)) -> list:
    """List every entry below root (or below each name in tops), without following symlinks.

    Paths are relative to root, '/'-separated, sorted by their UTF-8 bytes.
    """
    entries = []

    def add(rel: str, full: str) -> None:
        st = os.lstat(full)
        if stat.S_ISLNK(st.st_mode):
            entries.append({"path": rel, "type": "symlink", "target": os.readlink(full)})
        elif stat.S_ISDIR(st.st_mode):
            entries.append({"path": rel, "type": "dir", "mode": "%04o" % (st.st_mode & 0o7777)})
            for name in os.listdir(full):
                add(rel + "/" + name, os.path.join(full, name))
        elif stat.S_ISREG(st.st_mode):
            item = {"path": rel, "type": "file", "mode": "%04o" % (st.st_mode & 0o7777),
                    "size": st.st_size, "sha256": sha256_file(full)}
            if with_macho:
                try:
                    item["macho"] = macho.detect_file(full) is not None
                except macho.Malformed as e:
                    raise Refusal("a malformed Mach-O: %s" % e, detail=rel) from None
            entries.append(item)
        else:
            raise usage("unsupported file type at %s" % rel)

    names = tops if tops is not None else sorted(os.listdir(root))
    for name in names:
        if name in skip:
            continue
        full = os.path.join(root, name)
        if os.path.lexists(full):
            add(name, full)
    entries.sort(key=lambda e: sort_key(e["path"]))
    return entries


def build_info(root: str, version: str, build: str, commit: str, core_head: str,
               xcode: str, swift: str, image: str) -> dict:
    return {
        "schema": 1, "version": version, "build": build, "commit": commit, "core_head": core_head,
        "xcode": xcode, "swift": swift, "image": image,
        "files": scan(root),
    }


def dump(data: dict) -> bytes:
    return (json.dumps(data, indent=2, sort_keys=True, ensure_ascii=False) + "\n").encode("utf-8")


def load_list(data: bytes) -> list:
    """The `files` list of a build-info.json or sign-info.json, validated (exit 2 if malformed)."""
    try:
        doc = strictjson.loads(data)
    except ValueError:
        raise usage("the file list is not valid JSON")
    if not isinstance(doc, dict) or doc.get("schema") != 1 or not isinstance(doc.get("files"), list):
        raise usage("the file list has no schema 1 and files list")
    for item in doc["files"]:
        if not isinstance(item, dict) or not isinstance(item.get("path"), str) \
                or item.get("type") not in ("file", "dir", "symlink"):
            raise usage("the file list holds a malformed entry")
        if item["type"] == "file" and (not isinstance(item.get("size"), int) or not isinstance(item.get("sha256"), str)):
            raise usage("the file list holds a file without size or sha256")
    return doc["files"]


def diff(old: list, new: list) -> dict:
    o = {e["path"]: e for e in old}
    n = {e["path"]: e for e in new}
    added = sorted((p for p in n if p not in o), key=sort_key)
    removed = sorted((p for p in o if p not in n), key=sort_key)
    changed = []
    for p in sorted((p for p in n if p in o), key=sort_key):
        a, b = o[p], n[p]
        if a.get("type") != b.get("type") or a.get("sha256") != b.get("sha256") \
                or a.get("target") != b.get("target") or a.get("size") != b.get("size"):
            changed.append(p)
    macho_added = [p for p in added if n[p].get("macho")]
    macho_removed = [p for p in removed if o[p].get("macho")]
    for p in changed:
        if n[p].get("macho") and not o[p].get("macho"):
            macho_added.append(p)
        elif o[p].get("macho") and not n[p].get("macho"):
            macho_removed.append(p)
    return {"added": added, "removed": removed, "changed": changed,
            "macho_added": macho_added, "macho_removed": macho_removed}


def diff_markdown(d: dict, limit: int = 200) -> str:
    lines = ["### File list compared with the previous release", ""]
    for key, title in (("added", "Added"), ("removed", "Removed"), ("changed", "Changed"),
                       ("macho_added", "Mach-O added"), ("macho_removed", "Mach-O removed")):
        items = d[key]
        lines.append("**%s** (%d)" % (title, len(items)))
        for p in items[:limit]:
            lines.append("- `%s`" % p.replace("`", "'"))
        if len(items) > limit:
            lines.append("- … %d more" % (len(items) - limit))
        lines.append("")
    return "\n".join(lines)
