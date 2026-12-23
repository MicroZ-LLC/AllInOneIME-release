"""Validation and extraction of parts.tar, the untrusted build's output (delta 5.1).

Member names come from the app: they are untrusted text, so a refusal prints only what is wrong and puts the
name into the step summary (Refusal.detail)."""
from __future__ import annotations

import os
import re
import tarfile
import unicodedata

from . import filelist, ghio, macho, names, pins as pinsmod, plists, strictjson
from .errors import Refusal, usage

FILE_TYPES = (tarfile.REGTYPE, tarfile.AREGTYPE)
PAX_ALLOWED = {"path", "linkpath", "size", "mtime", "atime", "ctime", "uid", "gid", "uname", "gname"}
# macOS's bsdtar --format=pax writes it for a file changed after it was created. Allowed on a file or a folder only,
# never in a global header, with a decimal number like mtime's; nothing reads it.
PAX_CREATED = "LIBARCHIVE.creationtime"
PAX_TIME = re.compile(r"-?[0-9]{1,20}(\.[0-9]{1,20})?")
BUILD_INFO_KEYS = {"schema", "version", "build", "commit", "core_head", "xcode", "swift", "image", "files"}
ENTRY_KEYS = {"file": {"path", "type", "mode", "size", "sha256"}, "dir": {"path", "type", "mode"},
              "symlink": {"path", "type", "target"}}


def bad(message: str, name: str = "") -> Refusal:
    return Refusal(message + (" (the path is in the step summary)" if name else ""), detail=name or None)


def kind(m: tarfile.TarInfo) -> str | None:
    if m.type in FILE_TYPES and not getattr(m, "sparse", None):
        return "file"
    if m.type == tarfile.DIRTYPE:
        return "dir"
    if m.type == tarfile.SYMTYPE:
        return "symlink"
    return None


def validate_members(tf: tarfile.TarFile, pins: dict) -> dict:
    """Step 2, on the headers only (nothing is extracted yet). Returns name -> member."""
    limits = pins["limits"]
    members = []
    for m in tf:  # reads the headers; refuse as soon as the count is over the limit
        members.append(m)
        if len(members) > limits["parts_members"]:
            raise bad("parts.tar has more than %d members" % limits["parts_members"])
    if any(k not in PAX_ALLOWED for k in tf.pax_headers):  # complete only now: one can stand between members
        raise bad("parts.tar has a global PAX header other than the allowed keys")
    seen: dict = {}
    folded: dict = {}
    total = 0
    for m in members:
        name = m.name
        why = names.problem(name, limits)
        if why:
            raise bad("unsafe member name: %s" % why, name)
        if m.issym():
            why = names.problem(m.linkname, limits)
            if why:
                raise bad("unsafe symlink target: %s" % why, name)
        k = kind(m)
        if k is None:
            raise bad("member of a forbidden type (only files, directories and symlinks)", name)
        extra = set(m.pax_headers) - PAX_ALLOWED - ({PAX_CREATED} if k != "symlink" else set())
        if extra:
            raise bad("member with a PAX header other than the allowed keys", name)
        if not PAX_TIME.fullmatch(m.pax_headers.get(PAX_CREATED, "0")):
            raise bad("member with a PAX creation time that is not a decimal number", name)
        if k != "symlink" and "linkpath" in m.pax_headers:
            raise bad("a %s with a PAX linkpath header" % ("file" if k == "file" else "directory"), name)
        if m.mode & 0o7000:
            raise bad("member with a set-uid, set-gid or sticky bit", name)
        if k != "symlink" and m.mode & 0o002:
            raise bad("world-writable member", name)
        if name in seen:
            raise bad("duplicate member", name)
        key = unicodedata.normalize("NFD", name).casefold()
        if key in folded:
            raise bad("two members differ only in case or Unicode normalization", name)
        folded[key] = name
        if k == "file":
            if m.size > limits["file_bytes"]:
                raise bad("a file is larger than %d bytes" % limits["file_bytes"], name)
            total += m.size
            if total > limits["parts_total_bytes"]:
                raise bad("the parts are larger than %d bytes" % limits["parts_total_bytes"])
        seen[name] = m
    for name, m in seen.items():
        comps = name.split("/")
        for i in range(1, len(comps)):
            parent = seen.get("/".join(comps[:i]))
            if parent is None:
                raise bad("member without a directory member for its parent", name)
            if not parent.isdir():
                raise bad("a member is both a file (or symlink) and a directory prefix of another", name)
    return seen


def check_shape(members: dict, pins: dict) -> None:
    """Steps 3 and 4: the tree shape and the symlink allow-list."""
    kinds = {n: kind(m) for n, m in members.items()}
    tops = {n: k for n, k in kinds.items() if "/" not in n}
    want = {n: "file" if n == "build-info.json" else "dir" for n in pins["parts_top_level"]}
    if tops != want:
        raise bad("the top level must be exactly %s (build-info.json a file, the others directories)"
                  % ", ".join(pins["parts_top_level"]))
    for top in ("payload", "installer"):
        children = sorted({n.split("/")[1] for n in kinds if n.startswith(top + "/")})
        if children != sorted(pins["bundles_children"][top]):
            raise bad("%s/ must hold exactly %s" % (top, ", ".join(pins["bundles_children"][top])))
    stage = sorted(n.split("/", 1)[1] for n in kinds if n.startswith("dmg-stage/"))
    if stage != sorted(pins["dmg"]["stage_files"]) or \
            any(kinds["dmg-stage/" + s] != "file" for s in stage):
        raise bad("dmg-stage/ must hold exactly the pinned stage files, as regular files")
    payload_zip = pins["bundles"]["installer"]["path"] + "/Contents/Resources/Payload.zip"
    if payload_zip in kinds:
        raise bad("the installer already holds a Payload.zip")
    for key in ("ime", "settings", "installer"):
        if kinds.get(pins["bundles"][key]["path"]) != "dir":
            raise bad("the %s bundle is not a directory" % key)
    allowed = pins["symlinks_allowed"]
    for name, m in members.items():
        if m.issym() and allowed.get(name) != m.linkname:
            raise bad("a symlink that symlinks_allowed does not list with this target", name)


def _sorted_names(members: dict) -> list:
    return sorted(members, key=lambda n: (n.count("/"), filelist.sort_key(n)))


def extract(tf: tarfile.TarFile, members: dict, out: str) -> None:
    """Step 5: directories (0755), then files (0644, or 0755 with the owner execute bit) with
    O_EXCL|O_NOFOLLOW, then the allowed symlinks. Never extractall."""
    nofollow = getattr(os, "O_NOFOLLOW", 0)
    order = _sorted_names(members)
    for name in order:
        if members[name].isdir():
            path = os.path.join(out, *name.split("/"))
            os.mkdir(path, 0o755)
            os.chmod(path, 0o755)
    for name in order:
        m = members[name]
        if kind(m) != "file":
            continue
        path = os.path.join(out, *name.split("/"))
        mode = 0o755 if m.mode & 0o100 else 0o644
        fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | nofollow, mode)
        src = tf.extractfile(m)
        remaining = m.size
        with os.fdopen(fd, "wb") as f:
            while remaining > 0:
                chunk = src.read(min(1 << 20, remaining))
                if not chunk:
                    raise bad("truncated member", name)
                f.write(chunk)
                remaining -= len(chunk)
        os.chmod(path, mode)
    for name in order:
        m = members[name]
        if m.issym():
            os.symlink(m.linkname, os.path.join(out, *name.split("/")))


def check_build_info(out: str, version: str, build: str, commit: str, core: str, pins: dict) -> dict:
    """Step 6: build-info.json names V, B, R, C and lists the extracted tree exactly."""
    path = os.path.join(out, "build-info.json")
    if os.path.getsize(path) > pins["limits"]["plist_bytes"]:
        raise bad("build-info.json is larger than %d bytes" % pins["limits"]["plist_bytes"])
    with open(path, "rb") as f:
        data = f.read()
    try:
        info = strictjson.loads(data)
    except ValueError:
        raise bad("build-info.json is not valid JSON (or has a duplicate key)")
    if not isinstance(info, dict) or set(info) != BUILD_INFO_KEYS or type(info["schema"]) is not int \
            or info["schema"] != 1 or not isinstance(info["files"], list):
        raise bad("build-info.json does not have the schema 1 keys")
    for key, want in (("version", version), ("build", build), ("commit", commit), ("core_head", core)):
        if info[key] != want:
            raise bad("build-info.json's %s is not the expected one" % key)
    listed = info["files"]
    for e in listed:
        if not isinstance(e, dict) or e.get("type") not in ENTRY_KEYS or set(e) != ENTRY_KEYS[e["type"]]:
            raise bad("build-info.json holds a malformed entry")
    actual = filelist.scan(out)
    want_paths = [e["path"] for e in listed]
    if len(set(want_paths)) != len(want_paths):
        raise bad("build-info.json lists a path twice")
    want = {e["path"]: e for e in listed}
    have = {e["path"]: e for e in actual}
    for p in sorted(set(have) ^ set(want), key=filelist.sort_key):
        raise bad("the tree and build-info.json differ: %s" % ("not listed" if p in have else "listed, absent"), p)
    for p in sorted(have, key=filelist.sort_key):
        a, w = have[p], want[p]
        if a["type"] != w["type"]:
            raise bad("type differs from build-info.json", p)
        if a["type"] == "file":
            if type(w["size"]) is not int or a["size"] != w["size"] or a["sha256"] != w["sha256"]:
                raise bad("file differs from build-info.json", p)
            if not isinstance(w["mode"], str) or not re.fullmatch(r"[0-7]{4}", w["mode"]) \
                    or (int(w["mode"], 8) & 0o100) != (int(a["mode"], 8) & 0o100):
                raise bad("execute bit differs from build-info.json", p)
        elif a["type"] == "symlink" and a["target"] != w["target"]:
            raise bad("symlink target differs from build-info.json", p)
    return info


def scan_macho(out: str, pins: dict) -> list:
    """Step 7: every regular file; the Mach-O allow-list and architectures exact; execute bits."""
    allowed = set(pins["macho"]["allowed"])
    exec_ok = set(pins["macho"]["exec_bit_allowed"])
    required = sorted(pins["macho"]["required_archs"])
    found = []
    for e in filelist.scan(out):
        if e["type"] != "file":
            continue
        try:
            archs = macho.detect_file(os.path.join(out, *e["path"].split("/")))
        except macho.Malformed as m:
            raise bad("malformed Mach-O: %s" % m, e["path"])
        if archs is not None:
            if e["path"] not in allowed:
                raise bad("a Mach-O that macho.allowed does not list", e["path"])
            if archs != required:
                raise bad("a Mach-O with architectures %s, expected %s" % (" ".join(archs), " ".join(required)),
                          e["path"])
            found.append((e["path"], archs))
        elif int(e["mode"], 8) & 0o111 and e["path"] not in exec_ok:
            raise bad("a non-Mach-O file with an execute bit", e["path"])
    missing = sorted(allowed - {p for p, _ in found})
    if missing:
        raise bad("an allowed Mach-O is missing", missing[0])
    return found


def check_bundles(out: str, version: str, build: str, pins: dict) -> None:
    """Step 8: the three bundles."""
    infos = plists.info_check(out, version, build, pins, ("ime", "settings", "installer"))
    for key in ("ime", "settings", "installer"):
        exe = pinsmod.main_executable(pins, key)  # pins.json guarantees it is in macho.allowed
        if not os.path.isfile(os.path.join(out, *exe.split("/"))):
            raise bad("the %s bundle's executable is missing" % key)
    if infos["ime"].get("LSMinimumSystemVersion") != infos["settings"].get("LSMinimumSystemVersion"):
        raise bad("LSMinimumSystemVersion differs between the IME and Settings")
    prof = os.path.join(out, *pins["provisioning_profile"]["path"].split("/"))
    if os.path.islink(prof) or not os.path.isfile(prof) \
            or filelist.sha256_file(prof) != pins["provisioning_profile"]["sha256"]:
        raise bad("embedded.provisionprofile is missing or its SHA-256 differs from pins.json")


def run(tar_path: str, expect_sha256: str, version: str, build: str, commit: str, core: str, out: str,
        pins: dict) -> dict:
    if not re.fullmatch(r"[0-9a-f]{64}", expect_sha256 or ""):
        raise usage("--expect-sha256 is not 64 lower-case hex characters")
    if os.path.lexists(out):
        raise usage("--out must not exist")
    if filelist.sha256_file(tar_path) != expect_sha256:
        raise bad("parts.tar's SHA-256 differs from the build job's output")
    os.mkdir(out, 0o700)
    try:
        tf = tarfile.open(tar_path, "r:", encoding="utf-8", errors="surrogateescape")
    except tarfile.TarError:
        raise bad("parts.tar is not a readable uncompressed tar")
    with tf:
        try:
            members = validate_members(tf, pins)
        except tarfile.TarError:
            raise bad("parts.tar is malformed or truncated")
        check_shape(members, pins)
        extract(tf, members, out)
    check_build_info(out, version, build, commit, core, pins)
    found = scan_macho(out, pins)
    check_bundles(out, version, build, pins)
    entries = filelist.scan(out)
    files = [e for e in entries if e["type"] == "file"]
    total = sum(e["size"] for e in files)
    lines = ["### Parts", "", "%d files, %d bytes in total." % (len(files), total), "", "Mach-O files:", ""]
    lines += ["- %s: %s" % (ghio.md_escape(p), " ".join(a)) for p, a in found]
    ghio.summary("\n".join(lines) + "\n")
    ghio.info("parts OK: %d files, %d bytes, %d Mach-O" % (len(files), total, len(found)))
    return {"files": len(files), "bytes": total, "macho": found}
