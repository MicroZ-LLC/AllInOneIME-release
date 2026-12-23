"""signed.tar (delta 5.5): the sign job's one candidate, checked before anything reads it; and the update zip reads.

signed.tar holds exactly three regular files: AllInOneIME-<V>.dmg, AllInOneIME-<V>-update.zip and sign-info.json
(a single leading './' is accepted; nothing else). sign-info.json must match the schema, the pins and the two
files next to it."""
from __future__ import annotations

import os
import posixpath
import re
import stat
import tarfile
import zipfile

from . import filelist, pins as pinsmod, plists, signinfo
from .errors import Refusal, usage

FILE_TYPES = (tarfile.REGTYPE, tarfile.AREGTYPE)
PAX_ALLOWED = {"path", "size", "mtime", "atime", "ctime", "uid", "gid", "uname", "gname"}


def _member_name(name: str) -> str:
    return name[2:] if name.startswith("./") else name


def check(tar_path: str, expect_sha256: str | None, version: str, out: str, pins: dict) -> dict:
    """Returns {"dmg": path, "zip": path, "sign_info": path, "info": sign-info dict}. expect_sha256 None: the caller
    has no hash to compare (tools/onscreen.py, which checks the attestation instead)."""
    if expect_sha256 is not None and not re.fullmatch(r"[0-9a-f]{64}", expect_sha256):
        raise usage("--expect-sha256 is not 64 lower-case hex characters")
    if os.path.lexists(out):
        raise usage("--out must not exist")
    try:
        st = os.lstat(tar_path)
    except OSError:
        raise usage("--tar cannot be read")
    if not stat.S_ISREG(st.st_mode):
        raise Refusal("signed.tar is not a regular file")
    if expect_sha256 is not None and filelist.sha256_file(tar_path) != expect_sha256:
        raise Refusal("signed.tar's SHA-256 differs from the sign job's output")
    names = pinsmod.asset_names(pins, version)
    want = {names["dmg"]: "dmg", names["zip"]: "zip", names["sign_info"]: "sign_info"}
    limit = pins["limits"]["file_bytes"]
    os.mkdir(out, 0o700)
    paths: dict = {}
    try:
        tf = tarfile.open(tar_path, "r:", encoding="utf-8", errors="surrogateescape")
    except tarfile.TarError:
        raise Refusal("signed.tar is not a readable uncompressed tar")
    with tf:
        if tf.pax_headers:
            raise Refusal("signed.tar has a global PAX header")
        members = []
        try:
            for m in tf:
                members.append(m)
                if len(members) > pins["limits"]["tar_members_signed"]:
                    break
        except tarfile.TarError:
            raise Refusal("signed.tar is malformed or truncated")
        if len(members) != pins["limits"]["tar_members_signed"]:
            raise Refusal("signed.tar must hold exactly the dmg, the update zip and sign-info.json")
        for m in members:
            name = _member_name(m.name)
            if name not in want or want[name] in paths:
                raise Refusal("signed.tar holds an unexpected or repeated member (the name is in the step summary)",
                              detail=m.name)
            if m.type not in FILE_TYPES or getattr(m, "sparse", None):
                raise Refusal("signed.tar: %s is not a regular file" % name)
            if set(m.pax_headers) - PAX_ALLOWED:
                raise Refusal("signed.tar: %s has a PAX header other than the allowed keys" % name)
            if m.size > limit:
                raise Refusal("signed.tar: %s is larger than %d bytes" % (name, limit))
            if want[name] == "sign_info" and m.size > filelist.SIGN_INFO_MAX:
                raise Refusal("signed.tar: sign-info.json is larger than %d bytes" % filelist.SIGN_INFO_MAX)
            path = os.path.join(out, name)
            fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0), 0o644)
            src = tf.extractfile(m)
            remaining = m.size
            with os.fdopen(fd, "wb") as f:
                while remaining > 0:
                    chunk = src.read(min(1 << 20, remaining))
                    if not chunk:
                        raise Refusal("signed.tar: %s is truncated" % name)
                    f.write(chunk)
                    remaining -= len(chunk)
            paths[want[name]] = path
    with open(paths["sign_info"], "rb") as f:
        info = signinfo.loads(f.read())
    signinfo.check_values(info, pins, version, {})
    for key in ("dmg", "zip"):
        a = info["assets"][key]
        if os.path.getsize(paths[key]) != a["size"] or filelist.sha256_file(paths[key]) != a["sha256"]:
            raise Refusal("sign-info.json's %s size or SHA-256 differs from the file in signed.tar" % key)
    return dict(paths, info=info)


def app_plist_names(pins: dict) -> dict:
    return {key: posixpath.basename(pins["bundles"][key]["path"]) + "/Contents/Info.plist"
            for key in ("ime", "settings")}


def read_zip_plists(zip_path: str, pins: dict) -> dict:
    """The two apps' Info.plists from the update zip, parsed; nothing else is read.

    Refused: duplicate names, an absolute or '..' name anywhere in the zip, a symlink entry among those read,
    a plist over plist_bytes."""
    limit = pins["limits"]["plist_bytes"]
    want = app_plist_names(pins)
    try:
        zf = zipfile.ZipFile(zip_path)
    except (zipfile.BadZipFile, OSError):
        raise Refusal("the update zip is not a readable zip")
    out = {}
    with zf:
        infos = zf.infolist()
        names = [i.filename for i in infos]
        if len(set(names)) != len(names):
            raise Refusal("the update zip holds a name twice")
        for name in names:
            comps = name.replace("\\", "/").split("/")
            if name.startswith("/") or "\\" in name or ".." in comps or re.match(r"[A-Za-z]:", name):
                raise Refusal("the update zip holds an absolute or '..' name (the name is in the step summary)",
                              detail=name)
        by_name = {i.filename: i for i in infos}
        for key, name in want.items():
            info = by_name.get(name)
            if info is None:
                raise Refusal("the update zip has no %s" % name)
            if stat.S_ISLNK(info.external_attr >> 16) or info.is_dir():
                raise Refusal("the update zip's %s is not a regular file" % name)
            if info.file_size > limit:
                raise Refusal("the update zip's %s is larger than %d bytes" % (name, limit))
            try:
                with zf.open(info) as f:
                    data = f.read(limit + 1)
            except (zipfile.BadZipFile, OSError, RuntimeError, NotImplementedError, EOFError):
                raise Refusal("the update zip's %s cannot be read" % name)
            if len(data) > limit:
                raise Refusal("the update zip's %s is larger than %d bytes" % (name, limit))
            out[key] = plists.parse(data, "the update zip's %s" % name)
    return out
