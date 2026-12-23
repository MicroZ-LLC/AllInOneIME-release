"""Synthetic fixtures built at test time: parts trees, parts.tar, update zips, signed tars.

No real binaries or keys: Mach-O files are tiny synthetic headers.
"""
from __future__ import annotations

import copy
import hashlib
import io
import json
import os
import plistlib
import posixpath
import struct
import tarfile
import zipfile

from relcore import filelist, macho, pins as pinsmod


# Synthetic Mach-O headers.
def thin_header(arch: str, little: bool = True) -> bytes:
    cpu = {v: k for k, v in macho.CPU_NAMES.items()}[arch]
    if little:
        return b"\xcf\xfa\xed\xfe" + struct.pack("<I", cpu) + b"\x00" * 24
    return b"\xfe\xed\xfa\xcf" + struct.pack(">I", cpu) + b"\x00" * 24


def fat_binary(archs: list, wide: bool = False, align: int = 12) -> bytes:
    """A valid fat file: a header and one thin slice per architecture, each aligned to 2**align."""
    cpus = {v: k for k, v in macho.CPU_NAMES.items()}
    entry = 32 if wide else 20
    offset = ((8 + entry * len(archs)) + (1 << align) - 1) // (1 << align) * (1 << align)
    header = (macho.FAT64 if wide else macho.FAT) + struct.pack(">I", len(archs))
    body = b""
    for arch in archs:
        piece = thin_header(arch)
        if wide:
            header += struct.pack(">IIQQII", cpus[arch], 0, offset, len(piece), align, 0)
        else:
            header += struct.pack(">IIIII", cpus[arch], 0, offset, len(piece), align)
        body += piece + b"\x00" * ((1 << align) - len(piece))
        offset += 1 << align
    start = ((8 + entry * len(archs)) + (1 << align) - 1) // (1 << align) * (1 << align)
    return header + b"\x00" * (start - len(header)) + body


PROFILE_BYTES = b"FAKE-NOT-A-KEY provisioning profile for tests\n"
SYMLINK = "payload/AllInOneIME.app/Contents/Frameworks/librime.dylib"


# Test values for the four placeholders of the shipped pins.json (none of them is secret).
FILLED = {
    "notary.key_id": "ABCDE12345",
    "notary.issuer_id": "00000000-0000-4000-8000-000000000000",
    "release_app.client_id": "Iv1.testclient",
    "release_app.bot_login": "allinoneime-release[bot]",
}


def filled_pins() -> dict:
    """The shipped pins.json with its placeholders filled in, validated again (tests use a filled copy)."""
    p = copy.deepcopy(pinsmod.load())
    for meta in ("_dir", "_unfilled"):
        p.pop(meta)
    for dotted, value in FILLED.items():
        section, key = dotted.split(".")
        p[section][key] = value
    p = pinsmod.validate(p)
    assert not pinsmod.unfilled(p)
    return p


def parts_pins() -> dict:
    """Filled pins with the profile SHA-256 pointed at the fake profile."""
    p = filled_pins()
    p["provisioning_profile"]["sha256"] = hashlib.sha256(PROFILE_BYTES).hexdigest()
    p["symlinks_allowed"] = {SYMLINK: "librime.1.dylib"}
    return p


def mkdirs(path: str) -> str:
    os.makedirs(path, exist_ok=True)
    return path


def write(path: str, data: bytes, mode: int = 0o644) -> None:
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(path, "wb") as f:
        f.write(data)
    os.chmod(path, mode)


def info_plist(bundle: dict, version: str, build: str, extra: dict | None = None) -> bytes:
    d = {"CFBundleIdentifier": bundle["bundle_id"], "CFBundleExecutable": bundle["executable"],
         "CFBundleShortVersionString": version, "CFBundleVersion": build, "LSMinimumSystemVersion": "14.0"}
    d.update(extra or {})
    return plistlib.dumps(d)


def make_parts_tree(root: str, pins: dict, version: str = "0.7.9", build: str = "37") -> None:
    """The shape `make release-parts` produces (section 6.2 contract)."""
    for key in ("ime", "settings", "installer"):
        b = pins["bundles"][key]
        write(os.path.join(root, b["path"], "Contents", "Info.plist"), info_plist(b, version, build))
        write(os.path.join(root, b["path"], "Contents", "Resources", "en.lproj", "Localizable.strings"), b"x=y;\n")
    fat = fat_binary(pins["macho"]["required_archs"])
    for path in pins["macho"]["allowed"]:
        write(os.path.join(root, path), fat + path.encode(), 0o755)
    write(os.path.join(root, pins["provisioning_profile"]["path"]), PROFILE_BYTES)
    os.symlink("librime.1.dylib", os.path.join(root, *SYMLINK.split("/")))
    os.makedirs(os.path.join(root, "installer/Install AllInOneIME.app/Contents/Resources"), exist_ok=True)
    for name in pins["dmg"]["stage_files"]:
        write(os.path.join(root, "dmg-stage", name), ("stage file " + name + "\n").encode("utf-8"))
    for top in ("payload", "installer", "dmg-stage"):
        for dirpath, dirnames, _ in os.walk(os.path.join(root, top)):
            os.chmod(dirpath, 0o755)


def write_build_info(root: str, version: str = "0.7.9", build: str = "37") -> None:
    info = filelist.build_info(root, version, build, "a1" * 20, "c0" * 20, "Xcode 27.1 Build version 27A1",
                               "swift-driver version: 1.0 Apple Swift version 6.3", "macos-15 20261215.1")
    with open(os.path.join(root, "build-info.json"), "wb") as f:
        f.write(filelist.dump(info))


def tar_tree(root: str, out_tar: str, names: tuple = ("build-info.json", "payload", "installer", "dmg-stage")) -> str:
    with tarfile.open(out_tar, "w", format=tarfile.PAX_FORMAT) as tf:
        for name in names:
            tf.add(os.path.join(root, name), arcname=name)
    return filelist.sha256_file(out_tar)


class RawTar:
    """Build a tar member by member (for hostile members)."""

    def __init__(self, path: str, fmt: int = tarfile.PAX_FORMAT):
        self.tf = tarfile.open(path, "w", format=fmt, encoding="utf-8", errors="surrogateescape")

    def add_tree(self, root: str, names: tuple = ("build-info.json", "payload", "installer", "dmg-stage"),
                 skip: tuple = ()) -> None:
        for name in names:
            self.tf.add(os.path.join(root, name), arcname=name,
                        filter=lambda ti: None if ti.name in skip else ti)

    def file(self, name: str, data: bytes = b"x", mode: int = 0o644, type_=tarfile.REGTYPE, pax=None) -> None:
        ti = tarfile.TarInfo(name)
        ti.size = len(data) if type_ in (tarfile.REGTYPE, tarfile.AREGTYPE) else 0
        ti.mode = mode
        ti.type = type_
        ti.pax_headers = dict(pax or {})
        self.tf.addfile(ti, io.BytesIO(data) if ti.size else None)

    def dir(self, name: str, mode: int = 0o755) -> None:
        self.file(name, b"", mode, tarfile.DIRTYPE)

    def link(self, name: str, target: str, type_=tarfile.SYMTYPE) -> None:
        ti = tarfile.TarInfo(name)
        ti.type = type_
        ti.linkname = target
        ti.mode = 0o755
        self.tf.addfile(ti)

    def close(self) -> str:
        self.tf.close()
        return filelist.sha256_file(self.tf.name)


def make_update_zip(path: str, pins: dict, version: str = "0.7.9", build: str = "37",
                    ime_extra: dict | None = None, settings_extra: dict | None = None,
                    ime_version: str | None = None, settings_version: str | None = None,
                    ime_build: str | None = None, extra_names: tuple = ()) -> None:
    with zipfile.ZipFile(path, "w", zipfile.ZIP_DEFLATED) as zf:
        ime, st = pins["bundles"]["ime"], pins["bundles"]["settings"]
        zf.writestr(posixpath.basename(ime["path"]) + "/Contents/Info.plist",
                    info_plist(ime, ime_version or version, ime_build or build, ime_extra))
        zf.writestr(posixpath.basename(st["path"]) + "/Contents/Info.plist",
                    info_plist(st, settings_version or version, build, settings_extra))
        zf.writestr(posixpath.basename(ime["path"]) + "/Contents/MacOS/AllInOneIME", b"#!/bin/sh\n")
        for name in extra_names:
            zf.writestr(name, b"x")


FIXTURES = os.path.join(os.path.dirname(os.path.abspath(__file__)), "fixtures")


def sign_info_doc(pins: dict, version: str, build: str, dmg: str, zip_: str) -> dict:
    """tests/fixtures/sign-info.json for these files (the shape sign.sh writes)."""
    with open(os.path.join(FIXTURES, "sign-info.json"), "rb") as f:
        doc = json.loads(f.read())
    names = pinsmod.asset_names(pins, version)
    doc.update(version=version, build=build, team_id=pins["team_id"], cert_sha1=pins["developer_id_cert_sha1"])
    doc["assets"] = {key: {"name": names[key], "size": os.path.getsize(path), "sha256": filelist.sha256_file(path)}
                     for key, path in (("dmg", dmg), ("zip", zip_))}
    return doc


def make_signed_tar(in_dir: str, pins: dict, version: str = "0.7.9", build: str = "37", info_edit=None,
                    **zip_kw) -> dict:
    """in_dir/signed.tar with the dmg, the update zip and sign-info.json (like sign.sh step 7).
    info_edit(doc) may change sign-info.json before it is written."""
    names = pinsmod.asset_names(pins, version)
    stage = os.path.join(in_dir, "release-stage")
    os.makedirs(stage, exist_ok=True)
    zpath = os.path.join(stage, names["zip"])
    make_update_zip(zpath, pins, version, build, **zip_kw)
    dpath = os.path.join(stage, names["dmg"])
    write(dpath, b"FAKE DMG " + version.encode())
    doc = sign_info_doc(pins, version, build, dpath, zpath)
    if info_edit:
        info_edit(doc)
    write(os.path.join(stage, names["sign_info"]), filelist.dump(doc))
    tar_path = os.path.join(in_dir, "signed.tar")
    with tarfile.open(tar_path, "w", format=tarfile.PAX_FORMAT) as tf:
        for name in (names["dmg"], names["zip"], names["sign_info"]):
            tf.add(os.path.join(stage, name), arcname=name)
    out = {"tar": tar_path, "tar_sha256": filelist.sha256_file(tar_path), "info": doc}
    for key, name in (("dmg", names["dmg"]), ("zip", names["zip"]), ("sign_info", names["sign_info"])):
        p = os.path.join(stage, name)
        out[key + "_sha256"] = filelist.sha256_file(p)
        out[key + "_size"] = os.path.getsize(p)
        out[key + "_path"] = p
    return out
