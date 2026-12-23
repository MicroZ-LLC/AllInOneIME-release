"""Delta 5.1 and 12.3: parts.tar validation and extraction; delta 5.2 and 12.4: strict Mach-O detection."""
from __future__ import annotations

import contextlib
import io
import json
import os
import shutil
import struct
import subprocess
import tarfile
import tempfile
import unittest

from tests import builders
from relcore import filelist, macho, parts
from relcore.errors import Refusal

IME = "payload/AllInOneIME.app"
RES = IME + "/Contents/Resources"
COMMIT, CORE = "a1" * 20, "c0" * 20


def tar_block(path: str, size: int, type_: bytes, mode: int, link: str = "") -> bytes:
    head = b"".join((path.encode().ljust(100, b"\0"), b"%07o\0" % mode, b"%07o\0" % 0, b"%07o\0" % 0,
                     b"%011o\0" % size, b"%011o\0" % 1797508800, b" " * 8, type_,
                     link.encode().ljust(100, b"\0"), b"ustar\x0000")).ljust(512, b"\0")
    return head[:148] + b"%06o\0 " % sum(head) + head[156:]


def tar_padded(body: bytes) -> bytes:
    return body + b"\0" * (-len(body) % 512)


def pax_record(k: str, v: bytes) -> bytes:
    rest = b" " + k.encode() + b"=" + v + b"\n"
    size = len(rest)
    while size != len(rest) + len(b"%d" % size):
        size = len(rest) + len(b"%d" % size)
    return b"%d" % size + rest


class Parts(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp()
        self.pins = builders.parts_pins()
        self.root = os.path.join(self.tmp, "parts")
        self.out = os.path.join(self.tmp, "out")
        builders.make_parts_tree(self.root, self.pins)

    def tearDown(self):
        shutil.rmtree(self.tmp, ignore_errors=True)

    def finish(self, info=True):
        if info:
            builders.write_build_info(self.root)
        return builders.tar_tree(self.root, os.path.join(self.tmp, "parts.tar"))

    def run_parts(self, sha, tar=None, version="0.7.9", build="37", commit=COMMIT, core=CORE):
        shutil.rmtree(self.out, ignore_errors=True)
        with contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(io.StringIO()):
            return parts.run(tar or os.path.join(self.tmp, "parts.tar"), sha, version, build, commit, core,
                             self.out, self.pins)

    def refused(self, sha, tar=None, contains="", **kw):
        with self.assertRaises(Refusal) as cm:
            self.run_parts(sha, tar, **kw)
        self.assertEqual(cm.exception.code, 1, cm.exception.message)
        self.assertIn(contains, cm.exception.message)
        return cm.exception

    def raw(self, add, skip=(), names=("build-info.json", "payload", "installer", "dmg-stage"), fmt=tarfile.PAX_FORMAT):
        """A tar of the good tree (with a matching build-info) plus hostile members added by `add`."""
        builders.write_build_info(self.root)
        path = os.path.join(self.tmp, "raw.tar")
        t = builders.RawTar(path, fmt)
        t.add_tree(self.root, names=names, skip=skip)
        add(t)
        return path, t.close()

    def edit_build_info(self, change):
        builders.write_build_info(self.root)
        path = os.path.join(self.root, "build-info.json")
        with open(path, "rb") as f:
            info = json.loads(f.read())
        data = change(info)
        with open(path, "wb") as f:
            f.write(data if isinstance(data, bytes) else filelist.dump(info))
        return self.finish(info=False)

    # --- good -----------------------------------------------------------------
    def test_good_tree_passes_and_extracts_safely(self):
        result = self.run_parts(self.finish())
        self.assertEqual(len(result["macho"]), len(self.pins["macho"]["allowed"]))
        self.assertEqual(os.stat(self.out).st_mode & 0o777, 0o700)
        self.assertEqual(os.readlink(os.path.join(self.out, *builders.SYMLINK.split("/"))), "librime.1.dylib")
        exe = os.path.join(self.out, IME, "Contents/MacOS/AllInOneIME")
        self.assertEqual(os.stat(exe).st_mode & 0o777, 0o755)
        self.assertEqual(os.stat(os.path.join(self.out, IME, "Contents/Info.plist")).st_mode & 0o777, 0o644)
        self.assertEqual(os.stat(os.path.join(self.out, IME)).st_mode & 0o777, 0o755)

    def test_modes_are_normalised(self):
        os.chmod(os.path.join(self.root, RES, "en.lproj/Localizable.strings"), 0o600)
        self.run_parts(self.finish())
        self.assertEqual(os.stat(os.path.join(self.out, RES, "en.lproj/Localizable.strings")).st_mode & 0o777, 0o644)

    def test_tar_made_by_gnu_tar_like_build_sh(self):
        builders.write_build_info(self.root)
        tar = os.path.join(self.tmp, "gnu.tar")
        subprocess.run(["tar", "--format=pax", "-cf", tar, "-C", self.root, "build-info.json", "payload", "installer",
                        "dmg-stage"], check=True)
        self.run_parts(filelist.sha256_file(tar), tar)

    def test_out_must_not_exist(self):
        sha = self.finish()
        os.makedirs(self.out)
        with self.assertRaises(Refusal) as cm, contextlib.redirect_stdout(io.StringIO()):
            parts.run(os.path.join(self.tmp, "parts.tar"), sha, "0.7.9", "37", COMMIT, CORE, self.out, self.pins)
        self.assertEqual(cm.exception.code, 2)

    def test_wrong_tar_sha(self):
        self.finish()
        self.refused("0" * 64, contains="SHA-256")
        self.assertFalse(os.path.exists(self.out))

    def test_not_a_tar(self):
        path = os.path.join(self.tmp, "x.tar")
        with open(path, "wb") as f:
            f.write(b"not a tar" * 100)
        self.refused(filelist.sha256_file(path), path)

    # --- step 2: headers ------------------------------------------------------
    def test_member_count_limit(self):
        tar, sha = self.raw(lambda t: None)
        with tarfile.open(tar) as tf:
            self.pins["limits"]["parts_members"] = len(tf.getmembers()) - 1
        self.refused(sha, tar, "more than")

    def test_total_size_limit(self):
        tar, sha = self.raw(lambda t: None)
        with tarfile.open(tar) as tf:
            self.pins["limits"]["parts_total_bytes"] = sum(m.size for m in tf.getmembers() if m.isfile()) - 1
        self.refused(sha, tar, "larger than")

    def test_file_size_limit(self):
        self.pins["limits"]["file_bytes"] = 20000
        tar, sha = self.raw(lambda t: t.file(RES + "/big", b"x" * 20001))
        self.refused(sha, tar, "larger than 20000")

    def test_name_too_long(self):
        tar, sha = self.raw(lambda t: t.file(RES + "/" + "a" * 1000))
        self.refused(sha, tar, "longer than 1024")

    def test_name_not_utf8(self):
        tar, sha = self.raw(lambda t: t.file(RES + "/\udcff"), fmt=tarfile.GNU_FORMAT)
        self.refused(sha, tar, "UTF-8")

    def test_too_deep(self):
        tar, sha = self.raw(lambda t: t.file(RES + "/d" * 29))
        self.refused(sha, tar, "deeper than 32")

    def test_absolute_empty_dot_dotdot(self):
        for name, why in (("/payload/x", "absolute"), ("payload//x", "empty"), ("payload/./x", "'.'"),
                          ("payload/../../x", "'..'")):
            with self.subTest(name=name):
                tar, sha = self.raw(lambda t: t.file(name))
                self.refused(sha, tar, why)

    def test_control_and_separator_characters(self):
        for ch in ("\n", "\t", "\r", "\x1b", "\x7f", " ", " "):
            with self.subTest(ch=repr(ch)):
                tar, sha = self.raw(lambda t: t.file(RES + "/a" + ch + "b"))
                self.refused(sha, tar, "control or line-separator")

    def test_name_goes_to_the_detail_only(self):
        tar, sha = self.raw(lambda t: t.file(RES + "/::error::x "))
        e = self.refused(sha, tar)
        self.assertNotIn("::error::", e.message)
        self.assertIn("::error::", e.detail)

    def test_duplicate(self):
        tar, sha = self.raw(lambda t: t.file(IME + "/Contents/Info.plist", b"second"))
        self.refused(sha, tar, "duplicate")

    def test_case_collision(self):
        def add(t):
            t.file(RES + "/X")
            t.file(RES + "/x")
        tar, sha = self.raw(add)
        self.refused(sha, tar, "case or Unicode")

    def test_nfc_nfd_collision(self):
        def add(t):
            t.file(RES + "/café")
            t.file(RES + "/café")
        tar, sha = self.raw(add)
        self.refused(sha, tar, "case or Unicode")

    def test_file_and_directory_prefix(self):
        def add(t):
            t.file(RES + "/f")
            t.file(RES + "/f/g")
        tar, sha = self.raw(add)
        self.refused(sha, tar, "both a file")

    def test_member_below_a_symlink(self):
        def add(t):
            t.link(IME + "/Contents/L", "Resources")
            t.file(IME + "/Contents/L/evil.txt")
        tar, sha = self.raw(add)
        self.refused(sha, tar, "both a file (or symlink)")

    def test_member_without_parent_directory_member(self):
        tar, sha = self.raw(lambda t: t.file(RES + "/nodir/x"))
        self.refused(sha, tar, "parent")

    def test_forbidden_types(self):
        for type_, what in ((tarfile.CHRTYPE, "char device"), (tarfile.BLKTYPE, "block device"),
                            (tarfile.FIFOTYPE, "FIFO"), (tarfile.CONTTYPE, "contiguous"),
                            (tarfile.GNUTYPE_SPARSE, "sparse")):
            with self.subTest(what):
                tar, sha = self.raw(lambda t: t.file(RES + "/dev", b"", type_=type_))
                self.refused(sha, tar, "forbidden type")
        tar, sha = self.raw(lambda t: t.link(RES + "/hard", IME + "/Contents/Info.plist", tarfile.LNKTYPE))
        self.refused(sha, tar, "forbidden type")

    def test_setuid_setgid_sticky_world_writable(self):
        for mode, what in ((0o4755, "set-uid"), (0o2755, "set-gid"), (0o1755, "sticky"), (0o646, "world-writable")):
            for kind in ("file", "dir"):
                with self.subTest(what=what, kind=kind):
                    tar, sha = self.raw(lambda t: getattr(t, kind)(RES + "/m", mode=mode))
                    self.refused(sha, tar, what)

    def test_pax_linkpath_on_a_regular_file(self):
        tar, sha = self.raw(lambda t: t.file(RES + "/f", pax={"linkpath": "../../x"}))
        self.refused(sha, tar, "linkpath")

    def test_pax_key_not_allowed(self):
        for key in ("SCHILY.xattr.com.apple.quarantine", "LIBARCHIVE.xattr.x", "comment", "GNU.sparse.size"):
            with self.subTest(key=key):
                tar, sha = self.raw(lambda t: t.file(RES + "/f", pax={key: "1"}))
                self.refused(sha, tar, "PAX header")

    def raw_pax(self, key: str, value: bytes, typeflag: bytes = b"0", global_: bool = False):
        """The good tree plus one member written by hand, block by block, as bsdtar writes it: a PAX header (type x)
        with `key`=`value`, then the member's ustar header and its data."""
        name, data = RES + "/new", b"data" if typeflag == b"0" else b""

        pax = pax_record("mtime", b"1797508800.123456789") + pax_record(key, value)
        link = "en.lproj" if typeflag == b"2" else ""
        member = (tar_block("PaxHeader/new", len(pax), b"g" if global_ else b"x", 0o644) + tar_padded(pax) +
                  tar_block(name, len(data), typeflag, 0o755 if typeflag == b"5" else 0o644, link) + tar_padded(data))
        path = os.path.join(self.tmp, "raw.tar")
        self.raw(lambda t: None)
        # Before the tree's own members for a global header; else after them, in place of the end-of-archive blocks.
        with tarfile.open(path) as tf:
            last = tf.getmembers()[-1]
            end = last.offset_data + (last.size + 511) // 512 * 512
        with open(path, "rb") as f:
            tree = f.read(end)
        with open(path, "wb") as f:
            f.write((member + tree if global_ else tree + member) + b"\0" * 1024)
        return path, filelist.sha256_file(path)

    def test_pax_creationtime_from_bsdtar(self):
        """macOS's bsdtar --format=pax writes it for a file changed after it was created. Accepted by the header check;
        the member is then only refused because build-info.json does not list it."""
        for typeflag in (b"0", b"5"):
            for value in (b"1797508700", b"1797508700.5", b"1797508700.123456789", b"0", b"-1.25"):
                with self.subTest(typeflag=typeflag, value=value):
                    tar, sha = self.raw_pax("LIBARCHIVE.creationtime", value, typeflag)
                    with tarfile.open(tar) as tf:
                        self.assertEqual(tf.getmembers()[-1].pax_headers["LIBARCHIVE.creationtime"], value.decode())
                    self.refused(sha, tar, "differ: not listed")

    def test_good_tree_with_pax_creationtime_passes(self):
        builders.write_build_info(self.root)
        path = os.path.join(self.tmp, "bsd.tar")

        def created(ti):
            if not ti.issym():
                ti.pax_headers = {"LIBARCHIVE.creationtime": "1797508700.123456789"}
            return ti
        with tarfile.open(path, "w", format=tarfile.PAX_FORMAT) as tf:
            for name in ("build-info.json", "payload", "installer", "dmg-stage"):
                tf.add(os.path.join(self.root, name), arcname=name, filter=created)
        result = self.run_parts(filelist.sha256_file(path), path)
        self.assertEqual(len(result["macho"]), len(self.pins["macho"]["allowed"]))

    def test_pax_creationtime_malformed(self):
        for value in (b"", b"x", b"1797508700x", b" 1797508700", b"1797508700\n", b"1.", b".5", b"1.2.3", b"1e9", b"+1",
                      b"--1", b"0x10", b"nan", b"inf", b"1_0", "\u0661".encode(), b"\xff", b"1" * 21,
                      b"1." + b"1" * 21):
            with self.subTest(value=value):
                tar, sha = self.raw_pax("LIBARCHIVE.creationtime", value)
                self.refused(sha, tar, "PAX creation time that is not a decimal number")

    def test_pax_creationtime_elsewhere(self):
        tar, sha = self.raw_pax("LIBARCHIVE.creationtime", b"1797508700", typeflag=b"2")
        self.refused(sha, tar, "PAX header")
        tar, sha = self.raw_pax("LIBARCHIVE.creationtime", b"1797508700", global_=True)
        self.refused(sha, tar, "global PAX")
        for key in ("LIBARCHIVE.creationtime2", "libarchive.creationtime", "LIBARCHIVE.symlinktype"):
            with self.subTest(key=key):
                tar, sha = self.raw_pax(key, b"1797508700")
                self.refused(sha, tar, "PAX header")

    def test_global_pax_header(self):
        builders.write_build_info(self.root)
        path = os.path.join(self.tmp, "g.tar")
        with tarfile.open(path, "w", format=tarfile.PAX_FORMAT, pax_headers={"comment": "x"}) as tf:
            for name in ("build-info.json", "payload", "installer", "dmg-stage"):
                tf.add(os.path.join(self.root, name), arcname=name)
        self.refused(filelist.sha256_file(path), path, "global PAX")

    def with_global_pax(self, place: str, key: str, value: bytes, own: bytes = b""):
        """The good tree as plain ustar members (no PAX header of their own), with a global PAX header (type g) at
        `place`; tarfile hands its keys to every member after it. `own`: the creation time in the next member's own PAX
        header (type x), which overrides the global one for that member only."""
        path, _ = self.raw(lambda t: None, fmt=tarfile.USTAR_FORMAT)
        with tarfile.open(path) as tf:
            members = tf.getmembers()
        self.assertFalse(any(m.pax_headers for m in members))
        last = members[-1]
        end = last.offset_data + (last.size + 511) // 512 * 512
        at = {"start": 0, "after the first": members[1].offset, "before the last": last.offset,
              "after the last": end}[place]
        body = pax_record(key, value)
        header = tar_block("PaxHeader/global", len(body), b"g", 0o644) + tar_padded(body)
        if own:
            body = pax_record("LIBARCHIVE.creationtime", own)
            header += tar_block("PaxHeader/next", len(body), b"x", 0o644) + tar_padded(body)
        with open(path, "rb") as f:
            tree = f.read(end)
        with open(path, "wb") as f:
            f.write(tree[:at] + header + tree[at:] + b"\0" * 1024)
        return path, filelist.sha256_file(path)

    GLOBAL_REFUSED = (("LIBARCHIVE.creationtime", b"1797508700", b""), ("comment", b"x", b""),
                      ("LIBARCHIVE.creationtime", b"x", b"1797508700"))  # malformed, and the next member overrides it

    def test_global_pax_header_between_members(self):
        """tarfile fills tf.pax_headers only as it reads on: a global header after the first member counts too."""
        for place in ("start", "after the first", "before the last"):
            for key, value, own in self.GLOBAL_REFUSED:
                with self.subTest(place=place, key=key, value=value):
                    tar, sha = self.with_global_pax(place, key, value, own)
                    self.refused(sha, tar, "global PAX header other than the allowed keys")

    def test_global_pax_header_with_allowed_keys_passes(self):
        for place in ("start", "after the first", "before the last"):
            for key, value in (("mtime", b"1797508800.5"), ("uname", b"runner")):
                with self.subTest(place=place, key=key):
                    tar, sha = self.with_global_pax(place, key, value)
                    result = self.run_parts(sha, tar)
                    self.assertEqual(len(result["macho"]), len(self.pins["macho"]["allowed"]))

    def test_global_pax_header_after_the_last_member(self):
        """No member follows, so tarfile itself fails while reading on, before the keys are looked at: refused as
        malformed whatever the keys are, the allowed ones too."""
        for key, value, own in self.GLOBAL_REFUSED + (("mtime", b"1797508800.5", b""),):
            with self.subTest(key=key, value=value):
                tar, sha = self.with_global_pax("after the last", key, value, own)
                self.refused(sha, tar, "malformed or truncated")

    # --- step 3: shape --------------------------------------------------------
    def test_extra_top_level(self):
        tar, sha = self.raw(lambda t: t.file("extra.txt"))
        self.refused(sha, tar, "top level")

    def test_missing_top_level(self):
        tar, sha = self.raw(lambda t: None, names=("build-info.json", "payload", "installer"))
        self.refused(sha, tar, "top level")

    def test_build_info_not_a_regular_file(self):
        tar, sha = self.raw(lambda t: t.link("build-info.json", "payload"), names=("payload", "installer", "dmg-stage"))
        self.refused(sha, tar, "top level")

    def test_extra_child_under_payload_and_installer(self):
        for name in ("payload/Extra.app", "installer/Other.app"):
            with self.subTest(name=name):
                tar, sha = self.raw(lambda t: t.dir(name))
                self.refused(sha, tar, "must hold exactly")

    def test_bundle_is_not_a_directory(self):
        st = os.path.join(self.root, "payload/AllInOneIME Settings.app")
        shutil.rmtree(st)
        builders.write(st, b"not a bundle")
        self.refused(self.finish(), contains="not a directory")

    def test_stage_extra_missing_subdirectory_symlink(self):
        tar, sha = self.raw(lambda t: t.file("dmg-stage/Extra.txt"))
        self.refused(sha, tar, "dmg-stage")
        tar, sha = self.raw(lambda t: (t.dir("dmg-stage/sub"), t.file("dmg-stage/sub/x")))
        self.refused(sha, tar, "dmg-stage")
        tar, sha = self.raw(lambda t: t.link("dmg-stage/LICENSE.txt", "README.txt"), skip=("dmg-stage/LICENSE.txt",))
        self.refused(sha, tar, "dmg-stage")
        os.unlink(os.path.join(self.root, "dmg-stage", "LICENSE.txt"))
        self.refused(self.finish(), contains="dmg-stage")

    def test_stage_name_other_form(self):
        name = [n for n in self.pins["dmg"]["stage_files"] if " " in n and not n.isascii()][0]
        variant = name.replace(" ", "　")
        os.rename(os.path.join(self.root, "dmg-stage", name), os.path.join(self.root, "dmg-stage", variant))
        self.refused(self.finish(), contains="dmg-stage")

    def test_payload_zip_present(self):
        builders.write(os.path.join(self.root, "installer/Install AllInOneIME.app/Contents/Resources/Payload.zip"),
                       b"PK")
        self.refused(self.finish(), contains="Payload.zip")

    # --- step 4: symlinks -----------------------------------------------------
    def test_symlink_not_in_symlinks_allowed(self):
        tar, sha = self.raw(lambda t: t.link(RES + "/alias", "en.lproj"))
        self.refused(sha, tar, "symlinks_allowed")

    def test_symlinks_with_unsafe_targets(self):
        for target in ("/Users/runner/secret", "../../../x", ""):
            with self.subTest(target=target):
                tar, sha = self.raw(lambda t: t.link(RES + "/s", target))
                self.refused(sha, tar, "symlink")

    def test_allowed_symlink_with_another_target(self):
        link = os.path.join(self.root, *builders.SYMLINK.split("/"))
        os.unlink(link)
        os.symlink("rime-plugins", link)
        self.refused(self.finish(), contains="symlinks_allowed")

    def test_no_symlink_allowed_by_default(self):
        self.pins["symlinks_allowed"] = {}
        self.refused(self.finish(), contains="symlinks_allowed")

    # --- step 6: build-info ---------------------------------------------------
    def test_build_info_for_another_version_build_commit_core(self):
        sha = self.finish()
        for kw, key in (({"version": "0.7.8"}, "version"), ({"build": "36"}, "build"),
                        ({"commit": "b2" * 20}, "commit"), ({"core": "d3" * 20}, "core_head")):
            with self.subTest(key):
                self.refused(sha, contains="build-info.json's %s" % key, **kw)

    def test_build_info_duplicate_key(self):
        sha = self.edit_build_info(lambda i: filelist.dump(i).replace(b'"schema": 1', b'"schema": 1, "schema": 1'))
        self.refused(sha, contains="duplicate key")

    def test_build_info_schema_and_keys(self):
        for change in (lambda i: i.update(schema=True), lambda i: i.update(schema=2), lambda i: i.update(extra=1),
                       lambda i: i.pop("xcode")):
            with self.subTest():
                self.tearDown()
                self.setUp()
                self.refused(self.edit_build_info(change), contains="schema 1 keys")

    def test_build_info_too_large(self):
        self.pins["limits"]["plist_bytes"] = 100
        self.refused(self.finish(), contains="build-info.json is larger")

    def test_tree_and_build_info_differ(self):
        builders.write_build_info(self.root)
        builders.write(os.path.join(self.root, RES, "late.txt"), b"late")
        self.refused(self.finish(info=False), contains="not listed")

        def listed_absent(i):
            i["files"].append({"path": RES + "/ghost", "type": "file", "mode": "0644", "size": 1,
                               "sha256": "0" * 64})
        self.tearDown()
        self.setUp()
        self.refused(self.edit_build_info(listed_absent), contains="listed, absent")

    def test_file_changed_after_build_info(self):
        builders.write_build_info(self.root)
        builders.write(os.path.join(self.root, RES, "en.lproj/Localizable.strings"), b"x=z;\n")
        self.refused(self.finish(info=False), contains="file differs")

    def test_exec_bit_changed_after_build_info(self):
        builders.write_build_info(self.root)
        os.chmod(os.path.join(self.root, IME, "Contents/MacOS/AllInOneIME"), 0o644)
        self.refused(self.finish(info=False), contains="execute bit")

    def test_build_info_symlink_target_and_type(self):
        def target(i):
            for e in i["files"]:
                if e["path"] == builders.SYMLINK:
                    e["target"] = "librime.2.dylib"
        self.refused(self.edit_build_info(target), contains="symlink target differs")

        def type_(i):
            for e in i["files"]:
                if e["path"] == RES + "/en.lproj":
                    e.clear()
                    e.update({"path": RES + "/en.lproj", "type": "symlink", "target": "x"})
        self.tearDown()
        self.setUp()
        self.refused(self.edit_build_info(type_), contains="type differs")

    def test_build_info_malformed_or_repeated_entry(self):
        def extra_key(i):
            i["files"][0]["owner"] = "root"
        self.refused(self.edit_build_info(extra_key), contains="malformed entry")

        def twice(i):
            i["files"].append(dict(i["files"][0]))
        self.tearDown()
        self.setUp()
        self.refused(self.edit_build_info(twice), contains="twice")

    # --- step 7: Mach-O -------------------------------------------------------
    def test_macho_not_allowed(self):
        builders.write(os.path.join(self.root, RES, "sneaky"), builders.fat_binary(["arm64", "x86_64"]))
        self.refused(self.finish(), contains="macho.allowed does not list")

    def test_thin_macho_not_allowed_either(self):
        builders.write(os.path.join(self.root, RES, "thin"), builders.thin_header("x86_64", little=False))
        self.refused(self.finish(), contains="macho.allowed does not list")

    def test_allowed_macho_missing_or_not_macho(self):
        lua = os.path.join(self.root, IME, "Contents/Frameworks/rime-plugins/librime-lua.dylib")
        os.unlink(lua)
        self.refused(self.finish(), contains="allowed Mach-O is missing")
        builders.write(lua, b"text", 0o644)
        self.refused(self.finish(), contains="allowed Mach-O is missing")

    def test_architectures_exact(self):
        exe = os.path.join(self.root, IME, "Contents/MacOS/AllInOneIME")
        for archs in (["arm64"], ["arm64", "x86_64", "i386"]):
            with self.subTest(archs=archs):
                builders.write(exe, builders.fat_binary(archs), 0o755)
                self.refused(self.finish(), contains="architectures")

    def test_malformed_macho_is_refused(self):
        java = b"\xca\xfe\xba\xbe\x00\x00\x00\x34" + b"\x00" * 40
        builders.write(os.path.join(self.root, RES, "Thing.class"), java)
        self.refused(self.finish(), contains="malformed Mach-O")

    def test_script_with_exec_bit(self):
        builders.write(os.path.join(self.root, RES, "run.sh"), b"#!/bin/sh\n", 0o755)
        self.refused(self.finish(), contains="non-Mach-O file with an execute bit")

    # --- step 8: bundles ------------------------------------------------------
    def test_wrong_profile(self):
        builders.write(os.path.join(self.root, self.pins["provisioning_profile"]["path"]), b"other profile")
        self.refused(self.finish(), contains="embedded.provisionprofile")

    def test_info_plist_refusals(self):
        b = self.pins["bundles"]["settings"]
        cases = {"bundle ID": {"CFBundleIdentifier": "com.evil"}, "executable": {"CFBundleExecutable": "Other"},
                 "version": {"CFBundleShortVersionString": "0.7.8"}, "build": {"CFBundleVersion": "36"},
                 "build as integer": {"CFBundleVersion": 37}, "LSEnvironment": {"LSEnvironment": {"DYLD_X": "1"}}}
        for name, extra in cases.items():
            with self.subTest(name):
                self.tearDown()
                self.setUp()
                path = os.path.join(self.root, b["path"], "Contents/Info.plist")
                builders.write(path, builders.info_plist(b, "0.7.9", "37", extra))
                self.refused(self.finish(), contains="Info.plist")

    def test_info_plist_duplicate_key(self):
        b = self.pins["bundles"]["ime"]
        path = os.path.join(self.root, b["path"], "Contents/Info.plist")
        data = builders.info_plist(b, "0.7.9", "37").replace(
            b"<key>CFBundleVersion</key>", b"<key>CFBundleVersion</key><string>38</string><key>CFBundleVersion</key>")
        builders.write(path, data)
        self.refused(self.finish(), contains="duplicate key")

    def test_min_system_differs(self):
        b = self.pins["bundles"]["settings"]
        builders.write(os.path.join(self.root, b["path"], "Contents/Info.plist"),
                       builders.info_plist(b, "0.7.9", "37", {"LSMinimumSystemVersion": "15.0"}))
        self.refused(self.finish(), contains="LSMinimumSystemVersion")


def fat(entries: list, size: int, slices: dict) -> bytes:
    """A hand-made fat file: entries are (cputype, offset, length, align); slices map offset -> thin header."""
    data = bytearray(size)
    head = macho.FAT + struct.pack(">I", len(entries))
    for cpu, offset, length, align in entries:
        head += struct.pack(">IIIII", cpu, 0, offset, length, align)
    data[:len(head)] = head
    for offset, thin in slices.items():
        data[offset:offset + len(thin)] = thin
    return bytes(data)


ARM, X86 = 0x0100000C, 0x01000007


class MachO(unittest.TestCase):
    def detect(self, data: bytes):
        return macho.detect(io.BytesIO(data), len(data))

    def malformed(self, data: bytes, contains: str = ""):
        with self.assertRaises(macho.Malformed) as cm:
            self.detect(data)
        self.assertIn(contains, str(cm.exception))

    def test_thin_both_endians(self):
        self.assertEqual(self.detect(builders.thin_header("arm64")), ["arm64"])
        self.assertEqual(self.detect(builders.thin_header("x86_64", little=False)), ["x86_64"])
        self.assertEqual(self.detect(b"\xce\xfa\xed\xfe\x07\x00\x00\x00" + b"\x00" * 20), ["i386"])
        self.assertEqual(self.detect(b"\xfe\xed\xfa\xce\x00\x00\x00\x0c" + b"\x00" * 20), ["arm"])

    def test_valid_fat_two_slices_sorted(self):
        self.assertEqual(self.detect(builders.fat_binary(["x86_64", "arm64"])), ["arm64", "x86_64"])
        self.assertEqual(self.detect(builders.fat_binary(["x86_64", "arm64"], wide=True)), ["arm64", "x86_64"])
        self.assertEqual(self.detect(fat([(ARM, 48, 28, 0), (X86, 96, 28, 5)], 128,
                                         {48: builders.thin_header("arm64"), 96: builders.thin_header("x86_64")})),
                         ["arm64", "x86_64"])

    def test_not_macho(self):
        for data in (b"", b"\xca\xfe\xba", b"#!/bin/sh\n", b"\x7fELF" + b"\x00" * 60, b"PK\x03\x04"):
            self.assertIsNone(self.detect(data))

    def test_truncated_headers(self):
        self.malformed(builders.thin_header("arm64")[:27], "shorter")
        self.malformed(macho.FAT, "truncated")
        self.malformed(macho.FAT + struct.pack(">I", 2) + b"\x00" * 20, "table")

    def test_slice_beyond_eof(self):
        data = builders.fat_binary(["arm64", "x86_64"])
        self.malformed(data[:8192 + 16], "outside the file")

    def test_slice_over_the_header(self):
        self.malformed(fat([(ARM, 0, 28, 0)], 64, {}), "over the header")

    def test_overlapping_slices(self):
        self.malformed(fat([(ARM, 48, 40, 0), (X86, 76, 28, 0)], 112,
                           {48: builders.thin_header("arm64"), 76: builders.thin_header("x86_64")}), "overlap")

    def test_duplicate_cputype(self):
        self.malformed(fat([(ARM, 48, 28, 0), (ARM, 96, 28, 0)], 128,
                           {48: builders.thin_header("arm64"), 96: builders.thin_header("arm64")}), "same cputype")

    def test_inner_cputype_differs(self):
        self.malformed(fat([(X86, 32, 28, 0)], 60, {32: builders.thin_header("arm64")}), "differs")

    def test_slice_without_thin_magic(self):
        self.malformed(fat([(ARM, 32, 28, 0)], 60, {}), "thin Mach-O magic")

    def test_alignment(self):
        self.malformed(fat([(ARM, 32, 28, 16)], 60, {32: builders.thin_header("arm64")}), "alignment")
        self.malformed(fat([(ARM, 36, 28, 3)], 72, {36: builders.thin_header("arm64")}), "not aligned")

    def test_byte_swapped_fat_magic(self):
        for magic in (b"\xbe\xba\xfe\xca", b"\xbf\xba\xfe\xca"):
            self.malformed(magic + b"\x02\x00\x00\x00" + b"\x00" * 60, "byte-swapped")

    def test_java_class_and_bad_counts_are_refused(self):
        self.malformed(b"\xca\xfe\xba\xbe\x00\x00\x00\x34" + b"\x00" * 40, "Java")
        self.malformed(b"\xca\xfe\xba\xbe\x00\x00\x00\x00" + b"\x00" * 40, "0 architectures")
        self.malformed(b"\xca\xfe\xba\xbe\x00\x00\x00\x15" + b"\x00" * 600, "21 architectures")

    def test_filelist_scan_refuses_malformed(self):
        with tempfile.TemporaryDirectory() as tmp:
            builders.write(os.path.join(tmp, "a", "bad"), b"\xbe\xba\xfe\xca" + b"\x00" * 60)
            with self.assertRaises(Refusal) as cm:
                filelist.scan(tmp, with_macho=True)
            self.assertIn("malformed Mach-O", cm.exception.message)
            self.assertEqual(cm.exception.detail, "a/bad")


if __name__ == "__main__":
    unittest.main()
