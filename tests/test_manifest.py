"""Delta section 6 and section 12 item 7: manifest-build from pinned, typed inputs."""
from __future__ import annotations

import base64
import contextlib
import copy
import hashlib
import io
import json
import os
import shutil
import stat
import tempfile
import unittest

from tests import builders, testkeys, world as W
from tests.fakegithub import FakeFetcher, FakeGitHub
from relcore import changelog, ed25519, manifest, pins as pinsmod
from relcore.errors import Refusal
from relcore.http import HttpError

REAL_PUB = "+zppTAxWuTfrxrrxaK1aSQUv9fGX/A2gSeIImImme14="
SUMMARY_078 = {
    "en": "Ask AI about the window in front; @reply reads the conversation by itself; Your name; drafts to pick "
          "in @question; a Continue button to your coding CLI; fixes for rare freezes and crashes.",
    "zh": "用 @ 带上眼前的窗口问 AI；@reply 自动读对话；「你的名字」；@question 给出可选草稿；一键在编程 CLI 里接着聊；修复少见的卡死和崩溃。",
}
INPUTS_078 = {"version": "0.7.8", "build": "36", "min_system": "14.0", "signed_at": 1797472551, "zip_size": 41432075,
              "zip_sha256": "e1130921fd4d2a261636153424006174840079c0ad89c6582da05c57f1bf21c3"}
SIG_078 = "5K8ntYLw5MRFHaSLUpakO0f2jVwK7aDEnI1R+QtqF96WG6xvnCcwZEYQnE6jUrsahkAq+1w6HvxbnllC20vCCA==\n"
SIGNED_AT = 1798859045  # 2027-01-02T03:04:05Z


def bytes_078() -> bytes:
    return manifest.make(pinsmod.load(), INPUTS_078, SUMMARY_078)


class Vectors(unittest.TestCase):
    def test_078_is_byte_exact(self):
        self.assertEqual(manifest.generated(1797472551), "2026-12-17T01:55:51Z")
        data = bytes_078()
        self.assertEqual(len(data), 845)
        self.assertEqual(hashlib.sha256(data).hexdigest(),
                         "1d7e514181d53173c2f2b033fc7ead0efd01bd215ed383602a5fc079282b0062")
        self.assertTrue(ed25519.verify(REAL_PUB, data, SIG_078))

    def test_synthetic_is_byte_exact(self):
        i = {"version": "0.7.9", "build": "37", "min_system": "14.0", "signed_at": SIGNED_AT, "zip_size": 12345,
             "zip_sha256": "0" * 64}
        data = manifest.make(pinsmod.load(), i, {"en": 'Say "hi" to café \U0001F600 now', "zh": "「你好」，测试。"})
        self.assertEqual(manifest.generated(SIGNED_AT), "2027-01-02T03:04:05Z")
        self.assertEqual(len(data), 525)
        self.assertEqual(hashlib.sha256(data).hexdigest(),
                         "1fc5cdf063684935d356ad02880ba670582186f447fb2385cb9d3f0fac60d84f")
        self.assertNotIn(b"\\/", data)
        self.assertIn('"size" : 12345,'.encode(), data)

    def test_flipped_byte_or_other_key_fails(self):
        data = bytearray(bytes_078())
        data[100] ^= 1
        self.assertFalse(ed25519.verify(REAL_PUB, bytes(data), SIG_078))
        other = base64.b64encode(W.test_key()[1]).decode()
        self.assertFalse(ed25519.verify(other, bytes_078(), SIG_078))

    def test_an_openssl_without_rawin_is_not_a_bad_signature(self):
        # macOS's /usr/bin/openssl (LibreSSL) has no `pkeyutl -rawin`: that must not read as "does not verify".
        tmp = tempfile.mkdtemp(prefix="fake-openssl-")
        self.addCleanup(shutil.rmtree, tmp, True)
        with open(os.path.join(tmp, "openssl"), "w") as f:
            f.write("#!/usr/bin/env bash\necho 'pkeyutl: Unknown option: -rawin' >&2\nexit 1\n")
        os.chmod(os.path.join(tmp, "openssl"), 0o755)
        old_path = os.environ["PATH"]
        os.environ["PATH"] = tmp + os.pathsep + old_path
        self.addCleanup(os.environ.__setitem__, "PATH", old_path)
        with self.assertRaises(Refusal) as cm:
            ed25519.verify(REAL_PUB, bytes_078(), SIG_078)
        self.assertEqual(cm.exception.code, 10)


class Build(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.tmp, True)
        self.pins = W.test_pins()
        self.gh = FakeGitHub()
        self.fetcher = FakeFetcher(self.gh)
        self.set_changelogs()
        self.set_live(*W.live_manifest(self.pins))
        self.n = 0

    def set_changelogs(self, en: bytes | None = None, zh: bytes | None = None):
        app = self.gh.repos.get(self.pins["repos"]["app"]) or self.gh.repo(self.pins["repos"]["app"])
        d_en, d_zh = W.changelogs(W.V)
        app.add_commit(W.R, {"CHANGELOG.md": d_en if en is None else en, "CHANGELOG.zh-CN.md": d_zh if zh is None else zh})

    def set_live(self, data: bytes, sig: bytes):
        self.fetcher.urls[self.pins["manifest_url"]] = data
        self.fetcher.urls[self.pins["manifest_url"] + ".sig"] = sig

    def signed_live(self, data: bytes) -> None:
        self.set_live(data, base64.b64encode(testkeys.sign(W.test_key()[0], data)) + b"\n")

    def tar(self, **zip_kw) -> dict:
        self.n += 1
        in_dir = os.path.join(self.tmp, "in%d" % self.n)
        os.makedirs(in_dir)
        return builders.make_signed_tar(in_dir, self.pins, W.V, W.BUILD, **zip_kw)

    def env(self, t: dict, **over) -> dict:
        e = {"SIGNED_TAR_SHA256": t["tar_sha256"], "ZIP_SHA256": t["zip_sha256"], "ZIP_SIZE": str(t["zip_size"]),
             "VERSION": W.V, "BUILD": W.BUILD, "R": W.R, "SIGNED_AT": str(SIGNED_AT), "MIN_SYSTEM": "14.0"}
        e.update(over)
        return {k: v for k, v in e.items() if v is not None}

    def build(self, t: dict | None = None, now: float = SIGNED_AT + 3600, **over) -> bytes:
        t = t or self.tar()
        self.n += 1
        self.out = os.path.join(self.tmp, "out%d" % self.n, "manifest")
        with contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(io.StringIO()):
            return manifest.build(self.env(t, **over), t["tar"], self.out, self.pins, self.fetcher, now)

    def refused(self, code: int = 1, t: dict | None = None, **over) -> Refusal:
        with self.assertRaises(Refusal) as cm:
            self.build(t, **over)
        self.assertEqual(cm.exception.code, code, cm.exception.message)
        self.assertFalse(os.path.exists(self.out))
        return cm.exception

    def test_every_field(self):
        t = self.tar()
        data = self.build(t)
        m = json.loads(data)
        self.assertEqual(m, {
            "schema": 1, "generated": "2027-01-02T03:04:05Z", "version": "0.7.9", "build": "37",
            "minimumSystemVersion": "14.0",
            "url": "https://github.com/MicroZ-LLC/AllInOneIME/releases/download/v0.7.9/AllInOneIME-0.7.9-update.zip",
            "sha256": t["zip_sha256"], "size": t["zip_size"],
            "notesURL": "https://github.com/MicroZ-LLC/AllInOneIME/releases/tag/v0.7.9",
            "summary": {"en": "Faster candidate panel; fixes for rare crashes.", "zh": "候选面板更快；修复少见的崩溃。"}})
        self.assertEqual(data, manifest.canonical(m))
        self.assertEqual(os.listdir(self.out), ["update-v2.json"])
        self.assertEqual(stat.S_IMODE(os.stat(self.out).st_mode), 0o700)
        with open(os.path.join(self.out, "update-v2.json"), "rb") as f:
            self.assertEqual(f.read(), data)

    def test_deterministic(self):
        t = self.tar()
        self.assertEqual(self.build(t), self.build(t, now=SIGNED_AT + 86400))

    def test_out_must_not_exist(self):
        t = self.tar()
        self.build(t)
        with self.assertRaises(Refusal) as cm, contextlib.redirect_stdout(io.StringIO()):
            manifest.build(self.env(t), t["tar"], self.out, self.pins, self.fetcher, SIGNED_AT)
        self.assertEqual(cm.exception.code, 2)

    def test_typed_input_refusals(self):
        t = self.tar()
        cases = {
            "VERSION": ("", "0.7", "0.7.9 ", "0.7.9\n", "v0.7.9", None),
            "BUILD": ("0", "037", "1234567890", "3a", "٣٧", None),
            "ZIP_SIZE": ("0", "012", "12345678901", "1073741825", " 12", "1e3", None),
            "ZIP_SHA256": ("A" * 64, "0" * 63, "0" * 65, None),
            "SIGNED_TAR_SHA256": ("g" * 64, None),
            "SIGNED_AT": ("179885904", "01798859045", "17988590450", "-1798859045", None),
            "MIN_SYSTEM": ("14", "14.0.0.1", "100.0", "14.0 ", "14.0.100", "", None),
            "R": ("A1" * 20, None),
        }
        for name, values in cases.items():
            for value in values:
                with self.subTest(name=name, value=value):
                    self.refused(2, t, **{name: value})
        self.assertEqual(self.fetcher.log, [])  # refused before any request

    def test_signed_at_window(self):
        t = self.tar()
        self.build(t, now=SIGNED_AT - 300)
        self.build(t, now=SIGNED_AT + 31 * 86400)
        self.refused(1, t, now=SIGNED_AT - 301)
        self.refused(1, t, now=SIGNED_AT + 31 * 86400 + 1)

    def test_zip_refusals(self):
        cases = {
            "ime version": dict(ime_version="0.7.8"),
            "ime build": dict(ime_build="38"),
            "settings version": dict(settings_version="0.7.10"),
            "settings build": dict(settings_extra={"CFBundleVersion": "38"}),
            "ime bundle ID": dict(ime_extra={"CFBundleIdentifier": "com.evil"}),
            "settings bundle ID": dict(settings_extra={"CFBundleIdentifier": "com.evil"}),
            "minimum systems differ": dict(settings_extra={"LSMinimumSystemVersion": "13.0"}),
            "minimum system empty": dict(ime_extra={"LSMinimumSystemVersion": ""}),
            "minimum system is not a string": dict(ime_extra={"LSMinimumSystemVersion": 14}),
            "unsafe name": dict(extra_names=("../evil",)),
        }
        for name, kw in cases.items():
            with self.subTest(name):
                self.refused(1, self.tar(**kw))
        both = self.tar(ime_extra={"LSMinimumSystemVersion": "13.0"}, settings_extra={"LSMinimumSystemVersion": "13.0"})
        self.assertIn("LSMinimumSystemVersion is not 14.0", self.refused(1, both).message)
        self.build(both, MIN_SYSTEM="13.0")

    def test_hash_and_size_mismatch(self):
        t = self.tar()
        self.assertIn("signed.tar", self.refused(1, t, SIGNED_TAR_SHA256="0" * 64).message)
        self.assertIn("update zip", self.refused(1, t, ZIP_SIZE="5").message)
        self.assertIn("update zip", self.refused(1, t, ZIP_SHA256="0" * 64).message)

    def test_live_refusals(self):
        t = self.tar()
        good = json.loads(W.live_manifest(self.pins)[0])

        def doc(**over):
            d = copy.deepcopy(good)
            d.update(over)
            return manifest.canonical(d)

        data = doc()
        sig = base64.b64encode(testkeys.sign(W.test_key()[0], data))
        cases = {
            "newer version": (doc(version="0.8.0"), None),
            "equal version": (doc(version="0.7.9"), None),
            "build not lower": (doc(build="37"), None),
            "schema true": (doc(schema=True), None),
            "schema string": (doc(schema="1"), None),
            "schema 2": (doc(schema=2), None),
            "build not digits": (doc(build="3a"), None),
            "build an int": (doc(build=36), None),
            "version malformed": (doc(version="0.7"), None),
            "duplicate key": (data.replace(b'"build" : "36",', b'"build" : "36",\n  "build" : "1",'), None),
            "not JSON": (b"[1,", None),
            "bad signature": (data, b"A" * 86 + b"==\n"),
            "63-byte signature": (data, base64.b64encode(b"\0" * 63) + b"\n"),
            "non-strict base64": (data, sig[:40] + b"\n" + sig[40:] + b"\n"),
            "two newlines": (data, sig + b"\n\n"),
            "leading space": (data, b" " + sig + b"\n"),
            "carriage return": (data, sig + b"\r\n"),
            "not ASCII": (data, sig + "é".encode()),
            "missing padding": (data, sig.rstrip(b"=") + b"\n"),
        }
        for name, (body, s) in cases.items():
            with self.subTest(name):
                if s is None:
                    self.signed_live(body)
                else:
                    self.set_live(body, s)
                self.refused(1, t)
        self.set_live(data, sig)  # no trailing newline is fine
        self.build(t)

    def test_live_fetch_failure_is_exit_10(self):
        self.fetcher.urls[self.pins["manifest_url"]] = 503
        with self.assertRaises(HttpError):  # rel.py turns it into exit 10
            self.build()
        self.assertFalse(os.path.exists(self.out))

    def test_changelog_refusals(self):
        en, zh = W.changelogs(W.V)
        for name, data in (("no summary line", W.changelogs(W.V, en="- no New line yet")[0]),
                           ("CR", en.replace(b"\n", b"\r\n")), ("invalid UTF-8", en + b"\xff")):
            with self.subTest(name):
                self.set_changelogs(en=data)
                self.refused(1)
        self.set_changelogs(zh=zh.replace("（".encode(), b"(", 1))
        self.refused(1)


class SummaryRules(unittest.TestCase):
    OK = "Faster candidate panel and fewer crashes."

    def problems(self, text):
        return changelog.summary_problems(text, 10, 300)

    def test_good_texts(self):
        for text in (self.OK, "「你的名字」；修复少见的卡死。", 'Say "hi" to café \U0001F600 now', "x" * 10, "x" * 300):
            with self.subTest(text=text):
                self.assertEqual(self.problems(text), [])

    def test_each_rule(self):
        ok = self.OK
        bad = {"url": "See https://x.y for more text", "www": "Visit www.example for news",
               "WWW": "Visit WWW.example for news", "domain": "Visit allinoneime.com for news",
               "domain ai": "Try claude.ai today, it is new", "short": "Too short", "long": "x" * 301,
               "control": ok + "\x07", "c1": ok + "\x85", "del": ok + "\x7f", "newline": ok + "\n", "tab": ok + "\t",
               "NFD": "Café is open now", "zero width space": ok + "​", "no-break space": "Faster panel now",
               "ideographic space": "候选面板　更快了很多", "line separator": ok + " ",
               "paragraph separator": ok + " ", "private use": ok + "", "unassigned": ok + "\U000e0080",
               "BOM": "﻿" + ok, "leading space": " " + ok, "trailing space": ok + " "}
        for name, text in bad.items():
            with self.subTest(name):
                self.assertTrue(self.problems(text), name)
        for ch in "`*_[]<>|\\":
            with self.subTest(ch=ch):
                self.assertTrue(self.problems(ok + ch))

    def summary(self, text: str, lang: str = "en") -> str:
        prefix = "**New:** " if lang == "en" else "**新功能：** "
        return changelog.summary_line(text.encode("utf-8"), "0.7.9", lang, prefix)

    def test_headings(self):
        self.assertEqual(self.summary("## 0.7.9 (2026-12-20)\n\n**New:** Faster candidate panel.\n"),
                         "Faster candidate panel.")
        self.assertEqual(self.summary("## 0.7.9（2026-12-20）\n\n**新功能：** 候选面板更快。\n", "zh"), "候选面板更快。")
        self.assertEqual(self.summary("## 0.7.9 (2026-12-20)\n**New:** keeps trailing space \n"),
                         "keeps trailing space ")  # unchanged; the text rules then refuse it
        refused = {
            "no heading": "## 0.7.91 (2026-12-20)\n**New:** abcdefghijk\n",
            "two headings": "## 0.7.9 (2026-12-20)\n**New:** abcdefghijk\n## 0.7.9 (2026-12-21)\n**New:** b\n",
            "invalid date": "## 0.7.9 (2026-02-30)\n**New:** abcdefghijk\n",
            "month 13": "## 0.7.9 (2026-13-01)\n**New:** abcdefghijk\n",
            "zh parentheses in en": "## 0.7.9（2026-12-20）\n**New:** abcdefghijk\n",
            "heading with a suffix": "## 0.7.9 (2026-12-20) beta\n**New:** abcdefghijk\n",
            "empty section": "## 0.7.9 (2026-12-20)\n\n## 0.7.8 (2026-12-10)\n**New:** abcdefghijk\n",
            "no prefix": "## 0.7.9 (2026-12-20)\n- **New:** abcdefghijk\n",
            "blank line of spaces first": "## 0.7.9 (2026-12-20)\n  \n**New:** abcdefghijk\n",
            "CR": "## 0.7.9 (2026-12-20)\r\n**New:** abcdefghijk\r\n",
        }
        for name, text in refused.items():
            with self.subTest(name):
                with self.assertRaises(Refusal):
                    self.summary(text)
        with self.assertRaises(Refusal):
            self.summary("## 0.7.9 (2026-12-20)\n**新功能：** 候选面板更快。\n", "zh")
        with self.assertRaises(Refusal):
            changelog.summary_line(b"## 0.7.9 (2026-12-20)\n**New:** abc\xff\n", "0.7.9", "en", "**New:** ")

    def test_summaries_apply_the_rules(self):
        pins = pinsmod.load()
        en, zh = W.changelogs(W.V)
        self.assertEqual(changelog.summaries(en, zh, W.V, pins)["zh"], "候选面板更快；修复少见的崩溃。")
        for text in ("Visit allinoneime.com today", "Faster panel see [link] now", "Café is open now",
                     "Faster candidate panel "):
            with self.subTest(text=text):
                with self.assertRaises(Refusal):
                    changelog.summaries(W.changelogs(W.V, en="**New:** " + text)[0], zh, W.V, pins)


class UpdaterChecks(unittest.TestCase):
    def test_urls(self):
        base = "https://github.com/MicroZ-LLC/AllInOneIME/releases/download/v0.7.8/AllInOneIME-0.7.8-update.zip"
        self.assertTrue(manifest.allows_download(base))
        self.assertTrue(manifest.allows_download(base.replace("github.com/", "github.com:443/")))
        for bad in (base.replace("github.com", "evil.com"), base.replace("github.com/", "github.com:8443/"),
                    base.replace("https://", "https://user@"), base.replace("https://", "https://u:p@"),
                    base.replace("https://", "http://"), base.replace("/download/", "/download/../../x/"),
                    base.replace("MicroZ-LLC/AllInOneIME", "MicroZ-LLC/Other"), base + "?x=1", base + "#x",
                    base.replace("github.com", "github.com.evil.com"), base.replace("/v0.7.8/", "/%2e%2e/"), None, 5):
            with self.subTest(bad=bad):
                self.assertFalse(manifest.allows_download(bad))

    def test_make_refuses_a_bad_url_or_too_many_bytes(self):
        pins = pinsmod.load()
        with self.assertRaises(Refusal):
            manifest.make(dict(pins, release_download_prefix="https://evil.example/"), INPUTS_078, SUMMARY_078)
        with self.assertRaises(Refusal):
            manifest.make(pins, INPUTS_078, {"en": "x" * 70000, "zh": "y"})


if __name__ == "__main__":
    unittest.main()
