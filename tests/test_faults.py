"""Rule 4.9: fault injection. The fakes honour FAKE_FAIL=<tool>:<n> (the n-th call of that tool exits 1). A good run
of each script lists its security-relevant calls; each call (every ordinal, not only the first call of a call site:
review finding 16) is then made to fail. The fake must report that it injected that failure (the call was reached),
and the script must exit non-zero with the keychain, the key files and the mounts gone."""
from __future__ import annotations

import json
import os
import re
import shutil
import subprocess
import tempfile
import unittest

from tests import builders
from tests.scriptenv import ScriptEnv, git_repo

MAC_TOOLS = ("codesign", "security", "hdiutil", "xcrun", "ditto", "lipo", "spctl", "openssl")
BUILD_TOOLS = ("git", "swift", "make", "xcodebuild")
# Retried by design (5 tries, then -force); FAKE_DETACH_FAILS covers it in test_scripts.
RETRIED = (("hdiutil", "detach", "-quiet"),)
WORD = re.compile(r"[A-Za-z][A-Za-z0-9_-]*")
LEFTOVERS = ("release-keychain", "notary", "make-dmg")


def signature(call: list) -> tuple:
    """The call site: the tool, its flags (values dropped) and its word arguments (subcommands, targets)."""
    out = [call[0]]
    for a in call[1:]:
        if a.startswith("-"):
            out.append(a.split("=", 1)[0])
        elif WORD.fullmatch(a):
            out.append(a)
    return tuple(out)


def sites(calls: list, tools: tuple) -> list:
    """(tool, n, signature) for the first call of each distinct site."""
    counts: dict = {}
    seen, out = set(), []
    for c in calls:
        tool = c[0]
        if tool not in tools:
            continue
        counts[tool] = counts.get(tool, 0) + 1
        sig = signature(c)
        if sig in seen or any(sig[:len(r)] == r for r in RETRIED):
            continue
        seen.add(sig)
        out.append((tool, counts[tool], sig))
    return out


def ordinals(calls: list, tools: tuple) -> list:
    """(tool, n, signature) for every call of the tools, in order (calls retried by design excluded)."""
    counts: dict = {}
    out = []
    for c in calls:
        tool = c[0]
        if tool not in tools:
            continue
        counts[tool] = counts.get(tool, 0) + 1
        sig = signature(c)
        if not any(sig[:len(r)] == r for r in RETRIED):
            out.append((tool, counts[tool], sig))
    return out


def cleanup_tail(calls: list) -> int:
    """The number of `security` calls that end a good sign run: the trap's keychain.sh delete, after signed.tar."""
    n = 0
    for c in reversed(calls):
        if c[0] != "security":
            break
        n += 1
    return n


def read_log(path: str) -> list:
    if not os.path.exists(path):
        return []
    with open(path, encoding="utf-8") as f:
        return [json.loads(line) for line in f if line.strip()]


class Job:
    """A fresh job folder, fake state and log for one run."""

    def __init__(self, s: ScriptEnv, prepare=None):
        self.s = s
        self.dir = tempfile.mkdtemp(dir=s.tmp)
        self.log = os.path.join(self.dir, "fake.log")
        if prepare:
            prepare(self.dir)

    def run(self, argv: list, env: dict, fail: str = ""):
        e = dict(env, FAKE_STATE=os.path.join(self.dir, "state"), FAKE_LOG=self.log)
        if fail:
            e["FAKE_FAIL"] = fail
        self.p = self.s.run(argv, e, cwd=self.dir)
        self.calls = read_log(self.log)
        path = os.path.join(self.dir, "state", "injected")
        self.injected = open(path, encoding="utf-8").read().split() if os.path.exists(path) else []
        return self.p


class FaultBase(unittest.TestCase):
    def leftovers(self, s: ScriptEnv) -> list:
        found = [n for n in LEFTOVERS if os.path.lexists(os.path.join(s.runner_temp, n))]
        for n in found:  # keep the next runs meaningful
            shutil.rmtree(os.path.join(s.runner_temp, n), ignore_errors=True)
        return found

    def assert_site_fails(self, job: Job, tool: str, n: int, sig: tuple):
        p = job.p
        self.assertEqual(job.injected, ["%s:%d" % (tool, n)], "%s:%d was not reached" % (tool, n))
        self.assertNotEqual(p.returncode, 0, "%s:%d %s did not fail the script\n%s" % (tool, n, " ".join(sig),
                                                                                      p.stdout[-2000:]))
        self.assertEqual(self.leftovers(job.s), [], "%s:%d left files behind" % (tool, n))
        made = [i for i, c in enumerate(job.calls) if c[:2] == ["security", "create-keychain"]]
        failed_create = (tool, sig[:2]) == ("security", ("security", "create-keychain"))
        if made and not failed_create:
            deletes = [i for i, c in enumerate(job.calls) if c[:2] == ["security", "delete-keychain"]]
            self.assertTrue(deletes and deletes[-1] > made[0], "%s:%d: keychain.sh delete did not run" % (tool, n))


class SignFaults(FaultBase):
    @classmethod
    def setUpClass(cls):
        cls.s = ScriptEnv()
        cls.env = cls.s.real_env()
        job = cls.job(cls)
        p = job.run(["sign.sh", "--parts", "work/parts", "--out", "out"], cls.env)
        assert p.returncode == 0, p.stdout + p.stderr
        cls.sites = sites(job.calls, MAC_TOOLS)
        cls.calls = ordinals(job.calls, MAC_TOOLS)
        cls.tail = cleanup_tail([c for c in job.calls if c[0] in MAC_TOOLS])

    @classmethod
    def tearDownClass(cls):
        cls.s.cleanup()

    def job(self) -> Job:
        return Job(self.s, lambda d: builders.make_parts_tree(os.path.join(d, "work", "parts"), self.s.pins))

    def test_sites_cover_every_tool(self):
        tools = {t for t, _, _ in self.sites}
        self.assertEqual(tools, {"codesign", "security", "hdiutil", "xcrun", "ditto", "lipo", "spctl", "openssl"})
        self.assertGreaterEqual(len(self.sites), 25)

    def test_every_call_failing_stops_sign_and_cleans_up(self):
        self.assertEqual(len(self.calls), 82)  # 83 calls; the detach is retried by design (test_scripts)
        self.assertEqual(self.tail, 3)
        for i, (tool, n, sig) in enumerate(self.calls):
            with self.subTest(call="%s:%d %s" % (tool, n, " ".join(sig[1:]))):
                job = self.job()
                job.run(["sign.sh", "--parts", "work/parts", "--out", "out"], self.env, "%s:%d" % (tool, n))
                self.assert_site_fails(job, tool, n, sig)
                if i < len(self.calls) - self.tail:  # the tail: the trap's clean-up after signed.tar was made
                    self.assertFalse(os.path.exists(os.path.join(job.dir, "out", "signed.tar")))


class VerifyFaults(FaultBase):
    @classmethod
    def setUpClass(cls):
        cls.s = ScriptEnv()
        sign = Job(cls.s, lambda d: builders.make_parts_tree(os.path.join(d, "work", "parts"), cls.s.pins))
        p = sign.run(["sign.sh", "--parts", "work/parts", "--out", "out"], cls.s.real_env())
        assert p.returncode == 0, p.stdout + p.stderr
        cls.tar = os.path.join(sign.dir, "out", "signed.tar")
        o = cls.s.outputs()
        cls.env = {"SIGNED_TAR_SHA256": o["signed_tar_sha256"], "PREV_VERSION": "", "DMG_SHA256": o["dmg_sha256"],
                   "ZIP_SHA256": o["zip_sha256"], "SIGN_INFO_SHA256": o["sign_info_sha256"],
                   "IME_CDHASH": o["ime_cdhash"], "SETTINGS_CDHASH": o["settings_cdhash"],
                   "INSTALLER_CDHASH": o["installer_cdhash"]}
        job = cls.job(cls)
        p = job.run(["verify.sh"], cls.env)
        assert p.returncode == 0, p.stdout + p.stderr
        cls.sites = sites(job.calls, MAC_TOOLS)
        cls.calls = ordinals(job.calls, MAC_TOOLS)

    @classmethod
    def tearDownClass(cls):
        cls.s.cleanup()

    def job(self) -> Job:
        def prepare(d):
            os.makedirs(os.path.join(d, "in"))
            shutil.copy(self.tar, os.path.join(d, "in", "signed.tar"))
        return Job(self.s, prepare)

    def test_sites(self):
        tools = {t for t, _, _ in self.sites}
        self.assertEqual(tools, {"codesign", "hdiutil", "xcrun", "ditto", "spctl", "openssl"})

    def test_every_call_failing_stops_verify_and_detaches(self):
        self.assertEqual(len(self.calls), 34)  # 35 calls; the detach is retried by design (test_scripts)
        for tool, n, sig in self.calls:
            with self.subTest(call="%s:%d %s" % (tool, n, " ".join(sig[1:]))):
                job = self.job()
                job.run(["verify.sh"], self.env, "%s:%d" % (tool, n))
                self.assert_site_fails(job, tool, n, sig)
                self.assertFalse(os.path.exists(os.path.join(job.dir, "verify", "mnt", "Install AllInOneIME.app")))


class LaunchFaults(FaultBase):
    def test_lipo_failure(self):
        s = ScriptEnv()
        self.addCleanup(s.cleanup)

        def prepare(d):
            builders.write(os.path.join(d, "verify/tree/payload/AllInOneIME.app/Contents/MacOS/AllInOneIME"),
                           b"#!/bin/sh\necho 0.7.9\n", 0o755)
        env = {"FAKE_UNAME_M": "arm64", "FAKE_ARCH_X86": "1"}
        ok = Job(s, prepare)
        self.assertEqual(ok.run(["launch-check.sh"], env).returncode, 0, ok.p.stdout)
        found = sites(ok.calls, MAC_TOOLS)
        self.assertEqual([t for t, _, _ in found], ["lipo"])
        bad = Job(s, prepare)
        bad.run(["launch-check.sh"], env, "lipo:1")
        self.assert_site_fails(bad, "lipo", 1, found[0][2])


class BuildFaults(FaultBase):
    def test_every_site_failing_stops_build(self):
        devdir = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, devdir, True)
        s = ScriptEnv(pins_over=lambda p: p["xcode"].__setitem__("developer_dir", devdir))
        self.addCleanup(s.cleanup)
        remotes = os.path.join(s.tmp, "remotes")
        r = git_repo(os.path.join(remotes, "AllInOneIME.git"))
        c = git_repo(os.path.join(remotes, "AllInOneIME-Core.git"))
        env = {"GIT_CONFIG_COUNT": "1", "GIT_CONFIG_KEY_0": "url.file://%s/.insteadOf" % remotes,
               "GIT_CONFIG_VALUE_0": "https://github.com/MicroZ-LLC/", "R": r, "C": c,
               "FAKE_CORE_REPO": os.path.join(remotes, "AllInOneIME-Core.git"), "FAKE_CORE_SHA": c}
        ok = Job(s)
        self.assertEqual(ok.run(["build.sh"], env).returncode, 0, ok.p.stdout + ok.p.stderr)
        found = ordinals(ok.calls, BUILD_TOOLS)
        self.assertEqual({t for t, _, _ in found}, set(BUILD_TOOLS))
        for tool, n, sig in found:
            with self.subTest(site="%s:%d %s" % (tool, n, " ".join(sig[1:]))):
                job = Job(s)
                job.run(["build.sh"], env, "%s:%d" % (tool, n))
                self.assert_site_fails(job, tool, n, sig)
                self.assertFalse(os.path.exists(os.path.join(job.dir, "out", "parts.tar")))


if __name__ == "__main__":
    unittest.main()
