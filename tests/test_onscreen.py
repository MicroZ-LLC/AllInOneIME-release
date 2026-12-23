"""Delta section 9 and section 12 item 11: tools/onscreen.py with a fake transport and a fake command runner."""
from __future__ import annotations

import contextlib
import io
import json
import os
import plistlib
import shutil
import sys
import tempfile
import unittest

from tests import ROOT, builders, world as W
from relcore.github import GitHub

sys.path.insert(0, os.path.join(ROOT, "tools"))
import onscreen  # noqa: E402

REL = "MicroZ-LLC/AllInOneIME-release"


def attestation(uri: str) -> str:
    """`gh attestation verify --format json`: a list of results; the URI at the documented path."""
    return json.dumps([{"verificationResult": {"signature": {"certificate": {
        "buildSignerURI": "https://github.com/%s/.github/workflows/release.yml@refs/heads/main" % REL,
        "runInvocationURI": uri}}}}])


class FakeRunner:
    """The commands onscreen.py runs, with canned results; the installer 'installs' into home."""

    def __init__(self, tar: str, info: dict, pins: dict, home: str, mount: str):
        self.tar, self.pins, self.home, self.mount = tar, pins, home, mount
        self.calls: list = []
        uri = "https://github.com/%s/actions/runs/%d/attempts/1" % (REL, W.RUN_ID)
        self.attest = {}  # file name -> (status, output); default below
        self.default_attest = (0, attestation(uri))
        self.cdhashes = {"Install AllInOneIME.app": info["cdhashes"]["installer"],
                         "AllInOneIME.app": info["cdhashes"]["ime"],
                         "AllInOneIME Settings.app": info["cdhashes"]["settings"]}
        self.download_extra = []
        self.ime_copies = 1
        self.detach_status = 0

    def run(self, cmd, merge_stderr=False):
        assert isinstance(cmd, list) and all(isinstance(c, str) for c in cmd), cmd
        self.calls.append(cmd)
        if cmd[:3] == ["gh", "run", "download"]:
            d = cmd[cmd.index("--dir") + 1]
            shutil.copy(self.tar, os.path.join(d, "signed.tar"))
            for name in self.download_extra:
                open(os.path.join(d, name), "w").close()
            return 0, ""
        if cmd[:3] == ["gh", "attestation", "verify"]:
            return self.attest.get(os.path.basename(cmd[3]), self.default_attest)
        if cmd[:2] == ["hdiutil", "attach"]:
            return 0, plistlib.dumps({"system-entities": [{"content-hint": "GUID_partition_scheme"},
                                                          {"mount-point": self.mount}]}).decode()
        if cmd[:2] == ["codesign", "-dvvv"]:
            assert merge_stderr
            h = self.cdhashes.get(os.path.basename(cmd[2]))
            return (0, "Executable=%s\nCDHash=%s\nSignature size=9000\n" % (cmd[2], h)) if h else (1, "not signed")
        if cmd[:2] == ["open", "-W"]:
            for i in range(self.ime_copies):
                app = os.path.join(self.home, "Library", "Input Methods", "AllInOneIME%s.app" % (i or ""))
                os.makedirs(os.path.join(app, "Contents"))
                with open(os.path.join(app, "Contents", "Info.plist"), "wb") as f:
                    plistlib.dump({"CFBundleIdentifier": self.pins["bundles"]["ime"]["bundle_id"]}, f)
            os.makedirs(os.path.join(self.home, "Applications", "AllInOneIME Settings.app"))
            return 0, ""
        if cmd[:2] == ["hdiutil", "detach"]:
            return self.detach_status, ""
        raise AssertionError("unexpected command %r" % cmd)


class Onscreen(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp(prefix="onscreen-test-")
        self.addCleanup(shutil.rmtree, self.tmp, True)
        self.w = W.World()
        run = self.w.REL.runs[0]
        run.update(status="completed", conclusion="success",
                   jobs=[W.job("plan"), W.job("build"), W.job("sign"), W.job("verify")])
        self.w.REL.artifacts[W.RUN_ID] = [{"id": 1, "name": "signed.tar", "expired": False}]
        self.make_tar()

    def make_tar(self, **info):
        in_dir = tempfile.mkdtemp(dir=self.tmp)
        self.t = builders.make_signed_tar(in_dir, self.w.pins, W.V, W.BUILD,
                                          info_edit=lambda d: d.update(dict({"run_id": W.RUN_ID}, **info)))
        self.home = tempfile.mkdtemp(dir=self.tmp)
        self.runner = FakeRunner(self.t["tar"], self.t["info"], self.w.pins, self.home,
                                 os.path.join(self.tmp, "Volumes", "AllInOneIME 0.7.9"))

    def run_tool(self, *argv):
        argv = list(argv) or ["install", W.V, "--run", str(W.RUN_ID)]
        out, err = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            code = onscreen.main(argv, gh=GitHub(self.w.gh), runner=self.runner, pins=self.w.pins, home=self.home)
        return code, out.getvalue(), err.getvalue()

    def refused(self, expect: str, *argv) -> list:
        code, out, err = self.run_tool(*argv)
        self.assertEqual(code, 1, out + err)
        self.assertIn(expect, err)
        self.assertFalse([c for c in self.runner.calls if c[0] in ("open", "hdiutil")])
        return self.runner.calls

    def test_happy_path(self):
        code, out, err = self.run_tool()
        self.assertEqual(code, 0, out + err)
        self.assertEqual(out.splitlines()[-1], "Installed AllInOneIME 0.7.9 (build 37) from run 12.")
        cmds = [c[:3] for c in self.runner.calls]
        self.assertEqual(cmds[0], ["gh", "run", "download"])
        self.assertEqual(self.runner.calls[0][3:], [str(W.RUN_ID), "-R", REL, "-n", "signed.tar", "--dir",
                                                    self.runner.calls[0][-1]])
        attests = [c for c in self.runner.calls if c[:3] == ["gh", "attestation", "verify"]]
        self.assertEqual(sorted(os.path.basename(c[3]) for c in attests),
                         ["AllInOneIME-0.7.9-update.zip", "AllInOneIME-0.7.9.dmg", "sign-info.json"])
        for c in attests:
            self.assertEqual(c[4:], ["--repo", REL, "--signer-workflow", REL + "/.github/workflows/release.yml",
                                     "--source-ref", "refs/heads/main", "--deny-self-hosted-runners", "--format", "json"])
        self.assertEqual(cmds[4:], [["hdiutil", "attach", "-nobrowse"], ["codesign", "-dvvv",
                                    os.path.join(self.runner.mount, "Install AllInOneIME.app")],
                                    ["open", "-W", os.path.join(self.runner.mount, "Install AllInOneIME.app")],
                                    ["codesign", "-dvvv", os.path.join(self.home, "Library", "Input Methods",
                                                                       "AllInOneIME.app")],
                                    ["codesign", "-dvvv", os.path.join(self.home, "Applications",
                                                                       "AllInOneIME Settings.app")],
                                    ["hdiutil", "detach", self.runner.mount]])
        self.assertIn("-readonly", self.runner.calls[4])

    def test_verify_only(self):
        code, out, _ = self.run_tool("install", W.V, "--run", str(W.RUN_ID), "--verify-only")
        self.assertEqual(code, 0)
        self.assertIn("verify-only", out)
        self.assertFalse([c for c in self.runner.calls if c[0] in ("hdiutil", "open", "codesign")])

    def test_newer_run_exists(self):
        newer = dict(self.w.REL.runs[0], id=W.RUN_ID + 1, run_number=13,
                     display_title="release 0.7.9 run 13 @ " + W.R)
        self.w.REL.runs.append(newer)
        self.refused("a newer release.yml run exists for 0.7.9")

    def test_newer_run_for_another_version_is_fine(self):
        self.w.REL.runs.append(dict(self.w.REL.runs[0], id=W.RUN_ID + 1, run_number=13,
                                    display_title="release 0.8.0 run 13 @ " + W.R))
        self.assertEqual(self.run_tool()[0], 0)

    def test_run_checks(self):
        cases = {
            "another workflow": ({"path": ".github/workflows/other.yml"}, "is not a main workflow_dispatch run"),
            "another branch": ({"head_branch": "feature"}, "is not a main workflow_dispatch run"),
            "another event": ({"event": "push"}, "is not a main workflow_dispatch run"),
            "another version": ({"display_title": "release 0.7.8 run 12 @ " + W.R}, "is not titled"),
            "title number differs": ({"display_title": "release 0.7.9 run 11 @ " + W.R}, "is not titled"),
            "old title format": ({"display_title": "release 0.7.9 @ " + W.R}, "is not titled"),
            "sign job failed": ({"jobs": [W.job("sign", "failure")]}, "did not succeed"),
            "no sign job": ({"jobs": [W.job("plan")]}, "has no sign job"),
        }
        for name, (over, expect) in cases.items():
            with self.subTest(name):
                self.setUp()
                self.w.REL.runs[0].update(over)
                self.refused(expect)

    def test_sign_job_of_the_latest_attempt(self):
        rerun = dict(self.w.REL.runs[0], run_attempt=2, jobs=[W.job("sign", "failure")])
        self.w.REL.runs.append(rerun)
        self.refused("did not succeed")
        self.setUp()  # attempt 1 failed, attempt 2 signed: attestations and sign-info.json must name attempt 2
        self.w.REL.runs[0]["jobs"] = [W.job("sign", "failure")]
        self.w.REL.runs.append(dict(self.w.REL.runs[0], run_attempt=2, jobs=[W.job("sign")]))
        self.refused("names another run or attempt")
        self.make_tar(run_attempt=2)
        self.runner.default_attest = (0, attestation("https://github.com/%s/actions/runs/%d/attempts/2"
                                                     % (REL, W.RUN_ID)))
        self.assertEqual(self.run_tool()[0], 0)

    def test_artifacts(self):
        for name, arts, expect in (
                ("two artifacts", [{"id": i, "name": "signed.tar", "expired": False} for i in (1, 2)],
                 "2 artifacts named"),
                ("none", [{"id": 1, "name": "other", "expired": False}], "0 artifacts named"),
                ("expired", [{"id": 1, "name": "signed.tar", "expired": True}], "has expired")):
            with self.subTest(name):
                self.setUp()
                self.w.REL.artifacts[W.RUN_ID] = arts
                self.refused(expect)
                self.assertEqual(self.runner.calls, [])

    def test_download_must_be_one_file(self):
        self.runner.download_extra = ["extra"]
        self.refused("exactly one regular file signed.tar")

    def test_attestation(self):
        other = "https://github.com/%s/actions/runs/999/attempts/1" % REL
        cases = {
            "wrong signer": ((1, ""), "gh attestation verify of AllInOneIME-0.7.9.dmg failed"),
            "missing field": ((0, json.dumps([{"verificationResult": {"signature": {"certificate": {}}}}])),
                              "attestation format unknown; probe P6"),
            "another spelling": ((0, attestation("x").replace("runInvocationURI", "runInvocationUri")),
                                 "attestation format unknown; probe P6"),
            "not a list": ((0, "{}"), "attestation format unknown; probe P6"),
            "empty list": ((0, "[]"), "attestation format unknown; probe P6"),
            "another run": ((0, attestation(other)), "names another run"),
            "another repository": ((0, attestation(other.replace("999", str(W.RUN_ID)).replace("-release", ""))),
                                   "names another run"),
            "another attempt": ((0, attestation(other.replace("999", str(W.RUN_ID)).replace("/attempts/1",
                                                                                         "/attempts/2"))),
                                "names another run or attempt"),
        }
        for name, (result, expect) in cases.items():
            with self.subTest(name):
                self.setUp()
                self.runner.attest["AllInOneIME-0.7.9.dmg"] = result
                self.refused(expect)

    def test_sign_info(self):
        for name, info, expect in (("another attempt", {"run_attempt": 2},
                                    "names another attempt than the successful sign attempt 1"),
                                   ("dry run", {"dry_run": True}, "dry_run is not false"),
                                   ("run_id mismatch", {"run_id": W.RUN_ID + 1}, "does not name run 777"),
                                   ("another commit", {"commit": W.OTHER}, "does not name run 777"),
                                   ("another core", {"core": W.OTHER}, "is not the core that Package.swift at R pins")):
            with self.subTest(name):
                self.setUp()
                self.make_tar(**info)
                self.refused(expect)

    def test_core_pin_at_r_must_be_readable(self):
        """SPEC 3.4 item 4: C is compared with the pin at R, so an unreadable pin refuses."""
        self.w.set_app_file("Package.swift", b"// no pin here\n")
        self.refused("is not the core that Package.swift at R pins")

    def test_signed_tar_is_checked(self):
        with open(self.t["tar"], "r+b") as f:  # the dmg's bytes no longer match sign-info.json
            data = f.read()
            f.seek(0)
            f.write(data.replace(b"FAKE DMG 0.7.9", b"EVIL DMG 0.7.9"))
        self.refused("dmg size or SHA-256 differs")

    def test_installed_cdhash_mismatch(self):
        self.runner.cdhashes["AllInOneIME Settings.app"] = "ff" * 20
        code, out, err = self.run_tool()
        self.assertEqual(code, 1)
        self.assertIn("installed settings's CDHash", err)
        self.assertEqual(self.runner.calls[-1], ["hdiutil", "detach", self.runner.mount])
        self.assertNotIn("Installed AllInOneIME", out)

    def test_installer_cdhash_mismatch_does_not_open_it(self):
        self.runner.cdhashes["Install AllInOneIME.app"] = "ff" * 20
        code, _, err = self.run_tool()
        self.assertEqual(code, 1)
        self.assertIn("installer's CDHash", err)
        self.assertFalse([c for c in self.runner.calls if c[0] == "open"])
        self.assertEqual(self.runner.calls[-1][:2], ["hdiutil", "detach"])

    def test_two_installed_imes(self):
        self.runner.ime_copies = 2
        code, _, err = self.run_tool()
        self.assertEqual(code, 1)
        self.assertIn("found 2 installed input methods", err)

    def test_detach_failure_refuses(self):
        self.runner.detach_status = 1
        code, out, err = self.run_tool()
        self.assertEqual(code, 1)
        self.assertEqual([c for c in self.runner.calls if c[0] == "hdiutil"][-1][:3], ["hdiutil", "detach", "-force"])

    def test_bad_arguments(self):
        for argv in (["install", "0.7.9$(id)", "--run", "777"], ["install", "0.7", "--run", "777"],
                     ["install", "0.7.9", "--run", "0"], ["install", "0.7.9", "--run", "77a"],
                     ["install", "0.7.9", "--run", "1" * 21], ["install", "0.7.9"], ["bogus"],
                     ["install", "0.7.9\n", "--run", "777"]):
            with self.subTest(argv=argv):
                self.w.gh.log.clear()
                code, _, _ = self.run_tool(*argv)
                self.assertEqual(code, 2)
                self.assertEqual(self.runner.calls, [])
                self.assertEqual(self.w.gh.log, [])

    def test_no_shell(self):
        with open(os.path.join(ROOT, "tools", "onscreen.py"), encoding="utf-8") as f:
            text = f.read()
        self.assertNotIn("shell=True", text)
        self.assertNotIn("os.system", text)


if __name__ == "__main__":
    unittest.main()
