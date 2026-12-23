"""Delta 5.4-5.6 and 12.6: one-candidate, signed-tar-check, the sign-info.json schema and the update zip reads."""
from __future__ import annotations

import contextlib
import copy
import io
import json
import os
import shutil
import stat
import tarfile
import tempfile
import unittest
import warnings
import zipfile
from unittest import mock

from tests import builders
from tests.fakegithub import FakeGitHub
import rel
from relcore import filelist, signedtar, signinfo
from relcore.errors import Refusal
from relcore.github import GitHub

REL_REPO = "MicroZ-LLC/AllInOneIME-release"
FIXTURE = os.path.join(builders.FIXTURES, "sign-info.json")


def run_rel(argv: list, env: dict | None = None, gh=None) -> tuple:
    out, err = io.StringIO(), io.StringIO()
    patches = [mock.patch.dict(os.environ, env or {})]
    if gh is not None:
        patches.append(mock.patch.object(rel.github, "from_env", lambda *_a, **_k: GitHub(gh)))
    with contextlib.ExitStack() as stack:
        for p in patches:
            stack.enter_context(p)
        stack.enter_context(contextlib.redirect_stdout(out))
        stack.enter_context(contextlib.redirect_stderr(err))
        code = rel.main(argv)
    return code, out.getvalue() + err.getvalue()


class OneCandidate(unittest.TestCase):
    def setUp(self):
        self.gh = FakeGitHub()
        self.repo = self.gh.repo(REL_REPO)
        self.env = {"GITHUB_REPOSITORY": REL_REPO, "GITHUB_RUN_ID": "77", "GITHUB_RUN_ATTEMPT": "1"}

    def run_it(self, **over):
        return run_rel(["one-candidate"], dict(self.env, **over), self.gh)

    def test_no_artifact_or_only_parts(self):
        self.assertEqual(self.run_it()[0], 0)
        self.repo.artifacts[77] = [{"id": 1, "name": "parts.tar", "expired": False}]
        self.assertEqual(self.run_it()[0], 0)

    def test_signed_tar_present_expired_or_not(self):
        for expired in (False, True):
            with self.subTest(expired=expired):
                self.repo.artifacts[77] = [{"id": 1, "name": "parts.tar", "expired": False},
                                           {"id": 2, "name": "signed.tar", "expired": expired}]
                code, out = self.run_it()
                self.assertEqual(code, 1)
                self.assertIn("this run already has a signed candidate; dispatch a new run", out)

    def attempt(self, n, conclusion, upload, **sign):
        steps = [{"name": "Sign", "conclusion": conclusion}]
        if upload is not False:
            steps.append({"name": "Upload signed.tar", "conclusion": upload})
        job = {"name": "sign", "status": "in_progress" if conclusion is None else "completed",
               "conclusion": conclusion, "steps": steps}
        job.update(sign)
        if job.get("steps") is None:
            del job["steps"]
        self.repo.runs.append({"id": 77, "run_attempt": n, "jobs": [
            {"name": "build", "conclusion": "success", "steps": []}, job]})

    def test_an_earlier_attempt_that_reached_the_upload_counts_without_its_artifact(self):
        for conclusion, upload in (("success", "success"), ("failure", "failure"), ("cancelled", "cancelled"),
                                   ("success", False)):
            with self.subTest(conclusion=conclusion, upload=upload):
                self.setUp()
                self.attempt(1, conclusion, upload)
                self.attempt(2, None, None)  # this attempt, running
                code, out = self.run_it(GITHUB_RUN_ATTEMPT="2")
                self.assertEqual(code, 1, out)
                self.assertIn("an earlier attempt of this run reached the upload of signed.tar", out)

    def test_an_earlier_attempt_that_failed_before_the_upload_does_not_count(self):
        self.attempt(1, "failure", "skipped")
        self.attempt(2, None, None)
        self.assertEqual(self.run_it(GITHUB_RUN_ATTEMPT="2")[0], 0)
        self.assertIn(("GET", "/repos/%s/actions/runs/77/jobs" % REL_REPO),
                      [(m, p) for m, p, *_ in self.gh.log])

    def test_an_earlier_attempt_whose_upload_outcome_is_unknown_counts(self):
        """Review v2 finding 6: only an earlier sign job that clearly stopped before the upload (its upload step
        listed as skipped, or no step run at all) lets this attempt sign; anything less is refused."""
        cases = {
            "upload in progress, no conclusion": dict(conclusion="cancelled", upload=None),
            "no steps listed": dict(conclusion="failure", upload="skipped", steps=None),
            "no upload step listed": dict(conclusion="failure", upload=False),
            "upload step twice": dict(conclusion="failure", upload="skipped",
                                      steps=[{"name": "Upload signed.tar", "conclusion": "skipped"}] * 2),
            "steps listed empty, job not completed": dict(conclusion="failure", upload=False, steps=[],
                                                          status="in_progress"),
        }
        for name, case in cases.items():
            with self.subTest(name):
                self.setUp()
                case = dict(case)
                self.attempt(1, case.pop("conclusion"), case.pop("upload"), **case)
                self.attempt(2, None, None)  # this attempt, running
                code, out = self.run_it(GITHUB_RUN_ATTEMPT="2")
                self.assertEqual(code, 1, out)
                self.assertIn("dispatch a new run", out)

    def test_attempt_numbers_must_be_clear(self):
        for name, attempt_env in (("a sign job of a later attempt", "1"), ("a sign job without an attempt", "2")):
            with self.subTest(name):
                self.setUp()
                self.attempt(1, "failure", "skipped")
                self.attempt(2, None, None)
                if name == "a sign job without an attempt":
                    self.gh.job_view = lambda run, i, job: dict(job, id=run["run_attempt"] * 10 + i)
                code, out = self.run_it(GITHUB_RUN_ATTEMPT=attempt_env)
                self.assertEqual(code, 1, out)
                self.assertIn("dispatch a new run", out)

    def test_an_incomplete_job_history_is_refused(self):
        """Review v3 finding A: a listed history is evidence only when every earlier attempt shows its one sign
        job by name; a nameless job or a missing attempt is refused, not taken as safe."""
        def nameless():
            self.attempt(1, "cancelled", None)  # its upload unresolved
            del self.repo.runs[-1]["jobs"][1]["name"]

        def missing():
            self.repo.runs.append({"id": 77, "run_attempt": 1, "jobs": [
                {"name": "build", "conclusion": "success", "steps": []}]})

        def twice():
            self.attempt(1, "failure", "skipped")
            self.repo.runs[-1]["jobs"].append(dict(self.repo.runs[-1]["jobs"][1]))

        for name, setup in (("the earlier sign job has no name", nameless),
                            ("no sign job listed for attempt 1", missing),
                            ("only this attempt listed", lambda: None),
                            ("two sign jobs for attempt 1", twice)):
            with self.subTest(name):
                self.setUp()
                setup()
                self.attempt(2, None, None)  # this attempt, running
                code, out = self.run_it(GITHUB_RUN_ATTEMPT="2")
                self.assertEqual(code, 1, out)
                self.assertIn("dispatch a new run", out)

    def test_this_attempts_pending_upload_and_a_job_that_never_started_are_fine(self):
        self.attempt(1, "failure", False, steps=[])  # e.g. no runner: completed without a step
        self.attempt(2, None, None)
        self.assertEqual(self.run_it(GITHUB_RUN_ATTEMPT="2")[0], 0)

    def test_another_runs_candidate_does_not_count(self):
        self.repo.artifacts[76] = [{"id": 2, "name": "signed.tar", "expired": False}]
        self.assertEqual(self.run_it()[0], 0)
        self.assertEqual(self.gh.requests("GET")[0][1], "/repos/%s/actions/runs/77/artifacts" % REL_REPO)

    def test_bad_environment(self):
        for over in ({"GITHUB_REPOSITORY": "someone/else"}, {"GITHUB_RUN_ID": "0"}, {"GITHUB_RUN_ID": "7x"},
                     {"GITHUB_RUN_ATTEMPT": "0"}, {"GITHUB_RUN_ATTEMPT": ""}):
            with self.subTest(over=over):
                self.assertEqual(self.run_it(**over)[0], 2)
        self.assertEqual(self.gh.log, [])

    def test_api_error_is_exit_10(self):
        self.gh.fail[("GET", r"/artifacts$")] = 500
        self.assertEqual(self.run_it()[0], 10)
        self.gh.fail[("GET", r"/artifacts$")] = 404
        self.assertEqual(self.run_it()[0], 10)


class SignedTar(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp()
        self.pins = builders.parts_pins()
        self.in_dir = os.path.join(self.tmp, "in")
        os.makedirs(self.in_dir)
        self.t = builders.make_signed_tar(self.in_dir, self.pins)
        self.n = 0

    def tearDown(self):
        shutil.rmtree(self.tmp, ignore_errors=True)

    def out(self) -> str:
        self.n += 1
        return os.path.join(self.tmp, "out%d" % self.n)

    def check(self, tar=None, sha="", version="0.7.9"):
        tar = tar or self.t["tar"]
        if sha == "":
            sha = filelist.sha256_file(tar)
        return signedtar.check(tar, sha, version, self.out(), self.pins)

    def refused(self, contains="", **kw):
        with self.assertRaises(Refusal) as cm:
            self.check(**kw)
        self.assertEqual(cm.exception.code, 1, cm.exception.message)
        self.assertIn(contains, cm.exception.message)
        return cm.exception

    def raw(self, members: list, fmt=tarfile.PAX_FORMAT) -> str:
        """A tar from (name, data, type, pax) tuples; data None for a directory."""
        path = os.path.join(self.tmp, "raw%d.tar" % self.n)
        self.n += 1
        with tarfile.open(path, "w", format=fmt) as tf:
            for name, data, type_, pax in members:
                ti = tarfile.TarInfo(name)
                ti.type = type_
                ti.mode = 0o644
                ti.pax_headers = dict(pax or {})
                if type_ == tarfile.SYMTYPE:
                    ti.linkname = "sign-info.json"
                ti.size = len(data) if data is not None and type_ == tarfile.REGTYPE else 0
                tf.addfile(ti, io.BytesIO(data) if ti.size else None)
        return path

    def good_members(self) -> list:
        out = []
        for key in ("dmg", "zip", "sign_info"):
            with open(self.t[key + "_path"], "rb") as f:
                out.append((os.path.basename(self.t[key + "_path"]), f.read(), tarfile.REGTYPE, None))
        return out

    def test_good(self):
        got = self.check(sha=self.t["tar_sha256"])
        self.assertEqual(sorted(os.path.basename(got[k]) for k in ("dmg", "zip", "sign_info")),
                         ["AllInOneIME-0.7.9-update.zip", "AllInOneIME-0.7.9.dmg", "sign-info.json"])
        self.assertEqual(stat.S_IMODE(os.stat(os.path.dirname(got["dmg"])).st_mode), 0o700)
        self.assertEqual(got["info"]["version"], "0.7.9")
        self.assertIsNotNone(self.check(sha=None))  # tools/onscreen.py: no hash to compare

    def test_single_dot_slash_prefix_accepted(self):
        members = [("./" + n, d, t, p) for n, d, t, p in self.good_members()]
        self.check(tar=self.raw(members))

    def test_sha_and_out(self):
        self.refused("SHA-256", sha="0" * 64)
        out = self.out()
        os.makedirs(out)
        with self.assertRaises(Refusal) as cm:
            signedtar.check(self.t["tar"], self.t["tar_sha256"], "0.7.9", out, self.pins)
        self.assertEqual(cm.exception.code, 2)

    def test_member_count_names_and_types(self):
        good = self.good_members()
        cases = {
            "missing": good[:2],
            "extra": good + [("extra.txt", b"x", tarfile.REGTYPE, None)],
            "directory": good[:2] + [("sign-info.json", None, tarfile.DIRTYPE, None)],
            "a dot entry": [(".", None, tarfile.DIRTYPE, None)] + good,
            "double dot slash": good[:2] + [("././sign-info.json", good[2][1], tarfile.REGTYPE, None)],
            "parent": good[:2] + [("../sign-info.json", good[2][1], tarfile.REGTYPE, None)],
            "in a folder": good[:2] + [("x/sign-info.json", good[2][1], tarfile.REGTYPE, None)],
            "symlink": good[:2] + [("sign-info.json", None, tarfile.SYMTYPE, None)],
            "hard link": good[:2] + [("sign-info.json", None, tarfile.LNKTYPE, None)],
            "repeated": good[:2] + [good[1]],
            "other version": [(n.replace("0.7.9", "0.7.8"), d, t, p) for n, d, t, p in good],
            "pax key": good[:2] + [(good[2][0], good[2][1], tarfile.REGTYPE, {"SCHILY.xattr.x": "1"})],
        }
        for what, members in cases.items():
            with self.subTest(what):
                self.refused(tar=self.raw(members))

    def test_global_pax_header(self):
        path = os.path.join(self.tmp, "g.tar")
        with tarfile.open(path, "w", format=tarfile.PAX_FORMAT, pax_headers={"comment": "x"}) as tf:
            for key in ("dmg", "zip", "sign_info"):
                tf.add(self.t[key + "_path"], arcname=os.path.basename(self.t[key + "_path"]))
        self.refused("global PAX", tar=path)

    def test_size_limit(self):
        self.pins["limits"]["file_bytes"] = 100
        self.refused("larger than 100")

    def test_not_a_regular_file_or_not_a_tar(self):
        link = os.path.join(self.tmp, "link.tar")
        os.symlink(self.t["tar"], link)
        self.refused("regular file", tar=link, sha=None)
        junk = os.path.join(self.tmp, "junk.tar")
        with open(junk, "wb") as f:
            f.write(b"\x00junk" * 300)
        self.refused(tar=junk)

    def test_sign_info_must_match_the_files_and_pins(self):
        edits = {
            "dmg sha": lambda d: d["assets"]["dmg"].update(sha256="0" * 64),
            "zip size": lambda d: d["assets"]["zip"].update(size=d["assets"]["zip"]["size"] + 1),
            "version": lambda d: d.update(version="0.7.8"),
            "asset name": lambda d: d["assets"]["dmg"].update(name="Other.dmg"),
            "team": lambda d: d.update(team_id="ABCDE12345"),
            "certificate": lambda d: d.update(cert_sha1="F" * 40),
            "dry run": lambda d: d.update(dry_run=True),
            "extra key": lambda d: d.update(extra=1),
        }
        for what, edit in edits.items():
            with self.subTest(what):
                d = os.path.join(self.tmp, "e%d" % self.n)
                self.n += 1
                os.makedirs(d)
                t = builders.make_signed_tar(d, self.pins, info_edit=edit)
                self.refused("sign-info.json", tar=t["tar"])

    def test_cli_with_expectations(self):
        info = self.t["info"]
        base = ["signed-tar-check", "--tar", self.t["tar"], "--expect-sha256", self.t["tar_sha256"],
                "--version", "0.7.9"]
        good = {"--expect-build": "37", "--expect-commit": info["commit"], "--expect-core": info["core"],
                "--expect-run-id": str(info["run_id"]), "--expect-dmg-sha256": self.t["dmg_sha256"],
                "--expect-zip-sha256": self.t["zip_sha256"], "--expect-sign-info-sha256": self.t["sign_info_sha256"],
                "--expect-ime-cdhash": info["cdhashes"]["ime"],
                "--expect-settings-cdhash": info["cdhashes"]["settings"],
                "--expect-installer-cdhash": info["cdhashes"]["installer"]}
        argv = base + ["--out", self.out()] + [x for kv in good.items() for x in kv]
        with mock.patch.object(rel.pinsmod, "load", lambda *_a: self.pins):
            code, out = run_rel(argv)
            self.assertEqual(code, 0, out)
            wrong = {"--expect-build": "38", "--expect-commit": "b2" * 20, "--expect-run-id": "4243",
                     "--expect-dmg-sha256": "0" * 64, "--expect-sign-info-sha256": "0" * 64,
                     "--expect-ime-cdhash": "0" * 40}
            for flag, value in wrong.items():
                with self.subTest(flag=flag):
                    code, out = run_rel(base + ["--out", self.out(), flag, value])
                    self.assertEqual(code, 1, out)
            for flag, value in (("--expect-zip-sha256", "XYZ"), ("--expect-run-id", "0"),
                                ("--expect-build", "037"), ("--expect-settings-cdhash", "0" * 64)):
                with self.subTest(flag=flag):
                    code, out = run_rel(base + ["--out", self.out(), flag, value])
                    self.assertEqual(code, 2, out)


class SignInfoSchema(unittest.TestCase):
    def setUp(self):
        with open(FIXTURE, "rb") as f:
            self.data = f.read()
        self.doc = json.loads(self.data)

    def test_fixture_passes(self):
        self.assertEqual(signinfo.loads(self.data), self.doc)

    def test_every_refusal(self):
        def files0(**kv):
            return lambda d: d["files"][5].update(kv)
        edits = {
            "missing key": lambda d: d.pop("notary_id"),
            "extra key": lambda d: d.update(extra=None),
            "schema true": lambda d: d.update(schema=True),
            "schema string": lambda d: d.update(schema="1"),
            "schema 2": lambda d: d.update(schema=2),
            "run_id true": lambda d: d.update(run_id=True),
            "run_id 0": lambda d: d.update(run_id=0),
            "run_attempt float": lambda d: d.update(run_attempt=1.0),
            "dry_run null": lambda d: d.update(dry_run=None),
            "dry_run 0": lambda d: d.update(dry_run=0),
            "dry_run true": lambda d: d.update(dry_run=True),
            "build int": lambda d: d.update(build=37),
            "build leading zero": lambda d: d.update(build="037"),
            "version": lambda d: d.update(version="v0.7.9"),
            "commit upper": lambda d: d.update(commit="A1" * 20),
            "team lower": lambda d: d.update(team_id="9sr8n3ud5y"),
            "cert lower": lambda d: d.update(cert_sha1=d["cert_sha1"].lower()),
            "notary upper": lambda d: d.update(notary_id=d["notary_id"].upper().replace("0000-4", "AAAA-4")),
            "notary not uuid": lambda d: d.update(notary_id="fake-id"),
            "assets extra": lambda d: d["assets"].update(pkg={}),
            "asset extra key": lambda d: d["assets"]["dmg"].update(url="x"),
            "asset size bool": lambda d: d["assets"]["zip"].update(size=True),
            "asset size 0": lambda d: d["assets"]["zip"].update(size=0),
            "cdhash 64": lambda d: d["cdhashes"].update(ime="0" * 64),
            "cdhash missing": lambda d: d["cdhashes"].pop("installer"),
            "files not a list": lambda d: d.update(files={}),
            "file extra key": files0(owner="root"),
            "file macho int": files0(macho=1),
            "file size bool": files0(size=False),
            "file mode int": files0(mode=493),
            "dir with size": lambda d: d["files"][0].update(size=1),
            "symlink without target": lambda d: d["files"][3].pop("target"),
            "unknown type": lambda d: d["files"][0].update(type="fifo"),
            "path twice": lambda d: d["files"].append(copy.deepcopy(d["files"][0])),
        }
        for what, edit in edits.items():
            with self.subTest(what):
                doc = copy.deepcopy(self.doc)
                edit(doc)
                with self.assertRaises(Refusal):
                    signinfo.loads(json.dumps(doc).encode())

    def test_json_level_refusals(self):
        for data in (self.data.replace(b'"schema": 1', b'"schema": 1, "schema": 1'),
                     self.data.replace(b'"run_id": 4242', b'"run_id": NaN'), b"\xff" + self.data, b"[]"):
            with self.assertRaises(Refusal):
                signinfo.loads(data)


class ZipReads(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp()
        self.pins = builders.parts_pins()
        self.zip = os.path.join(self.tmp, "u.zip")

    def tearDown(self):
        shutil.rmtree(self.tmp, ignore_errors=True)

    def plists(self):
        ime, st = self.pins["bundles"]["ime"], self.pins["bundles"]["settings"]
        return [("AllInOneIME.app/Contents/Info.plist", builders.info_plist(ime, "0.7.9", "37")),
                ("AllInOneIME Settings.app/Contents/Info.plist", builders.info_plist(st, "0.7.9", "37"))]

    def write(self, entries: list) -> None:
        with warnings.catch_warnings():
            warnings.simplefilter("ignore")  # zipfile warns about duplicate names
            with zipfile.ZipFile(self.zip, "w") as zf:
                for entry in entries:
                    if isinstance(entry, zipfile.ZipInfo):
                        zf.writestr(entry, b"target")
                    else:
                        zf.writestr(*entry)

    def refused(self, contains=""):
        with self.assertRaises(Refusal) as cm:
            signedtar.read_zip_plists(self.zip, self.pins)
        self.assertIn(contains, cm.exception.message)

    def symlink(self, name):
        info = zipfile.ZipInfo(name)
        info.external_attr = (stat.S_IFLNK | 0o755) << 16
        return info

    def test_good_and_symlinks_elsewhere(self):
        self.write(self.plists() + [self.symlink("AllInOneIME.app/Contents/Frameworks/x.framework/Current")])
        got = signedtar.read_zip_plists(self.zip, self.pins)
        self.assertEqual(got["ime"]["CFBundleIdentifier"], self.pins["bundles"]["ime"]["bundle_id"])
        builders.make_update_zip(self.zip, self.pins)
        self.assertEqual(sorted(signedtar.read_zip_plists(self.zip, self.pins)), ["ime", "settings"])

    def test_duplicate_names(self):
        self.write(self.plists() + [self.plists()[0]])
        self.refused("twice")

    def test_absolute_and_dotdot_names(self):
        for name in ("/etc/x", "../x", "AllInOneIME.app/../../x", "a\\..\\x", "C:/x"):
            with self.subTest(name=name):
                self.write(self.plists() + [(name, b"x")])
                self.refused("absolute or '..'")

    def test_symlink_plist(self):
        self.write([self.symlink("AllInOneIME.app/Contents/Info.plist"), self.plists()[1]])
        self.refused("not a regular file")

    def test_oversize_and_missing_plist(self):
        self.pins["limits"]["plist_bytes"] = 50
        self.write(self.plists())
        self.refused("larger than 50")
        self.pins["limits"]["plist_bytes"] = 1048576
        self.write(self.plists()[:1])
        self.refused("has no")

    def test_duplicate_plist_key_and_not_a_zip(self):
        ime = self.plists()[0][1].replace(b"<key>CFBundleVersion</key>",
                                          b"<key>CFBundleVersion</key><string>1</string><key>CFBundleVersion</key>")
        self.write([("AllInOneIME.app/Contents/Info.plist", ime), self.plists()[1]])
        self.refused("duplicate key")
        with open(self.zip, "wb") as f:
            f.write(b"not a zip")
        self.refused("not a readable zip")


if __name__ == "__main__":
    unittest.main()
