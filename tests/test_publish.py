"""Delta section 8: publish against the fake GitHub (happy path, resume, races, post-check, rollback, poll)."""
from __future__ import annotations

import base64
import contextlib
import hashlib
import inspect
import io
import os
import shutil
import tempfile
import time
import unittest
from unittest import mock

from tests import builders, testkeys, world as W
from tests.fakegithub import WireTransport, add_asset
from relcore import manifest, plan, publish
from relcore.errors import Refusal
from relcore.github import GitHub
from relcore.http import NetworkError

import rel  # scripts/rel.py

NAMES = ["AllInOneIME-0.7.9-update.zip", "AllInOneIME-0.7.9.dmg", "AllInOneIME-0.7.9.dmg.sha256", "sign-info.json",
         "update-v2.json", "update-v2.json.sig"]


class Clock:
    def __init__(self):
        self.t = 1_800_000_000.0
        self.sleeps = 0

    def now(self):
        return self.t

    def sleep(self, s):
        self.sleeps += 1
        self.t += s


class PublishBase(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.tmp, True)
        self.w = W.World()
        p = self.w.pins
        in_dir = os.path.join(self.tmp, "in")
        os.makedirs(in_dir)
        t = builders.make_signed_tar(in_dir, p, W.V, W.BUILD)
        self.t = t
        self.mdir = os.path.join(self.tmp, "mdir")
        os.makedirs(self.mdir)
        self.write_manifest()
        self.env = {
            "VERSION": W.V, "R": W.R, "C": W.C, "BUILD": W.BUILD, "PREV_VERSION": W.PREV,
            "SIGNED_TAR_SHA256": t["tar_sha256"],
            "DMG_SHA256": t["dmg_sha256"], "DMG_SIZE": str(t["dmg_size"]),
            "ZIP_SHA256": t["zip_sha256"], "ZIP_SIZE": str(t["zip_size"]),
            "SIGN_INFO_SHA256": t["sign_info_sha256"], "SIGN_INFO_SIZE": str(t["sign_info_size"]),
        }
        self.clock = Clock()

    def write_manifest(self, sig: bytes | None = None, **over):
        doc = {"schema": 1, "version": W.V, "build": W.BUILD, "sha256": self.t["zip_sha256"],
               "size": self.t["zip_size"]}
        doc.update(over)
        data = manifest.canonical(doc)
        with open(os.path.join(self.mdir, "update-v2.json"), "wb") as f:
            f.write(data)
        if sig is None:
            sig = base64.b64encode(testkeys.sign(W.test_key()[0], data)) + b"\n"
        with open(os.path.join(self.mdir, "update-v2.json.sig"), "wb") as f:
            f.write(sig)

    def run_publish(self, env=None):
        e = dict(self.env)
        for k, v in (env or {}).items():
            if v is None:
                e.pop(k, None)
            else:
                e[k] = v
        out = io.StringIO()
        self.w.gh.log.clear()
        self.w.fetcher.log.clear()
        try:
            with contextlib.redirect_stdout(out), contextlib.redirect_stderr(io.StringIO()):
                publish.run(e, self.t["tar"], self.mdir, GitHub(self.w.gh), self.w.fetcher, self.w.pins,
                            self.clock.now, self.clock.sleep)
            return 0, out.getvalue()
        except Refusal as ex:
            return ex.code, ex.message + "\n" + out.getvalue()

    def release(self, tag="v0.7.9"):
        rels = [r for r in self.w.A.releases if r["tag_name"] == tag]
        return rels[0] if rels else None

    def make_draft(self, assets=(), actor=None):
        saved = self.w.gh.actor
        if actor:
            self.w.gh.actor = actor
        self.w.gh.request("POST", "/repos/%s/releases" % self.w.A.full_name,
                          body={"tag_name": "v0.7.9", "target_commitish": W.R, "draft": True, "name": "x",
                                "body": "old"})
        self.w.gh.actor = saved
        rel = self.w.A.releases[-1]
        for item in assets:
            name, data = item[:2]
            add_asset(rel, self.w.gh, name, data, *item[2:])
        return rel

    def local(self, name):
        if name == "AllInOneIME-0.7.9.dmg.sha256":
            return ("%s  AllInOneIME-0.7.9.dmg\n" % self.t["dmg_sha256"]).encode()
        paths = {"AllInOneIME-0.7.9.dmg": self.t["dmg_path"], "AllInOneIME-0.7.9-update.zip": self.t["zip_path"],
                 "sign-info.json": self.t["sign_info_path"]}
        path = paths.get(name) or os.path.join(self.mdir, name)
        with open(path, "rb") as f:
            return f.read()

    def methods(self):
        return [(m, p.split("/repos/")[-1] if p.startswith("/repos/") else p) for m, p, _, _ in self.w.gh.log]

    def writes(self):
        return [e for e in self.w.gh.log if e[0] != "GET"]

    def assert_published(self):
        rel = self.release()
        self.assertFalse(rel["draft"])
        self.assertEqual(sorted(a["name"] for a in rel["assets"]), NAMES)
        for a in rel["assets"]:
            self.assertEqual(a["content"], self.local(a["name"]), a["name"])
            self.assertEqual(a["state"], "uploaded")
        self.assertEqual(self.w.A.tags["v0.7.9"], W.R)
        self.assertEqual(self.w.A.latest_id, rel["id"])
        self.assertEqual(len([r for r in self.w.A.releases if r["tag_name"] == "v0.7.9"]), 1)


class Publish(PublishBase):
    def test_happy_path_request_log(self):
        code, log = self.run_publish()
        self.assertEqual(code, 0, log)
        rel = self.release()
        A = self.w.A.full_name
        rid = rel["id"]
        expected = [
            ("GET", "%s/branches/release-0.7.9" % A),
            ("GET", "%s/releases/tags/v0.7.9" % A),
            ("GET", "%s/releases/latest" % A),
            ("GET", "%s/releases" % A),
            ("POST", "%s/releases" % A),
            ("GET", "%s/releases/%d/assets" % (A, rid)),
        ] + [("UPLOAD", "https://uploads.github.com/repos/%s/releases/%d/assets" % (A, rid))] * 6 + [
            ("GET", "%s/releases/%d/assets" % (A, rid)),
            ("PATCH", "%s/releases/%d" % (A, rid)),
            ("GET", "%s/releases/%d" % (A, rid)),
            ("GET", "%s/git/ref/tags/v0.7.9" % A),
            ("GET", "%s/releases/%d/assets" % (A, rid)),
            ("GET", "%s/releases/latest" % A),
        ]
        self.assertEqual(self.methods(), expected)
        self.assertEqual(sorted(e[2]["name"] for e in self.w.gh.log if e[0] == "UPLOAD"), NAMES)
        post = [e for e in self.w.gh.log if e[0] == "POST"][0][3]
        self.assertEqual({k: post[k] for k in ("draft", "prerelease", "tag_name", "target_commitish", "name")},
                         {"draft": True, "prerelease": False, "tag_name": "v0.7.9", "target_commitish": W.R,
                          "name": "AllInOneIME 0.7.9"})
        patch = [e for e in self.w.gh.log if e[0] == "PATCH"][0][3]
        self.assertEqual(patch, {"draft": False, "prerelease": False, "tag_name": "v0.7.9", "target_commitish": W.R,
                                 "make_latest": "true", "name": "AllInOneIME 0.7.9", "body": post["body"]})
        self.assert_published()
        self.assertIn("## English", rel["body"])
        self.assertIn("## 中文", rel["body"])
        self.assertIn("SHA-256 (AllInOneIME-0.7.9.dmg): %s" % self.t["dmg_sha256"], rel["body"])
        polls = [u for u in self.w.fetcher.log if "/releases/download/v0.7.9/" in u]
        self.assertEqual(len(polls), 6)
        self.assertFalse([p for _, p in self.methods() if "AllInOneIME-Core" in p])  # APP only

    def test_resume_states(self):
        dmg, info = "AllInOneIME-0.7.9.dmg", "sign-info.json"
        cases = {  # name: (draft assets as (name, local name or bytes[, state]), uploads, deletes)
            "draft without assets": ((), 6, 0),
            "some assets": (((dmg, dmg), (info, info), ("update-v2.json", b"stale bytes")), 4, 1),
            "a starter asset": (((dmg, dmg, "starter"),), 6, 1),
            "all assets": (tuple((n, n) for n in NAMES), 0, 0),
        }
        for name, (assets, uploads, deletes) in cases.items():
            with self.subTest(name):
                self.setUp()
                self.make_draft([(a[0], a[1] if isinstance(a[1], bytes) else self.local(a[1])) + a[2:]
                                 for a in assets])
                code, log = self.run_publish()
                self.assertEqual(code, 0, log)
                self.assertEqual(len(self.w.gh.requests("UPLOAD")), uploads)
                self.assertEqual(len(self.w.gh.requests("DELETE")), deletes)
                self.assertEqual(self.w.gh.requests("POST"), [])
                self.assert_published()

    def test_already_published_only_post_check_and_poll(self):
        self.assertEqual(self.run_publish()[0], 0)
        code, log = self.run_publish()
        self.assertEqual(code, 0, log)
        self.assertIn("post-check OK", log)
        self.assertEqual(self.writes(), [])
        self.assertEqual(len([u for u in self.w.fetcher.log if "/releases/download/" in u]), 6)

    def test_published_but_not_ours_or_not_exact_exit_3(self):
        """Ours but not exactly this release (e.g. a lost publish answer after a race): v<prev> is Latest again,
        then exit 3. Not ours: no write at all."""
        def by_user(rel):
            rel["author"] = {"login": "allinoneime-release[bot]", "type": "User"}

        def extra_asset(rel):
            add_asset(rel, self.w.gh, "evil.dmg", b"evil")

        A = self.w.A.full_name
        for name, mutate, ours in (("not ours", by_user, False), ("extra asset", extra_asset, True),
                                   ("not immutable", lambda rel: rel.__setitem__("immutable", False), True),
                                   ("tag elsewhere", lambda rel: self.w.A.tags.__setitem__("v0.7.9", W.OTHER),
                                    True)):
            with self.subTest(name):
                self.setUp()
                self.assertEqual(self.run_publish()[0], 0)
                mutate(self.release())
                code, log = self.run_publish()
                self.assertEqual(code, 3, log)
                if ours:
                    self.assertEqual([(m, p, b) for m, p, _, b in self.writes()],
                                     [("PATCH", "/repos/%s/releases/4000" % A, {"make_latest": "true"})])
                    self.assertEqual(self.w.A.latest_id, 4000)
                    self.assertIn("rollback: done", log)
                else:
                    self.assertEqual(self.writes(), [])
                    self.assertEqual(self.w.A.latest_id, self.release()["id"])

    def test_foreign_draft_exit_3(self):
        self.make_draft(actor={"login": "mallory_x", "type": "User"})
        code, log = self.run_publish()
        self.assertEqual(code, 3, log)
        self.assertNotIn("mallory", log)  # untrusted text goes to the step summary only
        self.assertEqual(self.writes(), [])

    def test_a_bot_named_like_ours_but_a_user_is_foreign(self):
        self.make_draft(actor={"login": "allinoneime-release[bot]", "type": "User"})
        self.assertEqual(self.run_publish()[0], 3)

    def test_two_drafts_of_ours_exit_3(self):
        self.make_draft()
        self.make_draft()
        self.assertEqual(self.run_publish()[0], 3)
        self.assertEqual(self.writes(), [])

    def test_stray_asset_is_deleted_and_never_published(self):
        rel = self.make_draft([("AllInOneIME.dmg", b"stray")])
        code, log = self.run_publish()
        self.assertEqual(code, 0, log)
        self.assertEqual(len(self.w.gh.requests("DELETE")), 1)
        self.assertNotIn("AllInOneIME.dmg", [a["name"] for a in rel["assets"]])
        self.assert_published()

    def test_wrong_digest_replaced(self):
        self.make_draft([("AllInOneIME-0.7.9.dmg", b"tampered")])
        self.assertEqual(self.run_publish()[0], 0)
        self.assertEqual(len(self.w.gh.requests("DELETE")), 1)
        self.assert_published()

    def test_draft_still_wrong_after_uploads_exit_1(self):
        def hook(gh, repo, rel, asset):
            if len(rel["assets"]) == 6 and not any(a["name"] == "evil.dmg" for a in rel["assets"]):
                add_asset(rel, gh, "evil.dmg", b"evil")
        self.w.gh.hooks["after_upload"] = hook
        code, log = self.run_publish()
        self.assertEqual(code, 1, log)
        self.assertEqual(self.w.gh.requests("PATCH"), [])

    def test_race_between_fresh_read_and_publish(self):
        def add_evil(gh, repo, rel):
            add_asset(rel, gh, "evil.dmg", b"evil")

        def swap_zip(gh, repo, rel):
            a = [x for x in rel["assets"] if x["name"] == "AllInOneIME-0.7.9-update.zip"][0]
            a["content"] = b"evil"
            a["digest"] = "sha256:" + hashlib.sha256(b"evil").hexdigest()
            a["size"] = 4

        for name, hook in (("evil.dmg added", add_evil), ("zip swapped", swap_zip)):
            with self.subTest(name):
                self.setUp()
                self.w.gh.hooks["before_publish"] = hook
                code, log = self.run_publish()
                self.assertEqual(code, 4, log)
                self.assertFalse(self.release()["draft"])  # the fake published the altered set
                self.assertIn("rollback: done", log)
                self.assertEqual(self.w.A.latest_id, 4000)

    def test_rollback_when_latest_names_this_version(self):
        self.w.A.immutable_releases = False
        code, log = self.run_publish()
        self.assertEqual(code, 4)
        self.assertIn("not immutable", log)
        patches = [e for e in self.w.gh.log if e[0] == "PATCH"]
        self.assertEqual(patches[-1][1], "/repos/%s/releases/4000" % self.w.A.full_name)
        self.assertEqual(patches[-1][3], {"make_latest": "true"})
        self.assertEqual(self.w.A.latest_id, 4000)
        self.assertIn("rollback: done", log)

    def test_no_rollback_when_latest_is_another_release(self):
        def hook(gh, repo, rel):
            rel["prerelease"] = True
            repo.latest_id = 4000  # Latest did not move to v0.7.9
        self.w.gh.hooks["after_publish"] = hook
        code, log = self.run_publish()
        self.assertEqual(code, 4)
        self.assertIn("the release is a pre-release", log)
        self.assertIn("rollback: not needed", log)
        self.assertEqual([e for e in self.w.gh.log if e[0] == "PATCH" and e[1].endswith("/releases/4000")], [])

    def test_rollback_failure_is_reported(self):
        self.w.A.immutable_releases = False
        self.w.gh.fail[("PATCH", r"/releases/4000$")] = 500
        code, log = self.run_publish()
        self.assertEqual(code, 4)
        self.assertIn("rollback: failed", log)

    def test_prerelease_exit_4(self):
        self.w.gh.hooks["after_publish"] = lambda gh, repo, rel: rel.__setitem__("prerelease", True)
        code, log = self.run_publish()
        self.assertEqual(code, 4)
        self.assertIn("pre-release", log)

    def test_tag_on_another_commit_exit_4(self):
        self.w.A.tags["v0.7.9"] = W.OTHER
        code, log = self.run_publish()
        self.assertEqual(code, 4)
        self.assertIn("tag v0.7.9 is not on R", log)

    def test_post_check_binds_the_release_id_to_its_tag_and_latest(self):
        """Review finding 10: the release published by ID must itself carry tag v<v>, and Latest must be that ID;
        separate lookups by tag do not bind them."""
        def retag(gh, repo, rel):
            rel["tag_name"] = "v0.7.9-other"
            repo.releases.append(dict(rel, id=5999, tag_name="v0.7.9", assets=list(rel["assets"])))
            repo.latest_id = 5999

        self.w.gh.hooks["after_publish"] = retag
        code, log = self.run_publish()
        self.assertEqual(code, 4, log)
        self.assertIn("the release is not v0.7.9", log)
        self.assertIn("v0.7.9 is not the Latest release", log)

    def test_a_failed_post_check_read_still_rolls_back(self):
        self.w.gh.fail[("GET", r"/git/ref/tags/v0\.7\.9$")] = 500
        code, log = self.run_publish()
        self.assertEqual(code, 4, log)
        self.assertIn("a fresh read failed, the state is unknown", log)
        self.assertIn("rollback: done", log)
        self.assertEqual(self.w.A.latest_id, 4000)

    def test_a_reused_draft_gets_this_candidates_notes(self):
        """A draft left by candidate A of the same version: its notes name A's DMG; they are replaced."""
        rel = self.make_draft()
        rel["body"] = "SHA-256 (AllInOneIME-0.7.9.dmg): " + "0" * 64
        self.assertEqual(self.run_publish()[0], 0)
        self.assertIn("SHA-256 (AllInOneIME-0.7.9.dmg): %s" % self.t["dmg_sha256"], rel["body"])
        self.assertNotIn("0" * 64, rel["body"])
        self.assertEqual(rel["name"], "AllInOneIME 0.7.9")
        patches = [e[3] for e in self.w.gh.log if e[0] == "PATCH"]
        self.assertEqual(sorted(patches[0]), ["body", "name"])
        self.assertEqual(self.run_publish()[0], 0)  # published: no write
        self.assertEqual(self.writes(), [])

    def test_the_published_notes_carry_this_dmgs_checksum(self):
        """Review v2 finding 9: the publish request writes the notes again (a change to the draft's notes before it
        is lost), and the post-check requires the DMG's SHA-256 line once, with this DMG's hash."""
        line = "SHA-256 (AllInOneIME-0.7.9.dmg): %s" % self.t["dmg_sha256"]
        other = "SHA-256 (AllInOneIME-0.7.9.dmg): " + "0" * 64

        def notes(gh, repo, rel):
            rel["name"], rel["body"] = "AllInOneIME 0.7.9 (edited)", other + "\n"
        self.w.gh.hooks["before_publish"] = notes
        code, log = self.run_publish()
        self.assertEqual(code, 0, log)
        self.assertIn(line, self.release()["body"])
        self.assertNotIn(other, self.release()["body"])
        self.assertEqual(self.release()["name"], "AllInOneIME 0.7.9")
        for name, edit in (("other hash", lambda b: b.replace(line, other)), ("no line", lambda b: b.replace(line, "")),
                           ("twice", lambda b: b + line + "\n")):
            with self.subTest(name):
                self.setUp()
                self.w.gh.hooks["after_publish"] = lambda gh, repo, rel: rel.__setitem__("body", edit(rel["body"]))
                code, log = self.run_publish()
                self.assertEqual(code, 4, log)
                self.assertIn("the notes do not carry", log)
                self.assertIn("rollback: done", log)

    def test_a_checksum_line_in_the_changelog_is_refused_before_any_write(self):
        """Review v3 finding B: the notes would carry the DMG's SHA-256 line twice, so the post-check would fail
        after the release became public and immutable (a burnt version). Ship refuses before the draft."""
        for name in ("old hash", "this hash"):
            with self.subTest(name):
                self.setUp()
                en = self.w.A.files[W.R]["CHANGELOG.md"]
                line = "SHA-256 (AllInOneIME-0.7.9.dmg): " + ("0" * 64 if name == "old hash" else self.t["dmg_sha256"])
                self.w.set_app_file("CHANGELOG.md", en.replace(b"- Detail one.", line.encode()))
                code, log = self.run_publish()
                self.assertEqual(code, 1, log)
                self.assertIn("reserved for the DMG's checksum", log)
                self.assertEqual(self.writes(), [])
                self.assertIsNone(self.release())

    def test_lost_responses(self):
        A = self.w.A.full_name
        for name, key in (("create", ("POST", r"/releases$")), ("upload", ("UPLOAD", r"/assets$")),
                          ("publish", ("PATCH", r"/releases/\d+$"))):
            with self.subTest(name):
                self.setUp()
                self.w.gh.lose[key] = True
                code, log = self.run_publish()
                # a lost publish answer of a correct set: published, so the post-check and poll go on at once
                self.assertEqual(code, 0 if name == "publish" else 10, log)
                self.assertEqual("may have been applied" in log, name == "publish")
                code, log = self.run_publish()
                self.assertEqual(code, 0, log)
                self.assert_published()
                self.assertEqual(len(self.w.gh.requests("POST", "/repos/%s/releases" % A)), 0)

    def test_a_lost_publish_answer_is_reconciled_at_once(self):
        """Review finding 7: the publish PATCH is applied but its answer is lost. A fresh read by release ID decides
        at once: an altered set that became public goes through the post-check and its rollback (exit 4); a correct
        one goes on to the poll (no write is repeated; review v2 finding 2: a public release never ends in exit 10);
        a release still a draft is exit 10."""
        def add_evil(gh, repo, rel):
            add_asset(rel, gh, "evil.dmg", b"evil")

        self.w.gh.hooks["before_publish"] = add_evil
        self.w.gh.lose[("PATCH", r"/releases/\d+$")] = True
        code, log = self.run_publish()
        self.assertEqual(code, 4, log)
        self.assertFalse(self.release()["draft"])
        self.assertIn("rollback: done", log)
        self.assertEqual(self.w.A.latest_id, 4000)

        self.setUp()
        self.w.gh.lose[("PATCH", r"/releases/\d+$")] = True
        code, log = self.run_publish()
        self.assertEqual(code, 0, log)
        self.assertIn("the answer was lost, but the release is published", log)
        self.assertIn("post-check OK", log)
        self.assert_published()
        self.assertEqual(len(self.w.gh.requests("PATCH")), 1)  # no write repeated, no rollback

        self.setUp()
        self.w.gh.fail[("PATCH", r"/releases/\d+$")] = 502
        code, log = self.run_publish()
        self.assertEqual(code, 10, log)
        self.assertIn("still a draft", log)
        self.assertTrue(self.release()["draft"])

    def test_poll_timeout_exit_5(self):
        url = "https://github.com/%s/releases/download/v0.7.9/update-v2.json.sig" % self.w.A.full_name
        self.w.fetcher.urls[url] = b"cached old bytes"
        code, log = self.run_publish()
        self.assertEqual(code, 5, log)
        self.assertIn("update-v2.json.sig", log)
        self.assertEqual(self.clock.sleeps, 30)  # polls at 0, 30, ..., 900 s

    def test_poll_starts_no_download_after_the_deadline(self):
        orig = self.w.fetcher.digest

        def slow(url, max_bytes, budget=None):
            self.clock.t += 400  # each download takes 400 s
            return orig(url, max_bytes, budget)
        self.w.fetcher.digest = slow
        code, log = self.run_publish()
        self.assertEqual(code, 5, log)
        polls = [u for u in self.w.fetcher.log if "/releases/download/" in u]
        self.assertEqual(len(polls), 3)  # 0, 400, 800 s; the 4th would start at 1200 s > 900 s
        self.assertEqual(self.clock.sleeps, 0)

    def test_each_download_gets_only_the_time_left(self):
        """Review finding 15: the 15-minute budget holds through connection and streaming: each download is
        given the time left before the deadline (measured on a monotonic clock), not a budget of its own."""
        orig, budgets = self.w.fetcher.digest, []

        def slow(url, max_bytes, budget=None):
            budgets.append(budget)
            self.clock.t += 400
            return orig(url, max_bytes, budget)
        self.w.fetcher.digest = slow
        code, log = self.run_publish()
        self.assertEqual(code, 5, log)
        self.assertEqual(budgets, [900, 500, 100])
        self.assertIs(inspect.signature(publish.Publisher).parameters["clock"].default, time.monotonic)

    def test_a_download_that_ends_after_the_deadline_does_not_count(self):
        """Review v2 finding 10: six matching downloads of 151 s each end at 906 s: exit 5, not success."""
        orig = self.w.fetcher.digest

        def slow(url, max_bytes, budget=None):
            self.clock.t += 151
            return orig(url, max_bytes, budget)
        self.w.fetcher.digest = slow
        code, log = self.run_publish()
        self.assertEqual(code, 5, log)

    def test_poll_network_errors_are_pending_a_redirect_refusal_stops(self):
        url = "https://github.com/%s/releases/download/v0.7.9/update-v2.json.sig" % self.w.A.full_name
        self.w.fetcher.urls[url] = NetworkError("fetch failed for %s (ConnectionResetError)" % url)
        orig = self.clock.sleep

        def sleep(s):
            orig(s)
            self.w.fetcher.urls.pop(url, None)
        self.clock.sleep = sleep
        self.assertEqual(self.run_publish()[0], 0)
        self.assertEqual(self.clock.sleeps, 1)
        self.setUp()
        self.w.fetcher.urls[url] = Refusal("refusing a redirect outside github.com and its download hosts")
        code, log = self.run_publish()
        self.assertEqual(code, 1, log)
        self.assertIn("refusing a redirect", log)
        self.assertEqual(self.clock.sleeps, 0)

    def test_poll_recovers(self):
        url = "https://github.com/%s/releases/download/v0.7.9/update-v2.json.sig" % self.w.A.full_name
        self.w.fetcher.urls[url] = 404
        orig = self.clock.sleep

        def sleep(s):
            orig(s)
            self.w.fetcher.urls.pop(url, None)
        self.clock.sleep = sleep
        self.assertEqual(self.run_publish()[0], 0)
        self.assertEqual(self.clock.sleeps, 1)

    def test_another_version_shipped_since_plan_refuses_before_any_write(self):
        """Review finding 8: plan saw v0.7.8 (build 36) as the latest release; while this run waited, another
        version shipped and is Latest. Its build is not checked against ours, and the rollback target v0.7.8 would
        skip it: refuse before any write; a new dispatch plans against it."""
        self.w.A.releases.append({"id": 4100, "tag_name": "v0.7.8.1", "target_commitish": W.OTHER, "draft": False,
                                  "prerelease": False, "immutable": True, "name": "AllInOneIME 0.7.8.1", "body": "",
                                  "assets": [], "author": {"login": "allinoneime-release[bot]", "type": "Bot"},
                                  "upload_url": "x"})
        self.w.A.tags["v0.7.8.1"] = W.OTHER
        self.w.A.latest_id = 4100
        code, log = self.run_publish()
        self.assertEqual(code, 1, log)
        self.assertIn("dispatch a new run", log)
        self.assertEqual(self.writes(), [])
        self.assertIsNone(self.release())

    def test_branch_moved_refused(self):
        self.w.A.branches["release-0.7.9"] = W.OTHER
        self.assertEqual(self.run_publish()[0], 1)
        self.assertEqual(self.writes(), [])


class BrokenAnswers(PublishBase):
    """Review v2 finding 2: `rel.py publish` with the real API transport in front of the fake. An answer whose body
    breaks off (or cannot be read) is a lost answer: re-read by release ID, then the post-check and its rollback; a
    release known to be public never ends in exit 10."""

    def setUp(self):
        super().setUp()
        self.wire = WireTransport(self.w.gh)

    def run_cli(self, summary=None, out=None):
        env = dict(self.env)
        if summary:
            env["GITHUB_STEP_SUMMARY"] = summary
        out = out or io.StringIO()
        self.w.gh.log.clear()
        with mock.patch.dict(os.environ, env), \
                mock.patch.object(rel.github, "from_env", lambda name: GitHub(self.wire)), \
                mock.patch.object(rel, "Fetcher", lambda: self.w.fetcher), \
                mock.patch.object(rel.pinsmod, "load", lambda path: self.w.pins), \
                contextlib.redirect_stdout(out), contextlib.redirect_stderr(io.StringIO()):
            code = rel.main(["publish", "--tar", self.t["tar"], "--manifest-dir", self.mdir])
        return code, out.getvalue()

    def add_evil(self):
        self.w.gh.hooks["before_publish"] = lambda gh, repo, rel_: add_asset(rel_, gh, "evil.dmg", b"evil")

    def assert_rolled_back(self, code, log):
        self.assertEqual(code, 4, log)
        self.assertFalse(self.release()["draft"])  # the fake published the altered set
        self.assertIn("rollback: done", log)
        self.assertEqual(self.w.A.latest_id, 4000)

    def test_a_broken_publish_answer_of_an_altered_set_rolls_back(self):
        for how in ("body", "error-body"):
            with self.subTest(how):
                self.setUp()
                self.add_evil()
                self.wire.cut[("PATCH", r"/releases/\d+$")] = how
                code, log = self.run_cli()
                self.assertIn("may have been applied", log)
                self.assert_rolled_back(code, log)

    def test_a_broken_publish_answer_of_a_correct_set_goes_on(self):
        self.wire.cut[("PATCH", r"/releases/\d+$")] = "body"
        code, log = self.run_cli()
        self.assertEqual(code, 0, log)
        self.assertIn("may have been applied", log)
        self.assert_published()
        self.assertEqual(len(self.w.gh.requests("PATCH")), 1)  # no write repeated
        self.assertEqual(len([u for u in self.w.fetcher.log if "/releases/download/v0.7.9/" in u]), 6)

    def test_a_broken_post_check_read_rolls_back(self):
        self.add_evil()
        self.wire.cut[("GET", r"/releases/\d+$")] = "body"
        self.assert_rolled_back(*self.run_cli())

    def test_an_unwritable_summary_does_not_stop_the_rollback(self):
        self.add_evil()
        self.assert_rolled_back(*self.run_cli(summary=os.path.join(self.tmp, "no-such-dir", "summary.md")))

    def test_a_failed_log_write_does_not_skip_the_post_check(self):
        """Review v3 finding D: the log lines around the publish request are best effort. One stdout write that
        fails (after an answered or a cut PATCH) must not skip the re-read, the post-check, its rollback or exit 4."""
        class FailOnce(io.StringIO):
            def __init__(self, text):
                super().__init__()
                self.text, self.failed = text, False

            def write(self, s):
                if self.text in s and not self.failed:
                    self.failed = True
                    raise OSError(5, "Input/output error")
                return super().write(s)

        no_line = lambda gh, repo, rel_: rel_.__setitem__("body", "")  # noqa: E731 - the checksum line is gone
        for answer, text in (("answered", "published "), ("cut", "may have been applied"),
                             ("cut", "the answer was lost"), ("answered", "post-check:"),
                             ("answered", "rollback:")):
            with self.subTest(answer=answer, text=text):
                self.setUp()
                self.w.gh.hooks["after_publish"] = no_line
                if answer == "cut":
                    self.wire.cut[("PATCH", r"/releases/\d+$")] = "body"
                out = FailOnce(text)
                code, log = self.run_cli(out=out)
                self.assertTrue(out.failed, log)
                self.assertEqual(code, 4, log)
                self.assertTrue(self.w.gh.requests("GET", "/releases/%d" % self.release()["id"]), log)
                self.assertEqual(self.w.A.latest_id, 4000)

    def test_an_incomplete_re_read_is_unknown_not_a_draft(self):
        """After a lost answer, a 200 without the release's ID and a boolean draft flag says nothing."""
        self.w.gh.lose[("PATCH", r"/releases/\d+$")] = True
        self.w.gh.fail[("GET", r"/releases/\d+$")] = 200  # {"message": ...}: no id, no draft
        code, log = self.run_cli()
        self.assertEqual(code, 10, log)
        self.assertNotIn("nothing is public", log)
        self.assertIn("state is unknown", log)

    def test_a_failed_read_of_a_published_release_on_a_re_run_rolls_back(self):
        """A re-run finds v<v> published by the release App and Latest, but cannot list its assets: the state is
        unknown, so v<prev> is made Latest again before the human decides."""
        self.add_evil()
        self.w.gh.lose[("PATCH", r"/releases/\d+$")] = True
        self.w.gh.fail[("GET", r"/releases/\d+$")] = 503  # the immediate re-read fails: unknown, exit 10
        self.assertEqual(self.run_cli()[0], 10)
        self.assertEqual(self.w.A.latest_id, self.release()["id"])
        del self.w.gh.fail[("GET", r"/releases/\d+$")]
        self.w.gh.fail[("GET", r"/releases/\d+/assets$")] = 503
        code, log = self.run_cli()
        self.assertEqual(code, 3, log)
        self.assertIn("state is unknown", log)
        self.assertIn("rollback: done", log)
        self.assertEqual(self.w.A.latest_id, 4000)


class Inputs(PublishBase):
    def refused(self, code, env=None):
        got, log = self.run_publish(env)
        self.assertEqual(got, code, log)
        self.assertEqual(self.w.gh.log, [])
        return log

    def test_env(self):
        for env in ({"ZIP_SHA256": "0" * 64}, {"SIGNED_TAR_SHA256": "0" * 64}, {"DMG_SIZE": "1"},
                    {"SIGN_INFO_SHA256": "0" * 64}, {"BUILD": "38"}, {"C": W.OTHER}, {"R": W.OTHER}):
            with self.subTest(env=env):
                self.refused(1, env)
        for env in ({"DMG_SIZE": "x"}, {"DMG_SIZE": "01"}, {"PREV_VERSION": ""}, {"BUILD": None},
                    {"ZIP_SHA256": "A" * 64}, {"SIGNED_TAR_SHA256": None}):
            with self.subTest(env=env):
                self.refused(2, env)

    def test_manifest_dir(self):
        cases = {
            "extra file": lambda: open(os.path.join(self.mdir, "x"), "w").close(),
            "missing sig": lambda: os.remove(os.path.join(self.mdir, "update-v2.json.sig")),
            "bad sig": lambda: self.write_manifest(sig=base64.b64encode(b"\0" * 64) + b"\n"),
            "sig not strict": lambda: self.write_manifest(sig=b" " + base64.b64encode(b"\0" * 64) + b"\n"),
            "other zip": lambda: self.write_manifest(sha256="0" * 64),
            "other size": lambda: self.write_manifest(size=self.t["zip_size"] + 1),
            "size a string": lambda: self.write_manifest(size=str(self.t["zip_size"])),
            "other build": lambda: self.write_manifest(build="38"),
            "symlink": lambda: (os.rename(os.path.join(self.mdir, "update-v2.json"), os.path.join(self.tmp, "m")),
                                os.symlink(os.path.join(self.tmp, "m"), os.path.join(self.mdir, "update-v2.json"))),
            "too big": lambda: self.write_manifest(pad="x" * 70000),
        }
        for name, mutate in cases.items():
            with self.subTest(name):
                self.setUp()
                mutate()
                self.refused(1)

    def test_unfilled_bot_login_exit_2(self):
        self.w.pins["release_app"]["bot_login"] = "@@RELEASE_APP_SLUG@@[bot]"
        self.w.pins["_unfilled"] = ["release_app.bot_login"]
        self.refused(2)


class OutOfOrder(unittest.TestCase):
    def test_lower_than_the_latest_published_refuses_in_plan_and_ship(self):
        for stage, env in (("plan", {}), ("ship", {"VERSION": W.V, "R": W.R, "C": W.C})):
            with self.subTest(stage):
                w = W.World()
                w.A.releases.append({"id": 4200, "tag_name": "v0.8.0", "target_commitish": W.OTHER, "draft": False,
                                     "prerelease": False, "immutable": True, "name": "", "body": "", "assets": [],
                                     "upload_url": "x"})
                w.A.tags["v0.8.0"] = W.OTHER
                w.A.latest_id = 4200
                e = dict(w.env, **env)
                with self.assertRaises(Refusal) as cm, contextlib.redirect_stdout(io.StringIO()), \
                        contextlib.redirect_stderr(io.StringIO()):
                    plan.run(stage, e, GitHub(w.gh), w.fetcher, w.pins, 1797508800)
                self.assertEqual(cm.exception.code, 1)


if __name__ == "__main__":
    unittest.main()
