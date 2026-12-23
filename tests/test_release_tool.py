"""tools/release.py status against the fake GitHub (6.8), and the commands left for later."""
from __future__ import annotations

import hashlib
import json
import os
import subprocess
import sys
import unittest
from unittest import mock

from tests import ROOT, world as W
from tests.builders import FIXTURES
from tests.fakegithub import add_asset
from relcore import ed25519, filelist
from relcore.errors import unexpected
from relcore.github import GitHub

sys.path.insert(0, os.path.join(ROOT, "tools"))
import release as tool  # noqa: E402


def status(w):
    return tool.status(GitHub(w.gh), w.fetcher, w.pins, W.V)


DMG, ZIP = b"the DMG of run 12", b"the update zip of run 12"


def shipped(w, run_id=W.RUN_ID, manifest=None, assets=None, **over):
    """v0.7.9 as run #12's successful ship leaves it: the release App's, published, immutable, tag on R, its
    sign-info.json naming run 777 and R, and the six assets: the DMG and the zip that sign-info.json names, the DMG's
    .sha256 file, sign-info.json and the signed manifest pair, whose url, size and sha256 name that zip (review v3
    finding C). `manifest` overrides manifest fields; `assets(content)` edits the name -> bytes of the uploads.
    Returns (release, manifest, signature)."""
    w.REL.runs[0].update(status="completed", conclusion="success",
                         jobs=[W.job(n) for n in ("plan", "build", "sign", "verify", "ship")])
    with open(os.path.join(FIXTURES, "sign-info.json"), "rb") as f:
        doc = json.loads(f.read())
    doc.update(version=W.V, build=W.BUILD, commit=W.R, run_id=run_id, team_id=w.pins["team_id"],
               cert_sha1=w.pins["developer_id_cert_sha1"])
    for key, data in (("dmg", DMG), ("zip", ZIP)):
        doc["assets"][key].update(sha256=hashlib.sha256(data).hexdigest(), size=len(data))
    m = {"url": w.pins["release_download_prefix"] + "v%s/AllInOneIME-%s-update.zip" % (W.V, W.V),
         "sha256": hashlib.sha256(ZIP).hexdigest(), "size": len(ZIP)}
    m.update(manifest or {})
    data, sig = W.live_manifest(w.pins, W.V, W.BUILD, **m)
    rel = {"id": 4001, "tag_name": "v" + W.V, "target_commitish": W.R, "draft": False, "prerelease": False,
           "immutable": True, "name": "AllInOneIME " + W.V, "body": "", "assets": [], "upload_url": "x",
           "author": {"login": w.pins["release_app"]["bot_login"], "type": "Bot"}}
    rel.update(over)
    content = {"AllInOneIME-0.7.9.dmg": DMG, "AllInOneIME-0.7.9-update.zip": ZIP,
               "AllInOneIME-0.7.9.dmg.sha256": ("%s  AllInOneIME-0.7.9.dmg\n" % hashlib.sha256(DMG).hexdigest()).encode(),
               "sign-info.json": filelist.dump(doc), "update-v2.json": data, "update-v2.json.sig": sig}
    if assets:
        assets(content)
    for name, item in content.items():
        add_asset(rel, w.gh, name, item)
    w.A.releases.append(rel)
    w.A.tags["v" + W.V] = W.R
    return rel, data, sig


def serve_live(w, data, sig):
    w.fetcher.urls[w.pins["manifest_url"]] = data
    w.fetcher.urls[w.pins["manifest_url"] + ".sig"] = sig


S6 = ("next: the website, first deployment only (this tool cannot see the site's history: if v0.7.9 was live and "
      "the site went back to an older manifest, do not deploy it again; ship the next version): the site PR with "
      "update-v2.json and update-v2.json.sig of run #12, byte for byte; then check both live files")


class Status(unittest.TestCase):
    def test_run_in_progress(self):
        w = W.World()
        lines, nxt = status(w)
        text = "\n".join(lines)
        self.assertIn("R (tip)        " + W.R, text)
        self.assertIn("plan checks    OK", text)
        self.assertIn("release.yml    #12 attempt 1: in_progress", text)
        self.assertIn("app release    none", text)
        self.assertIn("live manifest  0.7.8 (build 36)", text)
        self.assertEqual(nxt, "next: run #12 is in_progress; wait")

    def test_no_run_yet(self):
        w = W.World()
        w.REL.runs.clear()
        lines, nxt = status(w)
        self.assertIn("runs           none", lines)
        self.assertEqual(nxt, "next: dispatch release.yml with version 0.7.9 and commit %s" % W.R)

    def test_plan_problem(self):
        w = W.World()
        w.REL.runs.clear()
        w.A.issues.append({"number": 5, "state": "open", "labels": [{"name": "release-blocker"}]})
        lines, nxt = status(w)
        self.assertIn("plan checks    1 problem(s)", lines)
        self.assertTrue(nxt.startswith("next: fix the 1 plan problem(s)"), nxt)

    def test_clicks(self):
        for env, word in (("1-sign-rc", "click 1"), ("2-ship-to-all-users", "click 2")):
            with self.subTest(env):
                w = W.World()
                w.REL.runs[0]["status"] = "waiting"
                w.REL.runs[0]["pending"] = [{"environment": {"name": env}}]
                lines, nxt = status(w)
                self.assertIn("waiting for click", nxt)
                self.assertIn(word, nxt)
                self.assertIn("  waiting for: %s (%s)" % (env, word), lines)

    def test_failed_run(self):
        w = W.World()
        w.REL.runs[0].update(status="completed", conclusion="failure",
                             jobs=[W.job("plan"), W.job("build", "failure")])
        _, nxt = status(w)
        self.assertEqual(nxt, "next: run #12 ended failure at build; see README 'When something fails'")

    def test_published_then_live(self):
        w = W.World()
        _, data, sig = shipped(w)
        _, nxt = status(w)  # the live manifest is 0.7.8 build 36: older in version and build
        self.assertEqual(nxt, S6)
        self.assertNotIn("Deploy", nxt)
        serve_live(w, data, sig)
        _, nxt = status(w)
        self.assertEqual(nxt, "next: nothing; 0.7.9 is published and the live manifest serves it")

    def test_a_site_rollback_is_not_undone(self):
        """Review v3 finding E: 0.7.9 went live, then the site went back to the verified 0.7.8 pair (README: bad
        release in users' hands). Status cannot read the site's history, so its website advice says it is for a
        first deployment only and must not be followed after such a rollback."""
        w = W.World()
        _, data, sig = shipped(w)
        serve_live(w, data, sig)
        self.assertEqual(status(w)[1], "next: nothing; 0.7.9 is published and the live manifest serves it")
        serve_live(w, *W.live_manifest(w.pins))  # restored
        _, nxt = status(w)
        self.assertIn("first deployment only", nxt)
        self.assertIn("if v0.7.9 was live and the site went back to an older manifest, do not deploy it again", nxt)

    def test_the_website_never_goes_back(self):
        """Review v2 finding 5: an old successful ship of 0.7.9 while 0.8.0 (build 45) is live, a live 0.7.9 of
        another build, or other bytes of this build: never S6, never "nothing"."""
        for name, version, build in (("newer live", "0.8.0", "45"), ("same version, other build", W.V, "38"),
                                     ("same build, other bytes", W.V, W.BUILD), ("newer build", "0.7.8", "40")):
            with self.subTest(name):
                w = W.World()
                shipped(w)
                data, sig = W.live_manifest(w.pins, version, build)
                if name == "same build, other bytes":
                    data, sig = W.live_manifest(w.pins, version, build)[0].replace(b"Older", b"Other"), None
                    sig = W.base64_sig(data)
                serve_live(w, data, sig)
                _, nxt = status(w)
                self.assertTrue(nxt.startswith("next: do not change the website"), nxt)

    def test_an_unknown_live_manifest_is_not_a_go(self):
        """Unreadable, unverifiable, or a local OpenSSL that cannot verify: recovery, never S6."""
        for name in ("404", "bad signature", "no OpenSSL 3"):
            with self.subTest(name):
                w = W.World()
                shipped(w)
                if name == "404":
                    w.fetcher.urls[w.pins["manifest_url"]] = 404
                elif name == "bad signature":
                    w.fetcher.urls[w.pins["manifest_url"] + ".sig"] = W.base64_sig(b"other")
                no_openssl = unexpected("openssl could not verify an Ed25519 signature here (OpenSSL 3 is needed)")
                with mock.patch.object(ed25519, "verify", side_effect=no_openssl) if name == "no OpenSSL 3" \
                        else mock.patch.dict(os.environ, {}):
                    lines, nxt = status(w)
                self.assertTrue(nxt.startswith("next: do not change the website"), nxt)
                self.assertIn("live manifest  unknown", "\n".join(lines))

    def test_a_release_other_than_the_ship_is_not_a_go(self):
        """The release must be the one the successful run shipped: the release App's, immutable, tag on the run's
        R, sign-info.json naming the run, the manifest pair verifying."""
        cases = {
            "an empty release": lambda w: shipped(w)[0]["assets"].clear(),
            "by a user": lambda w: shipped(w, author={"login": "someone", "type": "User"}),
            "not immutable": lambda w: shipped(w, immutable=False),
            "tag elsewhere": lambda w: (shipped(w), w.A.tags.__setitem__("v" + W.V, W.OTHER)),
            "sign-info of another run": lambda w: shipped(w, run_id=W.RUN_ID + 1),
            "manifest pair does not verify": lambda w: [a.__setitem__("content", W.base64_sig(b"x"))
                                                        for a in shipped(w)[0]["assets"]
                                                        if a["name"] == "update-v2.json.sig"],
        }
        for name, mutate in cases.items():
            with self.subTest(name):
                w = W.World()
                mutate(w)
                _, nxt = status(w)
                self.assertTrue(nxt.startswith("next: do not change the website: v0.7.9 is not shown to be what "
                                               "run #12 shipped"), nxt)

    def test_the_manifest_and_the_six_assets_must_be_the_ships(self):
        """Review v3 finding C: the manifest pair must name the zip that sign-info.json names (url, size, sha256),
        and the release must hold exactly the six assets, each as sign-info.json and the pair say. Else J5 would
        have refused it: never S6, never "nothing"."""
        other = hashlib.sha256(b"another zip").hexdigest()
        cases = {
            "manifest names another zip hash": dict(manifest={"sha256": other}),
            "manifest names another zip size": dict(manifest={"size": len(ZIP) + 1}),
            "manifest names another url": dict(manifest={"url": "https://github.com/MicroZ-LLC/AllInOneIME/releases/"
                                                                "download/v0.7.8/AllInOneIME-0.7.9-update.zip"}),
            "only three assets": dict(assets=lambda c: [c.pop(n) for n in ("AllInOneIME-0.7.9.dmg",
                                                                            "AllInOneIME-0.7.9-update.zip",
                                                                            "AllInOneIME-0.7.9.dmg.sha256")]),
            "another DMG": dict(assets=lambda c: c.__setitem__("AllInOneIME-0.7.9.dmg", b"another DMG")),
            "another zip": dict(assets=lambda c: c.__setitem__("AllInOneIME-0.7.9-update.zip", b"another zip")),
            "another .sha256 file": dict(assets=lambda c: c.__setitem__("AllInOneIME-0.7.9.dmg.sha256", b"x\n")),
            "a seventh asset": dict(assets=lambda c: c.__setitem__("starter.txt", b"x")),
        }
        for name, case in cases.items():
            for live in ("older", "this pair"):
                with self.subTest(name, live=live):
                    w = W.World()
                    _, data, sig = shipped(w, **case)
                    if live == "this pair":
                        serve_live(w, data, sig)
                    _, nxt = status(w)
                    self.assertTrue(nxt.startswith("next: do not change the website: v0.7.9 is not shown to be "
                                                   "what run #12 shipped"), nxt)

    def test_published_without_a_successful_ship_shows_recovery(self):
        """A burnt or foreign release, a failed post-check or a poll timeout: never the website."""
        for conclusion, ship in (("failure", "failure"), ("success", "skipped"), ("timed_out", None)):
            with self.subTest(conclusion=conclusion, ship=ship):
                w = W.World()
                jobs = [W.job(n) for n in ("plan", "build", "sign", "verify")]
                if ship:
                    jobs.append(W.job("ship", ship))
                w.REL.runs[0].update(status="completed", conclusion=conclusion, jobs=jobs)
                w.A.releases.append({"id": 4001, "tag_name": "v" + W.V, "draft": False, "assets": []})
                _, nxt = status(w)
                self.assertEqual(nxt, "next: v0.7.9 is published, but the newest run did not ship successfully; do "
                                      "not change the website; see README 'When something fails'")
        w = W.World()
        w.REL.runs.clear()
        w.A.releases.append({"id": 4001, "tag_name": "v" + W.V, "draft": False, "assets": []})
        self.assertIn("did not ship successfully", status(w)[1])

    def test_draft(self):
        w = W.World()
        w.A.releases.append({"id": 4001, "tag_name": "v" + W.V, "draft": True, "assets": []})
        lines, _ = status(w)
        self.assertIn("app release    draft", lines)

    def test_branch_missing(self):
        w = W.World()
        del w.A.branches["release-" + W.V]
        lines, nxt = status(w)
        self.assertEqual(nxt, "next: release-0.7.9 does not exist; prepare the core and the app (S1, S2), then dispatch")

    def test_every_plan_problem_is_listed(self):
        w = W.World()
        w.REL.runs.clear()
        w.A.issues.append({"number": 5, "state": "open", "labels": [{"name": "release-blocker"}]})
        w.A.tags["v" + W.V] = W.R
        lines, nxt = status(w)
        self.assertIn("plan checks    2 problem(s)", lines)
        self.assertTrue(nxt.startswith("next: fix the 2 plan problem(s)"), nxt)


class Cli(unittest.TestCase):
    def run_tool(self, *args):
        return subprocess.run([sys.executable, "-E", "-s", os.path.join(ROOT, "tools", "release.py")] + list(args),
                              stdout=subprocess.PIPE, stderr=subprocess.PIPE, universal_newlines=True,
                              env={"PATH": "/nonexistent", "HOME": "/nonexistent"})

    def test_later_commands(self):
        for cmd in ("prepare", "draft", "after", "open"):
            proc = self.run_tool(cmd, "0.7.9")
            self.assertEqual(proc.returncode, 2)
            self.assertIn("not implemented yet", proc.stderr)

    def test_usage(self):
        self.assertEqual(self.run_tool().returncode, 2)
        self.assertEqual(self.run_tool("status", "0.7").returncode, 2)
        proc = self.run_tool("--help")
        self.assertEqual(proc.returncode, 0)
        self.assertIn("usage: release.py", proc.stdout)


if __name__ == "__main__":
    unittest.main()
