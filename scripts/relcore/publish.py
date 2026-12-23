"""J5 "Publish" (delta section 8): the APP release v<v> from the signed candidate and the signed manifest.

APP only; no core calls. A release or draft is "ours" if its author is the release App's bot user
(author.type "Bot", author.login pins.release_app.bot_login). Every step is safe to repeat: a re-run after a
failure at any point reaches the same end state or the same refusal."""
from __future__ import annotations

import os
import re
import shutil
import stat
import tempfile
import time
import urllib.parse

from . import assets as assetsmod, changelog, ed25519, filelist, ghio, manifest as manifestmod, pins as pinsmod
from . import signedtar, signinfo, strictjson
from .errors import POSTCHECK, TIMEOUT, UNEXPECTED, Refusal, human, usage
from .github import GitHub
from .http import HttpError, NetworkError, RAW_HOSTS
from .versions import check_build, check_commit, check_version

HEX64 = re.compile(r"[0-9a-f]{64}")
SIZE = re.compile(r"[1-9][0-9]{0,9}")
POLL_INTERVAL = 30


def _hex(env: dict, key: str) -> str:
    value = env.get(key)
    if not isinstance(value, str) or not HEX64.fullmatch(value):
        raise usage("%s is not 64 lower-case hex characters" % key)
    return value


def _size(env: dict, key: str) -> int:
    value = env.get(key)
    if not isinstance(value, str) or not SIZE.fullmatch(value):
        raise usage("%s is not a positive integer" % key)
    return int(value)


def _why(e: Exception) -> str:
    """A failure in our own words: a refusal's message, else only the exception's type."""
    return e.message if isinstance(e, Refusal) else "unexpected %s" % type(e).__name__


def _regular(path: str, limit: int, what: str) -> bytes:
    try:
        st = os.lstat(path)
    except OSError:
        raise Refusal("%s is missing" % what)
    if not stat.S_ISREG(st.st_mode) or st.st_size > limit:
        raise Refusal("%s is not a regular file of at most %d bytes" % (what, limit))
    with open(path, "rb") as f:
        return f.read(limit + 1)


class Publisher:
    def __init__(self, env: dict, tar: str, manifest_dir: str, gh: GitHub, fetcher, pins: dict,
                 clock=time.monotonic, sleep=time.sleep):
        self.env, self.gh, self.fetcher, self.pins = env, gh, fetcher, pins
        self.tar, self.manifest_dir = tar, manifest_dir
        self.clock, self.sleep = clock, sleep
        self.version = check_version(env.get("VERSION"), "VERSION")
        self.r = check_commit(env.get("R"), "R")
        self.c = check_commit(env.get("C"), "C")
        self.build = check_build(env.get("BUILD"), "BUILD")
        self.prev = check_version(env.get("PREV_VERSION"), "PREV_VERSION")
        self.bot = pinsmod.get(pins, "release_app.bot_login")
        self.repo = pins["repos"]["app"]
        self.tag = "v" + self.version
        self.names = pinsmod.asset_names(pins, self.version)

    def ours(self, rel: dict) -> bool:
        author = rel.get("author")
        return isinstance(author, dict) and author.get("type") == "Bot" and author.get("login") == self.bot

    # Step 1 ---------------------------------------------------------------
    def collect(self, work: str) -> dict:
        """The six files: name -> {"path", "size", "sha256"}."""
        env, names, pins = self.env, self.names, self.pins
        got = signedtar.check(self.tar, _hex(env, "SIGNED_TAR_SHA256"), self.version,
                              os.path.join(work, "signed"), pins)
        signinfo.check_values(got["info"], pins, self.version, {"build": self.build, "commit": self.r,
                                                                 "core": self.c})
        expected = {}
        for name, key, path in ((names["dmg"], "DMG", got["dmg"]), (names["zip"], "ZIP", got["zip"]),
                                (names["sign_info"], "SIGN_INFO", got["sign_info"])):
            sha, size = _hex(env, key + "_SHA256"), _size(env, key + "_SIZE")
            if filelist.sha256_file(path) != sha or os.path.getsize(path) != size:
                raise Refusal("%s's SHA-256 or size differs from the sign job's outputs" % name)
            expected[name] = {"path": path, "size": size, "sha256": sha}
        # The manifest folder: exactly the manifest and its signature, which verifies with the pinned key.
        mname, sname = manifestmod.MANIFEST_NAME, manifestmod.MANIFEST_NAME + ".sig"
        try:
            listing = sorted(os.listdir(self.manifest_dir))
        except OSError:
            raise usage("--manifest-dir cannot be read")
        if listing != sorted([mname, sname]):
            raise Refusal("the manifest folder does not hold exactly %s and %s" % (mname, sname))
        data = _regular(os.path.join(self.manifest_dir, mname), pins["manifest_max_bytes"], mname)
        sig = _regular(os.path.join(self.manifest_dir, sname), manifestmod.SIG_MAX, sname)
        if not ed25519.verify(pins["manifest_public_key"], data, manifestmod.strict_sig(sig, sname)):
            raise Refusal("%s does not verify with the pinned public key" % sname)
        try:
            m = strictjson.loads(data)
        except ValueError:
            raise Refusal("%s is not strict JSON" % mname)
        zip_ = expected[names["zip"]]
        if not isinstance(m, dict) or m.get("sha256") != zip_["sha256"] or type(m.get("size")) is not int \
                or m["size"] != zip_["size"] or m.get("version") != self.version or m.get("build") != self.build:
            raise Refusal("%s does not name this release's update zip, version and build" % mname)
        for name in (mname, sname):
            path = os.path.join(self.manifest_dir, name)
            expected[name] = {"path": path, "size": os.path.getsize(path), "sha256": filelist.sha256_file(path)}
        dmg = expected[names["dmg"]]
        line = "%s  %s\n" % (dmg["sha256"], names["dmg"])
        sha_path = os.path.join(work, names["dmg_sha256"])
        with open(sha_path, "x", encoding="ascii") as f:
            f.write(line)
        expected[names["dmg_sha256"]] = {"path": sha_path, "size": len(line),
                                         "sha256": filelist.sha256_file(sha_path)}
        return expected

    def body(self, expected: dict) -> str:
        sf = self.pins["source_files"]
        data = []
        for path in (sf["changelog_en"], sf["changelog_zh"]):
            url = "https://raw.githubusercontent.com/%s/%s/%s" % (self.repo, self.r, urllib.parse.quote(path))
            data.append(self.fetcher.get(url, manifestmod.CHANGELOG_MAX, RAW_HOSTS))
        return changelog.release_body(data[0], data[1], self.version) + "\n" + self.sha_line(expected) + "\n"

    def sha_line(self, expected: dict) -> str:
        return "SHA-256 (%s): %s" % (self.names["dmg"], expected[self.names["dmg"]]["sha256"])

    def asset_problems(self, release_id: int, expected: dict) -> tuple:
        """(problems, stray names) of a fresh asset listing against the six."""
        want = {k: {"size": v["size"], "sha256": v["sha256"]} for k, v in expected.items()}
        wrong, stray = assetsmod.check(want, self.gh.release_assets(self.repo, release_id))
        if stray:
            wrong.append("%d asset(s) that are not one of the six (the names are in the step summary)" % len(stray))
        return wrong, stray

    def summary_names(self, what: str, names: list) -> None:
        """A diagnostic: an unwritable step summary never changes the outcome."""
        if names:
            try:
                ghio.summary("%s %s: unexpected assets: %s\n" % (what, self.tag, ghio.md_escape(", ".join(names))))
            except Exception as e:
                _say(ghio.error, "the step summary cannot be written (%s)" % type(e).__name__)

    # Steps 2-9 --------------------------------------------------------------
    def run(self) -> dict:
        work = tempfile.mkdtemp(prefix="publish-")
        try:
            return self.publish(self.collect(work))
        finally:
            shutil.rmtree(work, ignore_errors=True)

    def publish(self, expected: dict) -> dict:
        gh, repo, tag = self.gh, self.repo, self.tag
        # 2.
        if gh.branch_sha(repo, "release-" + self.version) != self.r:
            raise Refusal("release-%s is not at R any more" % self.version)
        # 3. Already published: only ours, complete, immutable and on R goes on (to the post-check).
        rel = gh.release_by_tag(repo, tag)
        if rel is not None:
            problems, stray = [], []
            if not self.ours(rel) or rel.get("draft") is not False or rel.get("immutable") is not True \
                    or rel.get("prerelease") is not False:
                problems.append("it is not a published, immutable release of the release App")
            try:  # a failed read leaves the state unknown: for ours, v<PREV_VERSION> is made Latest again too
                if gh.tag_sha(repo, tag) != self.r:
                    problems.append("tag %s is not on R" % tag)
                wrong, stray = self.asset_problems(rel["id"], expected)
                problems += wrong
            except Exception as e:
                problems.append("a fresh read failed, the state is unknown (%s)" % _why(e))
            if problems:
                if self.ours(rel):  # ours but not this release (an earlier run's lost answer): not Latest
                    _say(ghio.error, "rollback: " + self.rollback())
                for p in problems:
                    _say(ghio.error, "published release: " + p)
                self.summary_names("Published release", stray)
                raise human("%s is already published, but not by the release App or not exactly this release; "
                            "a human must decide (the version is burnt)" % tag)
            _say(ghio.info, "%s is already published by the release App: post-check and poll only" % tag)
        else:
            # Plan checked the build against v<PREV_VERSION>, and the rollback goes back to it: if another version
            # shipped since (ship runs one at a time), both are stale. Refuse before any write.
            if gh.latest_release(repo).get("tag_name") != "v" + self.prev:
                raise Refusal("the latest release is no longer v%s (another version shipped since plan): dispatch a "
                              "new run, so plan checks the build against it" % self.prev)
            rel = self.draft(expected)
            # 6. Publish. No request between the fresh read of step 5 and this one. The notes are written again in
            # the same request: a change to the draft's notes before it does not become public (review v2 finding 9).
            try:
                gh.update_release(repo, rel["id"], draft=False, prerelease=False, tag_name=tag,
                                  target_commitish=self.r, make_latest="true", **self.notes)
            except Exception as e:  # also an answer that breaks off or cannot be read: it may have been applied
                _say(ghio.error, "publish: the request failed and may have been applied (%s)" % _why(e))
                self.after_failed_publish(rel["id"], e)  # returns only if the release is published
            else:
                _say(ghio.info, "published %s %s" % (repo, tag))
        self.post_check(rel["id"], expected)
        self.poll(expected)
        self.final_summary(expected)
        return {"release_tag": tag}

    def draft(self, expected: dict) -> dict:
        """Steps 4 and 5: our one draft with exactly the six correct assets (fresh read)."""
        gh, repo, tag = self.gh, self.repo, self.tag
        same = [x for x in gh.releases(repo) if x.get("tag_name") == tag]
        foreign = [x for x in same if not self.ours(x)]
        if foreign:
            logins = [str((x.get("author") or {}).get("login")) for x in foreign]
            ghio.summary("Drafts for %s by another account: %s\n" % (tag, ghio.md_escape(", ".join(logins))))
            raise human("a draft for %s was made by another account: delete the draft by that account (the login "
                        "is in the step summary)" % tag)
        if any(x.get("draft") is not True for x in same):
            raise human("a release for %s exists that is neither a draft nor published" % tag)
        if len(same) > 1:
            raise human("%d drafts of ours for %s: delete the extra ones" % (len(same), tag))
        title, body = "AllInOneIME " + self.version, self.body(expected)
        if changelog.checksum_lines(body, self.names["dmg"]) != [self.sha_line(expected)]:  # before any write
            raise Refusal("a changelog line of %s starts with 'SHA-256 (%s): ', which is reserved for the DMG's "
                          "checksum in the release notes: fix the changelog, then dispatch a new run"
                          % (self.version, self.names["dmg"]))
        self.notes = {"name": title, "body": body}
        if same:
            rel = same[0]
            if rel.get("name") != title or rel.get("body") != body:  # an earlier candidate's or edited notes
                rel = gh.update_release(repo, rel["id"], name=title, body=body)
        else:
            rel = gh.create_release(repo, draft=True, prerelease=False, tag_name=tag, target_commitish=self.r,
                                    name=title, body=body)
        if not self.ours(rel) or rel.get("draft") is not True:
            raise Refusal("the draft is not a draft by the release App", UNEXPECTED)
        keep = set()
        for a in gh.release_assets(repo, rel["id"]):
            name = a.get("name")
            if name in expected and name not in keep and assetsmod.matches(a, expected[name]):
                keep.add(name)
            else:  # an expected name but wrong, a `starter` upload, or any other name
                gh.delete_asset(repo, a["id"])
        for name in sorted(expected):
            if name not in keep:
                gh.upload_asset(repo, rel, name, expected[name]["path"])
        problems, stray = self.asset_problems(rel["id"], expected)
        if problems:
            self.summary_names("Draft", stray)
            for p in problems:
                _say(ghio.error, "draft: " + p)
            raise Refusal("the draft's assets are not exactly the six expected files; re-run this job")
        return rel

    def after_failed_publish(self, release_id: int, failure: Exception) -> None:
        """The publish request failed; it may have been applied (a lost, cut or unreadable answer). No write is
        repeated. A fresh read by release ID decides now, and only an answer with this release's ID and a boolean
        draft flag counts: published -> return, so the post-check runs as after any publish (its rollback and exit
        4 cover an altered set that became public; if it passes, the poll follows: a release known to be public
        never ends in exit 10); a draft -> nothing is public, exit 10; anything else -> unknown, exit 10 (a re-run
        checks what is there)."""
        try:
            fresh = self.gh.release(self.repo, release_id)
            draft = fresh.get("draft") if fresh.get("id") == release_id else None
        except Exception:
            draft = None
        if draft is False:
            _say(ghio.info, "publish: the answer was lost, but the release is published: post-check")
            return
        if draft is True:
            _say(ghio.error, "publish: the release is still a draft, nothing is public; re-run this job")
        else:
            _say(ghio.error, "publish: the release cannot be read, its state is unknown (it may be public); do not "
                 "change the website; re-run this job: it checks what is there")
        if isinstance(failure, Refusal):
            raise failure
        raise Refusal("the publish request failed (%s)" % _why(failure), UNEXPECTED)

    def post_check(self, release_id: int, expected: dict) -> None:
        """Step 7, fresh reads. On failure (a failed read too: the state is then unknown) v<PREV_VERSION> is made
        Latest again, only if Latest names v<v>."""
        gh, repo, tag = self.gh, self.repo, self.tag
        problems, stray = [], []
        try:  # any failure, also an answer that breaks off or a malformed one, leaves the state unknown
            fresh = gh.release(repo, release_id)
            if fresh.get("id") != release_id or fresh.get("tag_name") != tag:
                problems.append("the release is not %s" % tag)
            if fresh.get("draft") is not False:
                problems.append("the release is not published")
            if not self.ours(fresh):
                problems.append("the release is not by the release App")
            if fresh.get("immutable") is not True:
                problems.append("the release is not immutable")
            if fresh.get("prerelease") is not False:
                problems.append("the release is a pre-release")
            # The public checksum: once, this DMG's (later polishing of the notes keeps this line).
            body = fresh.get("body")
            sums = changelog.checksum_lines(body, self.names["dmg"]) if isinstance(body, str) else None
            if sums != [self.sha_line(expected)]:
                problems.append("the notes do not carry this DMG's SHA-256 line exactly once")
            if gh.tag_sha(repo, tag) != self.r:
                problems.append("tag %s is not on R" % tag)
            wrong, stray = self.asset_problems(release_id, expected)
            problems += wrong
            latest = gh.latest_release(repo)
            if latest.get("id") != release_id or latest.get("tag_name") != tag:
                problems.append("%s is not the Latest release" % tag)
        except Exception as e:
            problems.append("a fresh read failed, the state is unknown (%s)" % _why(e))
        if not problems:
            _say(ghio.info, "post-check OK")
            return
        result = self.rollback()  # first: no diagnostic below can stop it
        for p in problems:
            _say(ghio.error, "post-check: " + p)
        _say(ghio.error, "rollback: " + result)
        self.summary_names("Release", stray)
        raise Refusal("the post-publish check failed (see the errors above)", POSTCHECK)

    def rollback(self) -> str:
        gh, repo, tag, prev = self.gh, self.repo, self.tag, "v" + self.prev
        try:
            if gh.latest_release(repo).get("tag_name") != tag:
                return "not needed (Latest is not %s)" % tag
            old = gh.release_by_tag(repo, prev)
            if old is None:
                return "failed: %s is not a published release (Latest is still %s)" % (prev, tag)
            gh.update_release(repo, old["id"], make_latest="true")
            now = gh.latest_release(repo).get("tag_name")
        except Exception as e:
            return "failed (%s)" % _why(e)
        if now == prev:
            return "done (Latest is %s again)" % prev
        return "failed (Latest is %s)" % ("still " + tag if now == tag else "another release")

    def poll(self, expected: dict) -> None:
        """Step 8: each asset's public download (the URL built here, no token) until all match, or exit 5. The
        deadline is on a monotonic clock and bounds each download too (it gets only the time left); a download that
        ends after it does not count."""
        base = "https://github.com/%s/releases/download/%s/" % (self.repo, self.tag)
        deadline = self.clock() + self.pins["poll_minutes"] * 60
        pending = sorted(expected)
        while True:
            still = []
            for name in pending:
                left = deadline - self.clock()
                if left <= 0:  # no download starts after the deadline
                    still.append(name)
                    continue
                try:
                    sha, size = self.fetcher.digest(base + urllib.parse.quote(name), self.pins["archive_max_bytes"],
                                                    left)
                except (HttpError, NetworkError):  # not there yet, or a transient failure; a redirect refusal stops
                    still.append(name)
                    continue
                if sha != expected[name]["sha256"] or size != expected[name]["size"] or self.clock() > deadline:
                    still.append(name)  # a match that ended after the deadline does not count
            if not still:
                _say(ghio.info, "all %d downloads match" % len(expected))
                return
            pending = still
            if self.clock() + POLL_INTERVAL > deadline:
                raise Refusal("downloads still differ after %d minutes: %s"
                              % (self.pins["poll_minutes"], ", ".join(pending)), TIMEOUT)
            self.sleep(POLL_INTERVAL)

    def final_summary(self, expected: dict) -> None:
        page = "https://github.com/%s/releases/tag/%s" % (self.repo, self.tag)
        lines = ["## Published %s %s" % (self.repo, self.tag), "", page, "", "| Asset | Size | SHA-256 |", "|---|---|---|"]
        for name in sorted(expected):
            lines.append("| %s | %d | `%s` |" % (name, expected[name]["size"], expected[name]["sha256"]))
        lines += ["", "next: the site PR with update-v2.json and .sig of this release"]
        try:  # the release is public and checked: an unwritable summary does not turn that into a failure
            ghio.summary("\n".join(lines) + "\n")
        except Exception as e:
            _say(ghio.error, "the step summary cannot be written (%s)" % type(e).__name__)


def _say(write, message: str) -> None:
    """A log line: best effort (review v3 finding D). A failed write never skips the re-read, the post-check, the
    rollback or the poll, and never changes the exit code."""
    try:
        write(message)
    except Exception:  # noqa: BLE001
        pass


def run(env: dict, tar: str, manifest_dir: str, gh: GitHub, fetcher, pins: dict, clock=time.monotonic,
        sleep=time.sleep) -> dict:
    return Publisher(env, tar, manifest_dir, gh, fetcher, pins, clock, sleep).run()
