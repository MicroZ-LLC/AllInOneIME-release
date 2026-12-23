#!/usr/bin/env python3
"""onscreen.py: install a release candidate on this Mac the way a user does, after proving where it came from.

    onscreen.py install <version> --run <id> [--verify-only]

Steps (delta section 9): the run is a main workflow_dispatch run of release.yml titled
`release <version> run <n> @ <R>`, the newest one for <version>, and its sign job succeeded; its one artifact
signed.tar is downloaded and checked (signed-tar-check); the dmg, the zip and sign-info.json each verify with
`gh attestation verify` (release.yml on main, a GitHub-hosted runner, this run); sign-info.json names this run,
the version, R and the C that Package.swift at R pins, and is not a dry run. --verify-only stops there. Else the
dmg is attached read-only, the installer's CDHash checked, the installer opened; after it quits, the installed IME's
and Settings' CDHashes must equal sign-info.json. Exit codes: 0 done, 1 refused, 2 bad usage, 10 unexpected.
"""
from __future__ import annotations

import argparse
import glob
import os
import plistlib
import re
import shutil
import stat
import subprocess
import sys
import tempfile

HERE = os.path.dirname(os.path.abspath(__file__))
SCRIPTS = os.path.join(os.path.dirname(HERE), "scripts")
if SCRIPTS not in sys.path:
    sys.path.insert(0, SCRIPTS)

from relcore import pins as pinsmod, plan, signedtar, strictjson  # noqa: E402
from relcore.errors import UNEXPECTED, USAGE, Refusal, usage  # noqa: E402
from relcore.github import GhCliTransport, GitHub  # noqa: E402
from relcore.versions import check_version, parse_run_title  # noqa: E402

WORKFLOW = ".github/workflows/release.yml"
SIGN_JOB = "sign"
ARTIFACT = "signed.tar"
RUN_ID = re.compile(r"[1-9][0-9]{0,19}")
CDHASH = re.compile(r"CDHash=([0-9a-f]{40})")
FORMAT_UNKNOWN = "attestation format unknown; probe P6"
# GUESS (IMPLEMENT.md 6.7): the installer's target folders. If it installs elsewhere this tool refuses.
IME_DIR = ("Library", "Input Methods")
SETTINGS_APP = ("Applications", "AllInOneIME Settings.app")


class Runner:
    """Runs a command given as an argument list (never a shell): (exit status, standard output)."""

    def run(self, cmd: list, merge_stderr: bool = False) -> tuple:
        proc = subprocess.run(cmd, stdout=subprocess.PIPE, stderr=subprocess.STDOUT if merge_stderr else subprocess.PIPE,
                              stdin=subprocess.DEVNULL, universal_newlines=True)
        return proc.returncode, proc.stdout


class Onscreen:
    def __init__(self, gh: GitHub, runner, pins: dict, home: str):
        self.gh, self.runner, self.pins, self.home = gh, runner, pins, home
        self.repo = pins["repos"]["release"]

    def must(self, cmd: list, what: str, merge_stderr: bool = False) -> str:
        code, out = self.runner.run(cmd, merge_stderr)
        if code != 0:
            raise Refusal("%s failed (exit %s)" % (what, code))
        return out

    # 2. The run ---------------------------------------------------------------
    def check_run(self, version: str, run_id: str) -> dict:
        run = self.gh.workflow_run(self.repo, run_id)
        parsed = parse_run_title(run.get("display_title"))
        number = run.get("run_number")
        if str(run.get("id")) != run_id or run.get("path") != WORKFLOW or run.get("head_branch") != "main" \
                or run.get("event") != "workflow_dispatch":
            raise Refusal("run %s is not a main workflow_dispatch run of %s" % (run_id, WORKFLOW))
        if parsed is None or parsed[0] != version or type(number) is not int or parsed[1] != number:
            raise Refusal("run %s is not titled 'release %s run <its number> @ <R>'" % (run_id, version))
        created = run.get("created_at")
        if not isinstance(created, str) or not re.match(r"[0-9]{4}-[0-9]{2}-[0-9]{2}T", created):
            raise Refusal("run %s has no creation time" % run_id)
        for w in self.gh.workflow_runs(self.repo, workflow="release.yml", created=">=" + created[:10]):
            other = parse_run_title(w.get("display_title"))
            n = w.get("run_number")
            if str(w.get("id")) != run_id and (other is None or other[0] == version) \
                    and (type(n) is not int or n > number):
                raise Refusal("a newer release.yml run exists for %s (run %s): install that one" % (version, n))
        jobs = [j for j in self.gh.run_jobs_all(self.repo, run_id) if j.get("name") == SIGN_JOB]
        attempts = [j.get("run_attempt") for j in jobs]
        if not jobs or not all(type(a) is int for a in attempts):
            raise Refusal("run %s has no sign job" % run_id)
        latest = [j for j in jobs if j["run_attempt"] == max(attempts)]
        if len(latest) != 1 or latest[0].get("conclusion") != "success":
            raise Refusal("the sign job of run %s (its latest attempt) did not succeed" % run_id)
        print("run %s: release %s run %d @ %s" % (run_id, version, number, parsed[2]))
        return {"number": number, "commit": parsed[2], "attempt": max(attempts)}

    # 3. The one artifact ------------------------------------------------------
    def download(self, run_id: str, work: str) -> str:
        arts = [a for a in self.gh.run_artifacts(self.repo, run_id) if a.get("name") == ARTIFACT]
        if len(arts) != 1:
            raise Refusal("run %s has %d artifacts named %s, not exactly one" % (run_id, len(arts), ARTIFACT))
        if arts[0].get("expired") is not False:
            raise Refusal("the %s artifact of run %s has expired" % (ARTIFACT, run_id))
        dl = os.path.join(work, "download")
        os.mkdir(dl, 0o700)
        self.must(["gh", "run", "download", run_id, "-R", self.repo, "-n", ARTIFACT, "--dir", dl], "gh run download")
        path = os.path.join(dl, ARTIFACT)
        if os.listdir(dl) != [ARTIFACT] or not stat.S_ISREG(os.lstat(path).st_mode):
            raise Refusal("gh run download did not give exactly one regular file %s" % ARTIFACT)
        return path

    # 5. Attestations ----------------------------------------------------------
    def attest(self, path: str, run_id: str, attempt: int) -> None:
        """The attestation must come from the successful sign attempt itself."""
        name = os.path.basename(path)
        out = self.must(["gh", "attestation", "verify", path, "--repo", self.repo,
                         "--signer-workflow", "%s/%s" % (self.repo, WORKFLOW), "--source-ref", "refs/heads/main",
                         "--deny-self-hosted-runners", "--format", "json"], "gh attestation verify of " + name)
        try:
            doc = strictjson.loads(out)
        except ValueError:
            raise Refusal("%s: %s" % (FORMAT_UNKNOWN, name))
        if not isinstance(doc, list) or not doc:
            raise Refusal("%s: %s" % (FORMAT_UNKNOWN, name))
        want = re.compile(r"https://github\.com/%s/actions/runs/%s/attempts/%d"
                          % (re.escape(self.repo), run_id, attempt))
        for item in doc:
            node = item
            for key in ("verificationResult", "signature", "certificate", "runInvocationURI"):
                node = node.get(key) if isinstance(node, dict) else None
            if not isinstance(node, str):
                raise Refusal("%s: %s" % (FORMAT_UNKNOWN, name))
            if not want.fullmatch(node):
                raise Refusal("the attestation of %s names another run or attempt" % name)
        print("attestation OK: %s (run %s)" % (name, run_id))

    def verify(self, version: str, run_id: str, work: str) -> dict:
        run = self.check_run(version, run_id)
        tar = self.download(run_id, work)
        got = signedtar.check(tar, None, version, os.path.join(work, "signed"), self.pins)
        for key in ("dmg", "zip", "sign_info"):
            self.attest(got[key], run_id, run["attempt"])
        info = got["info"]  # its schema check (signedtar.check) already refused dry_run other than false
        if info["run_id"] != int(run_id) or info["commit"] != run["commit"]:
            raise Refusal("sign-info.json does not name run %s and its commit" % run_id)
        if info["run_attempt"] != run["attempt"]:
            raise Refusal("sign-info.json names another attempt than the successful sign attempt %d" % run["attempt"])
        if info["core"] != self.core_at(run["commit"]):
            raise Refusal("sign-info.json's core is not the core that Package.swift at R pins")
        print("sign-info.json OK: %s build %s, R %s" % (version, info["build"], info["commit"]))
        return dict(got, number=run["number"])

    def core_at(self, r: str) -> str | None:
        """C as R pins it (SPEC 3.4 item 4), read like plan item 4 reads Package.swift; None if it cannot be read."""
        data = self.gh.file_at(self.pins["repos"]["app"], self.pins["source_files"]["package_swift"], r)
        try:
            text = data.decode("utf-8") if isinstance(data, bytes) else None
        except UnicodeDecodeError:
            return None

        class Quiet(plan.Findings):  # the problems are not printed: one refusal says it
            def fail(self, message: str, code: int = 1) -> None:
                self.problems.append(message)
        found = Quiet()
        core = plan.core_from_package(text, found)
        return None if found.problems else core

    # 7. Install ---------------------------------------------------------------
    def cdhash(self, app: str) -> str:
        out = self.must(["codesign", "-dvvv", app], "codesign -dvvv", merge_stderr=True)  # -d prints to stderr
        found = [m.group(1) for m in map(CDHASH.fullmatch, out.split("\n")) if m]
        if len(found) != 1:
            raise Refusal("codesign printed no single CDHash for %s" % os.path.basename(app))
        return found[0]

    def find_ime(self) -> str:
        bundle_id = self.pins["bundles"]["ime"]["bundle_id"]
        hits = []
        for app in sorted(glob.glob(os.path.join(glob.escape(os.path.join(self.home, *IME_DIR)), "*.app"))):
            try:
                with open(os.path.join(app, "Contents", "Info.plist"), "rb") as f:
                    if plistlib.load(f).get("CFBundleIdentifier") == bundle_id:
                        hits.append(app)
            except Exception:
                continue
        if len(hits) != 1:
            raise Refusal("found %d installed input methods with %s, not one" % (len(hits), bundle_id))
        return hits[0]

    def install(self, version: str, got: dict) -> None:
        want = got["info"]["cdhashes"]
        out = self.must(["hdiutil", "attach", "-nobrowse", "-readonly", "-plist", got["dmg"]], "hdiutil attach")
        try:
            ents = plistlib.loads(out.encode("utf-8")).get("system-entities")
            points = [e["mount-point"] for e in ents if isinstance(e, dict) and e.get("mount-point")]
        except Exception:
            points = []
        if len(points) != 1 or not isinstance(points[0], str):
            raise Refusal("hdiutil attach did not report one mount point")
        mount = points[0]
        ok = False
        try:
            installer = os.path.join(mount, os.path.basename(self.pins["bundles"]["installer"]["path"]))
            if self.cdhash(installer) != want["installer"]:
                raise Refusal("the installer's CDHash is not sign-info.json's")
            self.must(["open", "-W", installer], "open -W the installer")
            settings = os.path.join(self.home, *SETTINGS_APP)
            if not os.path.isdir(settings) or os.path.islink(settings):
                raise Refusal("the Settings app is not at ~/%s" % "/".join(SETTINGS_APP))
            for label, app in (("ime", self.find_ime()), ("settings", settings)):
                if self.cdhash(app) != want[label]:
                    raise Refusal("the installed %s's CDHash is not sign-info.json's" % label)
            ok = True
        finally:
            detached = self.runner.run(["hdiutil", "detach", mount])[0] == 0 or \
                self.runner.run(["hdiutil", "detach", "-force", mount])[0] == 0
            if not detached:
                print("could not detach %s" % mount, file=sys.stderr)
                if ok:
                    raise Refusal("the dmg could not be detached")
        print("Installed AllInOneIME %s (build %s) from run %d." % (version, got["info"]["build"], got["number"]))


def main(argv=None, gh: GitHub | None = None, runner=None, pins: dict | None = None, home: str | None = None) -> int:
    ap = argparse.ArgumentParser(prog="onscreen.py", description=__doc__.split("\n\n")[0])
    sub = ap.add_subparsers(dest="command", metavar="install")
    p = sub.add_parser("install", help="verify and install a release candidate")
    p.add_argument("version")
    p.add_argument("--run", required=True, help="the release.yml run's ID")
    p.add_argument("--verify-only", action="store_true")
    try:
        args = ap.parse_args(argv)
    except SystemExit as e:
        return USAGE if e.code else 0
    if args.command != "install":
        ap.print_usage(sys.stderr)
        return USAGE
    try:
        version = check_version(args.version, "the version")  # rule 4.10: before any command
        if not isinstance(args.run, str) or not RUN_ID.fullmatch(args.run):
            raise usage("--run is not a run ID")
        if gh is None:
            if shutil.which("gh") is None:
                raise usage("gh is not on PATH")
            gh = GitHub(GhCliTransport())
        tool = Onscreen(gh, runner or Runner(), pins or pinsmod.load(), home or os.path.expanduser("~"))
        work = tempfile.mkdtemp(prefix="onscreen-")
        try:
            got = tool.verify(version, args.run, work)
            if args.verify_only:
                print("verify-only: not installing")
                return 0
            tool.install(version, got)
        finally:
            shutil.rmtree(work, ignore_errors=True)
        return 0
    except Refusal as e:
        print("refused: " + e.message, file=sys.stderr)
        return e.code
    except Exception as e:  # noqa: BLE001 - never print a traceback with local paths or data
        print("unexpected error: %s" % type(e).__name__, file=sys.stderr)
        return UNEXPECTED


if __name__ == "__main__":
    sys.exit(main())
