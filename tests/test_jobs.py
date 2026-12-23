"""release.yml's steps, run as written: the build, sign, verify and ship jobs in order, each in a fresh job folder,
against tests/fakebin (fake macOS tools) and the offline fetcher of tests/scriptenv.py.

Each `run:` block runs with the workflow's shell and the step's `env:` (expressions resolved from inputs, needs,
steps and fake secrets); artifacts move only as the upload and download steps name them; the attest step's
subject-path must match exactly the three release files. What these runs cannot do is replaced, and named here:
the fetch step (the job folder gets a copy of the repository as `self/`), the four steps that call the GitHub API
(Plan, One candidate per run, Re-check, Publish: tested in-process with the fake GitHub), the plan job's outputs
(set from the fake world), and the App token (a fake value). The launch check runs and must stop at the one thing
Linux cannot do: run the synthetic Mach-O IME."""
from __future__ import annotations

import base64
import glob
import os
import re
import shutil
import subprocess
import tempfile
import unittest
import urllib.parse

import yaml

from tests import ROOT, world as W
from tests.scriptenv import P12_B64, P12_PASSWORD, P8_B64, ScriptEnv, git_repo
from tests.test_workflows import StrictLoader

FETCH = "Fetch this repository at the run's commit"
API_STEPS = {("plan", "Plan"), ("sign", "One candidate per run"), ("ship", "Re-check"), ("ship", "Publish")}
LAUNCH = ("verify", "Launch check")
SHELL = ["bash", "--noprofile", "--norc", "-euo", "pipefail"]
EXPR = re.compile(r"\$\{\{\s*([^}]*?)\s*\}\}")
FAKE_TOKEN = "FAKE-NOT-A-TOKEN"


def load_release() -> dict:
    with open(os.path.join(ROOT, ".github", "workflows", "release.yml"), encoding="utf-8") as f:
        return yaml.load(f.read(), Loader=StrictLoader)


class Pipeline:
    """One dispatch of release.yml through the fakes."""

    def __init__(self, case: unittest.TestCase, s: ScriptEnv, inputs: dict, secrets: dict, plan_outputs: dict):
        self.case, self.s, self.wf = case, s, load_release()
        self.inputs, self.secrets = inputs, secrets
        self.needs = {"plan": dict(plan_outputs)}
        self.artifacts = os.path.join(s.tmp, "artifacts")
        os.makedirs(self.artifacts)
        self.ran: list = []
        self.temps: dict = {}
        self.base = {k: v for k, v in s.env.items()
                     if k.startswith(("FAKE_", "GIT_CONFIG")) or k in ("PATH", "HOME", "LANG", "TMPDIR")}
        self.base.update(GITHUB_REPOSITORY="MicroZ-LLC/AllInOneIME-release", GITHUB_RUN_ID="4242",
                         GITHUB_RUN_NUMBER="12", GITHUB_RUN_ATTEMPT="1", GITHUB_SHA="f0" * 20,
                         GITHUB_REF="refs/heads/main", GITHUB_REF_TYPE="branch")

    def value(self, expr: str, steps: dict) -> str:
        parts = expr.split(".")
        if parts[0] == "inputs":
            return self.inputs[parts[1]]
        if parts[0] == "secrets":
            return self.secrets[parts[1]]
        if expr == "github.token":
            return FAKE_TOKEN
        if expr == "github.run_number":
            return self.base["GITHUB_RUN_NUMBER"]
        if parts[0] == "needs" and parts[2] == "outputs":
            return self.needs[parts[1]][parts[3]]
        if parts[0] == "steps" and parts[2] == "outputs":
            return steps[parts[1]][parts[3]]
        raise AssertionError("unknown expression " + expr)

    def resolve(self, text, steps: dict):
        if not isinstance(text, str):
            return text
        return EXPR.sub(lambda m: self.value(m.group(1), steps), text)

    def run_job(self, job_id: str) -> str:
        job = self.wf["jobs"][job_id]
        d = tempfile.mkdtemp(prefix=job_id + "-", dir=self.s.tmp)
        shutil.copytree(self.s.self_dir, os.path.join(d, "self"))
        temp = self.temps[job_id] = tempfile.mkdtemp(prefix="runner-temp-", dir=self.s.tmp)
        summary = os.path.join(temp, "summary.md")
        steps: dict = {}
        for step in job["steps"]:
            name = step["name"]
            cond = step.get("if")
            if cond == "runner.environment != 'github-hosted'":
                continue  # these runs are on a GitHub-hosted runner
            self.case.assertIn(cond, (None, "always()"), name)
            if name == FETCH or (job_id, name) in API_STEPS:
                self.ran.append((job_id, name, "replaced"))
                continue
            out: dict = {}
            if "uses" in step:
                self.action(d, step, steps, out)
            else:
                env = dict(self.base, RUNNER_TEMP=temp, GITHUB_STEP_SUMMARY=summary,
                           GITHUB_OUTPUT=os.path.join(temp, "output-%d" % len(self.ran)))
                env.update({k: self.resolve(v, steps) for k, v in (step.get("env") or {}).items()})
                script = os.path.join(temp, "step-%d.sh" % len(self.ran))
                with open(script, "w", encoding="utf-8") as f:
                    f.write(step["run"])
                p = subprocess.run(SHELL + [script], cwd=d, env=env, stdout=subprocess.PIPE,
                                   stderr=subprocess.STDOUT, universal_newlines=True)
                if (job_id, name) == LAUNCH:  # wired up (VERSION, verify's tree), but the IME is no program here
                    self.case.assertEqual(p.returncode, 1, p.stdout)
                    self.case.assertIn("the IME did not run", p.stdout)
                else:
                    self.case.assertEqual(p.returncode, 0, "%s / %s:\n%s" % (job_id, name, p.stdout[-3000:]))
                if os.path.exists(env["GITHUB_OUTPUT"]):
                    with open(env["GITHUB_OUTPUT"], encoding="ascii") as f:
                        for line in f:
                            k, _, v = line.rstrip("\n").partition("=")
                            out[k] = v
            self.ran.append((job_id, name, "ran"))
            if "id" in step:
                steps[step["id"]] = out
        self.needs[job_id] = {k: self.resolve(v, steps) for k, v in (job.get("outputs") or {}).items()}
        return d

    def action(self, d: str, step: dict, steps: dict, out: dict) -> None:
        uses, w = step["uses"].split("@")[0], step.get("with") or {}
        if uses == "actions/upload-artifact":
            path = os.path.join(d, w["path"])
            self.case.assertTrue(os.path.isfile(path) and not os.path.islink(path), w["path"])
            self.case.assertEqual(os.path.basename(path), w["name"])  # archive: false names it after the file
            self.case.assertFalse(os.path.exists(os.path.join(self.artifacts, w["name"])), "overwrite: false")
            shutil.copy(path, os.path.join(self.artifacts, w["name"]))
        elif uses == "actions/download-artifact":
            dest = os.path.join(d, w["path"])
            os.makedirs(dest, exist_ok=True)
            shutil.copy(os.path.join(self.artifacts, w["name"]), os.path.join(dest, w["name"]))
        elif uses == "actions/attest-build-provenance":
            found = sorted(os.path.relpath(p, d) for p in glob.glob(os.path.join(d, w["subject-path"])))
            self.case.assertEqual(found, ["out/release/AllInOneIME-0.7.9-update.zip",
                                          "out/release/AllInOneIME-0.7.9.dmg", "out/release/sign-info.json"])
        elif uses == "actions/create-github-app-token":
            self.case.assertEqual(self.resolve(w["client-id"], steps), "Iv1.testclient")
            self.case.assertEqual(self.resolve(w["private-key"], steps), self.secrets["RELEASE_APP_PRIVATE_KEY"])
            out["token"] = FAKE_TOKEN
        else:
            raise AssertionError("unknown action " + uses)


class ReleaseJobs(unittest.TestCase):
    """build -> sign -> verify -> ship (to the App token), as release.yml runs them."""

    def test_the_jobs_run_as_written(self):
        devdir = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, devdir, True)
        priv, pub = W.test_key()

        def pins_over(p):
            p["xcode"]["developer_dir"] = devdir
            p["manifest_public_key"] = base64.b64encode(pub).decode("ascii")
        s = ScriptEnv(pins_over=pins_over)
        self.addCleanup(s.cleanup)
        remotes = os.path.join(s.tmp, "remotes")
        r = git_repo(os.path.join(remotes, "AllInOneIME.git"))
        c = git_repo(os.path.join(remotes, "AllInOneIME-Core.git"))
        s.env.update({"GIT_CONFIG_COUNT": "1", "GIT_CONFIG_KEY_0": "url.file://%s/.insteadOf" % remotes,
                      "GIT_CONFIG_VALUE_0": "https://github.com/MicroZ-LLC/",
                      "FAKE_CORE_REPO": os.path.join(remotes, "AllInOneIME-Core.git"), "FAKE_CORE_SHA": c})
        # The network the ship job reads: the changelogs at R and the live manifest (0.7.8, signed).
        en, zh = W.changelogs("0.7.9")
        for path, data in (("CHANGELOG.md", en), ("CHANGELOG.zh-CN.md", zh)):
            s.serve("https://raw.githubusercontent.com/MicroZ-LLC/AllInOneIME/%s/%s" % (r, urllib.parse.quote(path)),
                    data)
        live, sig = W.live_manifest(s.pins)
        s.serve(s.pins["manifest_url"], live)
        s.serve(s.pins["manifest_url"] + ".sig", sig)

        secrets = {"DEVID_P12_BASE64": P12_B64, "DEVID_P12_PASSWORD": P12_PASSWORD, "NOTARY_KEY_P8_BASE64": P8_B64,
                   "UPDATE_MANIFEST_KEY": base64.b64encode(priv).decode("ascii"),
                   "RELEASE_APP_PRIVATE_KEY": "FAKE-NOT-A-KEY"}
        plan = {"version": "0.7.9", "commit": r, "core": c, "build": "37", "prev_version": "0.7.8",
                "prev_build": "36", "dmg_name": "AllInOneIME-0.7.9.dmg", "zip_name": "AllInOneIME-0.7.9-update.zip",
                "min_system": "14.0"}
        p = Pipeline(self, s, {"version": "0.7.9", "commit": r}, secrets, plan)
        p.run_job("build")
        self.assertRegex(p.needs["build"]["parts_sha256"], r"^[0-9a-f]{64}$")
        sign_dir = p.run_job("sign")
        self.assertEqual(sorted(p.needs["sign"]), sorted(p.wf["jobs"]["sign"]["outputs"]))
        self.assertNotIn("release-keychain", os.listdir(p.temps["sign"]))  # the Clean up step ran
        self.assertTrue(os.path.isdir(os.path.join(sign_dir, "work", "parts")))
        p.run_job("verify")
        ship_dir = p.run_job("ship")
        with open(os.path.join(ship_dir, "out", "manifest", "update-v2.json"), "rb") as f:
            self.assertIn(b'"version" : "0.7.9"', f.read())
        self.assertTrue(os.path.isfile(os.path.join(ship_dir, "out", "manifest", "update-v2.json.sig")))
        self.assertEqual(sorted(os.listdir(p.artifacts)), ["parts.tar", "signed.tar"])
        replaced = sorted((j, n) for j, n, how in p.ran if how == "replaced")
        self.assertEqual(replaced, sorted([("build", FETCH), ("sign", FETCH), ("sign", "One candidate per run"),
                                           ("verify", FETCH), ("ship", FETCH), ("ship", "Re-check"),
                                           ("ship", "Publish")]))
        self.assertIn(("verify", "Launch check", "ran"), p.ran)


if __name__ == "__main__":
    unittest.main()
