"""Delta section 3: the exact structure of release.yml and test.yml (PyYAML reads the key `on` as True)."""
from __future__ import annotations

import contextlib
import io
import json
import os
import re
import subprocess
import tempfile
import unittest
from unittest import mock

import yaml

from tests import ACTIONLINT_IMAGE, ROOT, docker_image_ready

WF_DIR = os.path.join(ROOT, ".github", "workflows")
NAMES = ("release.yml", "test.yml")


class StrictLoader(yaml.SafeLoader):
    """Rule 11: a YAML loader that refuses duplicate keys."""

    def construct_mapping(self, node, deep=False):
        seen = set()
        for key_node, _ in node.value:
            key = self.construct_object(key_node, deep=deep)
            if key in seen:
                raise yaml.constructor.ConstructorError(None, None, "duplicate key %r" % (key,), key_node.start_mark)
            seen.add(key)
        return super().construct_mapping(node, deep=deep)


def raw(name: str) -> str:
    with open(os.path.join(WF_DIR, name), encoding="utf-8") as f:
        return f.read()


def load(name: str) -> dict:
    return yaml.load(raw(name), Loader=StrictLoader)


WF = {n: load(n) for n in NAMES}
REL = WF["release.yml"]["jobs"]

PINS = {
    "actions/checkout": ("3d3c42e5aac5ba805825da76410c181273ba90b1", "v7.0.1"),
    "actions/upload-artifact": ("cf430e030ddbb5b0abf93d22962f4752f3646cd9", "v7.0.2"),
    "actions/download-artifact": ("9000827ccba6bdab643e8b6fd33ac0654aef8333", "v8.0.2"),
    "actions/attest-build-provenance": ("4d101475d8b20a2381f78447822ac1eab6504dd8", "v4.2.2"),
    "actions/create-github-app-token": ("f418cff399f7aef4c2f0ad47e25ca7a6abbdd6fc", "v3.4.0"),
}
FORBIDDEN_IN_RUN = re.compile(r"\$\{\{\s*(inputs|github\.event|needs\.|secrets\.|vars\.|steps\.)")
REL_PY = "python3 -E -s self/scripts/rel.py"
REL_COMMANDS = ("plan", "buildinfo", "parts", "sign-list", "entitlements-check", "info-check", "sign-info",
                "filelist-diff", "one-candidate", "signed-tar-check", "manifest-build", "ed25519-verify", "publish",
                "pins-get", "set-output")

# ---------------------------------------------------------------------------------------------------------------
# The expected release.yml, written from the delta's table and step lists.

FETCH_NAME = "Fetch this repository at the run's commit"
FETCH_TEXT = """      - name: Fetch this repository at the run's commit
        run: |
          git init -q self
          git -C self fetch -q --depth 1 --no-tags "https://github.com/${GITHUB_REPOSITORY}.git" "${GITHUB_SHA}"
          git -C self checkout -q --detach FETCH_HEAD
          test "$(git -C self rev-parse HEAD)" = "${GITHUB_SHA}"
"""
FETCH = yaml.safe_load(FETCH_TEXT)[0]
HOSTED = {"name": "GitHub-hosted runners only", "if": "runner.environment != 'github-hosted'", "run": "exit 1"}
GUARD = {"name": "One build per run",
         "run": 'if [ "${GITHUB_RUN_ATTEMPT}" != 1 ]; then echo "::error::A rebuild is a new dispatch. '
                'Dispatch release.yml again."; exit 1; fi\n'}
UPLOAD = "actions/upload-artifact@" + PINS["actions/upload-artifact"][0]
DOWNLOAD = "actions/download-artifact@" + PINS["actions/download-artifact"][0]

PLAN_SOURCE = {"VERSION": "version", "R": "commit", "C": "core", "BUILD": "build", "PREV_VERSION": "prev_version",
               "MIN_SYSTEM": "min_system"}
SIGN_SOURCE = {"SIGNED_TAR_SHA256": "signed_tar_sha256", "DMG_SHA256": "dmg_sha256", "DMG_SIZE": "dmg_size",
               "ZIP_SHA256": "zip_sha256", "ZIP_SIZE": "zip_size", "SIGN_INFO_SHA256": "sign_info_sha256",
               "SIGN_INFO_SIZE": "sign_info_size", "IME_CDHASH": "ime_cdhash", "SETTINGS_CDHASH": "settings_cdhash",
               "INSTALLER_CDHASH": "installer_cdhash", "SIGNED_AT": "signed_at"}
SECRETS = {"DEVID_P12_BASE64", "DEVID_P12_PASSWORD", "NOTARY_KEY_P8_BASE64", "UPDATE_MANIFEST_KEY",
           "RELEASE_APP_PRIVATE_KEY"}


def env_of(*names: str, extra: dict | None = None) -> dict:
    """Env in the given order: plan values from needs.plan, hashes from needs.sign, secrets from secrets."""
    out = {}
    for name in names:
        if name in PLAN_SOURCE:
            out[name] = "${{ needs.plan.outputs.%s }}" % PLAN_SOURCE[name]
        elif name in SIGN_SOURCE:
            out[name] = "${{ needs.sign.outputs.%s }}" % SIGN_SOURCE[name]
        elif name in SECRETS:
            out[name] = "${{ secrets.%s }}" % name
        elif name == "GH_TOKEN":
            out[name] = "${{ github.token }}"
        else:
            raise KeyError(name)
    out.update(extra or {})
    return out


def upload(name: str, path: str) -> dict:
    return {"name": "Upload " + name, "uses": UPLOAD,
            "with": {"name": name, "path": path, "archive": False, "retention-days": 30,
                     "if-no-files-found": "error", "overwrite": False}}


def download(name: str) -> dict:
    return {"name": "Download " + name, "uses": DOWNLOAD, "with": {"name": name, "path": "in/"}}


def outputs(step_id: str, names) -> dict:
    return {n: "${{ steps.%s.outputs.%s }}" % (step_id, n) for n in names}


PLAN_OUTPUTS = ["version", "commit", "core", "build", "prev_version", "prev_build", "dmg_name", "zip_name",
                "min_system"]
SIGN_OUTPUTS = ["signed_tar_sha256", "dmg_sha256", "dmg_size", "zip_sha256", "zip_size", "sign_info_sha256",
                "sign_info_size", "ime_cdhash", "settings_cdhash", "installer_cdhash", "notary_id", "signed_at"]

# (job, needs, runs-on, environment, permissions, timeout, concurrency): the delta's table, row by row.
TABLE = [
    ("plan", None, "ubuntu-24.04", None, {"contents": "read", "actions": "read"}, 15, None),
    ("build", ["plan"], "xcode-27", None, {}, 150, None),
    ("sign", ["plan", "build"], "xcode-27", "1-sign-rc",
     {"id-token": "write", "attestations": "write", "actions": "read"}, 120, None),
    ("verify", ["plan", "sign"], "xcode-27", None, {}, 40, None),
    ("ship", ["plan", "sign", "verify"], "ubuntu-24.04", "2-ship-to-all-users", {"actions": "read"}, 45,
     {"group": "ship", "cancel-in-progress": False}),
]

STEPS = {
    "plan": [
        FETCH,
        {"name": "Plan", "id": "plan",
         "env": {"INPUT_VERSION": "${{ inputs.version }}", "INPUT_COMMIT": "${{ inputs.commit }}",
                 "GH_TOKEN": "${{ github.token }}"},
         "run": REL_PY + " plan --stage plan"},
    ],
    "build": [
        GUARD,
        FETCH,
        {"name": "Build", "id": "build", "env": env_of("VERSION", "R", "C", "BUILD"), "run": "self/scripts/build.sh"},
        upload("parts.tar", "out/parts.tar"),
    ],
    "sign": [
        HOSTED,
        FETCH,
        {"name": "One candidate per run", "env": env_of("GH_TOKEN"), "run": REL_PY + " one-candidate"},
        download("parts.tar"),
        {"name": "Check the parts",
         "env": env_of(extra={"PARTS_SHA256": "${{ needs.build.outputs.parts_sha256 }}",
                              **env_of("VERSION", "BUILD", "R", "C")}),
         "run": "mkdir work\n" + REL_PY + ' parts --tar in/parts.tar --expect-sha256 "$PARTS_SHA256" '
                                          '--version "$VERSION" --build "$BUILD" --commit "$R" --core "$C" '
                                          '--out work/parts\n'},
        {"name": "Sign", "id": "sign",
         "env": env_of("DEVID_P12_BASE64", "DEVID_P12_PASSWORD", "NOTARY_KEY_P8_BASE64", "VERSION", "BUILD", "R", "C"),
         "run": "self/scripts/sign.sh --parts work/parts --out out"},
        {"name": "Attest", "uses": "actions/attest-build-provenance@" + PINS["actions/attest-build-provenance"][0],
         "with": {"subject-path": "out/release/*"}},
        {"name": "Clean up", "if": "always()", "run": "self/scripts/keychain.sh delete"},
        upload("signed.tar", "out/signed.tar"),
    ],
    "verify": [
        FETCH,
        download("signed.tar"),
        {"name": "Verify",
         "env": env_of("SIGNED_TAR_SHA256", "VERSION", "BUILD", "PREV_VERSION", "R", "C", "DMG_SHA256",
                       "ZIP_SHA256", "SIGN_INFO_SHA256", "IME_CDHASH", "SETTINGS_CDHASH", "INSTALLER_CDHASH"),
         "run": "self/scripts/verify.sh"},
        {"name": "Launch check", "env": env_of("VERSION"), "run": "self/scripts/launch-check.sh"},
    ],
    "ship": [
        HOSTED,
        FETCH,
        {"name": "Re-check", "env": env_of("GH_TOKEN", "VERSION", "R", "C", "BUILD"),
         "run": REL_PY + " plan --stage ship"},
        download("signed.tar"),
        {"name": "Build the manifest",
         "env": env_of("SIGNED_TAR_SHA256", "ZIP_SHA256", "ZIP_SIZE", "VERSION", "BUILD", "R", "MIN_SYSTEM",
                       "SIGNED_AT"),
         "run": REL_PY + " manifest-build --tar in/signed.tar --out out/manifest"},
        {"name": "Sign the manifest", "env": env_of("UPDATE_MANIFEST_KEY"),
         "run": "self/scripts/sign-manifest.sh out/manifest"},
        {"name": "App client ID", "id": "clientid",
         "run": 'if ! client_id="$(%s pins-get release_app.client_id)"; then printf \'%%s\\n\' "$client_id"; '
                'exit 2; fi\n%s set-output client_id "$client_id"\n' % (REL_PY, REL_PY)},
        {"name": "App token", "id": "app",
         "uses": "actions/create-github-app-token@" + PINS["actions/create-github-app-token"][0],
         "with": {"client-id": "${{ steps.clientid.outputs.client_id }}",
                  "private-key": "${{ secrets.RELEASE_APP_PRIVATE_KEY }}", "owner": "MicroZ-LLC",
                  "repositories": "AllInOneIME", "permission-contents": "write", "permission-workflows": "write"}},
        {"name": "Publish",
         "env": env_of(extra={"GH_TOKEN": "${{ steps.app.outputs.token }}",
                              **env_of("VERSION", "R", "C", "BUILD", "PREV_VERSION", "SIGNED_TAR_SHA256", "DMG_SHA256",
                                       "DMG_SIZE", "ZIP_SHA256", "ZIP_SIZE", "SIGN_INFO_SHA256", "SIGN_INFO_SIZE")}),
         "run": REL_PY + " publish --tar in/signed.tar --manifest-dir out/manifest"},
    ],
}
OUTPUTS = {
    "plan": outputs("plan", PLAN_OUTPUTS),
    "build": outputs("build", ["parts_sha256", "parts_size"]),
    "sign": outputs("sign", SIGN_OUTPUTS),
}

# The secret-to-step map and the github.token steps (exact).
SECRET_STEPS = {("sign", "Sign"): {"DEVID_P12_BASE64", "DEVID_P12_PASSWORD", "NOTARY_KEY_P8_BASE64"},
                ("ship", "Sign the manifest"): {"UPDATE_MANIFEST_KEY"},
                ("ship", "App token"): {"RELEASE_APP_PRIVATE_KEY"}}
GITHUB_TOKEN_STEPS = {("plan", "Plan"), ("sign", "One candidate per run"), ("ship", "Re-check")}


def jobs():
    for name in NAMES:
        for job_id, job in WF[name]["jobs"].items():
            yield name, job_id, job


def steps():
    for name, job_id, job in jobs():
        for i, step in enumerate(job.get("steps", [])):
            yield name, job_id, i, step


def text_of(obj) -> str:
    return yaml.safe_dump(obj, sort_keys=True, allow_unicode=True)


class Loader(unittest.TestCase):
    """Rule 11."""

    def test_duplicate_keys_are_refused(self):
        with self.assertRaises(yaml.constructor.ConstructorError):
            yaml.load("a: 1\nb: 2\na: 3\n", Loader=StrictLoader)
        with self.assertRaises(yaml.constructor.ConstructorError):
            yaml.load("jobs:\n  x:\n    env: {A: 1, A: 2}\n", Loader=StrictLoader)
        self.assertEqual(yaml.load("a: 1\nb: {c: 2}\n", Loader=StrictLoader), {"a": 1, "b": {"c": 2}})


class Files(unittest.TestCase):
    def test_the_two_workflows_and_nothing_else(self):
        self.assertEqual(sorted(os.listdir(WF_DIR)), sorted(NAMES))

    def test_no_vars_anywhere(self):
        for name in NAMES:
            self.assertNotIn("vars.", raw(name), name)

    def test_no_forbidden_trigger_or_feature(self):
        for name in NAMES:
            text = raw(name)
            for word in ("workflow_call", "pull_request_target", "issue_comment", "workflow_run", "inherit",
                         "GITHUB_TOKEN", "failure()", "cancelled()", "success()", "continue-on-error"):
                self.assertNotIn(word, text, name)


class ReleaseTop(unittest.TestCase):
    def test_header(self):
        wf = WF["release.yml"]
        self.assertEqual(list(wf), ["name", "run-name", True, "permissions", "defaults", "jobs"])
        self.assertEqual(wf["name"], "Release")
        self.assertEqual(wf["run-name"], "release ${{ inputs.version }} run ${{ github.run_number }} @ "
                                         "${{ inputs.commit }}")
        self.assertEqual(wf[True], {"workflow_dispatch": {"inputs": {
            "version": {"description": "Version, for example 0.7.9", "required": True, "type": "string"},
            "commit": {"description": "R: the app's release commit (40 hex)", "required": True, "type": "string"},
        }}})
        self.assertEqual(wf["permissions"], {})
        self.assertEqual(wf["defaults"], {"run": {"shell": "bash --noprofile --norc -euo pipefail {0}"}})

    def test_jobs_in_order(self):
        self.assertEqual(list(REL), [row[0] for row in TABLE])


class Table(unittest.TestCase):
    """The delta's job table, column by column."""

    def test_each_row(self):
        for job_id, needs, runs_on, environment, perms, timeout, concurrency in TABLE:
            with self.subTest(job_id):
                job = REL[job_id]
                self.assertEqual(job.get("needs"), needs)
                self.assertEqual(job["runs-on"], runs_on)
                self.assertEqual(job.get("environment"), environment)
                self.assertEqual(job["permissions"], perms)
                self.assertEqual(job["timeout-minutes"], timeout)
                self.assertEqual(job.get("concurrency"), concurrency)

    def test_pins_match_the_workflow(self):
        """The workflow cannot read pins.json; these pins document it and must agree with it."""
        with open(os.path.join(ROOT, "pins.json"), encoding="utf-8") as f:
            pins = json.load(f)
        mac = sorted({REL[j]["runs-on"] for j in REL if REL[j]["runs-on"] != "ubuntu-24.04"})
        self.assertEqual(mac, [pins["xcode"]["runs_on"]])
        uploads = [s["with"] for j in REL.values() for s in j["steps"] if s.get("uses") == UPLOAD]
        self.assertEqual(len(uploads), 2)
        for w in uploads:
            self.assertEqual(w["retention-days"], pins["artifact_retention_days"])

    def test_no_other_job_keys(self):
        allowed = {"needs", "runs-on", "environment", "permissions", "timeout-minutes", "concurrency", "outputs",
                   "steps"}
        for name, job_id, job in jobs():
            self.assertLessEqual(set(job), allowed, "%s %s" % (name, job_id))
        for name in NAMES:
            self.assertNotIn("concurrency", WF[name])
            self.assertNotIn("env", WF[name])

    def test_steps_exactly(self):
        for job_id, want in STEPS.items():
            with self.subTest(job_id):
                self.assertEqual(REL[job_id]["steps"], want)
                # The env order is the delta's order too.
                for got, exp in zip(REL[job_id]["steps"], want):
                    self.assertEqual(list(got.get("env", {})), list(exp.get("env", {})), exp["name"])

    def test_outputs_exactly(self):
        for job_id in REL:
            self.assertEqual(REL[job_id].get("outputs"), OUTPUTS.get(job_id), job_id)
            if job_id in OUTPUTS:
                self.assertEqual(list(REL[job_id]["outputs"]), list(OUTPUTS[job_id]), job_id)

    def test_ship_order(self):
        self.assertEqual([s["name"] for s in REL["ship"]["steps"]],
                         ["GitHub-hosted runners only", FETCH_NAME, "Re-check", "Download signed.tar",
                          "Build the manifest", "Sign the manifest", "App client ID", "App token", "Publish"])

    def test_launch_check_is_the_last_verify_step(self):
        self.assertEqual(REL["verify"]["steps"][-1]["name"], "Launch check")
        self.assertEqual(REL["verify"]["steps"][-1]["run"], "self/scripts/launch-check.sh")


class Rules(unittest.TestCase):
    """Rules that hold whatever the table says: a drift in one place is caught twice."""

    def test_only_ifs(self):
        ifs = [(job_id, step["name"], step["if"]) for _, job_id, _, step in steps() if "if" in step]
        self.assertEqual(ifs, [("sign", HOSTED["name"], HOSTED["if"]), ("sign", "Clean up", "always()"),
                               ("ship", HOSTED["name"], HOSTED["if"])])
        self.assertEqual(raw("release.yml").count("if:"), 3)
        self.assertEqual(raw("test.yml").count("if:"), 0)

    def test_hosted_first_in_environment_jobs(self):
        for name, job_id, job in jobs():
            if "environment" in job:
                self.assertEqual(job["steps"][0], HOSTED, job_id)

    def test_fetch_in_every_release_job(self):
        for job_id, job in REL.items():
            self.assertEqual([s for s in job["steps"] if s.get("name") == FETCH_NAME], [FETCH], job_id)
        self.assertEqual(raw("release.yml").count(FETCH_TEXT), len(REL))
        self.assertEqual(raw("release.yml").count(FETCH_NAME), len(REL))

    def test_secret_to_step_map(self):
        got = {}
        for name, job_id, i, step in steps():
            used = set(re.findall(r"secrets\.([A-Za-z0-9_]+)", text_of(step)))
            if used:
                got[(job_id, step["name"])] = used
        self.assertEqual(got, SECRET_STEPS)
        self.assertEqual(len(re.findall(r"secrets\.", raw("release.yml"))), sum(len(v) for v in SECRET_STEPS.values()))
        self.assertNotIn("secrets.", raw("test.yml"))

    def test_secret_steps_are_in_their_environment(self):
        env_secrets = {"1-sign-rc": {"DEVID_P12_BASE64", "DEVID_P12_PASSWORD", "NOTARY_KEY_P8_BASE64"},
                       "2-ship-to-all-users": {"UPDATE_MANIFEST_KEY", "RELEASE_APP_PRIVATE_KEY"}}
        for (job_id, _), used in SECRET_STEPS.items():
            self.assertLessEqual(used, env_secrets[REL[job_id]["environment"]])

    def test_github_token_steps(self):
        got = set()
        for name, job_id, i, step in steps():
            if "github.token" in text_of(step):
                got.add((job_id, step["name"]))
                self.assertEqual(step["env"]["GH_TOKEN"], "${{ github.token }}")
        self.assertEqual(got, GITHUB_TOKEN_STEPS)
        for expr in re.findall(r"\$\{\{([^}]*)\}\}", raw("release.yml")):
            if "token" in expr:
                self.assertIn(expr.strip(), ("github.token", "steps.app.outputs.token"))

    def test_env_sources(self):
        for name, job_id, i, step in steps():
            for key, value in step.get("env", {}).items():
                where = "%s %s %s" % (job_id, step["name"], key)
                if key.startswith("INPUT_"):
                    self.assertEqual((job_id, step["name"]), ("plan", "Plan"), where)
                    self.assertEqual(value, "${{ inputs.%s }}" % key[len("INPUT_"):].lower(), where)
                elif key in PLAN_SOURCE:
                    self.assertEqual(value, "${{ needs.plan.outputs.%s }}" % PLAN_SOURCE[key], where)
                elif key in SIGN_SOURCE:
                    self.assertEqual(value, "${{ needs.sign.outputs.%s }}" % SIGN_SOURCE[key], where)
                elif key == "PARTS_SHA256":
                    self.assertEqual(value, "${{ needs.build.outputs.parts_sha256 }}", where)
                elif key in SECRETS:
                    self.assertEqual(value, "${{ secrets.%s }}" % key, where)
                elif key == "GH_TOKEN":
                    self.assertIn(value, ("${{ github.token }}", "${{ steps.app.outputs.token }}"), where)
                else:
                    self.fail("unexpected env %s" % where)
        self.assertNotIn("inputs.", text_of({k: v for k, v in REL.items() if k != "plan"}))

    def test_no_expression_inside_run(self):
        for name, job_id, i, step in steps():
            if "run" in step:
                self.assertIsNone(FORBIDDEN_IN_RUN.search(step["run"]), "%s %s step %d" % (name, job_id, i))
        for bad in ("${{inputs.version}}", "${{  secrets.X }}", "${{ needs.plan.outputs.version }}",
                    "${{ github.event.inputs.x }}", "${{\tsteps.a.outputs.b }}", "${{ vars.Y }}"):
            self.assertIsNotNone(FORBIDDEN_IN_RUN.search("echo " + bad), bad)

    def test_raw_run_blocks_too(self):
        # The same rule on the raw text: every line from a `run:` key to the next key at its indentation.
        for name in NAMES:
            lines = raw(name).splitlines()
            in_run, indent = False, 0
            for n, line in enumerate(lines, 1):
                stripped = line.lstrip(" ")
                cur = len(line) - len(stripped)
                key = re.match(r"(- )?([a-z-]+):", stripped)
                if in_run and stripped and cur <= indent:
                    in_run = False
                if key and key.group(2) == "run":
                    in_run, indent = True, cur + (2 if key.group(1) else 0)
                if in_run:
                    self.assertIsNone(FORBIDDEN_IN_RUN.search(line), "%s:%d" % (name, n))

    def test_rel_py_calls(self):
        for name, job_id, i, step in steps():
            for m in re.finditer(r"\S*rel\.py\b( \S+)?", step.get("run", "")):
                start = step["run"][:m.start()]
                self.assertTrue(start.endswith("python3 -E -s "), "%s %s" % (job_id, m.group(0)))
                self.assertEqual(m.group(0).split(" ")[0], "self/scripts/rel.py")
                self.assertIn((m.group(1) or "").strip(), REL_COMMANDS, "%s %s" % (job_id, m.group(0)))

    def test_rel_py_has_exactly_the_final_commands(self):
        """Delta 12: rel.py's subcommands are exactly the final list."""
        import argparse
        import rel
        sub = [a for a in rel.parser()._actions if isinstance(a, argparse._SubParsersAction)][0]
        self.assertEqual(sorted(sub.choices), sorted(REL_COMMANDS))

    def test_rel_py_calls_parse(self):
        """Every rel.py call in the workflows and scripts parses with rel.py's own parser (variables filled in)."""
        import rel
        calls = []
        for name, job_id, i, step in steps():
            for line in step.get("run", "").replace("\\\n", " ").splitlines():
                if "rel.py" in line:
                    calls.append(("%s/%s" % (name, job_id), line))
        sdir = os.path.join(ROOT, "scripts")
        for script in sorted(os.listdir(sdir)):
            if script.endswith(".sh"):
                with open(os.path.join(sdir, script), encoding="utf-8") as f:
                    for line in f.read().replace("\\\n", " ").splitlines():
                        if '"${REL[@]}"' in line and not line.lstrip().startswith("#"):
                            calls.append((script, line.replace('"${REL[@]}"', "rel.py")))
        self.assertGreater(len(calls), 20)
        for where, line in calls:
            text = line.split("rel.py", 1)[1]
            text = re.split(r"\s*(?:;|\|\||&&|\)\"|\$\(|>|2>|<<<|\|)", text)[0]
            text = re.sub(r'"\$\{?[A-Za-z_][A-Za-z_0-9]*\}?[^"]*"', "X", text)
            argv = text.split()
            with self.subTest(where=where, argv=argv):
                with contextlib.redirect_stderr(io.StringIO()):
                    try:
                        rel.parser().parse_args(argv)
                    except SystemExit:
                        self.fail("%s: rel.py %s does not parse" % (where, " ".join(argv)))

    def test_shell_scripts_exist(self):
        for name, job_id, i, step in steps():
            for script in re.findall(r"self/scripts/([a-z-]+\.(?:sh|py))", step.get("run", "")):
                self.assertTrue(os.path.isfile(os.path.join(ROOT, "scripts", script)), script)

    def test_downloads_match_uploads(self):
        uploaded = {s["with"]["name"]: s["with"]["path"] for _, _, _, s in steps()
                    if s.get("uses", "").startswith(UPLOAD)}
        self.assertEqual(uploaded, {"parts.tar": "out/parts.tar", "signed.tar": "out/signed.tar"})
        for name, job_id, i, step in steps():
            if step.get("uses", "").startswith(DOWNLOAD):
                self.assertIn(step["with"]["name"], uploaded)
                self.assertEqual(step["with"]["path"], "in/")


class Uses(unittest.TestCase):
    def test_every_uses_is_pinned(self):
        seen = set()
        for name, job_id, i, step in steps():
            if "uses" not in step:
                continue
            action, sha = step["uses"].split("@")
            self.assertIn(action, PINS)
            self.assertEqual(sha, PINS[action][0], step["uses"])
            seen.add(action)
        self.assertEqual(seen, set(PINS))

    def test_raw_lines_carry_the_tag_comment(self):
        for name in NAMES:
            for line in raw(name).splitlines():
                if "uses:" not in line:
                    continue
                m = re.fullmatch(r"\s+(?:- )?uses: (actions/[a-z-]+)@([0-9a-f]{40}) # (v[0-9.]+)", line)
                self.assertIsNotNone(m, "%s: %r" % (name, line))
                self.assertEqual((m.group(2), m.group(3)), PINS[m.group(1)], line)


class TestYml(unittest.TestCase):
    """Delta 3.2."""

    def test_exact(self):
        wf = WF["test.yml"]
        self.assertEqual(wf[True], {"push": None, "pull_request": {"branches": ["main"]}})
        self.assertEqual(wf["permissions"], {})
        self.assertEqual(wf["defaults"], {"run": {"shell": "bash --noprofile --norc -euo pipefail {0}"}})
        self.assertEqual(list(wf["jobs"]), ["test"])
        job = wf["jobs"]["test"]
        self.assertEqual(job["permissions"], {"contents": "read"})
        self.assertEqual(job["runs-on"], "ubuntu-24.04")
        self.assertEqual(job["steps"], [
            {"name": "Check out", "uses": "actions/checkout@" + PINS["actions/checkout"][0],
             "with": {"persist-credentials": False}},
            {"name": "Offline tests", "run": "bash tests/run-all.sh --ci"},
        ])


class Actionlint(unittest.TestCase):
    def check(self):
        proc = subprocess.run(["docker", "run", "--rm", "--network", "none", "-v", ROOT + ":/repo:ro", "-w", "/repo",
                               ACTIONLINT_IMAGE, "-color"],
                              stdout=subprocess.PIPE, stderr=subprocess.PIPE, universal_newlines=True)
        self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
        self.assertEqual(proc.stdout.strip(), "")  # the findings; docker reports a pull of the image on stderr

    def test_actionlint(self):
        docker_image_ready(self)
        self.check()

    def test_a_pull_is_no_finding(self):
        """With a fake docker: GitHub's runner does not have the image, so `docker run` pulls it first."""
        pull = "echo 'Unable to find image locally' >&2; echo 'Pulling from rhysd/actionlint' >&2; "
        finding = "echo 'release.yml:1:1: a finding [syntax-check]'; "
        for label, script, message in (("pull", pull + "exit 0", None), ("finding", finding + "exit 1", "a finding"),
                                       ("pull, then a finding", pull + finding + "exit 1", "a finding"),
                                       ("finding with exit 0", finding + "exit 0", "a finding"),
                                       ("failed pull", pull + "exit 125", "Unable to find image")):
            with self.subTest(label), tempfile.TemporaryDirectory() as tmp:
                with open(os.path.join(tmp, "docker"), "w", encoding="utf-8") as f:
                    f.write("#!/bin/sh\n" + script + "\n")
                os.chmod(os.path.join(tmp, "docker"), 0o755)
                with mock.patch.dict(os.environ, PATH=tmp + os.pathsep + os.environ.get("PATH", "/usr/bin:/bin")):
                    if message is None:
                        self.check()
                    else:
                        with self.assertRaises(AssertionError) as e:
                            self.check()
                        self.assertIn(message, str(e.exception))


if __name__ == "__main__":
    unittest.main()
