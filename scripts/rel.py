#!/usr/bin/env python3
"""rel.py: the one Python entry point of the release pipeline.

Run as `python3 -E -s self/scripts/rel.py <command> ...` (not -I: that would drop scripts/ from
sys.path). Outputs go to $GITHUB_OUTPUT (else stdout as name=value), the summary to
$GITHUB_STEP_SUMMARY (else stderr). Exit codes: 0 done, 1 refused, 2 bad usage or input,
3 needs a human, 4 post-publish check failed, 5 timeout, 10 unexpected error.
"""
from __future__ import annotations

import argparse
import os
import re
import subprocess
import sys
import time

HERE = os.path.dirname(os.path.abspath(__file__))
if HERE not in sys.path:
    sys.path.insert(0, HERE)

from relcore import (  # noqa: E402
    ed25519, filelist, ghio, github, manifest, parts, pins as pinsmod, plan, plists, publish, signedtar, signinfo,
)
from relcore.errors import REFUSED, UNEXPECTED, Refusal, usage  # noqa: E402
from relcore.http import Fetcher, HttpError, ASSET_HOSTS  # noqa: E402
from relcore.versions import check_build, check_commit, check_version  # noqa: E402


def _tool_line(cmd: list, first_only: bool) -> str:
    try:
        out = subprocess.run(cmd, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, stdin=subprocess.DEVNULL,
                             timeout=60).stdout.decode("utf-8", "replace")
    except (OSError, subprocess.SubprocessError):
        return "unknown"
    lines = [x.strip() for x in out.splitlines() if x.strip()]
    if not lines:
        return "unknown"
    return lines[0] if first_only else " ".join(lines)


# Rule 4.2: each command that writes step outputs has a fixed allow-list.
SIGN_INFO_OUTPUTS = ("dmg_sha256", "dmg_size", "zip_sha256", "zip_size", "sign_info_sha256", "sign_info_size",
                     "ime_cdhash", "settings_cdhash", "installer_cdhash", "notary_id")
# `set-output` is the writer for the shell steps: build.sh, sign.sh and the workflow's "App client ID" step.
SET_OUTPUT = {
    "parts_sha256": re.compile(r"[0-9a-f]{64}"),
    "parts_size": re.compile(r"[1-9][0-9]{0,12}"),
    "signed_tar_sha256": re.compile(r"[0-9a-f]{64}"),
    "signed_at": re.compile(r"[1-9][0-9]{9}"),
    "client_id": pinsmod.FILLED["release_app.client_id"],
}


def cmd_plan(a, p):
    out = plan.run(a.stage, dict(os.environ), github.from_env("GH_TOKEN"), Fetcher(), p)
    if out:
        ghio.set_outputs(out, plan.OUTPUTS)
    return 0


def cmd_set_output(a, p):
    shape = SET_OUTPUT.get(a.name)
    if shape is not None and not shape.fullmatch(a.value):
        raise Refusal("output %s does not have its expected shape" % a.name, UNEXPECTED)
    ghio.set_output(a.name, a.value, tuple(SET_OUTPUT))
    return 0


def cmd_buildinfo(a, p):
    check_version(a.version, "--version")
    check_build(a.build, "--build")
    check_commit(a.commit, "--commit")
    check_commit(a.core_head, "--core-head")
    xcode = a.xcode if a.xcode is not None else _tool_line(["xcodebuild", "-version"], False)
    swift = a.swift if a.swift is not None else _tool_line(["swift", "--version"], True)
    image = ("%s %s" % (os.environ.get("ImageOS", ""), os.environ.get("ImageVersion", ""))).strip() or "unknown"
    info = filelist.build_info(a.root, a.version, a.build, a.commit, a.core_head, xcode, swift, image)
    with open(a.out, "wb") as f:
        f.write(filelist.dump(info))
    ghio.info("build-info.json: %d entries" % len(info["files"]))
    return 0


def cmd_parts(a, p):
    check_version(a.version, "--version")
    check_build(a.build, "--build")
    check_commit(a.commit, "--commit")
    check_commit(a.core, "--core")
    parts.run(a.tar, a.expect_sha256, a.version, a.build, a.commit, a.core, a.out, p)
    return 0


def cmd_sign_list(a, p):
    if a.macho and a.check:
        raise usage("--macho and --check exclude each other")
    if a.macho:  # the Mach-O files of macho.allowed, one path per line (sign.sh's lipo check)
        for path in p["macho"]["allowed"]:
            sys.stdout.write("%s/%s\n" % (a.parts.rstrip("/"), path))
        return 0
    # --check: the entitlements each code object shows once everything is signed. A bundle's main executable
    # carries its bundle's signature (codesign writes the bundle's signature into it), so it shows the bundle's.
    shown = pinsmod.signed_entitlements(p) if a.check else {}
    for item in p["signing_order"]:
        if "step" in item:
            sys.stdout.write("step\t%s\t-\t-\n" % item["step"])
        else:
            ent = (shown[item["path"]] if a.check else item.get("entitlements")) or "-"
            der = "der" if item.get("entitlement_der") and not a.check else "-"
            sys.stdout.write("code\t%s/%s\t%s\t%s\n" % (a.parts.rstrip("/"), item["path"], ent, der))
    return 0


def cmd_entitlements_check(a, p):
    try:
        with open(a.actual, "rb") as f:
            actual = f.read()
    except OSError:
        raise usage("--actual cannot be read")
    expected = None
    if a.expected != "-":
        expected = a.expected if os.path.isabs(a.expected) else os.path.join(os.getcwd(), a.expected)
    plists.entitlements_check(actual, expected, p["forbidden_entitlements"], p["limits"]["plist_bytes"])
    ghio.info("entitlements OK")
    return 0


def cmd_info_check(a, p):
    check_version(a.version, "--version")
    check_build(a.build, "--build")
    plists.info_check(a.parts, a.version, a.build, p, ("ime", "settings") if a.payload_only else plists.BUNDLE_KEYS)
    ghio.info("Info.plists OK")
    return 0


def _positive(value: str, what: str) -> int:
    if not re.fullmatch(r"[1-9][0-9]{0,11}", value or ""):
        raise usage("%s is not a positive number" % what)
    return int(value)


def cmd_sign_info(a, p):
    check_version(a.version, "--version")
    check_build(a.build, "--build")
    check_commit(a.commit, "--commit")
    check_commit(a.core, "--core")
    run_id, attempt = _positive(a.run_id, "--run-id"), _positive(a.run_attempt, "--run-attempt")
    names = pinsmod.asset_names(p, a.version)
    if os.path.basename(a.dmg) != names["dmg"] or os.path.basename(a.zip) != names["zip"]:
        raise usage("--dmg or --zip does not have the pinned name")
    if os.path.lexists(a.out):
        raise usage("--out must not exist")
    cdhashes = {"ime": a.ime_cdhash, "settings": a.settings_cdhash, "installer": a.installer_cdhash}
    doc = signinfo.build(a.dir, a.version, a.build, a.commit, a.core, run_id, attempt, a.team_id, a.cert_sha1,
                         a.notary_id, a.dmg, a.zip, cdhashes, p)
    try:
        signinfo.check_schema(doc)
    except Refusal as e:
        raise usage(e.message)  # one of our own inputs is malformed
    signinfo.check_values(doc, p, a.version, {})
    fd = os.open(a.out, os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0), 0o644)
    with os.fdopen(fd, "wb") as f:
        f.write(filelist.dump(doc))
    ghio.set_outputs({
        "dmg_sha256": doc["assets"]["dmg"]["sha256"], "dmg_size": doc["assets"]["dmg"]["size"],
        "zip_sha256": doc["assets"]["zip"]["sha256"], "zip_size": doc["assets"]["zip"]["size"],
        "sign_info_sha256": filelist.sha256_file(a.out), "sign_info_size": os.path.getsize(a.out),
        "ime_cdhash": a.ime_cdhash, "settings_cdhash": a.settings_cdhash, "installer_cdhash": a.installer_cdhash,
        "notary_id": a.notary_id,
    }, SIGN_INFO_OUTPUTS)
    return 0


def cmd_one_candidate(a, p):
    """Delta 5.4: one signed candidate per run. Also refused when an earlier attempt of this run's sign job
    succeeded or ran its upload step (its artifact may be gone), and when it is not clear that it stopped before
    the upload (review v2 finding 6): signing again would give run N other bytes. Only this attempt's own sign job
    (GITHUB_RUN_ATTEMPT) may still have its upload to come; an earlier one must list its upload step once, as
    skipped, or have completed without running a step. Every earlier attempt must list exactly one sign job and
    every job a name (review v3 finding A): an incomplete history is no evidence that nothing was uploaded."""
    repo = os.environ.get("GITHUB_REPOSITORY", "")
    if repo != p["repos"]["release"]:
        raise usage("GITHUB_REPOSITORY is not %s" % p["repos"]["release"])
    run_id = _positive(os.environ.get("GITHUB_RUN_ID", ""), "GITHUB_RUN_ID")
    attempt = _positive(os.environ.get("GITHUB_RUN_ATTEMPT", ""), "GITHUB_RUN_ATTEMPT")
    gh = github.from_env("GH_TOKEN")
    for art in gh.run_artifacts(repo, run_id):
        if not isinstance(art, dict):
            raise Refusal("the artifact list holds a malformed entry", UNEXPECTED)
        if art.get("name") == "signed.tar":
            raise Refusal("this run already has a signed candidate; dispatch a new run")
    unknown = "an earlier attempt of this run may have reached the upload of signed.tar; dispatch a new run"
    seen = []
    for job in gh.run_jobs_all(repo, run_id):
        if not isinstance(job, dict) or not isinstance(job.get("steps", []), list):
            raise Refusal("the job list holds a malformed entry", UNEXPECTED)
        if not isinstance(job.get("name"), str):
            raise Refusal(unknown)  # a job we cannot identify may be an earlier sign job
        if job["name"] != "sign":
            continue
        n, steps = job.get("run_attempt"), job.get("steps")
        if type(n) is not int or not 1 <= n <= attempt:
            raise Refusal(unknown)
        if n == attempt:  # this job: its upload is still to come
            continue
        seen.append(n)
        uploads = [s for s in steps or [] if isinstance(s, dict) and s.get("name") == "Upload signed.tar"]
        if job.get("conclusion") == "success" or any(s.get("conclusion") not in (None, "skipped") for s in uploads):
            raise Refusal("an earlier attempt of this run reached the upload of signed.tar; dispatch a new run")
        never_ran = steps == [] and job.get("status") == "completed"
        if not never_ran and (len(uploads) != 1 or uploads[0].get("conclusion") != "skipped"):
            raise Refusal(unknown)
    if sorted(seen) != list(range(1, attempt)):
        raise Refusal(unknown)
    ghio.info("no signed candidate in this run yet")
    return 0


SIGNED_TAR_EXPECT = ("build", "commit", "core", "run_id", "dmg_sha256", "zip_sha256", "ime_cdhash",
                     "settings_cdhash", "installer_cdhash")


def cmd_signed_tar_check(a, p):
    """Delta 5.5; the optional --expect-* flags compare sign-info.json with the sign job's outputs (verify)."""
    version = check_version(a.version, "--version")
    expect = {}
    for key in SIGNED_TAR_EXPECT:
        value = getattr(a, "expect_" + key)
        if value is None:
            continue
        if key == "build":
            check_build(value, "--expect-build")
        elif key in ("commit", "core"):
            check_commit(value, "--expect-" + key)
        elif key == "run_id":
            value = _positive(value, "--expect-run-id")
        elif not re.fullmatch(r"[0-9a-f]{64}" if key.endswith("sha256") else r"[0-9a-f]{40}", value):
            raise usage("--expect-%s is malformed" % key.replace("_", "-"))
        expect[key] = value
    if a.expect_sign_info_sha256 is not None and not re.fullmatch(r"[0-9a-f]{64}", a.expect_sign_info_sha256):
        raise usage("--expect-sign-info-sha256 is malformed")
    got = signedtar.check(a.tar, a.expect_sha256, version, a.out, p)
    if a.expect_sign_info_sha256 is not None and filelist.sha256_file(got["sign_info"]) != a.expect_sign_info_sha256:
        raise Refusal("sign-info.json's SHA-256 differs from the sign job's output")
    signinfo.check_values(got["info"], p, version, expect)
    info = got["info"]
    ghio.info("signed.tar OK: %s build %s, run %d attempt %d" % (version, info["build"], info["run_id"],
                                                                 info["run_attempt"]))
    return 0


def cmd_filelist_diff(a, p):
    """Rule 4.4: the old list is v<V>'s sign-info.json; the URL is built here, never passed in."""
    old = check_version(a.old_version, "--old-version")
    url = "%sv%s/%s" % (p["release_download_prefix"], old, p["assets"]["sign_info"])
    try:
        old_bytes = Fetcher().get(url, filelist.SIGN_INFO_MAX, ASSET_HOSTS)
    except HttpError as e:
        if e.status == 404:
            ghio.info("no previous sign-info.json")
            ghio.summary("No previous sign-info.json: nothing to compare.\n")
            return 0
        raise Refusal("cannot fetch v%s's sign-info.json (HTTP %d)" % (old, e.status), UNEXPECTED)
    except Refusal as e:
        raise Refusal("cannot fetch v%s's sign-info.json: %s" % (old, e.message), UNEXPECTED)
    try:
        with open(a.new, "rb") as f:
            new_bytes = f.read()
    except OSError:
        raise usage("--new cannot be read")
    d = filelist.diff(filelist.load_list(old_bytes), filelist.load_list(new_bytes))
    text = filelist.diff_markdown(d)
    ghio.summary(text)
    ghio.info("file list: %d added, %d removed, %d changed, %d Mach-O added, %d Mach-O removed"
              % tuple(len(d[k]) for k in ("added", "removed", "changed", "macho_added", "macho_removed")))
    return 0


def cmd_manifest_build(a, p):
    manifest.build(dict(os.environ), a.tar, a.out, p, Fetcher(), time.time())
    ghio.info("manifest written to %s" % os.path.join(a.out, p["assets"]["manifest"]))
    return 0


def cmd_ed25519_verify(a, p):
    try:
        with open(a.data, "rb") as f:
            data = f.read()
        with open(a.sig, "rb") as f:
            sig = f.read().decode("ascii", "replace")
    except OSError:
        raise usage("--data or --sig cannot be read")
    if ed25519.verify(a.pub, data, sig):
        ghio.info("signature verifies")
        return 0
    ghio.error("the signature does not verify")
    return REFUSED


def cmd_publish(a, p):
    publish.run(dict(os.environ), a.tar, a.manifest_dir, github.from_env("GH_TOKEN"), Fetcher(), p)
    return 0


def cmd_pins_get(a, p):
    """One scalar, or a list of plain strings one per line (shell scripts take a list as list=$(cmd))."""
    value = pinsmod.get(p, a.key)
    if isinstance(value, list):
        if not value or not all(isinstance(v, str) and v and v.isprintable() for v in value):
            raise usage("%s is not a list of printable strings" % a.key)
        sys.stdout.write("".join(v + "\n" for v in value))
        return 0
    if isinstance(value, dict):
        raise usage("%s is not a scalar" % a.key)
    if isinstance(value, bool):
        value = "true" if value else "false"
    sys.stdout.write("%s\n" % ("" if value is None else value))
    return 0


def parser() -> argparse.ArgumentParser:
    common = argparse.ArgumentParser(add_help=False)
    common.add_argument("--pins", default=argparse.SUPPRESS, help="pins.json (default: next to scripts/)")
    ap = argparse.ArgumentParser(prog="rel.py", description=__doc__.strip().splitlines()[0],
                                 formatter_class=argparse.RawDescriptionHelpFormatter, parents=[common])
    sub = ap.add_subparsers(dest="command", metavar="COMMAND")
    sub.required = True

    def add(name, fn, help_text):
        sp = sub.add_parser(name, help=help_text, parents=[common])
        sp.set_defaults(fn=fn)
        return sp

    sp = add("plan", cmd_plan, "the release checks (IMPLEMENT.md 6.1, delta section 7)")
    sp.add_argument("--stage", required=True, choices=("plan", "ship"))
    sp = add("buildinfo", cmd_buildinfo, "write build-info.json")
    for flag in ("--root", "--version", "--build", "--commit", "--core-head", "--out"):
        sp.add_argument(flag, required=True)
    sp.add_argument("--xcode", default=None, help="xcodebuild -version (default: run it)")
    sp.add_argument("--swift", default=None, help="swift --version (default: run it)")
    sp = add("parts", cmd_parts, "validate and extract parts.tar")
    for flag in ("--tar", "--expect-sha256", "--version", "--build", "--commit", "--core", "--out"):
        sp.add_argument(flag, required=True)
    sp = add("sign-list", cmd_sign_list, "print the signing order")
    sp.add_argument("--parts", required=True)
    sp.add_argument("--macho", action="store_true", help="print the macho.allowed paths instead")
    sp.add_argument("--check", action="store_true",
                    help="print the entitlements each code object shows after signing (a bundle's main executable "
                         "shows its bundle's)")
    sp = add("entitlements-check", cmd_entitlements_check, "compare signed entitlements with the expected ones")
    sp.add_argument("--actual", required=True)
    sp.add_argument("--expected", required=True)
    sp = add("info-check", cmd_info_check, "check the three Info.plists (or the two in payload/)")
    for flag in ("--parts", "--version", "--build"):
        sp.add_argument(flag, required=True)
    sp.add_argument("--payload-only", action="store_true", help="only payload/<the two apps> (verify's layout)")
    sp = add("sign-info", cmd_sign_info, "write sign-info.json and the sign job's outputs")
    for flag in ("--dir", "--out", "--version", "--build", "--commit", "--core", "--run-id", "--run-attempt",
                 "--team-id", "--cert-sha1", "--notary-id", "--dmg", "--zip", "--ime-cdhash", "--settings-cdhash",
                 "--installer-cdhash"):
        sp.add_argument(flag, required=True)
    add("one-candidate", cmd_one_candidate, "refuse if this run already has a signed.tar artifact")
    sp = add("signed-tar-check", cmd_signed_tar_check, "check and extract signed.tar")
    for flag in ("--tar", "--expect-sha256", "--version", "--out"):
        sp.add_argument(flag, required=True)
    for key in SIGNED_TAR_EXPECT + ("sign_info_sha256",):
        sp.add_argument("--expect-" + key.replace("_", "-"), default=None)
    sp = add("filelist-diff", cmd_filelist_diff, "markdown diff of v<V>'s sign-info.json and a new one")
    sp.add_argument("--old-version", required=True)
    sp.add_argument("--new", required=True)
    sp = add("manifest-build", cmd_manifest_build, "build update-v2.json from the typed inputs (delta section 6)")
    sp.add_argument("--tar", required=True)
    sp.add_argument("--out", required=True)
    sp = add("ed25519-verify", cmd_ed25519_verify, "verify an Ed25519 signature")
    for flag in ("--pub", "--data", "--sig"):
        sp.add_argument(flag, required=True)
    sp = add("publish", cmd_publish, "publish the APP release v<v> (delta section 8)")
    sp.add_argument("--tar", required=True)
    sp.add_argument("--manifest-dir", required=True)
    sp = add("pins-get", cmd_pins_get, "print one scalar (or a list of strings, one per line) from pins.json")
    sp.add_argument("key", metavar="KEY.PATH")
    sp = add("set-output", cmd_set_output, "write one step output (the only writer for shell steps)")
    sp.add_argument("name", metavar="NAME")
    sp.add_argument("value", metavar="VALUE")
    return ap


def report(e: Refusal) -> int:
    """Print a refusal; its untrusted detail goes to the step summary only, escaped (rule 4.3)."""
    ghio.error(e.message)
    if e.detail:
        try:  # a diagnostic: an unwritable summary never changes the exit code
            ghio.summary("Details of the error above (untrusted text, escaped):\n\n" + ghio.md_escape(e.detail))
        except Exception as x:
            ghio.error("the step summary cannot be written (%s)" % type(x).__name__)
    return e.code


def main(argv: list | None = None) -> int:
    args = parser().parse_args(argv)
    try:
        p = pinsmod.load(getattr(args, "pins", None))
        return args.fn(args, p)
    except Refusal as e:
        return report(e)
    except Exception as e:  # anything else is unexpected; never print values, only the type
        ghio.error("unexpected %s in %s" % (type(e).__name__, args.command))
        return UNEXPECTED


if __name__ == "__main__":
    sys.exit(main())
