#!/usr/bin/env python3
"""release.py: the owner's local view of a release (read-only; uses gh's own login through `gh api`).

    release.py status <version>

Runs the plan checks of section 6.1 against the tip of release-<version> and lists every problem, lists
the release.yml runs for the version with their jobs and pending environments, shows the
app release's state (none, draft, published) and the live manifest, and ends with one "next: ..." line.
`prepare`, `draft`, `after` and `open` come in a later change ("not implemented yet", exit 2).
Exit codes: 0 shown, 2 bad usage, 10 unexpected.
"""
from __future__ import annotations

import argparse
import contextlib
import hashlib
import io
import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
SCRIPTS = os.path.join(os.path.dirname(HERE), "scripts")
if SCRIPTS not in sys.path:
    sys.path.insert(0, SCRIPTS)

from relcore import assets as assetsmod, filelist, manifest as manifestmod, pins as pinsmod  # noqa: E402
from relcore import plan as planmod, signinfo  # noqa: E402
from relcore.errors import UNEXPECTED, USAGE, Refusal  # noqa: E402
from relcore.github import GhCliTransport, GitHub  # noqa: E402
from relcore.http import ASSET_HOSTS, Fetcher, HttpError  # noqa: E402
from relcore.versions import check_version, parse_run_title, semver_compare  # noqa: E402

LATER = ("prepare", "draft", "after", "open")
CLICK = {"1-sign-rc": "click 1", "2-ship-to-all-users": "click 2"}


def plan_problems(gh: GitHub, fetcher, pins: dict, version: str, r: str) -> tuple:
    """The plan checks, quietly: every problem, not only the first. Returns (problems, stop message or '')."""
    # As if dispatched now. There is no run of its own: run ID 1 is no run of the release repository, and the
    # "another release run" problems are dropped below (the runs are listed on their own).
    env = {"INPUT_VERSION": version, "INPUT_COMMIT": r, "GITHUB_REF": "refs/heads/main",
           "GITHUB_REF_TYPE": "branch", "GITHUB_RUN_ID": "1"}
    p = planmod.Plan(gh, fetcher, pins, env, "plan")
    sink = io.StringIO()
    stop = ""
    saved = {k: os.environ.pop(k, None) for k in ("GITHUB_OUTPUT", "GITHUB_STEP_SUMMARY")}
    try:
        with contextlib.redirect_stdout(sink), contextlib.redirect_stderr(sink):
            try:
                p.run_plan()
            except Refusal as e:
                if not e.message.startswith(planmod.REFUSED_PREFIX):  # a stop, not the list of problems
                    stop = e.message
            except HttpError as e:  # a download plan needs (the live manifest, a changelog) failed
                stop = "a download failed (HTTP %d)" % e.status
    finally:
        for k, v in saved.items():
            if v is not None:
                os.environ[k] = v
    return [x for x in p.f.problems if not x.startswith("another release run")], stop


def runs_for(gh: GitHub, pins: dict, version: str) -> list:
    rel = pins["repos"]["release"]
    out = []
    for workflow in ("release.yml",):
        for w in gh.workflow_runs(rel, workflow=workflow):
            parsed = parse_run_title(w.get("display_title"))
            if parsed is None or parsed[0] != version:
                continue
            jobs = gh.run_jobs(rel, w["id"], w.get("run_attempt") or 1)
            pending = gh.pending_deployments(rel, w["id"]) if w.get("status") != "completed" else []
            out.append({
                "workflow": workflow, "id": w["id"], "number": w.get("run_number"), "attempt": w.get("run_attempt"),
                "title": w.get("display_title"),
                "status": w.get("status"), "conclusion": w.get("conclusion"),
                "jobs": [(j.get("name"), j.get("conclusion") or j.get("status")) for j in jobs],
                "pending": [((d.get("environment") or {}).get("name") or "?") for d in pending],
            })
    out.sort(key=lambda x: int(x["number"] or 0), reverse=True)
    return out


def release_of(gh: GitHub, pins: dict, version: str) -> dict | None:
    for rel in gh.releases(pins["repos"]["app"]):
        if rel.get("tag_name") == "v" + version:
            return rel
    return None


def release_state(rel: dict | None) -> str:
    return "none" if rel is None else "draft" if rel.get("draft") else "published"


def live_manifest(fetcher, pins: dict) -> dict:
    """The live manifest: "text" as shown; with "version", "build", "data" and "sig" (bytes) only if it was read and
    verified with the pinned key (not when the local OpenSSL cannot verify)."""
    try:
        m, data, sig = manifestmod.fetch_live_pair(fetcher, pins)
    except Refusal as e:
        return {"text": "unknown (%s)" % e.message}
    except HttpError as e:
        return {"text": "unknown (HTTP %d)" % e.status}
    return {"text": "%s (build %s)" % (m["version"], m["build"]), "version": m["version"], "build": m["build"],
            "data": data, "sig": sig}


def shipped_pair(gh: GitHub, fetcher, pins: dict, version: str, rel: dict, run: dict) -> tuple:
    """(problem, pair): is the published release the one `run` shipped? The release App's, published, immutable,
    not a pre-release; tag v<v> on the run's R; its sign-info.json names the run and R; its update-v2.json and .sig
    verify with the pinned key and name <v>, sign-info.json's build and its zip (url, size, sha256); the release
    holds exactly the six assets as sign-info.json and the pair give them (review v3 finding C). pair: the two
    files' bytes and the build. problem "" = it is (review v2 finding 5)."""
    tag = "v" + version
    author = rel.get("author") or {}
    if author.get("type") != "Bot" or author.get("login") != pins["release_app"]["bot_login"] \
            or rel.get("draft") is not False or rel.get("immutable") is not True or rel.get("prerelease") is not False:
        return "it is not a published, immutable release of the release App", None
    parsed = parse_run_title(run.get("title"))
    if parsed is None or parsed[0] != version or parsed[1] != run.get("number"):
        return "the run's title does not name it", None
    r = parsed[2]
    names = pinsmod.asset_names(pins, version)
    base = pins["release_download_prefix"] + tag + "/"
    try:
        if gh.tag_sha(pins["repos"]["app"], tag) != r:
            return "tag %s is not on the run's commit" % tag, None
        info_bytes = fetcher.get(base + names["sign_info"], filelist.SIGN_INFO_MAX, ASSET_HOSTS)
        info = signinfo.loads(info_bytes)
        signinfo.check_values(info, pins, version, {"commit": r, "run_id": run.get("id")})
        data = fetcher.get(base + names["manifest"], pins["manifest_max_bytes"], ASSET_HOSTS)
        sig = fetcher.get(base + names["manifest_sig"], manifestmod.SIG_MAX, ASSET_HOSTS)
        m = manifestmod.check_pair(pins, data, sig, "its update-v2.json")
        zip_ = info["assets"]["zip"]
        if m["version"] != version or m["build"] != info["build"] or m.get("url") != base + names["zip"] \
                or type(m.get("size")) is not int or m["size"] != zip_["size"] or m.get("sha256") != zip_["sha256"]:
            return ("its update-v2.json does not name %s build %s and sign-info.json's zip"
                    % (version, info["build"]), None)
        dmg = info["assets"]["dmg"]
        line = ("%s  %s\n" % (dmg["sha256"], names["dmg"])).encode("ascii")
        want = {names["dmg"]: dmg, names["zip"]: zip_}
        for key, content in (("dmg_sha256", line), ("sign_info", info_bytes), ("manifest", data),
                             ("manifest_sig", sig)):
            want[names[key]] = {"size": len(content), "sha256": hashlib.sha256(content).hexdigest()}
        wrong, stray = assetsmod.check({k: {"size": v["size"], "sha256": v["sha256"]} for k, v in want.items()},
                                       gh.release_assets(pins["repos"]["app"], rel["id"]))
        if wrong or stray:
            return "its assets are not exactly the six of sign-info.json and update-v2.json", None
    except Refusal as e:
        return e.message, None
    except HttpError as e:
        return "an asset cannot be downloaded (HTTP %d)" % e.status, None
    return "", {"data": data, "sig": sig, "build": m["build"]}


def next_step(version: str, r: str | None, problems: list, stop: str, runs: list, state: str, live: dict,
              shipped: tuple = ("", None)) -> str:
    release_runs = [x for x in runs if x["workflow"] == "release.yml"]
    if state == "published":
        top = release_runs[0] if release_runs else None
        if not (top and top["status"] == "completed" and top["conclusion"] == "success"
                and ("ship", "success") in top["jobs"]):
            return ("next: v%s is published, but the newest run did not ship successfully; do not change the website; "
                    "see README 'When something fails'" % version)
        problem, pair = shipped
        if pair is None:
            return ("next: do not change the website: v%s is not shown to be what run #%s shipped (%s); see README "
                    "'When something fails'" % (version, top["number"], problem))
        if "data" not in live:
            return ("next: do not change the website: the live manifest cannot be checked (%s); check it again "
                    "first" % live["text"])
        if live["data"] == pair["data"] and live["sig"] == pair["sig"]:
            return "next: nothing; %s is published and the live manifest serves it" % version
        if semver_compare(live["version"], version) < 0 and int(live["build"]) < int(pair["build"]):
            # An older live pair is a first deployment or a site that went back after a bad release (README section
            # 5): only the site's history tells them apart, and this tool does not read it (review v3 finding E).
            return ("next: the website, first deployment only (this tool cannot see the site's history: if v%s was "
                    "live and the site went back to an older manifest, do not deploy it again; ship the next "
                    "version): the site PR with update-v2.json and update-v2.json.sig of run #%s, byte for byte; then "
                    "check both live files" % (version, top["number"]))
        return ("next: do not change the website: the live manifest (%s) is neither v%s's nor older; see README "
                "'When something fails'" % (live["text"], version))
    if r is None:
        return "next: release-%s does not exist; prepare the core and the app (S1, S2), then dispatch" % version
    if release_runs:
        top = release_runs[0]
        if top["status"] != "completed":
            if "1-sign-rc" in top["pending"]:
                return "next: waiting for click 1 (1-sign-rc) on run #%s" % top["number"]
            if "2-ship-to-all-users" in top["pending"]:
                return "next: waiting for click 2 (2-ship-to-all-users) on run #%s, after your trial" % top["number"]
            return "next: run #%s is %s; wait" % (top["number"], top["status"])
        if top["conclusion"] != "success":
            failed = [n for n, s in top["jobs"] if s not in ("success", "skipped")]
            return "next: run #%s ended %s at %s; see README 'When something fails'" % (
                top["number"], top["conclusion"], ", ".join(failed) or "?")
    if stop or problems:
        return "next: fix the %d plan problem(s) above, then dispatch release.yml" % (len(problems) + bool(stop))
    return "next: dispatch release.yml with version %s and commit %s" % (version, r)


def status(gh: GitHub, fetcher, pins: dict, version: str) -> tuple:
    """Returns (lines, next line)."""
    check_version(version, "the version")
    app = pins["repos"]["app"]
    r = gh.branch_sha(app, "release-" + version)
    lines = ["AllInOneIME %s" % version, ""]
    lines.append("%-14s %s" % ("R (tip)", r or "release-%s does not exist" % version))
    problems, stop = ([], "") if r is None else plan_problems(gh, fetcher, pins, version, r)
    if r is not None:
        lines.append("%-14s %s" % ("plan checks", "OK" if not problems and not stop else
                                   "%d problem(s)" % (len(problems) + bool(stop))))
        for x in problems:
            lines.append("  - " + x)
        if stop:
            lines.append("  - stopped: " + stop)
    runs = runs_for(gh, pins, version)
    if not runs:
        lines.append("%-14s %s" % ("runs", "none"))
    for x in runs:
        lines.append("%-14s #%s attempt %s: %s%s" % (x["workflow"], x["number"], x["attempt"], x["status"],
                                                    "/" + x["conclusion"] if x["conclusion"] else ""))
        lines.append("  jobs: " + (", ".join("%s=%s" % j for j in x["jobs"]) or "-"))
        if x["pending"]:
            lines.append("  waiting for: " + ", ".join("%s (%s)" % (e, CLICK.get(e, "?")) for e in x["pending"]))
    rel = release_of(gh, pins, version)
    state = release_state(rel)
    lines.append("%-14s %s" % ("app release", state))
    live = live_manifest(fetcher, pins)
    lines.append("%-14s %s" % ("live manifest", live["text"]))
    release_runs = [x for x in runs if x["workflow"] == "release.yml"]
    shipped = ("", None)
    if state == "published" and release_runs:
        shipped = shipped_pair(gh, fetcher, pins, version, rel, release_runs[0])
    return lines, next_step(version, r, problems, stop, runs, state, live, shipped)


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(prog="release.py", description=__doc__.split("\n\n")[0])
    sub = ap.add_subparsers(dest="command", metavar="{status,prepare,draft,after,open}")
    s = sub.add_parser("status", help="show where a release stands")
    s.add_argument("version")
    s.add_argument("--pins", default=os.path.join(os.path.dirname(HERE), "pins.json"), help=argparse.SUPPRESS)
    for name in LATER:
        p = sub.add_parser(name, help="not implemented yet")
        p.add_argument("rest", nargs=argparse.REMAINDER)
    args = ap.parse_args(argv)
    if args.command in LATER:
        print("release.py %s: not implemented yet" % args.command, file=sys.stderr)
        return USAGE
    if args.command != "status":
        ap.print_usage(sys.stderr)
        return USAGE
    try:
        pins = pinsmod.load(args.pins)
        lines, nxt = status(GitHub(GhCliTransport()), Fetcher(), pins, args.version)
        print("\n".join(lines))
        print(nxt)
        return 0
    except Refusal as e:
        print("release.py: " + e.message, file=sys.stderr)
        return e.code
    except Exception as e:  # noqa: BLE001
        print("unexpected error: %s" % type(e).__name__, file=sys.stderr)
        return UNEXPECTED


if __name__ == "__main__":
    sys.exit(main())
