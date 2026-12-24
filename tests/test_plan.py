"""Section 10 item 13: `plan` against the fake GitHub."""
from __future__ import annotations

import contextlib
import io
import json
import os
import plistlib
import tempfile
import unittest

from tests import world as W
from relcore import ghio, plan, swiftsrc
from relcore.errors import Refusal

NOW = 1797508800  # 2026-12-17T12:00:00Z


def run(world, stage="plan", env=None):
    out, err = io.StringIO(), io.StringIO()
    e = dict(world.env)
    e.update(env or {})
    with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
        try:
            result = plan.run(stage, e, plan.GitHub(world.gh), world.fetcher, world.pins, NOW)
            return 0, result, out.getvalue()
        except Refusal as ex:
            return ex.code, ex.message, out.getvalue()


def set_plist(w, key, **over):
    b = w.pins["bundles"][key]
    extra = {k: v for k, v in over.items() if k not in ("version", "build")}
    w.set_app_file(w.pins["source_files"]["info_plists"][key],
                   W.info_plist(b, over.get("version", W.V), over.get("build", W.BUILD), extra))


def gate_cancelled(w):
    w.A.runs[0]["conclusion"] = "cancelled"
    w.A.check_runs[0]["conclusion"] = "cancelled"


def gate_pull_request(w):
    w.A.runs[0]["event"] = "pull_request"


def gate_other_app(w):
    w.A.check_runs[0]["app"]["id"] = 99999


def gate_other_path(w):
    w.A.runs[0]["path"] = ".github/workflows/other.yml"


def gate_older_attempt(w):
    W.gate_run(w.A, W.R, "release-" + W.V, 9001, 701, W.app_jobs(mac="failure"), attempt=2, conclusion="failure")


def mac_skipped(w):
    w.A.runs[0]["jobs"] = W.app_jobs(mac="skipped")


def update_test_skipped(w):
    w.A.runs[0]["jobs"] = W.app_jobs(steps={"make update-test, offline": "skipped"})


def wrong_core_revision(w):
    w.set_app_file("Package.swift", ('let coreRevision = "%s"\n' % W.OTHER).encode())


def resolved_with_version(w):
    resolved(w, [core_pin(state={"revision": W.C, "version": "0.7.9"})])


def c_not_core_tip(w):
    w.K.branches["release-" + W.V] = W.OTHER


def core_gate_red(w):
    w.K.runs[0]["jobs"] = [W.job("Quality gate: lint", "failure")]


def core_run(conclusion="failure", check="success", **jobs):
    """A mutation: the core's gate run ended with this conclusion, its gate check run with check."""
    def mutate(w):
        w.K.runs.clear()
        w.K.check_runs.clear()
        W.gate_run(w.K, W.C, "release-" + W.V, 9101, 801, W.core_jobs(**jobs), conclusion=conclusion,
                   check_conclusion=check)
    return mutate


def core_run_status(status):
    def mutate(w):
        core_run(None)(w)
        w.K.runs[0]["status"] = status
    return mutate


def core_run_no_conclusion(w):
    core_run()(w)
    del w.K.runs[0]["conclusion"]


def core_job_missing(name):
    def change(w):
        w.K.runs[0]["jobs"] = [j for j in w.K.runs[0]["jobs"] if j["name"] != name]
    return change


def core_mac_test_in_one_job(w):
    """The core's run as it was before its macOS tests were split into three jobs."""
    jobs = [j for j in w.K.runs[0]["jobs"] if "(macOS" not in j["name"]]
    w.K.runs[0]["jobs"] = jobs + [W.job("Quality gate: core-test (macOS)")]


def app_run_failed_gate_green(w):
    """The app's jobs are all required: a failed run is refused although its gate job and check run are green."""
    w.A.runs[0]["conclusion"] = "failure"


def appversion_wrong(w):
    w.K.files[W.C]["Sources/AllInOneIMECore/AppVersion.swift"] = b'public static let string = "0.7.8"\n'


def plists_disagree(w):
    set_plist(w, "settings", build="38")


def build_not_above_live(w):
    data, sig = W.live_manifest(w.pins, "0.7.8", W.BUILD)
    w.fetcher.urls[w.pins["manifest_url"]] = data
    w.fetcher.urls[w.pins["manifest_url"] + ".sig"] = sig


def live_sig_bad(w):
    w.fetcher.urls[w.pins["manifest_url"] + ".sig"] = b"A" * 86 + b"==\n"


def ls_environment(w):
    set_plist(w, "ime", LSEnvironment={"DYLD_INSERT_LIBRARIES": "/tmp/x"})


def fragment_left(w):
    w.set_app_file("changes/123-new-thing.md", b"- something\n")


def missing_new_line(w):
    en, _ = W.changelogs(W.V, en="- Just a detail.")
    w.set_app_file("CHANGELOG.md", en)


def summary_url(w):
    en, _ = W.changelogs(W.V, en="**New:** See https://example.org for everything new.")
    w.set_app_file("CHANGELOG.md", en)


def checksum_line_in_changelog(lang):
    """Review v3 finding B: a detail line that the release notes reserve for the DMG's checksum, with an old hash."""
    def mutate(w):
        line = "SHA-256 (AllInOneIME-%s.dmg): %s" % (W.V, "0" * 64)
        en, zh = W.changelogs(W.V)
        if lang == "en":
            w.set_app_file("CHANGELOG.md", en.replace(b"- Detail one.", line.encode()))
        else:
            w.set_app_file("CHANGELOG.zh-CN.md", zh.replace("- 细节一。".encode(), line.encode()))
    return mutate


def app_tag_exists(w):
    w.A.tags["v" + W.V] = W.R


def core_tag_elsewhere(w):
    w.K.tags["v" + W.V] = W.OTHER


def release_published(w):
    w.A.releases.append({"id": 4100, "tag_name": "v" + W.V, "target_commitish": W.R, "draft": False,
                         "prerelease": False, "immutable": True, "name": "", "body": "", "assets": [],
                         "upload_url": "x"})


def open_pr(w):
    w.K.pulls.append({"number": 5, "state": "open", "base": {"ref": "release-" + W.V}, "title": "Fix *bold* <x>",
                      "user": {"login": "some_one"}})


def blocker_issue(w):
    w.A.issues.append({"number": 9, "state": "open", "labels": [{"name": "release-blocker"}]})


def pack_changed(w):
    w.set_app_file("Makefile", b"PACK_VERSION := 2026.12.2\n")


def other_run(w):
    w.REL.runs.append({"id": 778, "path": ".github/workflows/release.yml", "event": "workflow_dispatch",
                       "head_branch": "main", "head_sha": "9" * 40, "run_attempt": 1, "status": "waiting",
                       "conclusion": None, "check_suite_id": 2,
                       "display_title": "release %s run %d @ %s" % (W.V, W.RUN_NUMBER + 1, W.R),
                       "run_number": 13, "created_at": "x", "jobs": []})


def entitlements_changed(w):
    w.set_app_file("Resources/AllInOneIME.entitlements",
                   plistlib.dumps({"com.apple.security.cs.disable-library-validation": True}))


def entitlements_duplicate_key(w):
    one = plistlib.dumps({"com.apple.security.app-sandbox": True})
    w.set_app_file("Resources/AllInOneIME.entitlements", one.replace(
        b"<key>", b"<key>com.apple.security.app-sandbox</key><true/><key>", 1))


def entitlements_one_for_true(w):
    """The same keys, but an integer 1 where the pinned file says true (Python: True == 1)."""
    ent = W.app_entitlements(w.pins)
    w.set_app_file("Resources/AllInOneIME.entitlements", ent.replace(b"<true/>", b"<integer>1</integer>", 1))


def pack_untrusted(w):
    w.set_app_file("Makefile", b"PACK_VERSION := ::warning::x\n")


def appversion_untrusted(w):
    w.K.files[W.C]["Sources/AllInOneIMECore/AppVersion.swift"] = \
        b'public enum AppVersion {\n    public static let string = "::warning::x"\n}\n'


def gate_attempt_without_gate_job(w):
    """A failed and a successful 'Quality gate' check run in one suite; the selected attempt's own gate job
    failed."""
    run = w.A.runs[0]
    run["jobs"] = [j if j["name"] != "Quality gate" else dict(j, conclusion="failure") for j in run["jobs"]]
    w.A.check_runs.append(dict(w.A.check_runs[0], id=99, conclusion="failure"))


def gate_check_failed_job_green(w):
    """Review v2 finding 3: the run and its jobs are green, but the gate job's own check run failed."""
    w.A.check_runs[0]["conclusion"] = "failure"


def gate_check_without_conclusion(w):
    del w.A.check_runs[0]["conclusion"]


def gate_check_in_progress(w):
    w.A.check_runs[0]["status"] = "in_progress"


def gate_checks_conflict(w):
    """Two 'Quality gate' check runs in the suite of a run with one attempt: one succeeded, one failed."""
    w.A.check_runs.append(dict(w.A.check_runs[0], id=99, conclusion="failure"))


def gate_job_without_check_run(w):
    w.A.runs[0]["jobs"][-1].pop("check_run_url")


def gate_job_names_another_check_run(w):
    w.A.runs[0]["jobs"][-1]["check_run_url"] = "https://api.github.com/repos/MicroZ-LLC/AllInOneIME/check-runs/99"


def gate_job_names_a_check_run_elsewhere(w):
    w.A.runs[0]["jobs"][-1]["check_run_url"] = \
        "https://api.github.com/repos/MicroZ-LLC/AllInOneIME-Core/check-runs/%d" % w.A.check_runs[0]["id"]


def gate_check_of_another_suite(w):
    w.A.check_runs[0]["check_suite"]["id"] = 702
    W.gate_run(w.A, W.R, "release-" + W.V, 9002, 702, [], add_check=False, event="pull_request")


def gate_conclusion_untrusted(w):
    w.A.runs[0]["conclusion"] = "::warning::x"


def tip_moved(w):
    w.A.branches["release-" + W.V] = W.OTHER


def gate_ambiguous(w):
    W.gate_run(w.A, W.R, "release-" + W.V, 9002, 702, W.app_jobs())


def job_twice(w):
    w.A.runs[0]["jobs"] = W.app_jobs() + [W.job("Quality gate: lint")]


def step_twice(w):
    jobs = W.app_jobs()
    jobs[1]["steps"].append({"name": "make test-mac, offline", "conclusion": "success"})
    w.A.runs[0]["jobs"] = jobs


def gate_check_without_suite(w):
    w.A.check_runs[0]["check_suite"] = {}


def two_core_lines(w):
    w.set_app_file("Package.swift", W.PACKAGE_SWIFT.replace("<C>", W.C).replace(
        "let package", 'let coreRevision = "%s"\nlet package' % W.OTHER).encode())


def core_package_missing(w):
    w.set_app_file("Package.swift", W.PACKAGE_SWIFT.replace("<C>", W.C).replace("revision: coreRevision",
                                                                                   'branch: "main"').encode())


def second_core_package(w):
    w.set_app_file("Package.swift", W.PACKAGE_SWIFT.replace("<C>", W.C).replace(
        "    ]", '        .package(url: "https://github.com/MicroZ-LLC/AllInOneIME-Core", from: "1.0.0"),\n    ]').encode())


def resolved(w, pins_list, raw=None):
    w.set_app_file("Package.resolved", raw or json.dumps({"pins": pins_list, "version": 3}).encode())


def core_pin(**over):
    pin = {"identity": "allinoneime-core", "kind": "remoteSourceControl",
           "location": "https://github.com/MicroZ-LLC/AllInOneIME-Core.git", "state": {"revision": W.C}}
    pin.update(over)
    return pin


def two_pins(w):
    resolved(w, [core_pin(), core_pin()])


def pin_location(w):
    resolved(w, [core_pin(location="https://github.com/evil/AllInOneIME-Core.git")])


def resolved_duplicate_key(w):
    resolved(w, None, ('{"pins": [], "pins": [%s], "version": 3}' % json.dumps(core_pin())).encode())


def wrong_public_key(w):
    w.K.files[W.C]["Sources/AllInOneIMECore/Update.swift"] = W.UPDATE_SWIFT.replace(
        "<KEY>", "A" * 43 + "=").encode()


def two_public_keys(w):
    key = w.pins["manifest_public_key"]
    w.K.files[W.C]["Sources/AllInOneIMECore/Update.swift"] = (W.UPDATE_SWIFT.replace("<KEY>", key) + (
        '    public static let publicKey = Data(base64Encoded: "%s")!\n' % key)).encode()


def key_only_in_a_string(w):
    """Review v2 finding 8: the one line that matches is the text of a multiline string; the key in use has
    another name."""
    w.K.files[W.C]["Sources/AllInOneIMECore/Update.swift"] = (
        'import Foundation\n\npublic enum Update {\n    static let usage = """\n'
        '    public static let publicKey = Data(base64Encoded: "%s")!\n    """\n'
        '    public static let signingKey = Data(base64Encoded: "%s")!\n}\n'
        % (w.pins["manifest_public_key"], "A" * 43 + "=")).encode()


def core_package_only_in_a_string(w):
    w.set_app_file("Package.swift", W.PACKAGE_SWIFT.replace("<C>", W.C).replace(
        '        .package(url: "https://github.com/MicroZ-LLC/AllInOneIME-Core.git", revision: coreRevision),\n', "")
        .replace("let package", 'let howTo = """\n.package(url: "https://github.com/MicroZ-LLC/AllInOneIME-Core.git", '
                 'revision: coreRevision)\n"""\n\nlet package').encode())


def version_only_in_a_string(w):
    w.K.files[W.C]["Sources/AllInOneIMECore/AppVersion.swift"] = (
        'public enum AppVersion {\n    public static let example = #"""\n    public static let string = "%s"\n'
        '    """#\n    public static var string: String { "0.0.1" }\n}\n' % W.V).encode()


def two_app_versions(w):
    w.K.files[W.C]["Sources/AllInOneIMECore/AppVersion.swift"] = (
        W.APP_VERSION_SWIFT.replace("<V>", W.V) + '    public static let string = "%s"\n' % W.V).encode()


# Review finding 14: only active Swift counts. A declaration in a block comment or under #if must not satisfy the
# check while an active declaration in another form says something else.
def key_in_block_comment(w):
    key = w.pins["manifest_public_key"]
    w.K.files[W.C]["Sources/AllInOneIMECore/Update.swift"] = (
        "import Foundation\n\npublic enum Update {\n    /*\n"
        "    public static let publicKey = Data(base64Encoded: \"%s\")!\n    */\n"
        "    public static let publicKey: Data = Data(base64Encoded: \"%s\")!\n}\n" % (key, "A" * 43 + "=")).encode()


def key_under_if(w):
    key = w.pins["manifest_public_key"]
    w.K.files[W.C]["Sources/AllInOneIMECore/Update.swift"] = (
        "import Foundation\n\npublic enum Update {\n#if false\n"
        "    public static let publicKey = Data(base64Encoded: \"%s\")!\n#endif\n"
        "    static var publicKey: Data { Data(base64Encoded: \"%s\")! }\n}\n" % (key, "A" * 43 + "=")).encode()


def key_in_nested_block_comment(w):
    key = w.pins["manifest_public_key"]
    w.K.files[W.C]["Sources/AllInOneIMECore/Update.swift"] = (
        "public enum Update {\n    /* outer /* inner */\n"
        "    public static let publicKey = Data(base64Encoded: \"%s\")!\n    */\n}\n" % key).encode()


def key_comment_unterminated(w):
    w.K.files[W.C]["Sources/AllInOneIMECore/Update.swift"] = (
        W.UPDATE_SWIFT.replace("<KEY>", w.pins["manifest_public_key"]) + "/* open\n").encode()


# The shape of the core's Update.swift for 0.7.9 (owner decision 2026-12-18 on review finding 1, option a): the
# updater keeps releasesPath and also accepts downloads from the releases repository (a second constant next to it),
# and the struct Updater has an instance property publicKey that its init fills (default Updater.publicKey).
UPDATE_SWIFT_0_7_9 = """import Foundation

/// Where updates may come from: https only, allinoneime.com, or a release asset of MicroZ-LLC/AllInOneIME or
/// (from 0.8.0) https://github.com/MicroZ-LLC/AllInOneIME-releases on GitHub.
public enum UpdateURLPolicy {
    public static let site = "allinoneime.com"
    public static let releasesPath = "/MicroZ-LLC/AllInOneIME/releases/download/"
    public static let releasesRepositoryPath = "<RELEASES_REPOSITORY_PATH>"

    public static func allowsDownload(_ url: URL) -> Bool {
        guard url.scheme == "https" else { return false }
        switch url.host {
        case site: return true
        case "github.com": return (url.path.hasPrefix(releasesPath) || url.path.hasPrefix(releasesRepositoryPath))
            && !url.path.contains("/../")
        default: return false
        }
    }
}

public struct Updater: Sendable {
    /// The public half of the releases' Ed25519 signing key.
    public static let publicKey = Data(base64Encoded: "<KEY>")!
    public static let schema = 1

    public var manifestURL: URL
    public var publicKey: Data

    public init(manifestURL: URL, publicKey: Data = Updater.publicKey) {
        self.manifestURL = manifestURL
        self.publicKey = publicKey
    }
}
"""
RELEASES_REPOSITORY_PATH = "/MicroZ-LLC/AllInOneIME-releases/releases/download/"


def update_swift_0_7_9(w, path=RELEASES_REPOSITORY_PATH, instance="    public var publicKey: Data\n", extra=""):
    w.K.files[W.C]["Sources/AllInOneIMECore/Update.swift"] = (UPDATE_SWIFT_0_7_9.replace(
        "<KEY>", w.pins["manifest_public_key"]).replace("<RELEASES_REPOSITORY_PATH>", path).replace(
        "    public var publicKey: Data\n", instance) + extra).encode()


# Only a bare instance property (`var publicKey: Data`, no value) is not a second key; every other form still is.
def key_property_with_value(w):
    update_swift_0_7_9(w, instance='    public var publicKey: Data = Data(base64Encoded: "%s")!\n' % ("A" * 43 + "="))


def key_property_computed(w):
    update_swift_0_7_9(w, instance='    public var publicKey: Data { Data(base64Encoded: "%s")! }\n' % ("A" * 43 + "="))


def key_static_in_extension(w):
    update_swift_0_7_9(w, extra='extension UpdateURLPolicy {\n    static let publicKey: Data = Data(base64Encoded: '
                                '"%s")!\n}\n' % ("A" * 43 + "="))


def core_revision_in_block_comment(w):
    w.set_app_file("Package.swift", W.PACKAGE_SWIFT.replace('let coreRevision = "<C>"', (
        '/*\nlet coreRevision = "%s"\n*/\nlet coreRevision: String = "%s"' % (W.C, W.OTHER))).encode())


def appversion_in_block_comment(w):
    w.K.files[W.C]["Sources/AllInOneIMECore/AppVersion.swift"] = (
        'public enum AppVersion {\n    /*\n    public static let string = "%s"\n    */\n'
        '    public static let string: String = "0.7.8"\n}\n' % W.V).encode()


def build_leading_zero(w):
    for key in ("ime", "settings", "installer"):
        set_plist(w, key, build="037")


def min_system_differs(w):
    set_plist(w, "settings", LSMinimumSystemVersion="13.0")


def min_system_malformed(w):
    for key in ("ime", "settings"):
        set_plist(w, key, LSMinimumSystemVersion="14")


def changes_folder(w):
    w.set_app_file("changes/sub/x.md", b"- x\n")


def changes_readme_only_is_a_folder(w):
    w.set_app_file("changes/README.md", None)
    w.set_app_file("changes/README.md/x", b"x")


def pack_twice(w):
    w.set_app_file("Makefile", b"PACK_VERSION := 2026.12.1\nPACK_VERSION = 2026.12.1\n")


def pack_missing_at_prev(w):
    w.A.files[W.PREV_R]["Makefile"] = b"APP = AllInOneIME\n"


def other_run_unparseable(w):
    other_run(w)
    w.REL.runs[-1]["display_title"] = "Release"


def too_many_runs(w):
    for i in range(1001):
        w.REL.runs.append({"id": 10000 + i, "path": ".github/workflows/release.yml", "event": "workflow_dispatch",
                           "head_branch": "main", "head_sha": "9" * 40, "run_attempt": 1, "status": "completed",
                           "conclusion": "success", "check_suite_id": 3,
                           "display_title": "release 0.7.%d run %d @ %s" % (i, i, W.R), "run_number": i,
                           "created_at": "2026-12-01T10:00:00Z", "jobs": []})


REFUSALS = {  # name: (mutation, a substring of the expected error)
    "tip moved": (tip_moved, "release-0.7.9 is at"),
    "gate cancelled": (gate_cancelled, "concluded cancelled"),
    "gate from pull_request": (gate_pull_request, "carries the 'Quality gate' check run"),
    "gate from another app": (gate_other_app, "check run from app 15368"),
    "gate from another workflow path": (gate_other_path, "no push run of .github/workflows/quality.yml"),
    "gate check run without a suite": (gate_check_without_suite, "has no check suite ID"),
    "ambiguous gate": (gate_ambiguous, "ambiguous gate: 2 workflow runs"),
    "older attempt green, latest failed": (gate_older_attempt, "latest attempt (2) is completed, concluded failure"),
    "mac-test skipped": (mac_skipped, "'Quality gate: mac-test' concluded skipped"),
    "update-test step skipped": (update_test_skipped, "step 'make update-test, offline'"),
    "duplicate job name": (job_twice, "job 'Quality gate: lint' appears 2 times"),
    "duplicate step name": (step_twice, "step 'make test-mac, offline' of job 'Quality gate: mac-test' appears 2"),
    "wrong coreRevision": (wrong_core_revision, "Package.resolved pins allinoneime-core at another revision"),
    "two coreRevision lines": (two_core_lines, "exactly one line 'let coreRevision"),
    "core package without coreRevision": (core_package_missing, "exactly one .package(url:"),
    "a second core package": (second_core_package, "and no other core package"),
    "Package.resolved with a version": (resolved_with_version, "with a version"),
    "two pins": (two_pins, "Package.resolved has 2 pins for allinoneime-core"),
    "pin from another location": (pin_location, "from another location"),
    "Package.resolved duplicate key": (resolved_duplicate_key, "not strict JSON"),
    "C not the core tip": (c_not_core_tip, "AllInOneIME-Core: release-0.7.9 is at"),
    "core gate red": (core_gate_red, "core gate:"),
    "core run failed, macOS tests failed": (core_run(mac="failure"), "core gate: MicroZ-LLC/AllInOneIME-Core: job "
                                            "'Quality gate: core-test (macOS, tests A-M)' concluded failure"),
    "core run failed, the other macOS tests failed": (core_run(mac_others="failure"), "job 'Quality gate: core-test "
                                                      "(macOS, the other tests)' concluded failure"),
    "core run failed, macOS builds failed": (core_run(mac_builds="failure"), "job 'Quality gate: core-test (macOS, "
                                             "iOS and release builds)' concluded failure"),
    "core run failed, lint failed": (core_run(lint="failure"), "job 'Quality gate: lint' concluded failure"),
    "core run failed, gate job failed": (core_run(gate="failure"), "job 'Quality gate' concluded failure"),
    "core run failed, gate check failed": (core_run(check="failure"), "the gate job's check run 91011 is completed, "
                                           "concluded failure"),
    "core macOS tests A-M missing": (core_job_missing("Quality gate: core-test (macOS, tests A-M)"),
                                     "job 'Quality gate: core-test (macOS, tests A-M)' is missing"),
    "core other macOS tests missing": (core_job_missing("Quality gate: core-test (macOS, the other tests)"),
                                       "job 'Quality gate: core-test (macOS, the other tests)' is missing"),
    "core macOS builds missing": (core_job_missing("Quality gate: core-test (macOS, iOS and release builds)"),
                                  "job 'Quality gate: core-test (macOS, iOS and release builds)' is missing"),
    "core macOS tests in one job": (core_mac_test_in_one_job, "job 'Quality gate: core-test (macOS, tests A-M)' is "
                                    "missing"),
    "core run without a conclusion": (core_run_no_conclusion, "latest attempt (1) is completed, concluded (not a "
                                      "status word)"),
    "core run in progress": (core_run_status("in_progress"), "latest attempt (1) is in_progress"),
    "app run failed, its gate green": (app_run_failed_gate_green, "app gate: MicroZ-LLC/AllInOneIME: the gate run's "
                                       "latest attempt (1) is completed, concluded failure"),
    "AppVersion wrong": (appversion_wrong, "AppVersion.swift at C does not say 0.7.9"),
    "AppVersion untrusted": (appversion_untrusted, "AppVersion.swift at C does not say 0.7.9"),
    "gate job of the selected attempt failed": (gate_attempt_without_gate_job, "job 'Quality gate' concluded failure"),
    "gate conclusion not a word": (gate_conclusion_untrusted, "concluded (not a status word)"),
    "gate check failed, its job green": (gate_check_failed_job_green, "the gate job's check run 90011 is completed, "
                                         "concluded failure"),
    "gate check without a conclusion": (gate_check_without_conclusion, "concluded (not a status word)"),
    "gate check in progress": (gate_check_in_progress, "is in_progress, concluded success"),
    "gate checks conflict in one attempt": (gate_checks_conflict, "ambiguous gate: 2 'Quality gate' check runs in "
                                            "the suite of a run with 1 attempt(s)"),
    "gate job without its check run": (gate_job_without_check_run, "the gate job does not name its check run"),
    "gate job names an unlisted check run": (gate_job_names_another_check_run, "the gate job's check run 99 is not a "
                                             "listed 'Quality gate' check run from app 15368"),
    "gate job names a check run elsewhere": (gate_job_names_a_check_run_elsewhere, "the gate job does not name its "
                                             "check run"),
    "gate check of another suite": (gate_check_of_another_suite, "no push run of .github/workflows/quality.yml"),
    "PACK_VERSION with other characters": (pack_untrusted, "PACK_VERSION at R is not 1 to 64 characters"),
    "entitlements with a duplicate key": (entitlements_duplicate_key, "(or has a duplicate key)"),
    "entitlements with 1 for true": (entitlements_one_for_true, "the app's entitlements differ"),
    "two AppVersion lines": (two_app_versions, "AppVersion.swift at C must hold exactly one matching line (found 2)"),
    "wrong public key in Update.swift": (wrong_public_key, "another public key than pins.json's"),
    "two publicKey lines": (two_public_keys, "Update.swift at C must hold exactly one matching line (found 2)"),
    "publicKey only in a string": (key_only_in_a_string, "Update.swift at C must hold exactly one matching line "
                                                         "(found 0)"),
    "core package only in a string": (core_package_only_in_a_string, "must hold exactly one .package(url: "),
    "AppVersion only in a string": (version_only_in_a_string, "AppVersion.swift at C must hold exactly one matching "
                                                              "line (found 0)"),
    "publicKey in a block comment, another active": (key_in_block_comment, "Update.swift at C must hold exactly one"),
    "publicKey under #if": (key_under_if, "Update.swift at C: the declaration is inside #if"),
    "publicKey in a nested block comment": (key_in_nested_block_comment, "Update.swift at C must hold exactly one"),
    "Update.swift with an open comment": (key_comment_unterminated, "Update.swift at C cannot be read as Swift"),
    "instance publicKey with a value": (key_property_with_value, "and no other declaration of publicKey"),
    "instance publicKey computed": (key_property_computed, "and no other declaration of publicKey"),
    "static publicKey in an extension": (key_static_in_extension, "and no other declaration of publicKey"),
    "coreRevision in a block comment": (core_revision_in_block_comment, "exactly one line 'let coreRevision"),
    "AppVersion in a block comment": (appversion_in_block_comment, "AppVersion.swift at C must hold exactly one"),
    "plists disagree": (plists_disagree, "CFBundleVersion differs"),
    "build with a leading zero": (build_leading_zero, "without a leading zero"),
    "minimum system differs": (min_system_differs, "LSMinimumSystemVersion is missing, malformed or differs"),
    "minimum system malformed": (min_system_malformed, "LSMinimumSystemVersion is missing, malformed or differs"),
    "build not above the live manifest": (build_not_above_live, "the live manifest's build is not lower than"),
    "live signature invalid": (live_sig_bad, "signature does not verify"),
    "LSEnvironment present": (ls_environment, "forbidden key LSEnvironment"),
    "fragment in changes/": (fragment_left, "must hold exactly one entry, the file README.md (found 2"),
    "folder in changes/": (changes_folder, "must hold exactly one entry, the file README.md (found 2"),
    "README.md is a folder": (changes_readme_only_is_a_folder, "must hold exactly one entry, the file README.md"),
    "missing New line": (missing_new_line, "must start with '**New:**'"),
    "summary with a URL": (summary_url, "holds a URL"),
    "checksum line in CHANGELOG.md": (checksum_line_in_changelog("en"), "reserved for the DMG's checksum"),
    "checksum line in CHANGELOG.zh-CN.md": (checksum_line_in_changelog("zh"), "reserved for the DMG's checksum"),
    "app tag exists": (app_tag_exists, "AllInOneIME: tag v0.7.9 already exists"),
    "core tag elsewhere": (core_tag_elsewhere, "AllInOneIME-Core: tag v0.7.9 is on another commit than C"),
    "open release-blocker issue": (blocker_issue, "release-blocker issue"),
    "pack version changed without pack release": (pack_changed, "no published release zh-pinyin-2026.12.2"),
    "PACK_VERSION twice": (pack_twice, "exactly one 'PACK_VERSION := X' line (found 2)"),
    "PACK_VERSION missing at v<prev>": (pack_missing_at_prev, "the Makefile at v0.7.8 must hold exactly one"),
    "another run not completed": (other_run, "another release run for 0.7.9 is not completed"),
    "another run with an unparseable title": (other_run_unparseable, "another release run for 0.7.9 is not completed"),
    "too many runs": (too_many_runs, "too many runs to check"),
    "entitlements changed in the app": (entitlements_changed, "the app's entitlements differ"),
}


class PlanHappy(unittest.TestCase):
    def summary_file(self) -> str:
        fd, path = tempfile.mkstemp(prefix="summary-")
        os.close(fd)
        self.addCleanup(os.remove, path)
        old = os.environ.get("GITHUB_STEP_SUMMARY")
        os.environ["GITHUB_STEP_SUMMARY"] = path
        self.addCleanup(lambda: os.environ.pop("GITHUB_STEP_SUMMARY") if old is None
                        else os.environ.__setitem__("GITHUB_STEP_SUMMARY", old))
        return path

    def test_happy_path_outputs(self):
        w = W.World()
        code, out, log = run(w)
        self.assertEqual(code, 0, log)
        self.assertEqual(out, {
            "version": W.V, "commit": W.R, "core": W.C, "build": W.BUILD, "prev_version": W.PREV,
            "prev_build": W.PREV_BUILD,
            "dmg_name": "AllInOneIME-0.7.9.dmg", "zip_name": "AllInOneIME-0.7.9-update.zip", "min_system": "14.0"})
        self.assertNotIn("::error::", log)
        self.assertNotIn("::warning::", log)

    def test_pack_changed_with_pack_release(self):
        w = W.World()
        pack_changed(w)
        w.LANG.releases.append({"id": 1, "tag_name": "zh-pinyin-2026.12.2", "draft": False, "assets": [],
                                "target_commitish": "x", "prerelease": False, "immutable": True, "name": "",
                                "body": "", "upload_url": "x"})
        code, _, log = run(w)
        self.assertEqual(code, 0, log)

    def test_gate_from_a_rerun_latest_attempt_green(self):
        w = W.World()
        w.A.runs[0]["conclusion"] = "failure"
        w.A.check_runs[0]["conclusion"] = "failure"
        W.gate_run(w.A, W.R, "release-" + W.V, 9001, 701, W.app_jobs(), attempt=2)
        code, _, log = run(w)
        self.assertEqual(code, 0, log)

    def test_core_gate_green_in_a_failed_run(self):
        """The core's Linux and Windows jobs only warn: they may fail while the gate is green, and GitHub then ends
        the run as failure."""
        for jobs in ({"linux": "failure"}, {"windows": "failure"}, {"linux": "failure", "windows": "cancelled"}):
            with self.subTest(jobs):
                w = W.World()
                core_run(**jobs)(w)
                code, _, log = run(w)
                self.assertEqual(code, 0, log)

    def test_core_run_with_another_conclusion_is_refused(self):
        for conclusion in ("cancelled", "timed_out", "action_required", "skipped", "stale", "neutral",
                           "startup_failure", None):
            with self.subTest(conclusion):
                w = W.World()
                core_run(conclusion)(w)
                code, _, log = run(w)
                self.assertEqual(code, 1, log)
                self.assertIn("core gate: MicroZ-LLC/AllInOneIME-Core: the gate run's latest attempt (1) is completed, "
                              "concluded %s" % (conclusion or "(not a status word)"), log)

    def test_run_must_succeed_comes_from_the_pins(self):
        w = W.World()
        core_run(linux="failure")(w)
        w.pins["quality_gate"]["core_run_must_succeed"] = True
        code, _, log = run(w)
        self.assertEqual(code, 1, log)
        self.assertIn("core gate: MicroZ-LLC/AllInOneIME-Core: the gate run's latest attempt (1)", log)
        w = W.World()
        app_run_failed_gate_green(w)
        w.pins["quality_gate"]["app_run_must_succeed"] = False
        code, _, log = run(w)
        self.assertEqual(code, 0, log)

    def test_attempts_are_compared_within_the_gate_run_only(self):
        w = W.World()  # another run on R (another workflow) with a higher attempt that failed
        W.gate_run(w.A, W.R, "release-" + W.V, 9500, 750, [], attempt=5, conclusion="failure",
                   path=".github/workflows/other.yml", add_check=False)
        code, _, log = run(w)
        self.assertEqual(code, 0, log)

    def test_commented_lines_are_ignored(self):
        w = W.World()
        w.set_app_file("Package.swift", W.PACKAGE_SWIFT.replace("<C>", W.C).replace(
            "let package", '// let coreRevision = "%s"\n  // .package(url: "https://github.com/MicroZ-LLC/AllInOneIME-'
            'Core.git", revision: coreRevision),\nlet package' % W.OTHER).encode())
        code, _, log = run(w)
        self.assertEqual(code, 0, log)
        self.assertIn('// public static let string = "0.0.0"', W.APP_VERSION_SWIFT)  # the fixture has one too

    def test_core_tag_on_c_and_location_without_git_are_fine(self):
        w = W.World()
        w.K.tags["v" + W.V] = W.C
        resolved(w, [core_pin(location="https://github.com/MicroZ-LLC/AllInOneIME-Core")])
        code, _, log = run(w)
        self.assertEqual(code, 0, log)

    def test_open_prs_are_listed_not_refused(self):
        w = W.World()
        open_pr(w)
        summary = self.summary_file()
        code, _, log = run(w)
        self.assertEqual(code, 0, log)
        with open(summary, encoding="utf-8") as f:
            text = f.read()
        self.assertIn("Open PRs into release-0.7.9 in MicroZ-LLC/AllInOneIME-Core: 1", text)
        self.assertIn("Fix \\*bold\\* \\<x\\> (some\\_one)", text)

    def test_other_versions_and_finished_runs_do_not_count(self):
        w = W.World()
        other_run(w)
        w.REL.runs[-1]["display_title"] = "release 0.8.0 run 13 @ " + W.R
        other_run(w)
        w.REL.runs[-1].update(id=779, status="completed", conclusion="failure")
        code, _, log = run(w)
        self.assertEqual(code, 0, log)

    def test_old_runs_are_not_listed(self):
        w = W.World()
        run(w)
        listing = [e for e in w.gh.requests("GET", "/actions/workflows/release.yml/runs")]
        self.assertEqual(listing[0][2]["created"], ">=2026-11-12")

    def test_compare_truncation_is_marked(self):
        w = W.World()
        w.A.compares[("v" + W.PREV, W.R)] = {"commits": [], "files": [{"filename": "x"}] * 300, "total_commits": 0}
        summary = self.summary_file()
        self.assertEqual(run(w)[0], 0)
        with open(summary, encoding="utf-8") as f:
            self.assertIn("(incomplete: the compare API truncated the list)", f.read())
        w = W.World()
        w.A.compares[("v" + W.PREV, W.R)] = {"commits": [], "files": [], "total_commits": 0}
        w.K.compares[(W.PREV_C, W.C)] = {"commits": [], "files": [], "total_commits": 0}
        summary = self.summary_file()
        self.assertEqual(run(w)[0], 0)
        with open(summary, encoding="utf-8") as f:
            self.assertNotIn("incomplete", f.read())


    def test_github_sections_come_first_and_cuts_are_marked(self):
        w = W.World()
        commits = [{"sha": "%040x" % i, "commit": {"message": "change %d" % i}, "author": {"login": "dev"}}
                   for i in range(240)]
        files = [{"filename": ".github/workflows/w%d.yml" % i} for i in range(25)]
        w.A.compares[("v" + W.PREV, W.R)] = {"commits": commits, "files": files, "total_commits": 240}
        summary = self.summary_file()
        self.assertEqual(run(w)[0], 0)
        with open(summary, encoding="utf-8") as f:
            text = f.read()
        self.assertLess(text.index(".github/ changes in the app: 25"), text.index("App commits since"))
        self.assertIn("… and 5 more (not shown here)", text)
        self.assertIn("… and 140 more commits (not shown here)", text)
        self.assertLessEqual(len(text.splitlines()), 250)

    def test_cut_pr_lists_and_long_titles_keep_their_authors(self):
        """Review v2 finding 12: a commit with four PRs shows three and says one more is not shown; a long title is
        clipped (marked), never the author or the PRs."""
        w = W.World()
        sha1, sha2 = "1" * 40, "2" * 40
        commits = [{"sha": sha1, "commit": {"message": "four PRs"}, "author": {"login": "dev1"}},
                   {"sha": sha2, "commit": {"message": "long_title " * 40}, "author": {"login": "dev2"}}]
        w.A.compares[("v" + W.PREV, W.R)] = {"commits": commits, "files": [], "total_commits": 2}
        w.A.commit_pulls[sha1] = [{"number": n, "user": {"login": "author%d" % n}} for n in (1, 2, 3, 4)]
        w.A.commit_pulls[sha2] = [{"number": 5, "user": {"login": "author5"}}]
        summary = self.summary_file()
        self.assertEqual(run(w)[0], 0)
        with open(summary, encoding="utf-8") as f:
            lines = f.read().splitlines()
        first = [x for x in lines if sha1[:12] in x][0]
        self.assertIn("#3 by author3", first)
        self.assertNotIn("author4", first)
        self.assertIn("and 1 more PR", first)
        second = [x for x in lines if sha2[:12] in x][0]
        self.assertIn("dev2", second)
        self.assertIn("#5 by author5", second)
        self.assertTrue(second.endswith("…"), second)
        self.assertLessEqual(len(second), 202)  # "- " and at most 200 characters


    def test_the_pr_count_stays_visible_at_the_line_limit(self):
        """Review v3 finding G: a 39-character commit login and four PRs by 39-character logins (the longest GitHub
        allows, one a bot's, escaped) must not push the count of PRs not shown out of the 200-character row."""
        w = W.World()
        sha = "3" * 40
        dev = "d" * 39
        logins = ["a" * 38 + "1", "b" * 34 + "[bot]", "a" * 38 + "3", "a" * 38 + "4"]
        w.A.compares[("v" + W.PREV, W.R)] = {"commits": [{"sha": sha, "commit": {"message": "short title"},
                                                          "author": {"login": dev}}], "files": [], "total_commits": 1}
        w.A.commit_pulls[sha] = [{"number": 1000 + n, "user": {"login": x}} for n, x in enumerate(logins)]
        summary = self.summary_file()
        self.assertEqual(run(w)[0], 0)
        with open(summary, encoding="utf-8") as f:
            row = [x for x in f.read().splitlines() if sha[:12] in x][0]
        self.assertLessEqual(len(row), 202, row)  # "- " and at most 200 characters
        self.assertIn("(%s)" % dev, row)
        shown = [x for x in logins[:3] if " by %s" % ghio.md_escape(x) in row]
        self.assertTrue(shown, row)
        self.assertEqual(shown, logins[:len(shown)], row)  # the first ones, each whole
        rest = len(logins) - len(shown)
        self.assertIn("and %d more PR%s" % (rest, "" if rest == 1 else "s"), row)
        self.assertTrue(row.endswith(": short title") or row.endswith("…"), row)


class SwiftSource(unittest.TestCase):
    """Review finding 14: the scanner behind item 4 (comments blanked, strings kept, #if tracked)."""

    def lines(self, text: str) -> list:
        return swiftsrc.active_lines(text)

    def test_comments_and_strings(self):
        text = ('let a = "https://x//y" // tail\n'
                '/* one /* two */ still */ let b = 1\n'
                'let c = #"raw " // \\(x) "#\n'
                'let d = "say \\(f("q // r")) end" /* c */\n'
                'let e = """\n#if inside a string\n// not a comment\n"""\n')
        got = [line for line, _ in self.lines(text)]
        self.assertEqual(got[0].rstrip(), 'let a = "https://x//y"')
        self.assertEqual(got[1].strip(), "let b = 1")
        self.assertEqual(got[2], 'let c = #"raw " // \\(x) "#')
        self.assertEqual(got[3].rstrip(), 'let d = "say \\(f("q // r")) end"')
        self.assertEqual(got[5:7], ["#if inside a string", "// not a comment"])
        self.assertFalse(any(cond for _, cond in self.lines(text)))

    def test_the_code_view_hides_string_bodies(self):
        """Review v2 finding 8: in the code view a literal's body is LITERAL; delimiters, interpolated code and the
        code around it stay."""
        L = swiftsrc.LITERAL
        text = 'let a = "x\\(f(1))y" // c\nlet b = """\nlet c = 1\n"""\nlet d = #"q"#\n'
        got = [code for _, code, _ in swiftsrc.lines(text)]
        self.assertEqual(got[0].rstrip(), 'let a = "%sf(1))%s"' % (L * 3, L))
        self.assertEqual(got[1:4], ['let b = """', L * 9, '"""'])
        self.assertEqual(got[4], 'let d = #"%s"#' % L)
        with self.assertRaises(ValueError):
            swiftsrc.lines('let a = "\0"\n')

    def test_conditional_compilation(self):
        text = "a\n#if DEBUG\nb\n#elseif os(macOS)\nc\n#else\nd\n#endif\ne\n"
        self.assertEqual([cond for _, cond in self.lines(text)],
                         [False, True, True, True, True, True, True, True, False, False])

    def test_unreadable_is_refused(self):
        for text in ("/* open", "/* a /* b */", 'let s = "open\n', 'let s = """\nno end', "#endif\n", "#if X\n",
                     "#else\n", 'let s = "\\(f(1"\n', 'let s = #"open"\n'):
            with self.subTest(text=text):
                with self.assertRaises(ValueError):
                    self.lines(text)

    def test_other_code_around_the_key_is_fine(self):
        w = W.World()
        key = w.pins["manifest_public_key"]
        w.K.files[W.C]["Sources/AllInOneIMECore/Update.swift"] = (
            "import Foundation\n\n/** The update checker. /* nested */ */\npublic enum Update {\n"
            "    public static let publicKey = Data(base64Encoded: \"%s\")! // pinned in REL\n"
            "#if DEBUG\n    static let log = \"// \\(1)\"\n#endif\n}\n" % key).encode()
        code, _, log = run(w)
        self.assertEqual(code, 0, log)

    def test_prose_in_strings_is_not_code(self):
        """Review v2 finding 8: text in string literals that names the declarations or the package call is not a
        second declaration or call."""
        w = W.World()
        key = w.pins["manifest_public_key"]
        w.K.files[W.C]["Sources/AllInOneIMECore/Update.swift"] = (W.UPDATE_SWIFT.replace("<KEY>", key).replace(
            "}\n", '    static let help = "To rotate it, edit let publicKey in this file."\n'
                    '    static let more = """\n    public static let publicKey = Data(base64Encoded: "")!\n    """\n}\n')
        ).encode()
        w.K.files[W.C]["Sources/AllInOneIMECore/AppVersion.swift"] = (W.APP_VERSION_SWIFT.replace("<V>", W.V).replace(
            "}\n", '    static let note = "public static let string = \\"x\\" is set at release"\n}\n')).encode()
        w.set_app_file("Package.swift", W.PACKAGE_SWIFT.replace("<C>", W.C).replace("let package", (
            'let note = "Pin the core with let coreRevision, then:"\nlet howTo = """\n'
            '.package(url: "https://github.com/MicroZ-LLC/AllInOneIME-Core.git", revision: coreRevision)\n"""\n\n'
            'let package')).encode())
        code, _, log = run(w)
        self.assertEqual(code, 0, log)

    def test_update_swift_of_0_7_9_is_accepted(self):
        """Owner decision 2026-12-18 (finding 1, option a): the 0.7.9 core adds releasesRepositoryPath next to the
        unchanged releasesPath, and keeps the updater's instance property publicKey. Plan still finds the one pinned
        key and passes, whether the new constant is a path or a whole URL (its `//` is not a comment)."""
        for path in (RELEASES_REPOSITORY_PATH, "https://github.com" + RELEASES_REPOSITORY_PATH):
            with self.subTest(path=path):
                w = W.World()
                update_swift_0_7_9(w, path=path)
                code, _, log = run(w)
                self.assertEqual(code, 0, log)


class PlanRefusals(unittest.TestCase):
    def test_each_refusal_refuses(self):
        for name, (mutate, expect) in REFUSALS.items():
            with self.subTest(name):
                w = W.World()
                mutate(w)
                code, msg, log = run(w)
                self.assertEqual(code, 1, "%s: %s\n%s" % (name, msg, log))
                self.assertIn(expect, log + msg)
                self.assertNotIn("::warning::", log + msg)  # untrusted values never reach the log (rule 4.3)

    def test_published_release_needs_a_human(self):
        """SPEC 7: a release v<v> that is already published (the version is burnt) is exit 3, as at ship."""
        w = W.World()
        release_published(w)
        code, msg, log = run(w)
        self.assertEqual(code, 3, msg + log)
        self.assertIn("already published", log)

    def test_ref_not_main(self):
        for env in ({"GITHUB_REF": "refs/heads/other"}, {"GITHUB_REF_TYPE": "tag"}):
            with self.subTest(env=env):
                code, msg, _ = run(W.World(), env=env)
                self.assertEqual(code, 2)
                self.assertIn("main", msg)

    def test_r_missing_is_an_api_error(self):
        # Rule 4.6: a 404 on a commit is not "absent"; it is exit 10.
        code, msg, _ = run(W.World(), env={"INPUT_COMMIT": "f" * 40})
        self.assertEqual(code, 10)
        self.assertIn("/commits/", msg)

    def test_bad_inputs_exit_2_without_echo(self):
        for key, value in (("INPUT_VERSION", "0.7.9$(id)"), ("INPUT_VERSION", "${{ secrets.X }}"),
                           ("INPUT_COMMIT", "A" * 40), ("INPUT_COMMIT", W.R + "\n"), ("GITHUB_RUN_ID", "0"),
                           ("GITHUB_RUN_ID", "")):
            with self.subTest(value=value):
                w = W.World()
                code, msg, log = run(w, env={key: value})
                self.assertEqual(code, 2)
                if value:
                    self.assertNotIn(value.strip(), msg + log)
                self.assertEqual(w.gh.log, [])

    def test_missing_core_line(self):
        w = W.World()
        w.set_app_file("Package.swift", b"let other = 1\n")
        code, _, log = run(w)
        self.assertEqual(code, 1)
        self.assertIn("exactly one line 'let coreRevision", log)


class PlanShip(unittest.TestCase):
    def env(self, **over):
        e = {"VERSION": W.V, "R": W.R, "C": W.C}
        e.update(over)
        return e

    def ship(self, w, **over):
        return run(w, stage="ship", env=self.env(**over))

    def resumed(self, w, login=None, author_type="Bot"):
        release_published(w)
        w.A.releases[-1]["author"] = {"login": login or w.pins["release_app"]["bot_login"], "type": author_type}
        w.A.tags["v" + W.V] = W.R
        w.A.latest_id = 4100

    def test_ship_happy(self):
        code, out, log = self.ship(W.World())
        self.assertEqual(code, 0, log)

    def test_ship_core_tag_equal_to_c_is_fine(self):
        w = W.World()
        w.K.tags["v" + W.V] = W.C
        self.assertEqual(self.ship(w)[0], 0)

    def test_ship_resume_after_the_app_published(self):
        w = W.World()
        self.resumed(w)
        code, _, log = self.ship(w)
        self.assertEqual(code, 0, log)

    def test_ship_refusals(self):
        def newer(**over):
            def mutate(w):
                other_run(w)
                w.REL.runs[-1].update(over)
            return mutate

        for name, mutate in (("published by someone else", lambda w: self.resumed(w, login="someone")),
                             ("published by a user named like the bot",
                              lambda w: self.resumed(w, author_type="User"))):
            with self.subTest(name):  # a burnt version: a human must decide (exit 3)
                w = W.World()
                mutate(w)
                code, msg, log = self.ship(w)
                self.assertEqual(code, 3, "%s: %s %s" % (name, msg, log))
                self.assertIn("a human must decide", log)
        cases = {
            "published, tag elsewhere": lambda w: (self.resumed(w), w.A.tags.__setitem__("v" + W.V, W.OTHER)),
            "app tag without a release": app_tag_exists,
            "core tag elsewhere": core_tag_elsewhere,
            "newer run waiting": newer(),
            "newer run succeeded": newer(status="completed", conclusion="success"),
            "newer run cancelled": newer(status="completed", conclusion="cancelled"),
            "newer run failed": newer(status="completed", conclusion="failure"),
            "newer run with an unparseable title": newer(display_title="release 0.7.9 @ " + W.R),
            "newer run without a run number": newer(run_number=None),
            "release-blocker issue": blocker_issue,
            "tip moved": tip_moved,
            "too many runs": too_many_runs,
        }
        for name, mutate in cases.items():
            with self.subTest(name):
                w = W.World()
                mutate(w)
                code, msg, log = self.ship(w)
                self.assertEqual(code, 1, "%s: %s %s" % (name, msg, log))

    def test_ship_older_or_other_version_runs_are_fine(self):
        w = W.World()
        other_run(w)
        w.REL.runs[-1]["run_number"] = 3
        other_run(w)
        w.REL.runs[-1].update(id=780, display_title="release 0.8.0 run 14 @ " + W.R, run_number=14)
        self.assertEqual(self.ship(w)[0], 0)

    def test_ship_refused_run_listing_is_an_api_error(self):
        w = W.World()
        w.gh.fail[("GET", r"/actions/workflows/release\.yml/runs")] = 403
        self.assertEqual(self.ship(w)[0], 10)

    def test_ship_bad_inputs(self):
        for over in ({"C": "xyz"}, {"GITHUB_RUN_NUMBER": "x"}, {"GITHUB_RUN_NUMBER": ""}):
            with self.subTest(over=over):
                w = W.World()
                self.assertEqual(self.ship(w, **over)[0], 2)
                self.assertEqual(w.gh.log, [])


if __name__ == "__main__":
    unittest.main()
