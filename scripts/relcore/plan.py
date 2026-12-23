"""The plan checks (IMPLEMENT.md 6.1 with delta section 7): stage plan and stage ship. One mode: refuse."""
from __future__ import annotations

import datetime
import os
import re
import time

from . import changelog, ghio, manifest as manifestmod, pins as pinsmod, plists, strictjson, swiftsrc
from .errors import HUMAN, REFUSED, Refusal, usage
from .github import GitHub
from .versions import BUILD_RE, check_commit, check_version, is_version, parse_run_title, semver_compare

CORE_URL = "https://github.com/MicroZ-LLC/AllInOneIME-Core.git"
CORE_LINE = re.compile(r"let coreRevision = \"([0-9a-f]{40})\"")
CORE_PACKAGE = '.package(url: "%s", revision: coreRevision)' % CORE_URL
CORE_PACKAGE_CODE = '.package(url: "%s", revision: coreRevision)' % (swiftsrc.LITERAL * len(CORE_URL))
PACKAGE_CALL = re.compile(r"\.package\([^)]*\)")
PUBLIC_KEY_LINE = re.compile(r"\s*public static let publicKey = Data\(base64Encoded: \"([A-Za-z0-9+/=]{44})\"\)!\s*")
# The updater's instance property (`public var publicKey: Data`, filled by its init): a type and no value, so not a
# second key. Only this exact form is not counted as another declaration; any value, accessor or `static` still is.
PUBLIC_KEY_PROPERTY = re.compile(r"\s*(?:(?:public|internal|fileprivate|private)\s+)?(?:let|var) publicKey: Data\s*")
VERSION_LINE = re.compile(r"\s*public static let string = \"([^\"]*)\"\s*")
PACK_LINE = re.compile(r"PACK_VERSION\s*:?=\s*(\S+)\s*")
PACK_VALUE = re.compile(r"[A-Za-z0-9._-]{1,64}")
WORD = re.compile(r"[a-z_]{1,32}")
PLIST_MAX = 1 << 20
SUMMARY_LINES = 250
TITLE_CHARS = 72  # a commit title in the summary list is clipped here (marked with …)
LOGIN_CHARS = 39  # the longest GitHub login; a longer one in an answer is clipped in the summary
SHA40 = re.compile(r"[0-9a-f]{40}")
RUNS_DAYS = 35
RUNS_MAX = 1000
LISTING_MAX = 1000
COMPARE_FILES_MAX = 300
REFUSED_PREFIX = "plan refused:"
OUTPUTS = ("version", "commit", "core", "build", "prev_version", "prev_build", "dmg_name", "zip_name", "min_system")


class Findings:
    """Collects check failures; finish() refuses if there is any."""

    def __init__(self):
        self.problems: list = []
        self.code = REFUSED

    def fail(self, message: str, code: int = REFUSED) -> None:
        """message: our own words and validated values only (rule 4.3)."""
        self.problems.append(message)
        self.code = max(self.code, code)
        ghio.error(message)

    def check(self, ok: bool, message: str) -> bool:
        if not ok:
            self.fail(message)
        return ok

    def finish(self) -> None:
        if self.problems:
            raise Refusal("%s %d check(s) failed (see the errors above)" % (REFUSED_PREFIX, len(self.problems)),
                          self.code)


def check_ref(env: dict) -> None:
    if env.get("GITHUB_REF") != "refs/heads/main" or env.get("GITHUB_REF_TYPE") != "branch":
        raise usage("this workflow must run on the main branch (GITHUB_REF refs/heads/main, type branch)")


def _positive(env: dict, name: str) -> int:
    value = env.get(name)
    if not isinstance(value, str) or not re.fullmatch(r"[1-9][0-9]{0,19}", value):
        raise usage("%s is missing or not a positive number" % name)
    return int(value)


def _text(data: bytes | None, what: str, f: Findings) -> str | None:
    if data is None:
        f.fail("%s is missing" % what)
        return None
    try:
        return data.decode("utf-8")
    except UnicodeDecodeError:
        f.fail("%s is not valid UTF-8" % what)
        return None


def _active(text: str, what: str, f: Findings) -> list | None:
    """[(line, code view, inside #if)] of active Swift: comments blanked, strings kept, string bodies hidden in the
    code view (swiftsrc), or None after a finding."""
    try:
        return swiftsrc.lines(text)
    except ValueError:
        f.fail("%s cannot be read as Swift (an open comment or string, or an unbalanced #if)" % what)
        return None


def _code_match(pattern: re.Pattern, line: str, code: str):
    """pattern's full match of line, only if the line is code whose one string literal is exactly the captured
    value (review v2 finding 8: a literal's text is an operand, never a declaration)."""
    m = pattern.fullmatch(line)
    if m is None:
        return None
    start, end = m.span(1)
    return m if code == line[:start] + swiftsrc.LITERAL * (end - start) + line[end:] else None


def _declarations(lines: list, name: str, allowed: re.Pattern | None = None) -> int:
    """How many `let NAME` / `var NAME` the code views hold (in any form; string bodies do not count), except lines
    that fully match allowed."""
    decl = re.compile(r"\b(?:let|var)\s+%s\b" % re.escape(name))
    return sum(len(decl.findall(code)) for _, code, _ in lines if not (allowed and allowed.fullmatch(code)))


def _plist(data: bytes | None, what: str, f: Findings) -> dict | None:
    """A dictionary property list without duplicate keys (plists.parse), or None after a finding."""
    if data is None:
        f.fail("%s is missing" % what)
        return None
    try:
        return plists.parse(data, what)
    except Refusal as e:
        f.fail(e.message)
        return None


def _word(value: object) -> str:
    """An API status or conclusion as printed: a plain lower-case word, else a fixed text (rule 4.3)."""
    return value if isinstance(value, str) and WORD.fullmatch(value) else "(not a status word)"


def _num(value: object) -> str:
    return str(value) if _int(value) else "?"


def check_jobs(jobs: list, required: dict) -> list:
    """Each required job appears exactly once and succeeded; each required step appears once in it and succeeded."""
    problems = []
    for name, steps in required.items():
        matching = [j for j in jobs if isinstance(j, dict) and j.get("name") == name]
        if len(matching) != 1:
            problems.append("job %r is missing" % name if not matching else
                            "job %r appears %d times" % (name, len(matching)))
            continue
        job = matching[0]
        if job.get("conclusion") != "success":
            problems.append("job %r concluded %s" % (name, _word(job.get("conclusion"))))
            continue
        for step in steps:
            found = [s for s in job.get("steps") or [] if isinstance(s, dict) and s.get("name") == step]
            if len(found) != 1:
                problems.append("step %r of job %r is missing" % (step, name) if not found else
                                "step %r of job %r appears %d times" % (step, name, len(found)))
            elif found[0].get("conclusion") != "success":
                problems.append("step %r of job %r concluded %s" % (step, name, _word(found[0].get("conclusion"))))
    return problems


def _int(value: object) -> bool:
    return isinstance(value, int) and not isinstance(value, bool)


CHECK_RUN_URL = re.compile(r"https://api\.github\.com/repos/([A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+)/check-runs/"
                           r"([1-9][0-9]{0,19})")


def gate(gh: GitHub, repo: str, sha: str, branch: str, required: dict, must_succeed: bool, pins: dict) -> list:
    """Item 3: the Quality gate on sha. Returns problems (empty = green). The run itself is completed and a success; if
    not must_succeed (pins.json: a repository with jobs that only warn), it may also be a failure, never cancelled or
    anything else, and the gate job, its check run and the required jobs decide. The selected attempt's own jobs must
    hold the gate job (named like the check run) once, successful: a check run of another attempt does not count.
    That job names its own check run (check_run_url): it must be one of the listed check runs of the app, once, on
    sha, in the run's suite, completed and successful; and the suite holds at most one such check run per attempt
    (review v2 finding 3: a green job does not stand for a failed check)."""
    qg = pins["quality_gate"]
    name, path = qg["check_name"], qg["workflow_path"]
    checks = [c for c in gh.check_runs(repo, sha, name) if isinstance(c, dict) and c.get("name") == name
              and (c.get("app") or {}).get("id") == qg["app_id"]]
    if not checks:
        return ["%s: no %r check run from app %d on %s" % (repo, name, qg["app_id"], sha[:12])]
    suites = [(c.get("check_suite") or {}).get("id") for c in checks]
    if not all(_int(s) for s in suites):
        return ["%s: a %r check run has no check suite ID" % (repo, name)]
    wruns = [w for w in gh.workflow_runs(repo, head_sha=sha, event="push", branch=branch) if isinstance(w, dict)]
    cands = [w for w in wruns if w.get("check_suite_id") in suites and w.get("path") == path
             and w.get("event") == "push" and w.get("head_branch") == branch and w.get("head_sha") == sha]
    if not all(_int(w.get("id")) for w in cands):
        return ["%s: a workflow run has no numeric ID" % repo]
    ids = sorted({w["id"] for w in cands})
    if not ids:
        return ["%s: no push run of %s on %s at %s carries the %r check run" % (repo, path, branch, sha[:12], name)]
    if len(ids) > 1:
        return ["%s: ambiguous gate: %d workflow runs carry the %r check run" % (repo, len(ids), name)]
    attempts = [w for w in wruns if w.get("id") == ids[0]]  # run_attempt is compared within this run only
    if not all(_int(w.get("run_attempt")) and w["run_attempt"] >= 1 for w in attempts):
        return ["%s: the gate run has an attempt without a run_attempt number" % repo]
    top = max(w["run_attempt"] for w in attempts)
    latest = [w for w in attempts if w["run_attempt"] == top]
    if len(latest) != 1:
        return ["%s: ambiguous gate: attempt %d of the gate run is listed twice" % (repo, top)]
    w = latest[0]
    if w.get("status") != "completed" or w.get("conclusion") not in (("success",) if must_succeed else
                                                                     ("success", "failure")):
        return ["%s: the gate run's latest attempt (%d) is %s, concluded %s"
                % (repo, top, _word(w.get("status")), _word(w.get("conclusion")))]
    jobs = dict(required)
    jobs.setdefault(name, [])
    listed = gh.run_jobs(repo, w["id"], top)
    problems = check_jobs(listed, jobs)
    if problems:
        return ["%s: %s" % (repo, p) for p in problems]
    in_suite = [c for c in checks if (c.get("check_suite") or {}).get("id") == w.get("check_suite_id")]
    if len(in_suite) > top:
        return ["%s: ambiguous gate: %d %r check runs in the suite of a run with %d attempt(s)"
                % (repo, len(in_suite), name, top)]
    m = CHECK_RUN_URL.fullmatch(str([j for j in listed if j.get("name") == name][0].get("check_run_url")))
    if not m or m.group(1).lower() != repo.lower():
        return ["%s: the gate job does not name its check run" % repo]
    own = [c for c in in_suite if c.get("id") == int(m.group(2))]
    if len(own) != 1:
        return ["%s: the gate job's check run %s is not a listed %r check run from app %d in the run's suite"
                % (repo, m.group(2), name, qg["app_id"])]
    c = own[0]
    if c.get("status") != "completed" or c.get("conclusion") != "success" or c.get("head_sha") != sha:
        return ["%s: the gate job's check run %s is %s, concluded %s%s"
                % (repo, m.group(2), _word(c.get("status")), _word(c.get("conclusion")),
                   "" if c.get("head_sha") == sha else ", on another commit")]
    return []


def core_from_package(text: str | None, f: Findings) -> str | None:
    """Item 4: exactly one uncommented coreRevision line and exactly one core .package(...) using it."""
    if text is None:
        return None
    lines = _active(text, "Package.swift at R", f)
    if lines is None:
        return None
    found = [(m.group(1), cond) for m, cond in ((_code_match(CORE_LINE, line, code), cond)
                                                 for line, code, cond in lines) if m]
    ok = f.check(len(found) == 1 and _declarations(lines, "coreRevision") == 1,
                 "Package.swift must hold exactly one line 'let coreRevision = \"<40 hex>\"' (found %d) and no other "
                 "declaration of coreRevision" % len(found))
    # Calls in code only (a `.package(` in a string is text); the URL must be the call's one literal.
    calls = [(line[m.start():m.end()], cond, m.group(0)) for line, code, cond in lines
             for m in PACKAGE_CALL.finditer(code) if "AllInOneIME-Core" in line[m.start():m.end()]]
    f.check([(c, k) for c, _, k in calls] == [(CORE_PACKAGE, CORE_PACKAGE_CODE)],
            "Package.swift must hold exactly one %s and no other core package" % CORE_PACKAGE)
    if any(cond for _, cond in found) or any(cond for _, cond, _ in calls):
        f.fail("Package.swift at R: the core pin is inside #if")
        return None
    return found[0][0] if ok else None


def resolved_problem(data: bytes | None, identity: str, core: str) -> str | None:
    """None if Package.resolved holds exactly one pin of identity, from the core URL, at revision core, without a
    version; else the problem."""
    if data is None:
        return "Package.resolved is missing at R"
    try:
        doc = strictjson.loads(data)
    except ValueError:
        return "Package.resolved is not strict JSON"
    pins_list = doc.get("pins") if isinstance(doc, dict) else None
    if not isinstance(pins_list, list):
        return "Package.resolved has no pins list"
    matches = [p for p in pins_list if isinstance(p, dict) and p.get("identity") == identity]
    if len(matches) != 1:
        return "Package.resolved has %d pins for %s" % (len(matches), identity)
    pin = matches[0]
    if pin.get("location") not in (CORE_URL, CORE_URL[:-len(".git")]):
        return "Package.resolved pins %s from another location" % identity
    state = pin.get("state")
    if not isinstance(state, dict) or state.get("revision") != core:
        return "Package.resolved pins %s at another revision than coreRevision" % identity
    if "version" in state:
        return "Package.resolved pins %s with a version (it must be a revision pin)" % identity
    return None


def one_value(text: str | None, pattern: re.Pattern, name: str, what: str, f: Findings,
              allowed: re.Pattern | None = None) -> str | None:
    """The captured value of the one active line that fully matches pattern: outside comments and #if, and the
    only declaration of name in the file (review finding 14), apart from lines that fully match allowed."""
    if text is None:
        return None
    lines = _active(text, what, f)
    if lines is None:
        return None
    found = [(m.group(1), cond) for m, cond in ((_code_match(pattern, line, code), cond)
                                                 for line, code, cond in lines) if m]
    if len(found) == 1 and found[0][1]:
        f.fail("%s: the declaration is inside #if" % what)
        return None
    if len(found) != 1 or _declarations(lines, name, allowed) != 1:
        f.fail("%s must hold exactly one matching line (found %d) and no other declaration of %s"
               % (what, len(found), name))
        return None
    return found[0][0]


def pack_version(text: str | None, what: str, f: Findings) -> str | None:
    if text is None:
        return None
    found = [m.group(1) for m in map(PACK_LINE.fullmatch, text.split("\n")) if m]
    if len(found) != 1:
        f.fail("%s must hold exactly one 'PACK_VERSION := X' line (found %d)" % (what, len(found)))
        return None
    return found[0]


class Plan:
    def __init__(self, gh: GitHub, fetcher, pins: dict, env: dict, stage: str, now: float | None = None):
        self.gh, self.fetcher, self.pins, self.env = gh, fetcher, pins, env
        self.stage = stage
        self.now = time.time() if now is None else now
        self.A, self.K = pins["repos"]["app"], pins["repos"]["core"]
        self.f = Findings()

    # --- shared items -------------------------------------------------------
    def item2_branch(self, v: str, r: str) -> None:
        tip = self.gh.branch_sha(self.A, "release-" + v)
        self.f.check(tip == r, "%s: release-%s is %s, not R" % (self.A, v, "missing" if tip is None else "at " + tip[:12]))

    def item9_runs(self, v: str) -> None:
        """Other release.yml runs of the last 35 days: stage plan refuses an unfinished one for <v>; stage ship
        refuses a newer one for <v>. An unparseable title counts as <v>."""
        since = datetime.datetime.fromtimestamp(self.now - RUNS_DAYS * 86400, datetime.timezone.utc)
        try:
            runs = self.gh.workflow_runs(self.pins["repos"]["release"], workflow="release.yml",
                                         created=">=" + since.strftime("%Y-%m-%d"), limit=RUNS_MAX)
        except Refusal as e:
            if e.code != REFUSED:
                raise
            self.f.fail("too many runs to check (more than %d release.yml runs in %d days)" % (RUNS_MAX, RUNS_DAYS))
            return

        def for_v(w) -> bool:
            parsed = parse_run_title(w.get("display_title"))
            return parsed is None or parsed[0] == v

        if self.stage == "plan":
            this = str(_positive(self.env, "GITHUB_RUN_ID"))
            others = [w for w in runs if str(w.get("id")) != this and w.get("status") != "completed" and for_v(w)]
            self.f.check(not others, "another release run for %s is not completed (run %s)"
                         % (v, ", ".join(_num(w.get("run_number")) for w in others)))
            return
        number = _positive(self.env, "GITHUB_RUN_NUMBER")
        newer = [w for w in runs if for_v(w) and (not _int(w.get("run_number")) or w["run_number"] > number)]
        self.f.check(not newer, "a newer run exists for %s: approve that one (run %s)"
                     % (v, ", ".join(_num(w.get("run_number")) for w in newer)))

    def blockers(self) -> None:
        issues = self.gh.open_issues(self.A, "release-blocker")
        self.f.check(not issues, "%s: %d open release-blocker issue(s)" % (self.A, len(issues)))

    # --- stage plan ---------------------------------------------------------
    def run_plan(self) -> dict:
        env, pins, gh, f, A, K = self.env, self.pins, self.gh, self.f, self.A, self.K
        v = check_version(env.get("INPUT_VERSION"), "the version input")
        r = check_commit(env.get("INPUT_COMMIT"), "the commit input")
        check_ref(env)
        _positive(env, "GITHUB_RUN_ID")
        branch = "release-" + v
        sf = pins["source_files"]
        gh.commit(A, r)  # a missing R is a 404: exit 10

        self.item2_branch(v, r)
        qg = pins["quality_gate"]
        for p in gate(gh, A, r, branch, qg["app_required_jobs"], qg["app_run_must_succeed"], pins):
            f.fail("app gate: " + p)

        # 4. Core pin, core version and the core's update key.
        c = core_from_package(_text(gh.file_at(A, sf["package_swift"], r), "Package.swift at R", f), f)
        if c is not None:
            problem = resolved_problem(gh.file_at(A, sf["package_resolved"], r), sf["core_identity"], c)
            if problem:
                f.fail(problem)
            ktip = gh.branch_sha(K, branch)
            f.check(ktip == c, "%s: %s is %s, not C" % (K, branch, "missing" if ktip is None else "at " + ktip[:12]))
            for p in gate(gh, K, c, branch, qg["core_required_jobs"], qg["core_run_must_succeed"], pins):
                f.fail("core gate: " + p)
            what = "%s at C" % sf["core_version_file"]
            got = one_value(_text(gh.file_at(K, sf["core_version_file"], c), what, f), VERSION_LINE, "string", what, f)
            f.check(got is None or got == v, "%s does not say %s" % (what, v))
            what = "%s at C" % pins["core_public_key_file"]
            key = one_value(_text(gh.file_at(K, pins["core_public_key_file"], c), what, f), PUBLIC_KEY_LINE,
                            "publicKey", what, f, allowed=PUBLIC_KEY_PROPERTY)
            f.check(key is None or key == pins["manifest_public_key"],
                    "%s holds another public key than pins.json's manifest_public_key" % what)

        # 5. Info.plists, build numbers, previous release.
        infos = {}
        for key in ("ime", "settings", "installer"):
            infos[key] = _plist(gh.file_at(A, sf["info_plists"][key], r), sf["info_plists"][key] + " at R", f)
        builds = set()
        for key, info in infos.items():
            if info is None:
                continue
            bundle = pins["bundles"][key]
            f.check(info.get("CFBundleShortVersionString") == v, "%s: CFBundleShortVersionString is not %s" % (key, v))
            f.check(info.get("CFBundleIdentifier") == bundle["bundle_id"],
                    "%s: CFBundleIdentifier is not %s" % (key, bundle["bundle_id"]))
            for bad in pins["forbidden_info_keys"]:
                f.check(bad not in info, "%s Info.plist holds the forbidden key %s" % (key, bad))
            b = info.get("CFBundleVersion")
            f.check(isinstance(b, str) and BUILD_RE.fullmatch(b) is not None,
                    "%s: CFBundleVersion is not ASCII digits without a leading zero" % key)
            builds.add(b if isinstance(b, str) else repr(b))
        f.check(len(builds) == 1, "CFBundleVersion differs between the three Info.plists")
        build = (infos.get("ime") or {}).get("CFBundleVersion")
        if not (isinstance(build, str) and BUILD_RE.fullmatch(build)):
            raise Refusal("the IME's CFBundleVersion at R is missing or malformed; cannot plan a build")
        mins = [(infos.get(key) or {}).get("LSMinimumSystemVersion") for key in ("ime", "settings")]
        min_system = mins[0]
        if not all(isinstance(m, str) and manifestmod.MIN_SYSTEM_RE.fullmatch(m) for m in mins) or mins[0] != mins[1]:
            raise Refusal("LSMinimumSystemVersion is missing, malformed or differs between the IME and Settings")
        try:
            manifestmod.live(self.fetcher, pins, {"version": v, "build": build})
        except Refusal as e:
            if e.code != 1:
                raise
            f.fail("live manifest: " + e.message)
        latest = gh.latest_release(A)
        prev, prev_build, prev_commit = "", "", None
        tag = str(latest.get("tag_name", ""))
        if not tag.startswith("v") or not is_version(tag[1:]):
            f.fail("%s's latest published release is not named v<version>" % A)
        else:
            prev = tag[1:]
            f.check(semver_compare(prev, v) < 0, "the latest release %s is not lower than %s" % (prev, v))
            prev_commit = gh.tag_sha(A, tag)
            if prev_commit is None:
                f.fail("%s: the latest release's tag %s does not exist" % (A, tag))
        if prev_commit is not None:
            pinfo = _plist(gh.file_at(A, sf["info_plists"]["ime"], prev_commit), "Info.plist at %s" % tag, f)
            pb = (pinfo or {}).get("CFBundleVersion", "")
            if isinstance(pb, str) and BUILD_RE.fullmatch(pb):
                prev_build = pb
                f.check(int(build) > int(pb), "build %s is not higher than %s's build %s" % (build, tag, pb))
            elif pinfo is not None:
                f.fail("%s's CFBundleVersion is malformed" % tag)

        # 6. Changelogs: changes/ holds exactly README.md (a complete listing), and both summaries pass.
        listing = gh.dir_at(A, sf["changes_dir"], r)
        if len(listing) >= LISTING_MAX:
            f.fail("%s/ has %d or more entries: the listing may be incomplete" % (sf["changes_dir"], LISTING_MAX))
        else:
            f.check(listing == [("README.md", "file")], "%s/ must hold exactly one entry, the file README.md "
                                                        "(found %d entries)" % (sf["changes_dir"], len(listing)))
        en = gh.file_at(A, sf["changelog_en"], r)
        zh = gh.file_at(A, sf["changelog_zh"], r)
        if en is None or zh is None:
            f.fail("a changelog is missing at R")
        else:
            try:
                changelog.summaries(en, zh, v, pins)
                dmg = pinsmod.asset_names(pins, v)["dmg"]
                f.check(not changelog.checksum_lines(changelog.release_body(en, zh, v), dmg),
                        "changelog: a line of the %s section starts with 'SHA-256 (%s): ', which is reserved for the "
                        "DMG's checksum in the release notes" % (v, dmg))
            except Refusal as e:
                f.fail("changelog: %s" % e.message)

        # 7. Tags, releases, issues; open PRs are listed in the summary only.
        self.item7_plan(v, c)

        # 8. Pack version: one line in each Makefile; a change needs the pack's published release.
        pack = pack_version(_text(gh.file_at(A, sf["makefile"], r), "the Makefile at R", f), "the Makefile at R", f)
        if pack is not None and not PACK_VALUE.fullmatch(pack):
            f.fail("the Makefile's PACK_VERSION at R is not 1 to 64 characters of A-Z a-z 0-9 . _ -")
            pack = None
        if prev_commit is not None and pack is not None:
            what = "the Makefile at %s" % tag
            old = pack_version(_text(gh.file_at(A, sf["makefile"], prev_commit), what, f), what, f)
            if old is not None and old != pack:
                rel = gh.release_by_tag(pins["repos"]["languages"], "zh-pinyin-" + pack)
                f.check(rel is not None and rel.get("draft") is False,
                        "PACK_VERSION changed to %s but %s has no published release zh-pinyin-%s"
                        % (pack, pins["repos"]["languages"], pack))

        # 9. Other runs.
        self.item9_runs(v)

        # 10. Entitlements.
        ent = gh.file_at(A, sf["app_entitlements"], r)
        try:
            pinned = plists.load(os.path.join(pinsmod.root_dir(pins), "entitlements", "AllInOneIME.plist"),
                                 "entitlements/AllInOneIME.plist", PLIST_MAX)
        except Refusal as e:
            raise usage(e.message)
        want = {k: val for k, val in pinned.items() if k not in pins["profile_entitlement_keys"]}
        got = _plist(ent, sf["app_entitlements"] + " at R", f)
        if got is not None:
            f.check(plists.strict_equal(got, want), "the app's entitlements differ from entitlements/AllInOneIME.plist "
                                 "(minus the profile keys); update pins in a reviewed PR first")

        f.finish()
        names = pinsmod.asset_names(pins, v)
        outputs = {
            "version": v, "commit": r, "core": c, "build": build, "prev_version": prev, "prev_build": prev_build,
            "dmg_name": names["dmg"], "zip_name": names["zip"], "min_system": min_system,
        }
        self.summary(outputs)
        return outputs

    def item7_plan(self, v: str, c: str | None) -> None:
        gh, f, A, K = self.gh, self.f, self.A, self.K
        tag = "v" + v
        f.check(gh.tag_sha(A, tag) is None, "%s: tag %s already exists" % (A, tag))
        if gh.release_by_tag(A, tag) is not None:  # SPEC 7: the version is burnt; a human decides (as at ship)
            f.fail("%s: release %s is already published: the version is burnt, a human must decide" % (A, tag), HUMAN)
        kt = gh.tag_sha(K, tag)
        f.check(kt is None or kt == c, "%s: tag %s is on another commit than C" % (K, tag))
        self.blockers()

    def item7_ship(self, v: str, r: str, c: str) -> None:
        """Item 7 at ship: as at plan, except that a published v<v> authored by the release App (a resumed ship)
        passes, with its tag on R."""
        gh, f, A, K = self.gh, self.f, self.A, self.K
        tag = "v" + v
        rel = gh.release_by_tag(A, tag)
        resumed = False
        if rel is not None:
            author = rel.get("author") or {}
            resumed = (rel.get("draft") is False and author.get("type") == "Bot"
                       and author.get("login") == pinsmod.get(self.pins, "release_app.bot_login"))
            if not resumed:
                f.fail("%s: release %s is already published, and not by the release App: a human must decide"
                       % (A, tag), HUMAN)
        at = gh.tag_sha(A, tag)
        f.check(at is None or (resumed and at == r), "%s: tag %s already exists" % (A, tag))
        latest = str(gh.latest_release(A).get("tag_name", ""))
        lv = latest[1:] if latest.startswith("v") and is_version(latest[1:]) else None
        f.check(lv is not None and (semver_compare(lv, v) < 0 or (resumed and lv == v)),
                "the latest published release %s is not lower than %s" % (lv or "(unnamed)", v))
        kt = gh.tag_sha(K, tag)
        f.check(kt is None or kt == c, "%s: tag %s is on another commit than C" % (K, tag))
        self.blockers()

    def summary(self, o: dict) -> None:
        """Item 11. The .github/ sections come first so a long commit list cannot push them out; every list cut
        here says so, as does a list the compare API cut."""
        gh, A, K = self.gh, self.A, self.K
        lines = ["## Plan: release %s" % o["version"], "",
                 "| | |", "|---|---|",
                 "| R (app) | `%s` |" % o["commit"], "| C (core) | `%s` |" % o["core"],
                 "| build | %s |" % o["build"], "| previous | %s (build %s) |" % (o["prev_version"] or "none",
                                                                             o["prev_build"] or "?"), ""]

        def listed(items: list, cap: int) -> list:
            out = ["- " + ghio.md_escape(x) for x in items[:cap]]
            if len(items) > cap:
                out.append("- … and %d more (not shown here)" % (len(items) - cap))
            return out

        try:
            cmp, commits = None, []
            if o["prev_version"]:
                cmp = gh.compare(A, "v" + o["prev_version"], o["commit"])
                commits = cmp.get("commits") or []
                files = [str(x.get("filename", "")) for x in cmp.get("files") or []]
                gh_files = [x for x in files if x.startswith(".github/")]
                lines += ["### .github/ changes in the app: %d%s" % (len(gh_files), _incomplete(cmp, commits))] + \
                    listed(gh_files, 20) + [""]
                ksha = gh.tag_sha(K, "v" + o["prev_version"])
                if ksha:
                    kc = gh.compare(K, ksha, o["core"])
                    kfiles = [str(x.get("filename", "")) for x in kc.get("files") or []
                              if str(x.get("filename", "")).startswith(".github/")]
                    lines += ["### .github/ changes in the core: %d%s"
                              % (len(kfiles), _incomplete(kc, kc.get("commits") or []))] + listed(kfiles, 20) + [""]
                else:
                    lines += ["No core tag v%s: core `.github/` changes not compared." % o["prev_version"], ""]
            for repo in (A, K):
                pulls = gh.open_pulls(repo, "release-" + o["version"])
                if pulls:
                    lines.append("### Open PRs into release-%s in %s: %d" % (o["version"], repo, len(pulls)))
                    lines += listed(["#%s %s (%s)" % (p.get("number"), p.get("title"), (p.get("user") or {}).get("login"))
                                     for p in pulls], 30) + [""]
            if cmp is not None:
                lines.append("### App commits since v%s (%d)%s" % (o["prev_version"], len(commits),
                                                                  _incomplete(cmp, commits)))
                for cm in commits[:100]:
                    sha = str(cm.get("sha", ""))
                    title = (str((cm.get("commit") or {}).get("message") or "").splitlines() or [""])[0]
                    author = (cm.get("author") or {}).get("login") or "?"
                    prs = gh.commit_pulls(A, sha) if SHA40.fullmatch(sha) else []
                    lines.append("- " + _commit_row(sha, author, prs, title))
                if len(commits) > 100:
                    lines.append("- … and %d more commits (not shown here)" % (len(commits) - 100))
        except Refusal as e:
            lines.append("(summary incomplete: %s)" % e.message)
        if len(lines) > SUMMARY_LINES:
            lines = lines[:SUMMARY_LINES - 1] + ["… (summary cut at %d lines)" % SUMMARY_LINES]
        ghio.summary("\n".join(lines) + "\n")

    # --- stage ship ---------------------------------------------------------
    def run_ship(self) -> dict:
        env = self.env
        v = check_version(env.get("VERSION"), "VERSION")
        r = check_commit(env.get("R"), "R")
        c = check_commit(env.get("C"), "C")
        check_ref(env)
        _positive(env, "GITHUB_RUN_NUMBER")
        self.item2_branch(v, r)
        self.item7_ship(v, r, c)
        self.item9_runs(v)
        self.f.finish()
        ghio.info("release state re-checked for %s" % v)
        return {}


def _commit_row(sha: str, author: object, prs: list, title: str) -> str:
    """Item 11: one commit of the summary list, escaped here and at most ghio.MD_LINE characters, so md_escape cuts
    nothing (review v3 finding G). The SHA and the author first; then as many of the first three PRs as fit, each
    whole, and how many are not shown; the title last, clipped (…) to what is left."""
    esc = ghio.md_escape
    head = "%s (%s)" % (esc(sha[:12]), esc(str(author)[:LOGIN_CHARS]))
    items = [esc("#%s by %s" % (p.get("number"), str((p.get("user") or {}).get("login"))[:LOGIN_CHARS]))
             for p in prs[:3]]
    room = ghio.MD_LINE - len(": …")  # for the prefix and the escaped title
    for n in range(len(items), -1, -1):
        rest, plural = len(prs) - n, "" if len(prs) - n == 1 else "s"
        if not rest:
            more = ""
        elif n:
            more = ", and %d more PR%s" % (rest, plural)
        else:
            more = "%d PR%s not shown" % (rest, plural)
        prefix = head + (" · " + ", ".join(items[:n]) + more if prs else "")
        if len(prefix) <= room or n == 0:
            break
    out, size, clipped = [], 0, len(title) > TITLE_CHARS
    for ch in title[:TITLE_CHARS]:
        piece = esc(ch)
        if len(prefix) + size + len(piece) > room:
            clipped = True
            break
        out.append(piece)
        size += len(piece)
    return "%s: %s%s" % (prefix, "".join(out), "…" if clipped else "")


def _incomplete(cmp: dict, commits: list) -> str:
    """Item 11: the compare API lists at most 300 files and 250 commits."""
    total = cmp.get("total_commits")
    files = cmp.get("files") or []
    if len(files) >= COMPARE_FILES_MAX or not _int(total) or total > len(commits):
        return " (incomplete: the compare API truncated the list)"
    return ""


def run(stage: str, env: dict, gh: GitHub, fetcher, pins: dict, now: float | None = None) -> dict:
    if stage not in ("plan", "ship"):
        raise usage("unknown stage")
    p = Plan(gh, fetcher, pins, env, stage, now)
    return p.run_plan() if stage == "plan" else p.run_ship()
