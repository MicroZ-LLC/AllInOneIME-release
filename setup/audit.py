#!/usr/bin/env python3
"""audit.py: read-only check of every GitHub setting the release pipeline relies on (delta section 10).

    audit.py --owner LOGIN --assistant LOGIN --release-app-id N (--owner-id ID [--secrets-pending] | --dry-run)

One line per item: `PASS|FAIL|UNVERIFIABLE <item> <detail>`; the UNVERIFIABLE lines are repeated at the end under
"check by hand". Exit 1 if any item FAILs, 0 otherwise; 2 for bad usage. A read that fails is a FAIL, except a
403/404 on the App installations (UNVERIFIABLE). --secrets-pending (the audit that ends `apply`) also passes an
environment that has no secret yet. --dry-run prints what it would read and makes no `gh` call.
"""
from __future__ import annotations

import argparse
import json
import re
import sys

import setuplib
from setuplib import Stop

ORG = "MicroZ-LLC"
REL = ORG + "/AllInOneIME-release"
APP = ORG + "/AllInOneIME"
ENV_SECRETS = {"1-sign-rc": ["DEVID_P12_BASE64", "DEVID_P12_PASSWORD", "NOTARY_KEY_P8_BASE64"],
               "2-ship-to-all-users": ["RELEASE_APP_PRIVATE_KEY", "UPDATE_MANIFEST_KEY"]}
ENV_RULE_TYPES = ("required_reviewers", "wait_timer", "branch_policy")
BRANCH_POLICY = {"protected_branches": False, "custom_branch_policies": True}
RELEASE_APP_PERMISSIONS = {"contents": "write", "workflows": "write", "metadata": "read"}
ACTIONS_ITEMS = ("rel-actions-permissions", "rel-actions-selected-actions", "rel-actions-workflow",
                 "rel-actions-fork-pr-approval")
APPS_PAGE = "https://github.com/organizations/%s/settings/installations" % ORG
VERDICTS = ("PASS", "FAIL", "UNVERIFIABLE")


class Unreadable(Exception):
    def __init__(self, path: str, status):
        super().__init__(path)
        self.path, self.status = path, status


def dumps(value) -> str:
    return json.dumps(value, sort_keys=True, ensure_ascii=True)


def same(a, b) -> bool:
    """JSON equality (True is not 1)."""
    return dumps(a) == dumps(b)


def fields(want: dict, have) -> list:
    """Every requested field is present with the requested value (a live object holds more fields)."""
    if not isinstance(have, dict):
        return ["not an object"]
    return ["%s is %s, want %s" % (k, dumps(have.get(k)), dumps(v)) for k, v in want.items()
            if k not in have or not same(have[k], v)]


def verdict(problems: list, ok: str) -> tuple:
    return ("FAIL", "; ".join(problems)) if problems else ("PASS", ok)


def rule_key(rule) -> str:
    """A ruleset rule without its false/null parameters (ASSUMPTION: GitHub may return a rule's defaults, such as
    update_allows_fetch_and_merge: false; a true parameter is a difference)."""
    if not isinstance(rule, dict):
        return dumps(rule)
    params = rule.get("parameters") or {}
    if not isinstance(params, dict):
        return dumps(rule)
    return dumps([rule.get("type"), {k: v for k, v in params.items() if v is not False and v is not None},
                  sorted(k for k in rule if k not in ("type", "parameters"))])


def actor_key(actor) -> str:
    if not isinstance(actor, dict):
        return dumps(actor)
    return dumps([actor.get("actor_id"), actor.get("actor_type"), actor.get("bypass_mode")])


def ruleset_problems(want: dict, have) -> list:
    """The live ruleset has exactly the requested target, enforcement, refs, rules and bypass list."""
    if not isinstance(have, dict):
        return ["not an object"]
    out = ["%s is %s, want %s" % (k, dumps(have.get(k)), dumps(want[k])) for k in ("target", "enforcement")
           if not same(have.get(k), want[k])]
    cond = have.get("conditions")
    ref = cond.get("ref_name") if isinstance(cond, dict) else None
    if not isinstance(cond, dict) or sorted(cond) != ["ref_name"] or not isinstance(ref, dict):
        out.append("conditions are %s, want only ref_name" % dumps(cond))
    else:
        for k in ("include", "exclude"):
            live = ref.get(k, [] if k == "exclude" else None)
            if not isinstance(live, list) or sorted(map(dumps, live)) != sorted(
                    map(dumps, want["conditions"]["ref_name"][k])):
                out.append("ref_name.%s is %s, want %s" % (k, dumps(live), dumps(want["conditions"]["ref_name"][k])))
    rules = have.get("rules")
    if not isinstance(rules, list) or sorted(map(rule_key, rules)) != sorted(map(rule_key, want["rules"])):
        out.append("rules are %s, want %s" % (dumps(rules), dumps(want["rules"])))
    actors = have.get("bypass_actors")
    if not isinstance(actors, list) or sorted(map(actor_key, actors)) != sorted(map(actor_key, want["bypass_actors"])):
        out.append("bypass list is %s, want exactly %s" % (dumps(actors), dumps(want["bypass_actors"])))
    return out


def safe_name(text) -> str:
    return re.sub(r"[^A-Za-z0-9._-]", "?", str(text))[:60]


class Audit:
    def __init__(self, api, values: dict, owner: str, secrets_pending: bool = False, dry_run: bool = False):
        self.api, self.values, self.owner = api, values, owner
        self.secrets_pending, self.dry_run = secrets_pending, dry_run
        self.reqs = dict(setuplib.requests(values))
        self.results: list = []
        self.shown: set = set()

    # --- reading -------------------------------------------------------------------------------------
    def get(self, path: str):
        if self.dry_run:  # print the read; the checks then see an empty object or list and report nothing
            if path not in self.shown:
                self.shown.add(path)
                print("would read: GET " + path)
            return {}
        status, data = self.api("GET", path, None)
        if status != 200:
            raise Unreadable(path, status)
        return data

    def items(self, path: str, key: str | None) -> list:
        data = self.get(path)
        return [] if self.dry_run else setuplib.listing(data, key, path)

    def names(self, path: str, key: str) -> list:
        out = []
        for x in self.items(path, key):
            if not isinstance(x.get("name"), str):
                raise Stop("%s: an item without a name" % path)
            out.append(x["name"])
        return sorted(out)

    # --- reporting -----------------------------------------------------------------------------------
    def report(self, result: str, item: str, detail: str) -> None:
        assert result in VERDICTS
        if self.dry_run:
            return
        self.results.append((result, item, detail))
        print("%s %s %s" % (result, item, detail))

    def check(self, item: str, fn, *args, unverifiable=()) -> None:
        """Run one item. A failed read is a FAIL (UNVERIFIABLE for the statuses in `unverifiable`); a response
        of an unexpected shape is a FAIL."""
        try:
            result, detail = fn(*args)
        except Unreadable as e:
            result = "UNVERIFIABLE" if e.status in unverifiable else "FAIL"
            detail = "cannot read %s (HTTP %s)" % (e.path, e.status)
        except Stop as e:
            result, detail = "FAIL", e.message
        except (KeyError, TypeError, ValueError, AttributeError) as e:
            result, detail = "FAIL", "unexpected response shape (%s)" % type(e).__name__
        self.report(result, item, detail)

    # --- REL -----------------------------------------------------------------------------------------
    def rel_repository(self) -> tuple:
        data = self.get("repos/" + REL)
        problems = fields(self.reqs["rel-repository"]["body"], data)
        if data.get("visibility") != "public" or data.get("private") is not False:
            problems.insert(0, "visibility is %s, want public" % dumps(data.get("visibility")))
        return verdict(problems, "public; issues, wiki and projects off")

    def put_fields(self, item: str) -> tuple:
        req = self.reqs[item]
        return verdict(fields(req["body"], self.get(req["path"])), "as requested")

    def ruleset(self, item: str) -> tuple:
        req = self.reqs[item]
        name, path = req["body"]["name"], req["path"]
        where = path + "?includes_parents=false"
        hits = [x for x in self.items(where, None) if x.get("name") == name and x.get("source_type") == "Repository"]
        if len(hits) != 1:
            return "FAIL", "%d rulesets named %s, want 1" % (len(hits), dumps(name))
        have = self.get("%s/%d" % (path, setuplib.ruleset_id(hits[0], path)))
        return verdict(ruleset_problems(req["body"], have), "as requested")

    # ASSUMPTION: "list them as info" (delta 10). The audit cannot tell whether an organization ruleset touches main
    # or the tags, so any other ruleset that is not disabled is UNVERIFIABLE: the owner checks it by hand.
    def other_rulesets(self) -> tuple:
        ours = {self.reqs[i]["body"]["name"] for i in ("rel-ruleset-main", "rel-ruleset-no-tags")}
        others = ["%s (%s %s, %s)" % (dumps(x.get("name")), x.get("source_type"), x.get("source"), x.get("enforcement"))
                  for x in self.items("repos/%s/rulesets" % REL, None)
                  if not (x.get("source_type") == "Repository" and x.get("name") in ours)
                  and x.get("enforcement") != "disabled"]
        if not others:
            return "PASS", "no other active ruleset"
        return "UNVERIFIABLE", ("other rulesets apply to the repository: %s; open https://github.com/%s/rules and "
                                "check that none changes refs/heads/main or the tags" % (", ".join(others), REL))

    def environment(self, env: str) -> None:
        path = "repos/%s/environments/%s" % (REL, env)
        cache: dict = {}

        def rules() -> list:
            if "rules" not in cache:
                data = self.get(path)
                cache["data"] = data
                cache["rules"] = setuplib.listing({"r": data.get("protection_rules", [])}, "r", path)
            return cache["rules"]

        def reviewers() -> tuple:
            rr = [r for r in rules() if r.get("type") == "required_reviewers"]
            if len(rr) != 1:
                return "FAIL", "%d required_reviewers rules, want 1" % len(rr)
            people = rr[0].get("reviewers")
            want = int(self.values["owner_id"])
            problems = []
            if not isinstance(people, list) or len(people) != 1 or people[0].get("type") != "User" or not same(
                    (people[0].get("reviewer") or {}).get("id"), want):
                problems.append("reviewers are %s, want exactly [User %d]" % (dumps(people), want))
            if rr[0].get("prevent_self_review") is not True:
                problems.append("prevent_self_review is %s, want true" % dumps(rr[0].get("prevent_self_review")))
            return verdict(problems, "only the owner (%d); prevent self-review on" % want)

        def wait_timer() -> tuple:
            bad = [r.get("wait_timer") for r in rules()
                   if r.get("type") == "wait_timer" and not same(r.get("wait_timer"), 0)]
            return verdict(["wait_timer is %s, want 0" % dumps(x) for x in bad], "no wait timer")

        def rule_types() -> tuple:
            bad = sorted({dumps(r.get("type")) for r in rules() if r.get("type") not in ENV_RULE_TYPES})
            return verdict(["unknown protection rule %s" % x for x in bad], "only reviewers, wait timer, branch policy")

        def branch_policy() -> tuple:
            rules()
            problems = []
            if not same(cache["data"].get("deployment_branch_policy"), BRANCH_POLICY):
                problems.append("deployment_branch_policy is %s, want %s" % (
                    dumps(cache["data"].get("deployment_branch_policy")), dumps(BRANCH_POLICY)))
            pols = [(x.get("name"), x.get("type")) for x in self.items(path + "/deployment-branch-policies",
                                                                        "branch_policies")]
            if pols != [("main", "branch")]:
                problems.append("branch policies are %s, want exactly main (branch)" % dumps(pols))
            return verdict(problems, "custom: main only")

        # ASSUMPTION: the audit that ends `apply` runs before `--phase secrets` (README actions 8, 9), so there an
        # environment with no secret yet passes; any other set of names must be exact.
        def secrets() -> tuple:
            have, want = self.names(path + "/secrets", "secrets"), sorted(ENV_SECRETS[env])
            if have == want:
                return "PASS", "exactly " + ", ".join(want)
            if self.secrets_pending and not have:
                return "PASS", "no secret yet: set them with --phase secrets"
            return "FAIL", "secrets are %s, want exactly %s" % (dumps(have), dumps(want))

        def variables() -> tuple:
            have = self.names(path + "/variables", "variables")
            return verdict(["variables %s, want none" % dumps(have)] if have else [], "none")

        # The audit that ends `apply` comes before README action 10, so there a switch that is still on is the owner's
        # next step, not a failure.
        def admin_bypass() -> tuple:
            rules()
            value = cache["data"].get("can_admins_bypass")
            if value is False:
                return "PASS", "administrators cannot bypass the approval"
            todo = ('"Allow administrators to bypass" must be off: Settings -> Environments -> %s (README action 10)'
                    % env)
            return ("FAIL" if value is True and not self.secrets_pending else "UNVERIFIABLE"), todo

        self.check(env + "-reviewers", reviewers)
        self.check(env + "-wait-timer", wait_timer)
        self.check(env + "-rule-types", rule_types)
        self.check(env + "-branch-policy", branch_policy)
        self.check(env + "-secrets", secrets)
        self.check(env + "-variables", variables)
        self.check(env + "-admin-bypass", admin_bypass)

    def none_listed(self, path: str, key: str, what: str) -> tuple:
        have = self.names(path, key)
        return verdict(["%s %s, want none" % (what, dumps(have))] if have else [], "none")

    # ASSUMPTION: right after `apply` the assistant has not accepted the invitation yet; a pending invitation with
    # write counts as the assistant's push access.
    def collaborators(self) -> tuple:
        people: dict = {}
        for c in self.items("repos/%s/collaborators?affiliation=all" % REL, None):
            people[c["login"].lower()] = c.get("role_name")
        invites = [((i.get("invitee") or {})["login"].lower(), i.get("permissions"))
                   for i in self.items("repos/%s/invitations" % REL, None)]
        owner, assistant = self.owner.lower(), self.values["assistant"].lower()
        problems = []
        if people.get(owner) != "admin":
            problems.append("the owner's role is %s, want admin" % dumps(people.get(owner)))
        pending = assistant not in people
        if not pending and people[assistant] != "write":
            problems.append("the assistant's role is %s, want write" % dumps(people[assistant]))
        mine = [p for login, p in invites if login == assistant]
        if pending and mine != ["write"]:
            problems.append("the assistant is neither a collaborator with write nor invited with write")
        others = sorted(set(people) - {owner, assistant})
        if others:
            problems.append("other collaborators: %s" % ", ".join(others))
        stray = sorted(login for login, _ in invites if login != assistant or not pending)
        if stray:
            problems.append("other invitations: %s" % ", ".join(stray))
        return verdict(problems, "the owner (admin) and %s (write%s)" % (
            self.values["assistant"], ", invitation pending" if pending else ""))

    def runner_groups(self) -> tuple:
        problems = []
        for g in self.items("orgs/%s/actions/runner-groups" % ORG, "runner_groups"):
            name, vis = dumps(g.get("name")), g.get("visibility")
            if vis == "all":
                if g.get("allows_public_repositories") is not False:
                    problems.append("group %s: all repositories, public ones allowed" % name)
            elif vis == "selected":
                repos = self.items("orgs/%s/actions/runner-groups/%d/repositories" % (ORG, int(g["id"])),
                                   "repositories")
                if any(r.get("full_name") == REL for r in repos):
                    problems.append("group %s lists AllInOneIME-release" % name)
            elif vis != "private":
                problems.append("group %s: unknown visibility %s" % (name, dumps(vis)))
        return verdict(problems, "no runner group serves AllInOneIME-release")

    # --- App installations ---------------------------------------------------------------------------
    def installations(self) -> None:
        try:
            insts = self.items("orgs/%s/installations" % ORG, "installations")
        except Unreadable as e:
            result = "UNVERIFIABLE" if e.status in (403, 404) else "FAIL"
            for item in ("app-installations", "release-app-installation"):
                self.report(result, item, "cannot read %s (HTTP %s): open %s and check that %s is in no App's list, "
                            "and that the release App sees only %s" % (e.path, e.status, APPS_PAGE, REL, APP))
            return
        except Stop as e:
            self.report("FAIL", "app-installations", e.message)
            return
        release: list = []
        for inst in insts:
            item = "installation-" + safe_name(inst.get("app_slug"))
            self.check(item, self.installation, inst, release, unverifiable=(403, 404))
        self.check("release-app-installation", self.release_app, release)

    def installation(self, inst: dict, release: list) -> tuple:
        mine = same(inst.get("app_id"), int(self.values["app_id"]))
        selection = inst.get("repository_selection")
        if selection == "all":
            if mine:
                release.append(("all", None, inst.get("permissions")))
            return "FAIL", "installed on all repositories"
        if selection != "selected":
            return "FAIL", "repository_selection is %s" % dumps(selection)
        entry = ["selected", None, inst.get("permissions")]  # repositories None: not readable (yet)
        if mine:
            release.append(entry)
        try:
            repos = sorted(r["full_name"] for r in self.items("user/installations/%d/repositories" % int(inst["id"]),
                                                              "repositories"))
        except Unreadable as e:
            if e.status not in (403, 404):
                raise
            where = "%s/%d" % (APPS_PAGE, int(inst["id"]))
            wanted = "only %s is selected" % APP if mine else "%s is not in the list" % REL
            return "UNVERIFIABLE", ("GitHub does not show its repositories here: open %s and check that %s"
                                    % (where, wanted))
        entry[1] = repos
        if REL in repos:
            return "FAIL", "can see AllInOneIME-release"
        return "PASS", "%d selected repositories, not AllInOneIME-release" % len(repos)

    def release_app(self, release: list) -> tuple:
        if len(release) != 1:
            return "FAIL", "%d installations of App %s, want 1" % (len(release), self.values["app_id"])
        selection, repos, permissions = release[0]
        problems = []  # the permissions are known even when the repositories cannot be read (review v2 finding 7)
        if not same(permissions, RELEASE_APP_PERMISSIONS):
            problems.append("permissions are %s, want exactly %s" % (dumps(permissions),
                                                                      dumps(RELEASE_APP_PERMISSIONS)))
        if selection == "selected" and repos is None:
            by_hand = "its repositories cannot be read: check by hand that it sees only %s (%s)" % (APP, APPS_PAGE)
            return ("FAIL", "; ".join(problems + [by_hand])) if problems else ("UNVERIFIABLE", by_hand)
        if selection != "selected" or repos != [APP]:
            problems.insert(0, "repositories are %s, want exactly [%s]" % (dumps(repos) if repos else "all", APP))
        return verdict(problems, "only AllInOneIME; contents write, workflows write, metadata read")

    # --- APP -----------------------------------------------------------------------------------------
    def immutable_releases(self) -> tuple:
        data = self.get(self.reqs["app-immutable-releases"]["path"])
        return verdict([] if isinstance(data, dict) and data.get("enabled") is True else
                       ["immutable releases are off"], "on")

    # Not in the delta's list: an assistant with the organization role admin could change every setting above.
    def org_membership(self) -> tuple:
        req = self.reqs["org-membership-assistant"]
        data = self.get(req["path"])
        state = data.get("state") if isinstance(data, dict) else None
        return verdict(fields(req["body"], data), "member (%s)" % dumps(state))

    # --- all -----------------------------------------------------------------------------------------
    def run(self) -> int:
        self.check("rel-repository", self.rel_repository)
        for item in ACTIONS_ITEMS:
            self.check(item, self.put_fields, item)
        self.check("rel-ruleset-main", self.ruleset, "rel-ruleset-main")
        self.check("rel-ruleset-no-tags", self.ruleset, "rel-ruleset-no-tags")
        self.check("rel-other-rulesets", self.other_rulesets)
        for env in ENV_SECRETS:
            self.environment(env)
        self.check("rel-secrets", self.none_listed, "repos/%s/actions/secrets" % REL, "secrets", "secrets")
        self.check("rel-variables", self.none_listed, "repos/%s/actions/variables" % REL, "variables", "variables")
        self.check("rel-org-secrets", self.none_listed, "repos/%s/actions/organization-secrets" % REL, "secrets",
                   "organization secrets")
        self.check("rel-org-variables", self.none_listed, "repos/%s/actions/organization-variables" % REL,
                   "variables", "organization variables")
        self.check("rel-collaborators", self.collaborators)
        self.check("runner-groups", self.runner_groups)
        self.check("rel-runners", self.none_listed, "repos/%s/actions/runners" % REL, "runners", "runners")
        self.installations()
        self.check("app-immutable-releases", self.immutable_releases)
        self.check("app-ruleset-tags", self.ruleset, "app-ruleset-tags")
        self.check("org-membership-assistant", self.org_membership)
        if self.dry_run:
            print("dry run: nothing read")
            return 0
        by_hand = [r for r in self.results if r[0] == "UNVERIFIABLE"]
        if by_hand:
            print("check by hand:")
            for r in by_hand:
                print("%s %s %s" % r)
        counts = {v: sum(1 for r in self.results if r[0] == v) for v in VERDICTS}
        print("audit: %d PASS, %d FAIL, %d UNVERIFIABLE" % (counts["PASS"], counts["FAIL"], counts["UNVERIFIABLE"]))
        return 1 if counts["FAIL"] else 0


def main(argv=None, api=None) -> int:
    ap = argparse.ArgumentParser(prog="audit.py", description=__doc__.split("\n\n")[0])
    ap.add_argument("--owner", required=True)
    ap.add_argument("--assistant", required=True)
    ap.add_argument("--release-app-id", required=True)
    ap.add_argument("--owner-id")
    ap.add_argument("--secrets-pending", action="store_true")
    ap.add_argument("--dry-run", action="store_true")
    a = ap.parse_args(argv)
    try:
        owner = setuplib.login(a.owner, "--owner")
        values = {"assistant": setuplib.login(a.assistant, "--assistant"),
                  "app_id": setuplib.check(a.release_app_id, setuplib.APP_ID_RE, "--release-app-id"), "owner_id": None}
        if not a.dry_run or a.owner_id is not None:
            values["owner_id"] = setuplib.check(a.owner_id, setuplib.USER_ID_RE, "--owner-id")
        return Audit(api or setuplib.gh_api, values, owner, a.secrets_pending, a.dry_run).run()
    except Stop as e:
        print("audit: " + e.message, file=sys.stderr)
        return e.code


if __name__ == "__main__":
    sys.exit(main())
