#!/usr/bin/env python3
"""setuplib.py: the Python half of owner-setup.sh (argument checks, requests, idempotent apply).

    setuplib.py validate --expect-commit SHA --owner LOGIN --assistant LOGIN --release-app-id N --phase P
                         [--p12 FILE] [--notary-p8 FILE] [--app-pem FILE]
    setuplib.py check-p12 --p12 FILE   (the password on stdin)
    setuplib.py show --assistant LOGIN --release-app-id N [--owner-id ID]
    setuplib.py apply --assistant LOGIN --release-app-id N --owner-id ID

Each request is a file setup/requests/NN-<what>.json: {"method", "path", "body", "idempotent"}, sent in file order.
Idempotency:
  put          send as it is (PUT and PATCH are idempotent);
  by-name      list <path> (rulesets); POST if the name is missing, else PUT <path>/<id>;
  only-policy  list <path> (deployment branch policies); DELETE every policy that is not exactly the body,
               POST the body if it is missing.
Exit codes: 0 done, 1 a request failed (stop; run again), 2 bad usage, 3 needs the owner.
"""
from __future__ import annotations

import argparse
import glob
import hashlib
import json
import os
import re
import ssl
import stat
import subprocess
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
REQUESTS = os.path.join(HERE, "requests")
PINS = os.path.join(os.path.dirname(HERE), "pins.json")
OPENSSL = "/usr/bin/openssl"
PHASES = ("apply", "secrets", "audit")
SHA_RE = re.compile(r"[0-9a-f]{40}")
LOGIN_RE = re.compile(r"[A-Za-z0-9](-?[A-Za-z0-9]){0,38}")
LOGIN_MAX = 39
APP_ID_RE = re.compile(r"[1-9][0-9]{0,9}")
USER_ID_RE = re.compile(r"[1-9][0-9]{0,19}")
MODES = ("put", "by-name", "only-policy")
SECRET_FILE_MAX = 65536
OWNER_ID_DRY = "<owner id>"
API_VERSION = "X-GitHub-Api-Version: 2022-11-28"


class Stop(Exception):
    def __init__(self, message: str, code: int = 1):
        super().__init__(message)
        self.message, self.code = message, code


def check(value: str | None, regex, what: str) -> str:
    if value is None or not value.isascii() or not regex.fullmatch(value):
        raise Stop("%s is malformed (value not shown)" % what, 2)
    return value


def login(value: str | None, what: str) -> str:
    check(value, LOGIN_RE, what)
    if len(value) > LOGIN_MAX:
        raise Stop("%s is longer than %d characters" % (what, LOGIN_MAX), 2)
    return value


def secret_file(path: str | None, what: str, pem: bool) -> str:
    """A key file the secrets phase reads and later deletes: a regular file (not a link), 1 byte to 64 KiB; a PEM
    file starts with -----BEGIN."""
    if not path:
        raise Stop("--phase secrets needs %s" % what, 2)
    try:
        st = os.lstat(path)
    except OSError:
        raise Stop("%s: no such file" % what, 2)
    if not stat.S_ISREG(st.st_mode):
        raise Stop("%s is not a regular file" % what, 2)
    if st.st_size == 0 or st.st_size > SECRET_FILE_MAX:
        raise Stop("%s is empty or larger than %d bytes" % (what, SECRET_FILE_MAX), 2)
    if pem:
        with open(path, "rb") as f:
            if not f.read(10) == b"-----BEGIN":
                raise Stop("%s does not start with -----BEGIN" % what, 2)
    return os.path.realpath(path)


def validate(a) -> None:
    check(a.expect_commit, SHA_RE, "--expect-commit")
    login(a.owner, "--owner")
    login(a.assistant, "--assistant")
    if a.owner.lower() == a.assistant.lower():
        raise Stop("--owner and --assistant must be two accounts", 2)
    check(a.release_app_id, APP_ID_RE, "--release-app-id")
    if a.phase not in PHASES:
        raise Stop("--phase must be apply, secrets or audit", 2)
    # ASSUMPTION: Apple's .p8 is a PEM file too, so it gets the -----BEGIN check the delta names for the pem.
    files = (("--p12", a.p12, False), ("--notary-p8", a.notary_p8, True), ("--app-pem", a.app_pem, True))
    if a.phase != "secrets":
        for flag, value, _ in files:
            if value is not None:
                raise Stop("%s is only for --phase secrets" % flag, 2)
        return
    real = [secret_file(value, flag, pem) for flag, value, pem in files if value is not None]
    if not real:
        raise Stop("--phase secrets needs at least one of --p12, --notary-p8 and --app-pem", 2)
    if len(set(real)) != len(real):
        raise Stop("--p12, --notary-p8 and --app-pem must be three different files", 2)


def openssl(args: list, given: bytes) -> bytes | None:
    """The output of openssl (stdout, then stderr), or None if it failed. Nothing of it is printed."""
    try:
        proc = subprocess.run([OPENSSL, *args], input=given, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
    except OSError:
        raise Stop("cannot run %s" % OPENSSL)
    return proc.stdout + proc.stderr if proc.returncode == 0 else None


def check_p12(path: str, password: bytes) -> None:
    """The password opens the .p12 file, and the file holds a private key and the certificate pins.json names. A
    mistake found here costs nothing; in the sign job it would cost a release, with the key files already deleted."""
    with open(PINS, encoding="utf-8") as f:
        want = json.load(f)["developer_id_cert_sha1"]
    opened = ["pkcs12", "-in", path, "-passin", "stdin"]
    info = openssl([*opened, "-info", "-noout"], password)
    if info is None:
        raise Stop("the password does not open the .p12 file; nothing was stored and no file was deleted: "
                   "run this again")
    keys = info.count(b"Keybag") + info.count(b"Key bag")
    if keys == 0:
        raise Stop("the .p12 file holds no private key: export the identity again (README action 6)")
    text = (openssl([*opened, "-nokeys", "-clcerts"], password) or b"").decode("ascii", "replace")
    certificates = re.findall("-----BEGIN CERTIFICATE-----.+?-----END CERTIFICATE-----", text, re.DOTALL)
    if keys > 1 or len(certificates) > 1:
        raise Stop("the .p12 file holds more than one identity: export only the one of README action 6")
    if [hashlib.sha1(ssl.PEM_cert_to_DER_cert(c)).hexdigest().upper() for c in certificates] != [want.upper()]:
        raise Stop("the .p12 file holds another certificate than pins.json names: export the one of README action 6")


# --- requests ----------------------------------------------------------------------------------------
def request_files() -> list:
    out = []
    for path in sorted(glob.glob(os.path.join(REQUESTS, "*"))):
        if not re.fullmatch(r"[0-9]{2}-[A-Za-z0-9-]+\.json", os.path.basename(path)):
            raise Stop("%s is not a request file name" % os.path.basename(path))
        out.append(path)
    return out


def render(path: str, values: dict) -> dict:
    """Substitute the placeholders (values are already validated) and parse. A dry run's owner ID is a marker
    string that line() prints bare."""
    with open(path, encoding="utf-8") as f:
        text = f.read()
    owner_id = values.get("owner_id")
    text = text.replace("@@OWNER_ID@@", owner_id if owner_id else json.dumps(OWNER_ID_DRY))
    text = text.replace("@@ASSISTANT@@", values["assistant"])
    text = text.replace("@@RELEASE_APP_ID@@", values["app_id"])
    if "@@" in text:
        raise Stop("%s has an unknown placeholder" % os.path.basename(path))
    req = json.loads(text)
    if sorted(req) != ["body", "idempotent", "method", "path"] or req["idempotent"] not in MODES:
        raise Stop("%s: malformed request" % os.path.basename(path))
    if req["idempotent"] != "put" and not (req["method"] == "POST" and isinstance(req["body"], dict)):
        raise Stop("%s: a %s request is a POST with a body" % (os.path.basename(path), req["idempotent"]))
    return req


def requests(values: dict) -> list:
    """[(item name, request)] in file order; the item name is the file name without number and .json."""
    return [(os.path.basename(p)[3:-5], render(p, values)) for p in request_files()]


def body_text(body) -> str:
    text = json.dumps(body, ensure_ascii=False)
    return text.replace(json.dumps(OWNER_ID_DRY), OWNER_ID_DRY)


def line(req: dict) -> str:
    """One line per request: METHOD path [(what makes it idempotent)] [body]."""
    method, path, body, mode = req["method"], req["path"], req["body"], req["idempotent"]
    out = "%s %s" % (method, path)
    if mode == "by-name":
        out += " (or PUT %s/<id> if %s exists)" % (path, json.dumps(body["name"]))
    elif mode == "only-policy":
        out += " (if missing; DELETE every other policy)"
    if body is not None:
        out += " " + body_text(body)
    return out


# --- gh ----------------------------------------------------------------------------------------------
def gh_api(method: str, path: str, body=None) -> tuple:
    """`gh api` with the owner's own login. Returns (HTTP status or 0, parsed JSON or None)."""
    args = ["gh", "api", "--method", method, "-H", API_VERSION]
    stdin = None
    if method == "GET":
        args += ["--paginate", "--slurp"]
    if body is not None:
        args += ["--input", "-"]
        stdin = json.dumps(body).encode("utf-8")
    proc = subprocess.run(args + [path], input=stdin, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
    if proc.returncode == 0:
        out = proc.stdout.decode("utf-8", "replace").strip()
        try:
            data = json.loads(out) if out else None
        except ValueError:
            return 0, None
        if method == "GET" and isinstance(data, list):
            data = merge_pages(data)
        return 200, data
    m = re.search(r"\(HTTP (\d{3})\)", proc.stderr.decode("utf-8", "replace"))
    return (int(m.group(1)) if m else 0), None


def merge_pages(pages: list):
    """`--slurp` gives one entry per page: lists concatenate; for objects, their list fields concatenate."""
    if not pages:
        return []
    if all(isinstance(p, list) for p in pages):
        return [x for p in pages for x in p]
    if all(isinstance(p, dict) for p in pages):
        merged = dict(pages[0])
        for p in pages[1:]:
            for k, v in p.items():
                if isinstance(v, list) and isinstance(merged.get(k), list):
                    merged[k] = merged[k] + v
        return merged
    return pages


def listing(data, key: str | None, where: str) -> list:
    """The items of a list response (`key` None: the response is the list); anything else is refused."""
    items = data if key is None else (data.get(key) if isinstance(data, dict) else None)
    if not isinstance(items, list) or not all(isinstance(x, dict) for x in items):
        raise Stop("%s: unexpected response shape" % where)
    return items


def read(api, path: str):
    status, data = api("GET", path, None)
    if status != 200:
        raise Stop("GET %s failed (HTTP %s)" % (path, status))
    return data


def own_rulesets(api, path: str, name: str) -> list:
    """The repository's own rulesets named `name`."""
    where = path + "?includes_parents=false"
    return [x for x in listing(read(api, where), None, where)
            if x.get("name") == name and x.get("source_type") == "Repository"]


def ruleset_id(hit: dict, where: str) -> int:
    if not isinstance(hit.get("id"), int) or isinstance(hit.get("id"), bool) or hit["id"] < 1:
        raise Stop("%s: a ruleset without a numeric id" % where)
    return hit["id"]


def apply(req: dict, api=gh_api) -> list:
    """Send one request idempotently; returns the lines to print. Raises Stop on the first failure."""
    method, path, body, mode = req["method"], req["path"], req["body"], req["idempotent"]

    def send(m, p, b):
        status, _ = api(m, p, b)
        if status not in (200, 201, 204):
            raise Stop("%s %s failed (HTTP %s); run the setup again" % (m, p, status))
        return "-> %s %s: done" % (m, p)

    if mode == "put":
        return [send(method, path, body)]
    if mode == "by-name":
        hits = own_rulesets(api, path, body["name"])
        if len(hits) > 1:
            raise Stop("%s lists %s more than once; delete one by hand" % (path, json.dumps(body["name"])), 3)
        if not hits:
            return [send(method, path, body)]
        return [send("PUT", "%s/%d" % (path, ruleset_id(hits[0], path)), body)]
    out, kept = [], False
    for item in listing(read(api, path), "branch_policies", path):
        if not kept and item.get("name") == body["name"] and item.get("type") == body["type"]:
            kept = True
            continue
        if not isinstance(item.get("id"), int) or isinstance(item.get("id"), bool):
            raise Stop("%s: a policy without a numeric id" % path)
        out.append(send("DELETE", "%s/%d" % (path, item["id"]), None))
    out.append("-> %s: %s exists" % (path, body_text(body)) if kept else send(method, path, body))
    return out


# --- commands ----------------------------------------------------------------------------------------
def values_from(a, need_owner_id: bool) -> dict:
    values = {"assistant": login(a.assistant, "--assistant"),
              "app_id": check(a.release_app_id, APP_ID_RE, "--release-app-id"), "owner_id": None}
    if need_owner_id or a.owner_id is not None:
        values["owner_id"] = check(a.owner_id, USER_ID_RE, "--owner-id")
    return values


def cmd_show(a) -> int:
    for _, req in requests(values_from(a, False)):
        print(line(req))
    return 0


def cmd_apply(a, api=gh_api) -> int:
    for _, req in requests(values_from(a, True)):
        print(line(req))
        for x in apply(req, api):
            print(x)
    return 0


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(prog="setuplib.py", description=__doc__.split("\n\n")[0])
    sub = ap.add_subparsers(dest="command", metavar="{validate,check-p12,show,apply}")
    v = sub.add_parser("validate")
    for flag in ("--expect-commit", "--owner", "--assistant", "--release-app-id", "--phase"):
        v.add_argument(flag, required=True)
    for flag in ("--p12", "--notary-p8", "--app-pem"):
        v.add_argument(flag)
    p = sub.add_parser("check-p12")
    p.add_argument("--p12", required=True)
    for name in ("show", "apply"):
        p = sub.add_parser(name)
        p.add_argument("--assistant", required=True)
        p.add_argument("--release-app-id", required=True)
        p.add_argument("--owner-id")
    a = ap.parse_args(argv)
    try:
        if a.command == "validate":
            validate(a)
            return 0
        if a.command == "check-p12":
            check_p12(a.p12, sys.stdin.buffer.read())
            return 0
        if a.command == "show":
            return cmd_show(a)
        if a.command == "apply":
            return cmd_apply(a)
        ap.print_usage(sys.stderr)
        return 2
    except Stop as e:
        print("owner-setup: " + e.message, file=sys.stderr)
        return e.code


if __name__ == "__main__":
    sys.exit(main())
