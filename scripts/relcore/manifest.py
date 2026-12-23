"""The update manifest from pinned, typed inputs (delta section 6): `rel.py manifest-build --tar --out`."""
from __future__ import annotations

import base64
import binascii
import json
import os
import re
import shutil
import tempfile
import time
import urllib.parse

from . import changelog, ed25519, filelist, ghio, signedtar, strictjson
from .errors import Refusal, usage
from .http import RAW_HOSTS
from .versions import check_build, check_commit, check_version, is_version, semver_compare

MANIFEST_NAME = "update-v2.json"
SIG_MAX = 4096
CHANGELOG_MAX = 4 * 1024 * 1024
ZIP_SIZE_MAX = 1073741824
SIGNED_AT_FUTURE = 300
SIGNED_AT_AGE = 31 * 86400
MIN_SYSTEM_RE = re.compile(r"[0-9]{1,2}\.[0-9]{1,2}(\.[0-9]{1,2})?")
# The updater's allowsDownload (the app's constants).
DOWNLOAD_HOST = "github.com"
DOWNLOAD_PREFIX = "/MicroZ-LLC/AllInOneIME/releases/download/"


def canonical(manifest: dict) -> bytes:
    """The bytes Scripts/build-update-manifest.swift writes (prettyPrinted, sortedKeys,
    withoutEscapingSlashes, one trailing newline)."""
    return (json.dumps(manifest, sort_keys=True, indent=2, separators=(",", " : "),
                       ensure_ascii=False) + "\n").encode("utf-8")


def generated(signed_at: int) -> str:
    return time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(signed_at))


def allows_download(url: object) -> bool:
    if not isinstance(url, str):
        return False
    try:
        u = urllib.parse.urlsplit(url)
        port = u.port
    except ValueError:
        return False
    if u.scheme != "https" or port not in (None, 443) or u.username is not None or u.password is not None:
        return False
    if "@" in u.netloc or (u.hostname or "") != DOWNLOAD_HOST:
        return False
    if not u.path.startswith(DOWNLOAD_PREFIX) or "/../" in u.path or u.path.endswith("/..") \
            or "%2e" in u.path.lower():
        return False
    return not u.query and not u.fragment


def _env(env: dict, name: str, pattern: str) -> str:
    value = env.get(name)
    if not isinstance(value, str) or not re.fullmatch(pattern, value):
        raise usage("%s is missing or malformed (value not shown)" % name)
    return value


def inputs(env: dict, now: float) -> dict:
    """Step 2: the typed inputs. A malformed value is exit 2; a SIGNED_AT out of range is exit 1."""
    i = {
        "version": check_version(env.get("VERSION"), "VERSION"),
        "build": check_build(env.get("BUILD"), "BUILD"),
        "zip_size": int(_env(env, "ZIP_SIZE", r"[1-9][0-9]{0,9}")),
        "zip_sha256": _env(env, "ZIP_SHA256", r"[0-9a-f]{64}"),
        "tar_sha256": _env(env, "SIGNED_TAR_SHA256", r"[0-9a-f]{64}"),
        "signed_at": int(_env(env, "SIGNED_AT", r"[1-9][0-9]{9}")),
        "min_system": _env(env, "MIN_SYSTEM", MIN_SYSTEM_RE.pattern),
        "r": check_commit(env.get("R"), "R"),
    }
    if i["zip_size"] > ZIP_SIZE_MAX:
        raise usage("ZIP_SIZE is over %d" % ZIP_SIZE_MAX)
    if i["signed_at"] > now + SIGNED_AT_FUTURE:
        raise Refusal("SIGNED_AT is more than %d seconds in the future" % SIGNED_AT_FUTURE)
    if i["signed_at"] < now - SIGNED_AT_AGE:
        raise Refusal("the candidate was signed more than 31 days ago; dispatch a new run")
    return i


def check_zip(zip_path: str, pins: dict, i: dict) -> None:
    """Steps 1 and 3: the zip's hash and size, and its two Info.plists."""
    if filelist.sha256_file(zip_path) != i["zip_sha256"] or os.path.getsize(zip_path) != i["zip_size"]:
        raise Refusal("the update zip's SHA-256 or size differs from ZIP_SHA256 and ZIP_SIZE")
    infos = signedtar.read_zip_plists(zip_path, pins)
    problems = []
    for key in ("ime", "settings"):
        info, bundle = infos[key], pins["bundles"][key]
        for field, want in (("CFBundleIdentifier", bundle["bundle_id"]), ("CFBundleShortVersionString", i["version"]),
                            ("CFBundleVersion", i["build"]), ("LSMinimumSystemVersion", i["min_system"])):
            if info.get(field) != want:
                problems.append("%s %s is not %s" % (key, field, want))
    if problems:
        raise Refusal("update zip: " + "; ".join(problems))


def summaries(fetcher, pins: dict, i: dict) -> dict:
    """Step 5: the summary lines of both changelogs at R."""
    app, sf = pins["repos"]["app"], pins["source_files"]
    data = []
    for path in (sf["changelog_en"], sf["changelog_zh"]):
        url = "https://raw.githubusercontent.com/%s/%s/%s" % (app, i["r"], urllib.parse.quote(path))
        data.append(fetcher.get(url, CHANGELOG_MAX, RAW_HOSTS))
    return changelog.summaries(data[0], data[1], i["version"], pins)


def strict_sig(sig: bytes, what: str = "the live manifest signature") -> str:
    """ASCII, at most one trailing newline, strict base64 of exactly 64 bytes."""
    try:
        text = sig.decode("ascii")
    except UnicodeDecodeError:
        raise Refusal("%s is not ASCII" % what)
    body = text[:-1] if text.endswith("\n") else text
    try:
        raw = base64.b64decode(body, validate=True)
    except (binascii.Error, ValueError):
        raw = b""
    if len(raw) != 64 or base64.b64encode(raw).decode("ascii") != body:
        raise Refusal("%s is not the base64 of 64 bytes" % what)
    return body


def check_pair(pins: dict, data: bytes, sig: bytes, what: str) -> dict:
    """A manifest and its .sig file: verified with the pinned key, parsed strictly, with a version and a build."""
    if not ed25519.verify(pins["manifest_public_key"], data, strict_sig(sig, what + " signature")):
        raise Refusal("%s signature does not verify with the pinned public key" % what)
    try:
        m = strictjson.loads(data)
    except ValueError:
        raise Refusal("%s is not strict JSON" % what)
    if not isinstance(m, dict) or type(m.get("schema")) is not int or m["schema"] != 1:
        raise Refusal("%s schema is not the integer 1" % what)
    lv, lb = m.get("version"), m.get("build")
    if not is_version(lv) or not isinstance(lb, str) or not re.fullmatch(r"[0-9]{1,9}", lb):
        raise Refusal("%s has no usable version and build" % what)
    return m


def fetch_live_pair(fetcher, pins: dict) -> tuple:
    """(the parsed live manifest, its bytes, its .sig file's bytes), checked as check_pair()."""
    url = pins["manifest_url"]
    hosts = (urllib.parse.urlsplit(url).hostname or "",)
    data = fetcher.get(url, pins["manifest_max_bytes"], hosts)
    sig = fetcher.get(url + ".sig", SIG_MAX, hosts)
    return check_pair(pins, data, sig, "the live manifest"), data, sig


def fetch_live(fetcher, pins: dict) -> dict:
    """The live manifest and its signature, verified with the pinned key, parsed strictly."""
    return fetch_live_pair(fetcher, pins)[0]


def live(fetcher, pins: dict, i: dict) -> dict:
    """Step 6: the live manifest is older than this release (version and build)."""
    m = fetch_live(fetcher, pins)
    lv, lb = m["version"], m["build"]
    problems = []
    if semver_compare(lv, i["version"]) >= 0:
        problems.append("the live manifest's version is not lower than %s" % i["version"])
    if int(lb) >= int(i["build"]):
        problems.append("the live manifest's build is not lower than %s" % i["build"])
    if problems:
        raise Refusal("; ".join(problems))
    return m


def _types(value: object) -> object:
    if isinstance(value, dict):
        return {k: _types(v) for k, v in value.items()}
    return type(value).__name__


def make(pins: dict, i: dict, summary: dict) -> bytes:
    """Step 7: the bytes of the dict, re-parsed and checked as the updater would."""
    version = i["version"]
    manifest = {"schema": 1, "generated": generated(i["signed_at"]), "version": version, "build": i["build"],
                "minimumSystemVersion": i["min_system"],
                "url": pins["release_download_prefix"] + "v%s/AllInOneIME-%s-update.zip" % (version, version),
                "sha256": i["zip_sha256"], "size": i["zip_size"],
                "notesURL": pins["release_page_prefix"] + "v" + version,
                "summary": {"en": summary["en"], "zh": summary["zh"]}}
    data = canonical(manifest)
    if len(data) > pins["manifest_max_bytes"]:
        raise Refusal("the manifest is larger than %d bytes" % pins["manifest_max_bytes"])
    again = strictjson.loads(data)
    if again != manifest or _types(again) != _types(manifest):
        raise Refusal("the manifest does not read back as written")
    if not allows_download(manifest["url"]):
        raise Refusal("the manifest url fails the updater's download rule")
    return data


def build(env: dict, tar_path: str, out_dir: str, pins: dict, fetcher, now: float) -> bytes:
    """Steps 1-7. Writes out_dir/update-v2.json (out_dir created fresh, 0700) and returns the bytes."""
    i = inputs(env, now)
    if os.path.lexists(out_dir):
        raise usage("--out already exists")
    work = tempfile.mkdtemp(prefix="manifest-")
    try:
        got = signedtar.check(tar_path, i["tar_sha256"], i["version"], os.path.join(work, "signed"), pins)
        check_zip(got["zip"], pins, i)
    finally:
        shutil.rmtree(work, ignore_errors=True)
    summary = summaries(fetcher, pins, i)
    live(fetcher, pins, i)
    data = make(pins, i, summary)
    os.makedirs(out_dir, mode=0o700)
    os.chmod(out_dir, 0o700)  # makedirs' mode is masked by the umask
    fd = os.open(os.path.join(out_dir, MANIFEST_NAME), os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o644)
    with os.fdopen(fd, "wb") as f:
        f.write(data)
    ghio.summary("### Manifest\n\n" + ghio.md_escape(data.decode("utf-8")) + "\n")
    return data
