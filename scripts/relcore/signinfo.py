"""sign-info.json: the exact schema of delta 5.6, one writer and one strict reader.

The reader refuses any other key, any other type (a JSON integer is never a boolean) and any missing key."""
from __future__ import annotations

import os
import re

from . import filelist, pins as pinsmod, strictjson
from .errors import Refusal
from .versions import BUILD_RE, is_version

KEYS = {"schema", "version", "build", "commit", "core", "run_id", "run_attempt", "dry_run", "team_id", "cert_sha1",
        "notary_id", "assets", "cdhashes", "files"}
ASSET_KEYS = {"name", "size", "sha256"}
CDHASH_KEYS = {"ime", "settings", "installer"}
ENTRY_KEYS = {"file": {"path", "type", "mode", "size", "sha256", "macho"}, "dir": {"path", "type", "mode"},
              "symlink": {"path", "type", "target"}}

HEX40 = re.compile(r"[0-9a-f]{40}")
HEX64 = re.compile(r"[0-9a-f]{64}")
CERT_SHA1 = re.compile(r"[0-9A-F]{40}")
TEAM = re.compile(r"[A-Z0-9]{10}")
UUID = re.compile(r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}")
MODE = re.compile(r"[0-7]{4}")


def is_int(value: object, low: int = 0) -> bool:
    return type(value) is int and value >= low


def build(parts_dir: str, version: str, build_: str, commit: str, core: str, run_id: int, run_attempt: int,
          team_id: str, cert_sha1: str, notary_id: str, dmg: str, zip_: str, cdhashes: dict, pins: dict) -> dict:
    names = pinsmod.asset_names(pins, version)
    doc = {
        "schema": 1, "version": version, "build": build_, "commit": commit, "core": core,
        "run_id": run_id, "run_attempt": run_attempt, "dry_run": False,
        "team_id": team_id, "cert_sha1": cert_sha1, "notary_id": notary_id,
        "assets": {
            "dmg": {"name": names["dmg"], "size": os.path.getsize(dmg), "sha256": filelist.sha256_file(dmg)},
            "zip": {"name": names["zip"], "size": os.path.getsize(zip_), "sha256": filelist.sha256_file(zip_)},
        },
        "cdhashes": dict(cdhashes),
        "files": filelist.scan(parts_dir, ["payload", "installer"], with_macho=True),
    }
    return doc


def _entry_ok(e: object) -> bool:
    if not isinstance(e, dict) or e.get("type") not in ENTRY_KEYS or set(e) != ENTRY_KEYS[e["type"]]:
        return False
    if not isinstance(e["path"], str) or not e["path"]:
        return False
    if e["type"] == "symlink":
        return isinstance(e["target"], str)
    if not isinstance(e["mode"], str) or not MODE.fullmatch(e["mode"]):
        return False
    if e["type"] == "file":
        return is_int(e["size"]) and isinstance(e["sha256"], str) and HEX64.fullmatch(e["sha256"]) is not None \
            and type(e["macho"]) is bool
    return True


def check_schema(doc: object) -> dict:
    """Shape and types only (values against pins and expectations: check_values)."""
    def no(what: str) -> Refusal:
        return Refusal("sign-info.json: %s" % what)

    if not isinstance(doc, dict):
        raise no("not a JSON object")
    if set(doc) != KEYS:
        raise no("the keys are not exactly the schema 1 keys")
    if type(doc["schema"]) is not int or doc["schema"] != 1:
        raise no("schema is not the integer 1")
    if not isinstance(doc["version"], str) or not is_version(doc["version"]):
        raise no("version is malformed")
    if not isinstance(doc["build"], str) or not BUILD_RE.fullmatch(doc["build"]):
        raise no("build is malformed")
    for key in ("commit", "core"):
        if not isinstance(doc[key], str) or not HEX40.fullmatch(doc[key]):
            raise no("%s is not 40 lower-case hex" % key)
    for key in ("run_id", "run_attempt"):
        if not is_int(doc[key], 1):
            raise no("%s is not a positive JSON integer" % key)
    if doc["dry_run"] is not False:
        raise no("dry_run is not false")
    if not isinstance(doc["team_id"], str) or not TEAM.fullmatch(doc["team_id"]):
        raise no("team_id is malformed")
    if not isinstance(doc["cert_sha1"], str) or not CERT_SHA1.fullmatch(doc["cert_sha1"]):
        raise no("cert_sha1 is not 40 upper-case hex")
    if not isinstance(doc["notary_id"], str) or not UUID.fullmatch(doc["notary_id"]):
        raise no("notary_id is not a lower-case UUID")
    assets = doc["assets"]
    if not isinstance(assets, dict) or set(assets) != {"dmg", "zip"}:
        raise no("assets is not exactly dmg and zip")
    for key, a in assets.items():
        if not isinstance(a, dict) or set(a) != ASSET_KEYS or not isinstance(a["name"], str) \
                or not is_int(a["size"], 1) or not isinstance(a["sha256"], str) or not HEX64.fullmatch(a["sha256"]):
            raise no("assets.%s is malformed" % key)
    cd = doc["cdhashes"]
    if not isinstance(cd, dict) or set(cd) != CDHASH_KEYS \
            or not all(isinstance(v, str) and HEX40.fullmatch(v) for v in cd.values()):
        raise no("cdhashes is not exactly ime, settings and installer as 40 hex")
    if not isinstance(doc["files"], list) or not all(_entry_ok(e) for e in doc["files"]):
        raise no("files holds a malformed entry")
    paths = [e["path"] for e in doc["files"]]
    if len(set(paths)) != len(paths):
        raise no("files lists a path twice")
    return doc


def loads(data: bytes) -> dict:
    if len(data) > filelist.SIGN_INFO_MAX:
        raise Refusal("sign-info.json is larger than %d bytes" % filelist.SIGN_INFO_MAX)
    try:
        doc = strictjson.loads(data)
    except ValueError:
        raise Refusal("sign-info.json is not valid JSON (or has a duplicate key)")
    return check_schema(doc)


def check_values(doc: dict, pins: dict, version: str, expect: dict) -> None:
    """Values: V and the asset names, the pinned team and certificate, then each given expectation.

    `expect` maps a key (build, commit, core, run_id, dmg_sha256, dmg_size, zip_sha256, zip_size, ime_cdhash,
    settings_cdhash, installer_cdhash) to its expected value; None values are not checked."""
    names = pinsmod.asset_names(pins, version)
    if doc["version"] != version:
        raise Refusal("sign-info.json is for another version")
    for key in ("dmg", "zip"):
        if doc["assets"][key]["name"] != names[key]:
            raise Refusal("sign-info.json: assets.%s.name is not the pinned name" % key)
    if doc["team_id"] != pins["team_id"]:
        raise Refusal("sign-info.json: team_id is not pins.json's")
    if doc["cert_sha1"] != pins["developer_id_cert_sha1"]:
        raise Refusal("sign-info.json: cert_sha1 is not pins.json's")
    have = {"build": doc["build"], "commit": doc["commit"], "core": doc["core"], "run_id": doc["run_id"],
            "dmg_sha256": doc["assets"]["dmg"]["sha256"], "dmg_size": doc["assets"]["dmg"]["size"],
            "zip_sha256": doc["assets"]["zip"]["sha256"], "zip_size": doc["assets"]["zip"]["size"],
            "ime_cdhash": doc["cdhashes"]["ime"], "settings_cdhash": doc["cdhashes"]["settings"],
            "installer_cdhash": doc["cdhashes"]["installer"]}
    for key, want in expect.items():
        if key not in have:
            raise ValueError("unknown sign-info expectation %s" % key)
        if want is not None and have[key] != want:
            raise Refusal("sign-info.json: %s is not the expected value" % key)
