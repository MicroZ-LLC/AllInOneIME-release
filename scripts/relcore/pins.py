"""Load and validate pins.json (the pinned facts). A broken file is exit 2."""
from __future__ import annotations

import base64
import binascii
import os
import re

from . import names, strictjson
from .errors import usage

DEFAULT_PATH = os.path.join(os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__)))), "pins.json")

# Required shape: a dict maps key -> sub-shape; a type means "value of this type".
_STR, _INT, _LIST, _DICT, _BOOL = str, int, list, dict, bool
SHAPE = {
    "schema": _INT,
    "repos": {"app": _STR, "core": _STR, "release": _STR, "languages": _STR},
    "team_id": _STR,
    "developer_id_cert_sha1": _STR,
    "cert_min_days_left": _INT,
    "manifest_public_key": _STR,
    "manifest_url": _STR,
    "release_download_prefix": _STR,
    "release_page_prefix": _STR,
    "xcode": {"runs_on": _STR, "developer_dir": _STR},
    "quality_gate": {
        "check_name": _STR,
        "app_id": _INT,
        "workflow_path": _STR,
        "app_run_must_succeed": _BOOL,
        "core_run_must_succeed": _BOOL,
        "app_required_jobs": _DICT,
        "core_required_jobs": _DICT,
    },
    "source_files": {
        "package_swift": _STR,
        "package_resolved": _STR,
        "core_identity": _STR,
        "core_version_file": _STR,
        "info_plists": {"ime": _STR, "settings": _STR, "installer": _STR},
        "app_entitlements": _STR,
        "changelog_en": _STR,
        "changelog_zh": _STR,
        "changes_dir": _STR,
        "makefile": _STR,
    },
    "bundles": {
        "ime": {"path": _STR, "bundle_id": _STR, "executable": _STR},
        "settings": {"path": _STR, "bundle_id": _STR, "executable": _STR},
        "installer": {"path": _STR, "bundle_id": _STR, "executable": _STR},
    },
    "provisioning_profile": {"path": _STR, "sha256": _STR},
    "macho": {"required_archs": _LIST, "allowed": _LIST, "exec_bit_allowed": _LIST},
    "signing_order": _LIST,
    "profile_entitlement_keys": _LIST,
    "forbidden_entitlements": _LIST,
    "forbidden_info_keys": _LIST,
    "parts_top_level": _LIST,
    "dmg": {"volume_name": _STR, "stage_files": _LIST},
    "assets": {
        "dmg": _STR,
        "dmg_sha256": _STR,
        "zip": _STR,
        "manifest": _STR,
        "manifest_sig": _STR,
        "sign_info": _STR,
    },
    "summary": {"min_chars": _INT, "max_chars": _INT, "en_prefix": _STR, "zh_prefix": _STR},
    "artifact_retention_days": _INT,
    "poll_minutes": _INT,
    "manifest_max_bytes": _INT,
    "archive_max_bytes": _INT,
    "notary": {"key_id": _STR, "issuer_id": _STR},
    "release_app": {"client_id": _STR, "bot_login": _STR, "repository": _STR},
    "core_public_key_file": _STR,
    "symlinks_allowed": _DICT,
    "limits": {"parts_members": _INT, "parts_total_bytes": _INT, "file_bytes": _INT, "path_depth": _INT,
               "name_bytes": _INT, "plist_bytes": _INT, "tar_members_signed": _INT},
    "bundles_children": {"payload": _LIST, "installer": _LIST},
}

# Values the assistant fills in before the bootstrap is merged. While one is still a placeholder, pins.json loads
# with `_unfilled` listing it, and every command that reads it refuses (exit 2).
PLACEHOLDERS = {
    "notary.key_id": "@@NOTARY_KEY_ID@@",
    "notary.issuer_id": "@@NOTARY_ISSUER_ID@@",
    "release_app.client_id": "@@RELEASE_APP_CLIENT_ID@@",
    "release_app.bot_login": "@@RELEASE_APP_SLUG@@[bot]",
}
FILLED = {
    "notary.key_id": re.compile(r"[A-Z0-9]{10}"),
    "notary.issuer_id": re.compile(r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}"),
    "release_app.client_id": re.compile(r"Iv[0-9A-Za-z.]{8,40}"),
    "release_app.bot_login": re.compile(r"[a-z0-9-]{1,34}\[bot\]"),
}
NOT_FILLED = "pins.json is not filled in"

_REPO = re.compile(r"[A-Za-z0-9-]{1,39}/[A-Za-z0-9._-]{1,100}")


def _shape(value: object, shape: object, where: str) -> None:
    if isinstance(shape, dict):
        if not isinstance(value, dict):
            raise usage("pins.json: %s must be an object" % where)
        extra = sorted(set(value) - set(shape))
        if extra:
            raise usage("pins.json: unknown key %s" % ".".join(filter(None, (where, extra[0]))))
        for key, sub in shape.items():
            if key not in value:
                raise usage("pins.json: missing key %s.%s" % (where, key) if where else "pins.json: missing key %s" % key)
            _shape(value[key], sub, "%s.%s" % (where, key) if where else key)
        return
    ok = isinstance(value, shape) and not (shape is int and isinstance(value, bool))
    if not ok:
        raise usage("pins.json: %s must be of type %s" % (where, shape.__name__))


def check_path(path: object, where: str) -> str:
    """A pinned relative path: no tab, newline, '..', leading '/', or control character."""
    if not isinstance(path, str) or not path:
        raise usage("pins.json: %s must be a non-empty path" % where)
    if path.startswith("/") or ".." in path or any(ord(c) < 0x20 or ord(c) == 0x7F for c in path):
        raise usage("pins.json: %s holds an unsafe path" % where)
    return path


def validate(p: dict) -> dict:
    _shape(p, SHAPE, "")
    if p["schema"] != 1:
        raise usage("pins.json: schema must be 1")
    for key in ("app", "core", "release", "languages"):
        if not _REPO.fullmatch(p["repos"][key]):
            raise usage("pins.json: repos.%s is not owner/name" % key)
    if not re.fullmatch(r"[0-9A-F]{40}", p["developer_id_cert_sha1"]):
        raise usage("pins.json: developer_id_cert_sha1 must be 40 upper-case hex")
    if not re.fullmatch(r"[0-9a-f]{64}", p["provisioning_profile"]["sha256"]):
        raise usage("pins.json: provisioning_profile.sha256 must be 64 lower-case hex")
    if not re.fullmatch(r"[A-Z0-9]{10}", p["team_id"]):
        raise usage("pins.json: team_id must be 10 upper-case letters or digits")
    try:
        key = base64.b64decode(p["manifest_public_key"], validate=True)
    except (binascii.Error, ValueError):
        key = b""
    if len(key) != 32:
        raise usage("pins.json: manifest_public_key must decode to 32 bytes")
    for key_name in ("manifest_url", "release_download_prefix", "release_page_prefix"):
        if not p[key_name].startswith("https://"):
            raise usage("pins.json: %s must be an https URL" % key_name)

    bundle_paths = set()
    for name in ("ime", "settings", "installer"):
        bundle_paths.add(check_path(p["bundles"][name]["path"], "bundles.%s.path" % name))
    allowed = set()
    for i, path in enumerate(p["macho"]["allowed"]):
        allowed.add(check_path(path, "macho.allowed[%d]" % i))
    for i, path in enumerate(p["macho"]["exec_bit_allowed"]):
        check_path(path, "macho.exec_bit_allowed[%d]" % i)
    check_path(p["provisioning_profile"]["path"], "provisioning_profile.path")
    for i, name in enumerate(p["dmg"]["stage_files"]):
        check_path(name, "dmg.stage_files[%d]" % i)
        if "/" in name:
            raise usage("pins.json: dmg.stage_files[%d] must be a plain file name" % i)
    for i, name in enumerate(p["parts_top_level"]):
        check_path(name, "parts_top_level[%d]" % i)
    for key, value in p["source_files"].items():
        if key == "info_plists":
            for sub, path in value.items():
                check_path(path, "source_files.info_plists.%s" % sub)
        elif key != "core_identity":
            check_path(value, "source_files.%s" % key)

    _signing_order(p["signing_order"], bundle_paths, allowed)
    for name in ("ime", "settings", "installer"):
        exe = main_executable(p, name)
        if exe not in allowed:
            raise usage("pins.json: the %s bundle's executable is not in macho.allowed" % name)
        if any(item.get("path") == exe and item["entitlements"] is not None for item in p["signing_order"]):
            raise usage("pins.json: %s is signed with its bundle; its entitlements belong to the bundle" % exe)
    _limits(p["limits"])
    _children(p["bundles_children"], bundle_paths)
    for link, target in p["symlinks_allowed"].items():
        for what, name in (("path", link), ("target", target)):
            why = names.problem(name, p["limits"])
            if why:
                raise usage("pins.json: symlinks_allowed %s: %s" % (what, why))
    check_path(p["core_public_key_file"], "core_public_key_file")
    if p["release_app"]["repository"] != repo_name(p["repos"]["app"]):
        raise usage("pins.json: release_app.repository must be the name of repos.app")
    unfilled = []
    for dotted, placeholder in PLACEHOLDERS.items():
        section, key = dotted.split(".")
        value = p[section][key]
        if value == placeholder:
            unfilled.append(dotted)
        elif not FILLED[dotted].fullmatch(value):
            raise usage("pins.json: %s is malformed" % dotted)
    for jobs_key in ("app_required_jobs", "core_required_jobs"):
        for job, step_names in p["quality_gate"][jobs_key].items():
            if not isinstance(job, str) or not isinstance(step_names, list):
                raise usage("pins.json: quality_gate.%s must map job names to step lists" % jobs_key)
            if not all(isinstance(s, str) for s in step_names):
                raise usage("pins.json: quality_gate.%s steps must be strings" % jobs_key)
    p["_unfilled"] = unfilled
    return p


def _signing_order(order: list, bundle_paths: set, allowed: set) -> None:
    """Every bundle and allowed Mach-O exactly once, inner paths before their bundle; payload-zip after every
    payload path and before every installer path; dmg last."""
    seen: list = []
    step_at: dict = {}
    for i, item in enumerate(order):
        where = "signing_order[%d]" % i
        if not isinstance(item, dict):
            raise usage("pins.json: %s must be an object" % where)
        if "step" in item:
            if set(item) != {"step"} or item["step"] not in ("payload-zip", "dmg") or item["step"] in step_at:
                raise usage("pins.json: %s is not a known step" % where)
            step_at[item["step"]] = i
            continue
        if not {"path", "entitlements"} <= set(item) <= {"path", "entitlements", "entitlement_der"}:
            raise usage("pins.json: %s must hold path, entitlements and optionally entitlement_der" % where)
        path = check_path(item["path"], where + ".path")
        if path not in bundle_paths and path not in allowed:
            raise usage("pins.json: %s.path is neither a bundle path nor an allowed Mach-O" % where)
        if path in seen:
            raise usage("pins.json: %s.path appears twice" % where)
        if item["entitlements"] is not None:
            check_path(item["entitlements"], where + ".entitlements")
        if "entitlement_der" in item and (item["entitlement_der"] is not True or item["entitlements"] is None):
            raise usage("pins.json: %s.entitlement_der must be true and needs entitlements" % where)
        if any(path.startswith(earlier + "/") for earlier in seen):
            raise usage("pins.json: %s.path comes after its bundle" % where)
        seen.append(path)
    if set(step_at) != {"payload-zip", "dmg"}:
        raise usage("pins.json: signing_order must hold the steps payload-zip and dmg")
    missing = sorted((bundle_paths | allowed) - set(seen))
    if missing:
        raise usage("pins.json: signing_order lacks %s" % missing[0])
    if step_at["dmg"] != len(order) - 1:
        raise usage("pins.json: the dmg step must come last in signing_order")
    for i, item in enumerate(order):
        path = item.get("path", "")
        if (path.startswith("payload/") and i > step_at["payload-zip"]) or \
                (path.startswith("installer/") and i < step_at["payload-zip"]):
            raise usage("pins.json: the payload-zip step must follow every payload path and precede the installer")


def _limits(limits: dict) -> None:
    for key, value in limits.items():
        if value <= 0:
            raise usage("pins.json: limits.%s must be positive" % key)
    if limits["tar_members_signed"] != 3:
        raise usage("pins.json: limits.tar_members_signed must be 3 (dmg, update zip, sign-info.json)")


def _children(children: dict, bundle_paths: set) -> None:
    for top, listed in children.items():
        want = sorted(path.split("/", 1)[1] for path in bundle_paths if path.split("/", 1)[0] == top)
        if not all(isinstance(n, str) for n in listed) or sorted(listed) != want or len(set(listed)) != len(listed):
            raise usage("pins.json: bundles_children.%s must list the bundles under %s/" % (top, top))
    for path in bundle_paths:
        top, _, rest = path.partition("/")
        if top not in children or not rest or "/" in rest:
            raise usage("pins.json: bundle %s must be a direct child of payload/ or installer/" % path)


def main_executable(p: dict, name: str) -> str:
    b = p["bundles"][name]
    return "%s/Contents/MacOS/%s" % (b["path"], b["executable"])


def signed_entitlements(p: dict) -> dict:
    """path -> the entitlements file (or None) each code object of signing_order shows once everything is signed.
    A bundle's main executable carries its bundle's signature, so it shows the bundle's entitlements."""
    pinned = {item["path"]: item["entitlements"] for item in p["signing_order"] if "path" in item}
    out = dict(pinned)
    for name in ("ime", "settings", "installer"):
        out[main_executable(p, name)] = pinned[p["bundles"][name]["path"]]
    return out


def unfilled(p: dict) -> bool:
    """True while any placeholder value is not filled in (the `pins.unfilled` flag)."""
    return bool(p.get("_unfilled"))


def require_filled(p: dict, dotted: str) -> None:
    if dotted in p.get("_unfilled", ()):
        raise usage("%s (%s)" % (NOT_FILLED, dotted))


def load(path: str | None = None) -> dict:
    path = path or DEFAULT_PATH
    try:
        with open(path, "rb") as f:
            data = strictjson.loads(f.read())
    except (OSError, ValueError):
        raise usage("pins.json: cannot read or parse %s" % os.path.basename(path))
    p = validate(data)
    p["_dir"] = os.path.dirname(os.path.abspath(path))
    return p


def root_dir(p: dict) -> str:
    """The release repository's root (where pins.json lives)."""
    return p.get("_dir") or os.path.dirname(DEFAULT_PATH)


def get(p: dict, dotted: str) -> object:
    for name in p.get("_unfilled", ()):
        if dotted == name or name.startswith(dotted + "."):
            require_filled(p, name)
    node: object = p
    for part in dotted.split("."):
        if isinstance(node, dict) and part in node and not part.startswith("_"):
            node = node[part]
        elif isinstance(node, list) and part.isdigit() and int(part) < len(node):
            node = node[int(part)]
        else:
            raise usage("pins.json has no key %s" % dotted)
    return node


def fmt(template: str, version: str) -> str:
    return template.replace("{version}", version)


def asset_names(p: dict, version: str) -> dict:
    a = p["assets"]
    return {
        "dmg": fmt(a["dmg"], version),
        "dmg_sha256": fmt(a["dmg_sha256"], version),
        "zip": fmt(a["zip"], version),
        "manifest": a["manifest"],
        "manifest_sig": a["manifest_sig"],
        "sign_info": a["sign_info"],
    }


def repo_name(full: str) -> str:
    return full.split("/", 1)[1]
