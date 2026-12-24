"""Section 10 item 25: pins.json loads; broken variants exit 2."""
from __future__ import annotations


import json
import os
import subprocess
import sys
import tempfile
import unittest

from tests import ROOT, SCRIPTS, builders
from relcore import pins
from relcore.errors import Refusal


def load_raw() -> dict:
    with open(os.path.join(ROOT, "pins.json"), encoding="utf-8") as f:
        return json.load(f)


class Pins(unittest.TestCase):
    def test_shipped_pins_load(self):
        p = pins.load()
        self.assertEqual(p["team_id"], "9SR8N3UD5Y")
        self.assertEqual(pins.get(p, "xcode.runs_on"), "xcode-27")

    def test_shipped_values(self):
        p = load_raw()
        self.assertEqual(p["developer_id_cert_sha1"], "0B26A0CC219F9C8431FCF40CF475F3E8BA1CEC80")
        self.assertEqual(p["manifest_public_key"], "+zppTAxWuTfrxrrxaK1aSQUv9fGX/A2gSeIImImme14=")
        self.assertEqual(p["quality_gate"]["app_id"], 15368)
        self.assertIs(p["quality_gate"]["app_run_must_succeed"], True)
        self.assertIs(p["quality_gate"]["core_run_must_succeed"], False)
        self.assertEqual(p["quality_gate"]["core_required_jobs"],
                         {"Quality gate: lint": [],
                          "Quality gate: core-test (macOS, tests A-M)": [],
                          "Quality gate: core-test (macOS, the other tests)": [],
                          "Quality gate: core-test (macOS, iOS and release builds)": []})

    def test_removed_and_changed_keys(self):
        p = load_raw()
        for gone in ("sandbox", "ship_min_delay_minutes"):
            self.assertNotIn(gone, p)
        self.assertNotIn("image_pattern", p["assets"])
        self.assertEqual(p["artifact_retention_days"], 30)
        self.assertEqual(p["release_app"]["repository"], "AllInOneIME")
        self.assertEqual(p["core_public_key_file"], "Sources/AllInOneIMECore/Update.swift")
        self.assertEqual(p["symlinks_allowed"], {})
        self.assertEqual(p["limits"], {"parts_members": 20000, "parts_total_bytes": 3221225472,
                                       "file_bytes": 1073741824, "path_depth": 32, "name_bytes": 1024,
                                       "plist_bytes": 1048576, "tar_members_signed": 3})
        self.assertEqual(p["bundles_children"], {"payload": ["AllInOneIME Settings.app", "AllInOneIME.app"],
                                                 "installer": ["Install AllInOneIME.app"]})

    def test_shipped_file_is_filled_in_or_waits_for_its_values(self):
        """The assistant fills the placeholders in before the bootstrap is merged: either state loads. Under
        `run-all.sh --ci` (test.yml, the green check of setup action 7) the file must be complete (review
        finding 4): a bootstrap cannot be merged green with placeholders."""
        p = pins.load()
        raw = load_raw()
        if os.environ.get("RELEASE_TESTS_CI") == "1":
            self.assertEqual(p["_unfilled"], [], "pins.json is not filled in: %s" % ", ".join(p["_unfilled"]))
        for dotted, placeholder in pins.PLACEHOLDERS.items():
            with self.subTest(dotted):
                section, key = dotted.split(".")
                value = raw[section][key]
                self.assertEqual(dotted in p["_unfilled"], value == placeholder)
                self.assertTrue(value == placeholder or pins.FILLED[dotted].fullmatch(value))

    def test_placeholders_load_unfilled(self):
        data = builders.filled_pins()
        for dotted, placeholder in pins.PLACEHOLDERS.items():
            section, key = dotted.split(".")
            data[section][key] = placeholder
        p = pins.load(self.write(data))
        self.assertTrue(pins.unfilled(p))
        self.assertEqual(sorted(p["_unfilled"]), sorted(pins.PLACEHOLDERS))
        path = self.write(data)
        for dotted in pins.PLACEHOLDERS:
            with self.subTest(dotted):
                with self.assertRaises(Refusal) as cm:
                    pins.get(p, dotted)
                self.assertEqual(cm.exception.code, 2)
                self.assertIn("pins.json is not filled in", cm.exception.message)
                proc = self.rel("--pins", path, "pins-get", dotted)
                self.assertEqual(proc.returncode, 2)
                self.assertIn(b"pins.json is not filled in", proc.stdout)
        with self.assertRaises(Refusal):
            pins.get(p, "notary")  # a whole section that holds a placeholder
        self.assertEqual(pins.get(p, "release_app.repository"), "AllInOneIME")

    def test_filled_copy(self):
        p = builders.filled_pins()
        self.assertFalse(pins.unfilled(p))
        self.assertEqual(pins.get(p, "release_app.bot_login"), "allinoneime-release[bot]")
        pins.require_filled(p, "notary.key_id")
        path = self.write(p)
        proc = self.rel("--pins", path, "pins-get", "release_app.client_id")
        self.assertEqual((proc.returncode, proc.stdout), (0, b"Iv1.testclient\n"))

    def rel(self, *argv) -> subprocess.CompletedProcess:
        return subprocess.run([sys.executable, "-E", "-s", os.path.join(SCRIPTS, "rel.py")] + list(argv),
                              stdout=subprocess.PIPE, stderr=subprocess.PIPE)

    def write(self, data: dict) -> str:
        tmp = tempfile.mkdtemp()
        self.addCleanup(lambda: __import__("shutil").rmtree(tmp))
        path = os.path.join(tmp, "pins.json")
        with open(path, "w", encoding="utf-8") as f:
            json.dump({k: v for k, v in data.items() if not k.startswith("_")}, f)
        return path

    def broken(self, mutate, filled: bool = False) -> int:
        data = builders.filled_pins() if filled else load_raw()
        mutate(data)
        with tempfile.TemporaryDirectory() as tmp:
            path = os.path.join(tmp, "pins.json")
            with open(path, "w", encoding="utf-8") as f:
                json.dump({k: v for k, v in data.items() if not k.startswith("_")}, f)
            with self.assertRaises(Refusal) as cm:
                pins.load(path)
            proc = subprocess.run([sys.executable, "-E", "-s", os.path.join(SCRIPTS, "rel.py"), "--pins", path,
                                   "pins-get", "team_id"], stdout=subprocess.PIPE, stderr=subprocess.PIPE)
            self.assertEqual(proc.returncode, 2)
        return cm.exception.code

    def test_broken_variants_exit_2(self):
        cases = {
            "missing key": lambda d: d.pop("team_id"),
            "missing nested key": lambda d: d["bundles"]["ime"].pop("bundle_id"),
            "bad SHA-1 (lower case)": lambda d: d.__setitem__("developer_id_cert_sha1", d["developer_id_cert_sha1"].lower()),
            "bad SHA-1 (short)": lambda d: d.__setitem__("developer_id_cert_sha1", "0B26"),
            "bad profile sha256": lambda d: d["provisioning_profile"].__setitem__("sha256", "AB" * 32),
            "public key not 32 bytes": lambda d: d.__setitem__("manifest_public_key", "AAAA"),
            "path with ..": lambda d: d["macho"]["allowed"].append("payload/../x"),
            "path with leading /": lambda d: d["bundles"]["ime"].__setitem__("path", "/payload/AllInOneIME.app"),
            "path with a tab": lambda d: d["dmg"]["stage_files"].append("a\tb"),
            "path with a newline": lambda d: d["macho"]["allowed"].append("payload/x\ny"),
            "signing path not a bundle or Mach-O": lambda d: d["signing_order"].insert(0, {"path": "payload/x.dylib",
                                                                                          "entitlements": None}),
            "schema 2": lambda d: d.__setitem__("schema", 2),
            "int as string": lambda d: d.__setitem__("poll_minutes", "15"),
            "bool as int": lambda d: d.__setitem__("cert_min_days_left", True),
            "app_run_must_succeed missing": lambda d: d["quality_gate"].pop("app_run_must_succeed", None),
            "core_run_must_succeed missing": lambda d: d["quality_gate"].pop("core_run_must_succeed", None),
            "core_run_must_succeed as string": lambda d: d["quality_gate"].__setitem__("core_run_must_succeed", "no"),
            "app_run_must_succeed as int": lambda d: d["quality_gate"].__setitem__("app_run_must_succeed", 1),
            "unknown top-level key": lambda d: d.__setitem__("sandbox", {}),
            "unknown nested key": lambda d: d["assets"].__setitem__("image_pattern", "x"),
            "notary.key_id lower case": lambda d: d["notary"].__setitem__("key_id", "abcde12345"),
            "notary.key_id 9 characters": lambda d: d["notary"].__setitem__("key_id", "ABCDE1234"),
            "notary.issuer_id upper case": lambda d: d["notary"].__setitem__(
                "issuer_id", "0000000A-0000-4000-8000-000000000000"),
            "notary.issuer_id not a UUID": lambda d: d["notary"].__setitem__("issuer_id", "issuer"),
            "client_id without Iv": lambda d: d["release_app"].__setitem__("client_id", "Xv1.testclient"),
            "client_id too short": lambda d: d["release_app"].__setitem__("client_id", "Iv1.abc"),
            "bot_login without [bot]": lambda d: d["release_app"].__setitem__("bot_login", "allinoneime-release"),
            "bot_login upper case": lambda d: d["release_app"].__setitem__("bot_login", "Release[bot]"),
            "partly filled placeholder": lambda d: d["notary"].__setitem__("key_id", "@@NOTARY_KEY_ID@@X"),
            "repository not repos.app": lambda d: d["release_app"].__setitem__("repository", "AllInOneIME-Core"),
            "core_public_key_file with ..": lambda d: d.__setitem__("core_public_key_file", "../Update.swift"),
            "limit zero": lambda d: d["limits"].__setitem__("file_bytes", 0),
            "limit as string": lambda d: d["limits"].__setitem__("path_depth", "32"),
            "tar_members_signed 4": lambda d: d["limits"].__setitem__("tar_members_signed", 4),
            "missing limit": lambda d: d["limits"].pop("plist_bytes"),
            "bundles_children missing a bundle": lambda d: d["bundles_children"]["payload"].pop(),
            "bundles_children extra name": lambda d: d["bundles_children"]["installer"].append("Other.app"),
            "bundles_children duplicate": lambda d: d["bundles_children"]["installer"].append(
                "Install AllInOneIME.app"),
            "bundles_children unknown top": lambda d: d["bundles_children"].__setitem__("dmg-stage", []),
            "symlink path absolute": lambda d: d["symlinks_allowed"].__setitem__("/payload/x", "y"),
            "symlink target with ..": lambda d: d["symlinks_allowed"].__setitem__("payload/x", "../y"),
            "symlink target with a newline": lambda d: d["symlinks_allowed"].__setitem__("payload/x", "a\nb"),
            "symlink target U+2028": lambda d: d["symlinks_allowed"].__setitem__("payload/x", "a\u2028b"),
            "symlink target not a string": lambda d: d["symlinks_allowed"].__setitem__("payload/x", 1),
            "symlinks_allowed a list": lambda d: d.__setitem__("symlinks_allowed", []),
            "signing path twice": lambda d: d["signing_order"].insert(0, dict(d["signing_order"][0])),
            "allowed Mach-O not signed": lambda d: d["signing_order"].pop(0),
            "bundle not signed": lambda d: d["signing_order"].remove(
                {"path": "payload/AllInOneIME Settings.app", "entitlements": None}),
            "inner path after its bundle": lambda d: d["signing_order"].insert(
                5, d["signing_order"].pop(4)),
            "payload-zip after the installer": lambda d: d["signing_order"].insert(
                -1, d["signing_order"].pop(8)),
            "dmg not last": lambda d: d["signing_order"].insert(0, d["signing_order"].pop()),
            "step twice": lambda d: d["signing_order"].insert(-1, {"step": "payload-zip"}),
            "unknown step": lambda d: d["signing_order"].insert(-1, {"step": "pkg"}),
            "step with extra key": lambda d: d["signing_order"][-1].__setitem__("path", "x"),
            "code item without entitlements": lambda d: d["signing_order"][0].pop("entitlements"),
            "code item with unknown key": lambda d: d["signing_order"][0].__setitem__("deep", True),
            "entitlement_der false": lambda d: d["signing_order"][5].__setitem__("entitlement_der", False),
            "entitlement_der without entitlements": lambda d: d["signing_order"][0].__setitem__(
                "entitlement_der", True),
            "main executable with its own entitlements": lambda d: d["signing_order"][4].__setitem__(
                "entitlements", "entitlements/AllInOneIME.plist"),
            "bundle executable not an allowed Mach-O": lambda d: d["bundles"]["settings"].__setitem__(
                "executable", "Other"),
        }
        for name, mutate in cases.items():
            with self.subTest(name):
                self.assertEqual(self.broken(mutate), 2)
        for name, mutate in cases.items():
            with self.subTest("filled: " + name):
                self.assertEqual(self.broken(mutate, filled=True), 2)

    def test_signing_order_rules_hold_for_the_shipped_order(self):
        order = load_raw()["signing_order"]
        paths = [item.get("path") for item in order]
        self.assertEqual(order[5], {"path": "payload/AllInOneIME.app", "entitlements": "entitlements/AllInOneIME.plist",
                                    "entitlement_der": True})
        self.assertEqual(order[4]["path"], "payload/AllInOneIME.app/Contents/MacOS/AllInOneIME")
        self.assertEqual(order[8], {"step": "payload-zip"})
        self.assertEqual(order[-1], {"step": "dmg"})
        self.assertEqual(len([p for p in paths if p]), len(set(p for p in paths if p)))

    def test_duplicate_json_key_refused(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = os.path.join(tmp, "pins.json")
            with open(os.path.join(ROOT, "pins.json"), encoding="utf-8") as f:
                text = f.read()
            with open(path, "w", encoding="utf-8") as f:
                f.write(text.replace('"schema": 1,', '"schema": 1, "schema": 1,', 1))
            with self.assertRaises(Refusal) as cm:
                pins.load(path)
            self.assertEqual(cm.exception.code, 2)

    def test_not_json(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = os.path.join(tmp, "pins.json")
            with open(path, "w") as f:
                f.write("{not json")
            with self.assertRaises(Refusal) as cm:
                pins.load(path)
            self.assertEqual(cm.exception.code, 2)

    def test_pins_get(self):
        proc = subprocess.run([sys.executable, "-E", "-s", os.path.join(SCRIPTS, "rel.py"), "pins-get",
                               "xcode.developer_dir"], stdout=subprocess.PIPE)
        self.assertEqual(proc.stdout, b"/Applications/Xcode_27.1.app/Contents/Developer\n")
        proc = subprocess.run([sys.executable, "-E", "-s", os.path.join(SCRIPTS, "rel.py"), "pins-get", "bundles"],
                              stdout=subprocess.PIPE)
        self.assertEqual(proc.returncode, 2)

    def test_main_executables_show_their_bundles_entitlements(self):
        p = builders.filled_pins()
        shown = pins.signed_entitlements(p)
        self.assertEqual(shown["payload/AllInOneIME.app/Contents/MacOS/AllInOneIME"], "entitlements/AllInOneIME.plist")
        self.assertIsNone(shown["payload/AllInOneIME Settings.app/Contents/MacOS/AllInOneIMESettings"])
        self.assertIsNone(shown["payload/AllInOneIME.app/Contents/Frameworks/librime.1.dylib"])
        rel = [sys.executable, "-E", "-s", os.path.join(SCRIPTS, "rel.py"), "sign-list", "--parts", "P"]
        signed = subprocess.run(rel, stdout=subprocess.PIPE, universal_newlines=True).stdout.splitlines()
        checked = subprocess.run(rel + ["--check"], stdout=subprocess.PIPE, universal_newlines=True).stdout.splitlines()
        self.assertIn("code\tP/payload/AllInOneIME.app/Contents/MacOS/AllInOneIME\t-\t-", signed)
        self.assertIn("code\tP/payload/AllInOneIME.app/Contents/MacOS/AllInOneIME\tentitlements/AllInOneIME.plist\t-",
                      checked)
        self.assertIn("code\tP/payload/AllInOneIME.app\tentitlements/AllInOneIME.plist\tder", signed)
        self.assertIn("code\tP/payload/AllInOneIME.app\tentitlements/AllInOneIME.plist\t-", checked)
        self.assertEqual(len(signed), len(checked))
        both = subprocess.run(rel + ["--check", "--macho"], stdout=subprocess.PIPE)
        self.assertEqual(both.returncode, 2)

    def test_asset_names(self):
        n = pins.asset_names(pins.load(), "0.7.9")
        self.assertEqual(n["dmg"], "AllInOneIME-0.7.9.dmg")
        self.assertEqual(n["dmg_sha256"], "AllInOneIME-0.7.9.dmg.sha256")
        self.assertEqual(n["zip"], "AllInOneIME-0.7.9-update.zip")



if __name__ == "__main__":
    unittest.main()
