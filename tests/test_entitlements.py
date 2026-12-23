"""Section 10 item 16 and delta 5.3: entitlements-check (parsed plists, forbidden keys, type-strict)."""
from __future__ import annotations

import os
import plistlib
import subprocess
import sys
import tempfile
import unittest

from tests import ROOT, SCRIPTS

PINNED = os.path.join(ROOT, "entitlements", "AllInOneIME.plist")


def check(actual: bytes, expected: str) -> int:
    with tempfile.TemporaryDirectory() as tmp:
        path = os.path.join(tmp, "actual.plist")
        with open(path, "wb") as f:
            f.write(actual)
        return subprocess.run([sys.executable, "-E", "-s", os.path.join(SCRIPTS, "rel.py"), "entitlements-check",
                               "--actual", path, "--expected", expected], stdout=subprocess.PIPE).returncode


class Entitlements(unittest.TestCase):
    def setUp(self):
        with open(PINNED, "rb") as f:
            self.pinned = plistlib.load(f)

    def test_equal_passes_even_reformatted(self):
        self.assertEqual(check(plistlib.dumps(self.pinned, fmt=plistlib.FMT_BINARY), PINNED), 0)
        self.assertEqual(check(plistlib.dumps(self.pinned, sort_keys=False), PINNED), 0)

    def test_differences_fail(self):
        extra = dict(self.pinned, **{"com.apple.security.network.client": True})
        missing = {k: v for k, v in self.pinned.items() if k != "com.apple.security.device.audio-input"}
        group = dict(self.pinned, **{"keychain-access-groups": ["9SR8N3UD5Y.com.allinoneime.other"]})
        forbidden = dict(self.pinned, **{"com.apple.security.cs.allow-jit": True})
        for name, value in (("extra", extra), ("missing", missing), ("group", group), ("forbidden", forbidden)):
            with self.subTest(name):
                self.assertEqual(check(plistlib.dumps(value), PINNED), 1)

    def test_empty_versus_dash(self):
        self.assertEqual(check(b"", "-"), 0)
        self.assertEqual(check(b"\n", "-"), 0)
        self.assertEqual(check(plistlib.dumps({}), "-"), 0)
        self.assertEqual(check(plistlib.dumps({"com.apple.security.get-task-allow": True}), "-"), 1)
        self.assertEqual(check(plistlib.dumps(self.pinned), "-"), 1)

    def test_garbage_is_refused(self):
        self.assertEqual(check(b"<plist><dict><key>x</key>", PINNED), 1)

    def test_type_strict_bool_versus_integer(self):
        """Delta 5.3: True != 1 (plistlib would compare them equal in Python)."""
        key = next(k for k, v in self.pinned.items() if v is True)
        self.assertEqual(check(plistlib.dumps(dict(self.pinned, **{key: 1})), PINNED), 1)

    def test_type_strict_nested_dict_and_list_order(self):
        with tempfile.TemporaryDirectory() as tmp:
            expected = os.path.join(tmp, "expected.plist")
            want = {"a": {"b": [1, "x", True], "c": {"d": False}}}
            with open(expected, "wb") as f:
                f.write(plistlib.dumps(want))
            self.assertEqual(check(plistlib.dumps(want, fmt=plistlib.FMT_BINARY), expected), 0)
            for got in ({"a": {"b": ["x", 1, True], "c": {"d": False}}},
                        {"a": {"b": [1, "x", 1], "c": {"d": False}}},
                        {"a": {"b": [1, "x", True], "c": {"d": 0}}},
                        {"a": {"b": [1, "x", True], "c": {"d": False, "e": False}}},
                        {"a": {"b": [1, "x", True]}},
                        {"a": {"b": [1.0, "x", True], "c": {"d": False}}}):
                with self.subTest(got=got):
                    self.assertEqual(check(plistlib.dumps(got), expected), 1)

    def test_duplicate_key_is_refused(self):
        data = plistlib.dumps(self.pinned).replace(b"<dict>", b"<dict><key>k</key><true/><key>k</key><true/>", 1)
        self.assertEqual(check(data, PINNED), 1)


if __name__ == "__main__":
    unittest.main()
