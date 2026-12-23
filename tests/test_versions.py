"""Section 10 item 12: input validation and the app's SemVer rule."""
from __future__ import annotations

import unittest

import tests  # noqa: F401
from relcore import versions
from relcore.errors import Refusal


class Versions(unittest.TestCase):
    def test_valid(self):
        for v in ("0.7.9", "0.7.9.1", "10.0.0", "9999.9999.9999.9999"):
            self.assertEqual(versions.check_version(v), v)

    def test_refused(self):
        bad = ["0.7", "0.7.9.1.2", "00.7.9", "0.7.9-rc1", "0.7.9 ", "0.7.9\n", "v0.7.9", "0.7.9;id", "0.7.9$(id)",
               "0.7.9`id`", "${{ secrets.X }}", "０.7.9", "0.٧.9", "1.2.3.4" + "0" * 15, "",
               " 0.7.9", "0.7.9\r", "0.7.9\x00", "10000.0.0", "0.07.9"]
        for v in bad:
            with self.subTest(v=v):
                with self.assertRaises(Refusal) as cm:
                    versions.check_version(v)
                self.assertEqual(cm.exception.code, 2)
                if v.strip():
                    self.assertNotIn(v.strip(), cm.exception.message)

    def test_twenty_characters(self):
        v20 = "1000.1000.1000.1000"
        self.assertEqual(len(v20), 19)
        self.assertTrue(versions.is_version(v20))
        self.assertFalse(versions.is_version("1000.1000.1000.10000"))  # 20 chars, also a 5-digit part
        self.assertFalse(versions.is_version(v20 + "0"))

    def test_commits(self):
        ok = "0123456789abcdef0123456789abcdef01234567"
        self.assertEqual(versions.check_commit(ok), ok)
        for c in (ok[:-1], ok + "0", ok.upper(), ok + "\n", ok[:-1] + "g", "０" + ok[1:]):
            with self.subTest(c=c):
                with self.assertRaises(Refusal) as cm:
                    versions.check_commit(c)
                self.assertEqual(cm.exception.code, 2)

    def test_semver_matches_the_app(self):
        c = versions.semver_compare
        self.assertEqual(c("0.7.10", "0.7.9"), 1)
        self.assertEqual(c("0.7.9.1", "0.7.9"), 1)
        self.assertEqual(c("0.7.9", "0.7.9.0"), 0)
        self.assertEqual(c("1.0-beta", "1.0"), 0)
        self.assertEqual(c("0.7.8", "0.7.9"), -1)
        self.assertEqual(c("1.x.0", "1.0.0"), 0)


if __name__ == "__main__":
    unittest.main()
