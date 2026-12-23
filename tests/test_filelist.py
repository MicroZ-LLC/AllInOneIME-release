"""Section 10 item 15: filelist-diff."""
from __future__ import annotations

import contextlib
import io
import json
import os
import subprocess
import sys
import tempfile
import unittest
from unittest import mock

from tests import SCRIPTS
from relcore import filelist
from relcore.http import HttpError

import rel  # scripts/rel.py


def doc(files):
    return json.dumps({"schema": 1, "files": files}).encode()


OLD = [
    {"path": "payload/A.app", "type": "dir", "mode": "0755"},
    {"path": "payload/A.app/Contents/MacOS/A", "type": "file", "mode": "0755", "size": 10, "sha256": "a" * 64,
     "macho": True},
    {"path": "payload/A.app/Contents/Resources/x.txt", "type": "file", "mode": "0644", "size": 3, "sha256": "b" * 64,
     "macho": False},
    {"path": "payload/A.app/Contents/Resources/gone.txt", "type": "file", "mode": "0644", "size": 3,
     "sha256": "c" * 64, "macho": False},
]
NEW = OLD[:2] + [
    dict(OLD[2], sha256="d" * 64),
    {"path": "payload/A.app/Contents/Frameworks/new.dylib", "type": "file", "mode": "0644", "size": 99,
     "sha256": "e" * 64, "macho": True},
]


class FileListDiff(unittest.TestCase):
    def test_diff(self):
        d = filelist.diff(OLD, NEW)
        self.assertEqual(d["added"], ["payload/A.app/Contents/Frameworks/new.dylib"])
        self.assertEqual(d["removed"], ["payload/A.app/Contents/Resources/gone.txt"])
        self.assertEqual(d["changed"], ["payload/A.app/Contents/Resources/x.txt"])
        self.assertEqual(d["macho_added"], ["payload/A.app/Contents/Frameworks/new.dylib"])
        self.assertEqual(d["macho_removed"], [])
        md = filelist.diff_markdown(d)
        self.assertIn("**Mach-O added** (1)", md)

    def run_cli(self, served, new_bytes, version="0.7.8"):
        """rel.py filelist-diff --old-version V with a fake download: `served` is bytes, or an HTTP status."""
        seen = []

        def fake_get(_self, url, max_bytes, hosts):
            seen.append((url, hosts))
            if isinstance(served, int):
                raise HttpError(served, url)
            return served

        with tempfile.TemporaryDirectory() as tmp:
            new = os.path.join(tmp, "new.json")
            with open(new, "wb") as f:
                f.write(new_bytes)
            out, err = io.StringIO(), io.StringIO()
            with mock.patch("relcore.http.Fetcher.get", fake_get), contextlib.redirect_stdout(out), \
                    contextlib.redirect_stderr(err):
                code = rel.main(["filelist-diff", "--old-version", version, "--new", new])
        return code, out.getvalue(), err.getvalue(), seen

    def test_cli_files(self):
        code, out, err, seen = self.run_cli(doc(OLD), doc(NEW))
        self.assertEqual(code, 0)
        self.assertIn("1 added, 1 removed, 1 changed, 1 Mach-O added", out)
        self.assertIn("### File list compared", err)
        # Rule 4.4: the URL is built from pins, never passed in.
        self.assertEqual(seen, [("https://github.com/MicroZ-LLC/AllInOneIME/releases/download/v0.7.8/sign-info.json",
                                 ("github.com", "objects.githubusercontent.com",
                                  "release-assets.githubusercontent.com"))])

    def test_malformed_exit_2(self):
        self.assertEqual(self.run_cli(b"not json", doc(NEW))[0], 2)
        self.assertEqual(self.run_cli(doc(OLD), b'{"schema": 2, "files": []}')[0], 2)
        self.assertEqual(self.run_cli(b'{"schema": 1, "schema": 1, "files": []}', doc(NEW))[0], 2)

    def test_first_release_404(self):
        code, out, _, _ = self.run_cli(404, doc(NEW))
        self.assertEqual(code, 0)
        self.assertIn("no previous sign-info.json", out)

    def test_other_errors_exit_10(self):
        for status in (403, 500, 502):
            with self.subTest(status):
                self.assertEqual(self.run_cli(status, doc(NEW))[0], 10)

    def test_old_version_is_validated(self):
        for bad in ("https://evil.example/x.json", "0.7", "v0.7.8", "0.7.8/../x", ""):
            with self.subTest(bad):
                code, _, _, seen = self.run_cli(doc(OLD), doc(NEW), version=bad)
                self.assertEqual(code, 2)
                self.assertEqual(seen, [])

    def test_no_url_argument(self):
        proc = subprocess.run([sys.executable, "-E", "-s", os.path.join(SCRIPTS, "rel.py"), "filelist-diff",
                               "--old", "https://github.com/x", "--new", "x"], stdout=subprocess.PIPE,
                              stderr=subprocess.PIPE)
        self.assertEqual(proc.returncode, 2)


if __name__ == "__main__":
    unittest.main()
