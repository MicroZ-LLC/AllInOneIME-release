"""Runs the offline tests group by group (delta section 12) and prints a count per group and a total."""
from __future__ import annotations

import glob
import importlib.util
import os
import re
import shutil
import subprocess
import sys
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
GROUPS = (
    ("workflow structure (delta 12.1)", ["test_workflows"]),
    ("shell lint and Python syntax (delta 12.2, 12.14)", ["test_shell"]),
    ("interface rules (delta 12.2)", ["test_interface"]),
    ("versions (IMPLEMENT.md 12)", ["test_versions"]),
    ("plan (delta 12.9)", ["test_plan"]),
    ("parts and Mach-O (delta 12.3, 12.4)", ["test_parts"]),
    ("filelist-diff (IMPLEMENT.md 15)", ["test_filelist"]),
    ("entitlements (delta 12.5)", ["test_entitlements"]),
    ("one-candidate, signed-tar-check, zip reading (delta 12.6)", ["test_signedtar"]),
    ("manifest-build (delta 12.7)", ["test_manifest"]),
    ("publish (delta 12.10)", ["test_publish"]),
    ("scripts with fake macOS tools (delta 12.8)", ["test_scripts"]),
    ("fault injection, every call (delta 12.2)", ["test_faults"]),
    ("release.yml's jobs run in order with the fakes (delta 12.1, 12.8)", ["test_jobs"]),
    ("onscreen.py (delta 12.11)", ["test_onscreen"]),
    ("owner-setup.sh and audit.py (delta 12.12)", ["test_setup"]),
    ("pins (delta 12.13)", ["test_pins"]),
    ("release.py status (IMPLEMENT.md 6.8)", ["test_release_tool"]),
)


def preflight(path: str | None = None, has_yaml: bool | None = None) -> list:
    """The host tools the offline tests need, checked first; nothing is installed (review finding 17): PyYAML for
    this python3 (the workflow tests) and OpenSSL 3 with Ed25519 first in PATH (test keys, sign-manifest.sh)."""
    problems = []
    if has_yaml is None:
        has_yaml = importlib.util.find_spec("yaml") is not None
    if not has_yaml:
        problems.append("PyYAML is missing for this python3 (Ubuntu: apt python3-yaml); the tests install nothing")
    exe = shutil.which("openssl", path=path)
    version = ""
    if exe:
        version = subprocess.run([exe, "version"], stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
                                 stdin=subprocess.DEVNULL, universal_newlines=True).stdout.strip()
    m = re.match(r"OpenSSL ([0-9]+)\.", version)
    ok = bool(m) and int(m.group(1)) >= 3
    if ok:
        ok = subprocess.run([exe, "genpkey", "-algorithm", "ed25519"], stdout=subprocess.DEVNULL,
                            stderr=subprocess.DEVNULL, stdin=subprocess.DEVNULL).returncode == 0
    if not ok:
        problems.append("OpenSSL 3 with Ed25519 must be the first openssl in PATH (macOS: Homebrew openssl@3); "
                        "found: %s" % (version[:80] or "none"))
    return problems


def main() -> int:
    sys.path.insert(0, ROOT)
    os.chdir(ROOT)
    problems = preflight()
    if problems:
        for p in problems:
            print("preflight: " + p)
        return 2
    found = sorted(os.path.basename(p)[:-3] for p in glob.glob(os.path.join(ROOT, "tests", "test_*.py")))
    listed = sorted(m for _, mods in GROUPS for m in mods)
    if found != listed:
        print("run_groups.py: test modules and groups differ: %s" % sorted(set(found) ^ set(listed)))
        return 1
    loader = unittest.TestLoader()
    rows, skipped_all, bad = [], [], 0
    for title, mods in GROUPS:
        suite = unittest.TestSuite(loader.loadTestsFromName("tests." + m) for m in mods)
        print("== %s" % title, flush=True)
        result = unittest.TextTestRunner(stream=sys.stdout, verbosity=1).run(suite)
        failed = len(result.failures) + len(result.errors) + len(result.unexpectedSuccesses)
        rows.append((title, result.testsRun, failed, len(result.skipped)))
        skipped_all += [(title, str(t), reason) for t, reason in result.skipped]
        bad += failed
    width = max(len(r[0]) for r in rows)
    print("\n%-*s  %6s  %6s  %7s" % (width, "group", "tests", "failed", "skipped"))
    for title, n, failed, skipped in rows:
        print("%-*s  %6d  %6d  %7d" % (width, title, n, failed, skipped))
    print("%-*s  %6d  %6d  %7d" % (width, "total", sum(r[1] for r in rows), bad, sum(r[3] for r in rows)))
    for title, test, reason in skipped_all:
        print("skipped: %s: %s (%s)" % (title, test, reason))
    print("RESULT: %s" % ("FAILED" if bad else "OK"))
    return 1 if bad else 0


if __name__ == "__main__":
    sys.exit(main())
