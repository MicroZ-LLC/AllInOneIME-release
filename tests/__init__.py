"""Offline tests. Importing this package puts scripts/ on sys.path."""
from __future__ import annotations

import os
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
SCRIPTS = os.path.join(ROOT, "scripts")
if SCRIPTS not in sys.path:
    sys.path.insert(0, SCRIPTS)

# Tests must never write to a real GitHub Actions step (test.yml runs them inside one).
for _name in ("GITHUB_OUTPUT", "GITHUB_STEP_SUMMARY", "GITHUB_ENV", "GITHUB_PATH", "GH_TOKEN", "GITHUB_TOKEN"):
    os.environ.pop(_name, None)

ACTIONLINT_IMAGE = ("rhysd/actionlint:1.7.12@sha256:"
                    "b1934ee5f1c509618f2508e6eb47ee0d3520686341fec936f3b79331f9315667")


def skip_or_fail(case, reason: str) -> None:
    """Skip locally; under `run-all.sh --ci` (RELEASE_TESTS_CI=1) a missing tool is a failure."""
    if os.environ.get("RELEASE_TESTS_CI") == "1":
        case.fail(reason + " (not allowed with --ci)")
    case.skipTest(reason)


def docker_image_ready(case) -> None:
    """Skip (or fail with --ci) unless docker runs and the pinned actionlint image is usable."""
    import shutil
    import subprocess
    if not shutil.which("docker"):
        skip_or_fail(case, "docker not available")
    if os.environ.get("RELEASE_TESTS_CI") == "1":
        return  # `docker run` pulls the pinned image by digest
    proc = subprocess.run(["docker", "image", "inspect", ACTIONLINT_IMAGE], stdout=subprocess.DEVNULL,
                          stderr=subprocess.DEVNULL)
    if proc.returncode != 0:
        skip_or_fail(case, "the actionlint image is not on this machine")
