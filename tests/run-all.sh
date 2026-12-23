#!/usr/bin/env bash
# Runs every offline test (delta section 12) serially and prints a count per group and a total.
# --ci: a missing tool (docker, the actionlint image) is a failure instead of a skip (ASSUMPTION: the
# brief names --ci without defining it), and pins.json must be filled in (no @@...@@ placeholder left).
set -euo pipefail

usage() { echo "usage: tests/run-all.sh [--ci]"; }
ci=0
case "$#:${1:-}" in
  0:) ;;
  1:--ci) ci=1 ;;
  1:-h|1:--help) usage; exit 0 ;;
  *) usage >&2; exit 2 ;;
esac

cd "$(dirname "$0")/.."
# Offline: nothing is downloaded or set up here. run_groups.py first checks the two host tools the tests need
# (PyYAML for this python3, OpenSSL 3 first in PATH) and stops with exit 2 if one is missing.
export RELEASE_TESTS_CI="$ci"
exec python3 -E -s tests/run_groups.py
