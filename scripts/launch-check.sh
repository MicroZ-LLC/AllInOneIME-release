#!/usr/bin/env bash
# J4b (the verify job's last step): run the verified IME's `--version` (and again under Rosetta when possible).
# Env: VERSION. Reads the apps verify.sh checked in ./verify/tree/payload; works in ./launch.
set -euo pipefail
export LC_ALL=C

usage() { echo "usage: launch-check.sh   (env VERSION; run after verify.sh)"; }
die() { echo "::error::$2"; exit "$1"; }
case "${1:-}" in -h|--help) usage; exit 0 ;; esac
[ "$#" -eq 0 ] || { usage >&2; exit 2; }

ROOT="$(pwd -P)/launch"
VERIFIED="$(pwd -P)/verify/tree/payload"

version=${VERSION:-}
[[ $version =~ ^(0|[1-9][0-9]{0,3})(\.(0|[1-9][0-9]{0,3})){2,3}$ ]] && [ "${#version}" -le 19 ] || die 2 "VERSION is malformed"
[ -d "$VERIFIED" ] || die 1 "no verified apps; verify.sh must run first"
[ ! -e "$ROOT" ] || die 1 "$ROOT already exists"
mkdir "$ROOT"

exe="$VERIFIED/AllInOneIME.app/Contents/MacOS/AllInOneIME"
[ -f "$exe" ] && [ ! -L "$exe" ] && [ -x "$exe" ] || die 1 "the IME executable is missing"

run_version() {  # [arch prefix...]; a 60 s alarm stops a hang
  local got
  got="$(perl -e 'alarm 60; exec @ARGV or exit 127' "$@" "$exe" --version 2>/dev/null)" || die 1 "the IME did not run ($*)"
  got="${got%%$'\n'*}"
  [ "$got" = "$version" ] || die 1 "the IME printed a version other than $version ($*)"
  echo "launch OK${1:+ under $*}: $got"
}
run_version
machine="$(uname -m)"
x86=0
if [ "$machine" = arm64 ]; then
  lipo -archs "$exe" > "$ROOT/archs.txt"
  line="$(cat "$ROOT/archs.txt")"
  read -r -a archs <<< "$line"
  for a in ${archs[@]+"${archs[@]}"}; do
    if [ "$a" = x86_64 ]; then x86=1; fi
  done
fi
if [ "$x86" = 1 ] && arch -x86_64 /usr/bin/true 2>/dev/null; then
  run_version arch -x86_64
else
  echo "no Rosetta run (not arm64, no x86_64 slice, or Rosetta missing)"
fi
