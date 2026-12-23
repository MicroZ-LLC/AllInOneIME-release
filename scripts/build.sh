#!/usr/bin/env bash
# J2 (no secrets, no permissions): build the untrusted app at R into out/parts.tar.
# Env: VERSION, R, C, BUILD, GITHUB_RUN_ATTEMPT. Outputs: parts_sha256, parts_size.
set -euo pipefail
export LC_ALL=C
# bsdtar on macOS would add AppleDouble ._ files for extended attributes; parts validation refuses them.
export COPYFILE_DISABLE=1

usage() { echo "usage: build.sh   (env VERSION R C BUILD GITHUB_RUN_ATTEMPT; run in the job's workspace)"; }
die() { echo "::error::$2"; exit "$1"; }
case "${1:-}" in -h|--help) usage; exit 0 ;; esac
[ "$#" -eq 0 ] || { usage >&2; exit 2; }

HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd -P)"
ROOT="$(pwd -P)"
REL=(python3 -E -s "$HERE/rel.py")

sha256() {
  python3 -E -s -c 'import hashlib, sys
h = hashlib.sha256()
with open(sys.argv[1], "rb") as f:
    for block in iter(lambda: f.read(1 << 20), b""):
        h.update(block)
print(h.hexdigest())' "$1"
}

version=${VERSION:-} r=${R:-} c=${C:-} build=${BUILD:-}
[[ $version =~ ^(0|[1-9][0-9]{0,3})(\.(0|[1-9][0-9]{0,3})){2,3}$ ]] && [ "${#version}" -le 19 ] || die 2 "VERSION is malformed"
[[ $r =~ ^[0-9a-f]{40}$ ]] || die 2 "R is not 40 hex"
[[ $c =~ ^[0-9a-f]{40}$ ]] || die 2 "C is not 40 hex"
[[ $build =~ ^[1-9][0-9]{0,8}$ ]] || die 2 "BUILD is malformed"
[ "${GITHUB_RUN_ATTEMPT:-1}" = 1 ] || die 1 "A rebuild is a new dispatch. Dispatch release.yml again."

# 1. The pinned Xcode.
DEVELOPER_DIR="$("${REL[@]}" pins-get xcode.developer_dir)"
[ -d "$DEVELOPER_DIR" ] || die 1 "the image changed: $DEVELOPER_DIR is missing; update pins.json xcode in a reviewed PR"
export DEVELOPER_DIR

# The app's own commands may print anything (untrusted, rule 4.3): both streams go to a log file, never to stdout
# or stderr. On a failure the log's last lines go, escaped (ghio.md_escape) and bounded, to the step summary only.
[ ! -e "$ROOT/app-log" ] || die 1 "app-log already exists"
mkdir "$ROOT/app-log"
app_cmd() {
  local what=$1 rc=0
  shift
  (cd "$ROOT/app" && "$@") > "$ROOT/app-log/output.txt" 2>&1 < /dev/null || rc=$?
  if [ "$rc" -ne 0 ]; then
    python3 -E -s -c 'import os, sys
sys.path.insert(0, sys.argv[1])
from relcore import ghio
with open(sys.argv[4], "rb") as f:
    f.seek(0, os.SEEK_END)
    f.seek(max(0, f.tell() - (1 << 18)))
    tail = f.read().decode("utf-8", "replace").splitlines()[-200:]
ghio.summary("### %s failed (exit %s): the last %d lines of its output\n\n%s\n"
             % (sys.argv[2], sys.argv[3], len(tail), "\n".join(ghio.md_escape(x) + "  " for x in tail)))' \
      "$HERE" "$what" "$rc" "$ROOT/app-log/output.txt" || echo "::warning::the step summary cannot be written"
  fi
  return "$rc"
}

# 2. The app at R.
"$HERE/fetch-source.sh" app "$r"

# 3. Resolve packages; the core checkout must be C.
# GUESS (brief 6.2 step 3): SwiftPM names the checkout after the URL's last path component without .git.
core_dir="$ROOT/app/.build/checkouts/AllInOneIME-Core"
if ! app_cmd "swift package resolve" swift package resolve --force-resolved-versions; then die 1 "swift package resolve failed"; fi
head="$(git -C "$core_dir" rev-parse HEAD)"
[ "$head" = "$c" ] || die 1 "the resolved core is not C"

# 4. Dependencies and the parts.
[ ! -e "$ROOT/out" ] || die 1 "out already exists"
mkdir "$ROOT/out" "$ROOT/out/parts"
if ! app_cmd "make deps" make deps; then die 1 "make deps failed"; fi
if ! app_cmd "make release-parts" make release-parts PARTS_DIR="$ROOT/out/parts"; then die 1 "make release-parts failed"; fi
head="$(git -C "$core_dir" rev-parse HEAD)"
[ "$head" = "$c" ] || die 1 "the core checkout moved during the build"
found="$(cd "$ROOT/out/parts" && find . -mindepth 1 -maxdepth 1 | sed 's|^\./||' | LC_ALL=C sort | tr '\n' ' ')"
[ "$found" = "dmg-stage installer payload " ] || die 1 "make release-parts left unexpected top-level entries (want exactly dmg-stage, installer, payload)"

# 5. build-info.json.
xcode_v="$(xcodebuild -version 2>&1 | tr '\n' ' ' | sed 's/ *$//')"
swift_v="$(swift --version 2>&1)"
swift_v="${swift_v%%$'\n'*}"
"${REL[@]}" buildinfo --root "$ROOT/out/parts" --version "$version" --build "$build" --commit "$r" --core-head "$c" \
  --xcode "$xcode_v" --swift "$swift_v" --out "$ROOT/out/parts/build-info.json"

# 6. The tar (no extended attributes or ACLs: parts refuses unknown PAX keys) and its digest.
tar --format=pax --no-xattrs --no-acls -cf "$ROOT/out/parts.tar" -C "$ROOT/out/parts" build-info.json payload installer dmg-stage
parts_sha256="$(sha256 "$ROOT/out/parts.tar")"
parts_size="$(wc -c < "$ROOT/out/parts.tar" | tr -d ' ')"
"${REL[@]}" set-output parts_sha256 "$parts_sha256"
"${REL[@]}" set-output parts_size "$parts_size"
