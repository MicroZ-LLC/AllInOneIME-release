#!/usr/bin/env bash
# J3 step "dmg": the disk image from the dmg stage and the signed installer (from the app's
# Scripts/make-dmg.sh, without its signing lookup and notarization). Works in $RUNNER_TEMP/make-dmg.
set -euo pipefail
export LC_ALL=C

usage() { echo "usage: make-dmg.sh --installer APP --stage DIR --out DMG --volume NAME --identity SHA1"; }
die() { echo "::error::$2"; exit "$1"; }
case "${1:-}" in -h|--help) usage; exit 0 ;; esac

HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd -P)"
REL=(python3 -E -s "$HERE/rel.py")
installer="" stage_src="" out="" volume="" id=""
while [ "$#" -gt 0 ]; do
  case "$1" in
    --installer|--stage|--out|--volume|--identity)
      [ "$#" -ge 2 ] || { usage >&2; exit 2; }
      case "$1" in
        --installer) installer=$2 ;; --stage) stage_src=$2 ;; --out) out=$2 ;; --volume) volume=$2 ;; --identity) id=$2 ;;
      esac
      shift 2 ;;
    *) usage >&2; exit 2 ;;
  esac
done
[ -d "$installer" ] && [ -d "$stage_src" ] && [ -n "$out" ] && [ -n "$volume" ] || { usage >&2; exit 2; }
[[ $id =~ ^[0-9A-F]{40}$ ]] || die 2 "--identity must be a 40-hex SHA-1"
[ ! -e "$out" ] || die 1 "$out already exists"
[[ ${RUNNER_TEMP:-} == /* ]] || die 2 "RUNNER_TEMP is not an absolute path"
ROOT="$RUNNER_TEMP/make-dmg"

# rm only below ROOT or RUNNER_TEMP (rule 4.7).
rm_checked() {
  local p
  for p in "$@"; do
    case "$p" in *"/../"*|*"/..") die 2 "refusing to remove a path with '..'" ;; esac
    case "$p" in "$ROOT"/*|"$ROOT"|"$RUNNER_TEMP"/*) ;; *) die 2 "refusing to remove a path outside ROOT and RUNNER_TEMP" ;; esac
    rm -rf "$p"
  done
}
mounted=0
cleanup() {
  if [ "$mounted" = 1 ]; then
    if ! hdiutil detach -quiet -force "$ROOT/mnt"; then echo "::error::cannot detach $ROOT/mnt"; fi
  fi
  rm_checked "$ROOT"
}

[ ! -e "$ROOT" ] || die 1 "$ROOT already exists"
mkdir "$ROOT"
trap cleanup EXIT INT TERM

list="$("${REL[@]}" pins-get dmg.stage_files)"
mkdir "$ROOT/stage"
n=0
while IFS= read -r name; do
  [ -f "$stage_src/$name" ] && [ ! -L "$stage_src/$name" ] || die 1 "the dmg stage lacks $name"
  cp "$stage_src/$name" "$ROOT/stage/$name"
  n=$((n + 1))
done <<< "$list"
[ "$n" -eq 7 ] || die 2 "pins.json does not list seven dmg stage files"
ditto "$installer" "$ROOT/stage/$(basename "$installer")"

hdiutil create -quiet -volname "$volume" -srcfolder "$ROOT/stage" -fs HFS+ -format UDRW "$ROOT/rw.dmg"
mkdir "$ROOT/mnt"
mounted=1
hdiutil attach -quiet -nobrowse -noautoopen -mountpoint "$ROOT/mnt" "$ROOT/rw.dmg"
xcrun SetFile -a C "$ROOT/mnt"
rm_checked "$ROOT/mnt/.fseventsd" "$ROOT/mnt/.Spotlight-V100"
detached=0
for i in 1 2 3 4 5; do
  if ! hdiutil detach -quiet "$ROOT/mnt"; then echo "detach attempt $i failed"; sleep 2; continue; fi
  detached=1
  break
done
if [ "$detached" != 1 ]; then
  if ! hdiutil detach -quiet -force "$ROOT/mnt"; then die 1 "cannot detach the read-write image"; fi
fi
mounted=0
hdiutil convert -quiet "$ROOT/rw.dmg" -format ULMO -o "$out"
hdiutil verify -quiet "$out"
codesign --force --timestamp --sign "$id" "$out"
codesign --verify --strict "$out"
echo "made $(basename "$out")"
