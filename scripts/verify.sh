#!/usr/bin/env bash
# J4 (verify job, delta 5.7): static checks of in/signed.tar. Runs no built code. Every check is fatal.
# Env: SIGNED_TAR_SHA256 VERSION BUILD PREV_VERSION R C DMG_SHA256 ZIP_SHA256 SIGN_INFO_SHA256 IME_CDHASH
#   SETTINGS_CDHASH INSTALLER_CDHASH GITHUB_RUN_ID. Leaves the checked apps in ./verify/tree/payload for
#   launch-check.sh (the next step).
set -euo pipefail
export LC_ALL=C

usage() { echo "usage: verify.sh   (env SIGNED_TAR_SHA256 VERSION BUILD PREV_VERSION R C DMG_SHA256 ZIP_SHA256 SIGN_INFO_SHA256 IME_CDHASH SETTINGS_CDHASH INSTALLER_CDHASH)"; }
die() { echo "::error::$2"; exit "$1"; }
case "${1:-}" in -h|--help) usage; exit 0 ;; esac
[ "$#" -eq 0 ] || { usage >&2; exit 2; }

HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd -P)"
SELF="$(dirname "$HERE")"
ROOT="$(pwd -P)/verify"
REL=(python3 -E -s "$HERE/rel.py")
pin() { "${REL[@]}" pins-get "$1"; }

version=${VERSION:-} build=${BUILD:-} prev=${PREV_VERSION:-} r=${R:-} c=${C:-}
[[ $version =~ ^(0|[1-9][0-9]{0,3})(\.(0|[1-9][0-9]{0,3})){2,3}$ ]] && [ "${#version}" -le 19 ] || die 2 "VERSION is malformed"
[[ $build =~ ^[1-9][0-9]{0,8}$ ]] || die 2 "BUILD is malformed"
[[ $r =~ ^[0-9a-f]{40}$ ]] && [[ $c =~ ^[0-9a-f]{40}$ ]] || die 2 "R or C is not 40 hex"
[ -z "$prev" ] || [[ $prev =~ ^(0|[1-9][0-9]{0,3})(\.(0|[1-9][0-9]{0,3})){2,3}$ ]] || die 2 "PREV_VERSION is malformed"
for v in SIGNED_TAR_SHA256 DMG_SHA256 ZIP_SHA256 SIGN_INFO_SHA256; do
  [[ ${!v:-} =~ ^[0-9a-f]{64}$ ]] || die 2 "$v is malformed"
done
for v in IME_CDHASH SETTINGS_CDHASH INSTALLER_CDHASH; do
  [[ ${!v:-} =~ ^[0-9a-f]{40}$ ]] || die 2 "$v is malformed"
done
[[ ${GITHUB_RUN_ID:-} =~ ^[1-9][0-9]{0,19}$ ]] || die 2 "GITHUB_RUN_ID is malformed"

[ ! -e "$ROOT" ] || die 1 "$ROOT already exists"
mkdir "$ROOT"
mounted=0
detach() {
  local i
  for i in 1 2 3 4 5; do
    if ! hdiutil detach -quiet "$ROOT/mnt"; then echo "detach attempt $i failed"; sleep 2; continue; fi
    mounted=0
    return 0
  done
  if ! hdiutil detach -quiet -force "$ROOT/mnt"; then echo "::error::cannot detach the dmg"; return 1; fi
  mounted=0
}
cleanup() { if [ "$mounted" = 1 ]; then detach || true; fi; }
trap cleanup EXIT INT TERM

# Checks a saved `codesign -dvvv` output: one CDHash, the TeamIdentifier, the first Authority, the runtime flag.
dvvv_check() {  # WHAT FILE CDHASH TEAM
  python3 -E -s -c 'import re, sys
what, path, cdhash, team = sys.argv[1:5]
with open(path, encoding="utf-8", errors="replace") as f:
    lines = f.read().splitlines()
def fail(msg):
    print("::error::%s: %s" % (what, msg))
    sys.exit(1)
if [x for x in lines if x.startswith("CDHash=")] != ["CDHash=" + cdhash]:
    fail("CDHash differs from the sign job output")
if [x for x in lines if x.startswith("TeamIdentifier=")] != ["TeamIdentifier=" + team]:
    fail("TeamIdentifier is not " + team)
auth = [x for x in lines if x.startswith("Authority=")]
if not auth or not auth[0].startswith("Authority=Developer ID Application: "):
    fail("not signed by a Developer ID Application certificate")
flags = [m for m in (re.search(r"\bflags=0x([0-9a-fA-F]+)\(([^)]*)\)", x) for x in lines) if m]
if len(flags) != 1 or "runtime" not in [y.strip() for y in flags[0].group(2).split(",")] \
        or not int(flags[0].group(1), 16) & 0x10000:
    fail("hardened runtime flag missing")' "$@"
}

ent_check() {  # FILE ENT(-|path in this repository)
  if [ "$2" = "-" ]; then
    "${REL[@]}" entitlements-check --actual "$1" --expected -
  else
    "${REL[@]}" entitlements-check --actual "$1" --expected "$SELF/$2"
  fi
}

# Strict verify, the signature facts, the leaf certificate and the entitlements of one bundle.
check_code() {  # WHAT PATH CDHASH ENT
  local what=$1 path=$2 want=$3 ent=$4 fpr
  [ -d "$path" ] && [ ! -L "$path" ] || die 1 "$what: missing"
  if ! codesign --verify --strict --deep --all-architectures "$path"; then die 1 "$what: codesign --verify failed"; fi
  codesign -dvvv "$path" > "$ROOT/$what.dvvv" 2>&1
  dvvv_check "$what" "$ROOT/$what.dvvv" "$want" "$team"
  mkdir "$ROOT/$what.certs"
  codesign -d --extract-certificates="$ROOT/$what.certs/cert" "$path"
  [ -f "$ROOT/$what.certs/cert0" ] || die 1 "$what: no leaf certificate"
  openssl x509 -inform DER -in "$ROOT/$what.certs/cert0" -noout -fingerprint -sha1 > "$ROOT/$what.fpr"
  fpr="$(sed -e 's/^.*=//' -e 's/://g' "$ROOT/$what.fpr" | tr 'a-f' 'A-F')"
  [ "$fpr" = "$want_sha1" ] || die 1 "$what: the leaf certificate's SHA-1 is not pins.json's"
  codesign -d --entitlements - --xml "$path" > "$ROOT/$what.ent" 2> "$ROOT/$what.ent.err"
  ent_check "$ROOT/$what.ent" "$ent"
  echo "verified $what (CDHash $want)"
}

# A folder holds exactly the given names (hidden entries count).
exactly() {  # WHAT DIR NAME...
  local what=$1 dir=$2 entry found=() found_list want_list
  shift 2
  shopt -s nullglob dotglob
  for entry in "$dir"/*; do found+=("${entry##*/}"); done
  shopt -u nullglob dotglob
  [ "${#found[@]}" -gt 0 ] || die 1 "$what is empty"
  found_list="$(printf '%s\n' "${found[@]}" | LC_ALL=C sort)"
  want_list="$(printf '%s\n' "$@" | LC_ALL=C sort)"
  [ "$found_list" = "$want_list" ] || die 1 "$what does not hold exactly the expected entries"
}

# The entitlements one code object must show (sign-list --check: a bundle's main executable shows its bundle's).
pinned_ent() {  # PATH
  local kind path ent rest
  while IFS=$'\t' read -r kind path ent rest; do
    if [ "$kind" = code ] && [ "$path" = "$1" ]; then printf '%s\n' "$ent"; return 0; fi
  done <<< "$sign_list"
  die 2 "the signing order does not list a bundle"
}

team="$(pin team_id)"
want_sha1="$(pin developer_id_cert_sha1)"
ime_path="$(pin bundles.ime.path)"
settings_path="$(pin bundles.settings.path)"
installer_path="$(pin bundles.installer.path)"
ime_name="${ime_path##*/}" settings_name="${settings_path##*/}" installer_name="${installer_path##*/}"
dmg_name="AllInOneIME-$version.dmg"
zip_name="AllInOneIME-$version-update.zip"

# 1. signed.tar, the three hashes and sign-info.json (schema, pins, V, B, R, C, this run, CDHashes).
"${REL[@]}" signed-tar-check --tar in/signed.tar --expect-sha256 "$SIGNED_TAR_SHA256" --version "$version" \
  --out "$ROOT/signed" --expect-build "$build" --expect-commit "$r" --expect-core "$c" \
  --expect-run-id "$GITHUB_RUN_ID" \
  --expect-dmg-sha256 "$DMG_SHA256" --expect-zip-sha256 "$ZIP_SHA256" --expect-sign-info-sha256 "$SIGN_INFO_SHA256" \
  --expect-ime-cdhash "$IME_CDHASH" --expect-settings-cdhash "$SETTINGS_CDHASH" \
  --expect-installer-cdhash "$INSTALLER_CDHASH"

# 2. The update zip's two apps, laid out as payload/<two apps> for info-check.
mkdir "$ROOT/tree" "$ROOT/tree/payload" "$ROOT/tree/installer"
ditto -x -k "$ROOT/signed/$zip_name" "$ROOT/tree/payload"
exactly "the update zip" "$ROOT/tree/payload" "$ime_name" "$settings_name"
sign_list="$("${REL[@]}" sign-list --parts "$ROOT/tree" --check)"
[ -n "$sign_list" ] || die 2 "empty signing order"
ime_ent="$(pinned_ent "$ROOT/tree/$ime_path")"
settings_ent="$(pinned_ent "$ROOT/tree/$settings_path")"
installer_ent="$(pinned_ent "$ROOT/tree/$installer_path")"
[ "$installer_ent" = "-" ] || die 2 "pins.json gives the installer entitlements"
check_code ime "$ROOT/tree/$ime_path" "$IME_CDHASH" "$ime_ent"
check_code settings "$ROOT/tree/$settings_path" "$SETTINGS_CDHASH" "$settings_ent"
# Every nested code object of the two apps carries its pinned entitlements (or none).
n=0
while IFS=$'\t' read -r kind path ent _; do
  [ "$kind" = code ] || continue
  case "$path" in "$ROOT/tree/payload/"*) ;; *) continue ;; esac
  [ "$path" != "$ROOT/tree/$ime_path" ] && [ "$path" != "$ROOT/tree/$settings_path" ] || continue
  [ -e "$path" ] || die 1 "a pinned code object is missing from the update zip"
  n=$((n + 1))
  codesign -d --entitlements - --xml "$path" > "$ROOT/nested-$n.ent" 2> "$ROOT/nested-$n.ent.err"
  ent_check "$ROOT/nested-$n.ent" "$ent"
done <<< "$sign_list"
if ! spctl --assess --type execute -v "$ROOT/tree/$ime_path"; then die 1 "ime: spctl rejected it"; fi
if ! spctl --assess --type execute -v "$ROOT/tree/$settings_path"; then die 1 "settings: spctl rejected it"; fi
"${REL[@]}" info-check --parts "$ROOT/tree" --version "$version" --build "$build" --payload-only

# 3. The dmg.
dmg="$ROOT/signed/$dmg_name"
if ! spctl --assess --type open --context context:primary-signature -v "$dmg"; then die 1 "dmg: spctl rejected it"; fi
if ! xcrun stapler validate "$dmg"; then die 1 "dmg: no valid stapled ticket"; fi

# 4. The installer inside the dmg, and the apps inside its Payload.zip.
stage_names=()
i=0
while [ "$i" -lt 64 ]; do
  if ! name="$("${REL[@]}" pins-get "dmg.stage_files.$i" 2> /dev/null)"; then break; fi
  stage_names+=("$name")
  i=$((i + 1))
done
[ "${#stage_names[@]}" -eq 7 ] || die 2 "pins.json does not list seven dmg stage files"
mkdir "$ROOT/mnt"
mounted=1
if ! hdiutil attach -quiet -readonly -nobrowse -noautoopen -mountpoint "$ROOT/mnt" "$dmg"; then die 1 "cannot attach the dmg"; fi
exactly "the dmg volume" "$ROOT/mnt" "${stage_names[@]}" "$installer_name"
check_code installer "$ROOT/mnt/$installer_name" "$INSTALLER_CDHASH" -
ditto "$ROOT/mnt/$installer_name" "$ROOT/tree/installer/$installer_name"
detach
"${REL[@]}" info-check --parts "$ROOT/tree" --version "$version" --build "$build"
mkdir "$ROOT/payload"
ditto -x -k "$ROOT/tree/$installer_path/Contents/Resources/Payload.zip" "$ROOT/payload"
exactly "the installer's Payload.zip" "$ROOT/payload" "$ime_name" "$settings_name"
codesign -dvvv "$ROOT/payload/$ime_name" > "$ROOT/payload-ime.dvvv" 2>&1
dvvv_check "the installer's IME" "$ROOT/payload-ime.dvvv" "$IME_CDHASH" "$team"
codesign -dvvv "$ROOT/payload/$settings_name" > "$ROOT/payload-settings.dvvv" 2>&1
dvvv_check "the installer's Settings" "$ROOT/payload-settings.dvvv" "$SETTINGS_CDHASH" "$team"

# 5. File-list diff against the previous release (404: none; any other error: exit 10).
if [ -n "$prev" ]; then
  "${REL[@]}" filelist-diff --old-version "$prev" --new "$ROOT/signed/sign-info.json"
fi
echo "verify: OK"
