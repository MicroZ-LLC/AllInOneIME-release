#!/usr/bin/env bash
# J3: sign the parts in pins.json's order, make Payload.zip and the dmg, check every signature (delta 5.3),
# notarize, make the update zip, sign-info.json and OUT/signed.tar (one candidate per run). The order is fixed;
# the first failure stops, and the trap deletes the keychain and the key files.
# Env: DEVID_P12_BASE64 DEVID_P12_PASSWORD NOTARY_KEY_P8_BASE64 VERSION BUILD R C RUNNER_TEMP GITHUB_RUN_ID
#   GITHUB_RUN_ATTEMPT. The certificate SHA-1 and the notary key IDs come from pins.json only.
#   The three secrets leave the environment at once: only `keychain.sh import` (the identity) and notarize.sh
#   (the notary key) get them, each for its one call.
set -euo pipefail
p12_b64=${DEVID_P12_BASE64:-} p12_pw=${DEVID_P12_PASSWORD:-} p8_b64=${NOTARY_KEY_P8_BASE64:-}
unset DEVID_P12_BASE64 DEVID_P12_PASSWORD NOTARY_KEY_P8_BASE64
export LC_ALL=C
export COPYFILE_DISABLE=1

usage() { echo "usage: sign.sh --parts DIR --out DIR   (OUT must not exist)"; }
die() { echo "::error::$2"; exit "$1"; }
case "${1:-}" in -h|--help) usage; exit 0 ;; esac

HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd -P)"
SELF="$(dirname "$HERE")"
REL=(python3 -E -s "$HERE/rel.py")

parts="" outdir=""
while [ "$#" -gt 0 ]; do
  case "$1" in
    --parts) [ "$#" -ge 2 ] || { usage >&2; exit 2; }; parts=$2; shift 2 ;;
    --out) [ "$#" -ge 2 ] || { usage >&2; exit 2; }; outdir=$2; shift 2 ;;
    *) usage >&2; exit 2 ;;
  esac
done
[ -n "$parts" ] && [ -d "$parts" ] && [ -n "$outdir" ] || { usage >&2; exit 2; }
case "$parts" in /*) ;; *) parts="$(pwd -P)/$parts" ;; esac
case "$outdir" in /*) ROOT=$outdir ;; *) ROOT="$(pwd -P)/$outdir" ;; esac

version=${VERSION:-} build=${BUILD:-} r=${R:-} c=${C:-}
[[ $version =~ ^(0|[1-9][0-9]{0,3})(\.(0|[1-9][0-9]{0,3})){2,3}$ ]] && [ "${#version}" -le 19 ] || die 2 "VERSION is malformed"
[[ $build =~ ^[1-9][0-9]{0,8}$ ]] || die 2 "BUILD is malformed"
[[ $r =~ ^[0-9a-f]{40}$ ]] && [[ $c =~ ^[0-9a-f]{40}$ ]] || die 2 "R or C is not 40 hex"
[[ ${RUNNER_TEMP:-} == /* ]] || die 2 "RUNNER_TEMP is not an absolute path"
run_id=${GITHUB_RUN_ID:-} attempt=${GITHUB_RUN_ATTEMPT:-}
[[ $run_id =~ ^[1-9][0-9]{0,19}$ ]] && [[ $attempt =~ ^[1-9][0-9]{0,3}$ ]] || die 2 "GITHUB_RUN_ID or GITHUB_RUN_ATTEMPT is malformed"

sha256() {
  python3 -E -s -c 'import hashlib, sys
h = hashlib.sha256()
with open(sys.argv[1], "rb") as f:
    for block in iter(lambda: f.read(1 << 20), b""):
        h.update(block)
print(h.hexdigest())' "$1"
}
pin() { "${REL[@]}" pins-get "$1"; }

# Refuse before any keychain work while pins.json still holds placeholders (exit 2, rel.py's message shown).
for key in notary.key_id notary.issuer_id; do
  if ! value="$(pin "$key")"; then printf '%s\n' "$value"; exit 2; fi
done

# rm only below ROOT or RUNNER_TEMP (rule 4.7).
rm_checked() {
  local p
  for p in "$@"; do
    case "$p" in *"/../"*|*"/..") die 2 "refusing to remove a path with '..'" ;; esac
    case "$p" in "$ROOT"/*|"$RUNNER_TEMP"/*) ;; *) die 2 "refusing to remove a path outside ROOT and RUNNER_TEMP" ;; esac
    rm -P -rf "$p" 2> /dev/null || rm -rf "$p"
  done
}
# The keychain and the notary key file go on every exit (rule 4.8); a failed delete fails the step.
cleanup() {
  if [ -e "$RUNNER_TEMP/notary" ]; then rm_checked "$RUNNER_TEMP/notary"; fi
  if ! "$HERE/keychain.sh" delete; then echo "::error::keychain.sh delete failed"; exit 1; fi
}

[ ! -e "$ROOT" ] || die 1 "$ROOT already exists"
mkdir "$ROOT"
trap cleanup EXIT INT TERM
release="$ROOT/release"
work="$ROOT/work"
stage="$work/payload-stage"
mkdir "$release" "$work"
names_dmg="AllInOneIME-$version.dmg"
names_zip="AllInOneIME-$version-update.zip"
dmg_pin="$(pin assets.dmg)"
zip_pin="$(pin assets.zip)"
[ "$names_dmg" = "${dmg_pin//\{version\}/$version}" ] || die 2 "pins.json asset names changed; update sign.sh"
[ "$names_zip" = "${zip_pin//\{version\}/$version}" ] || die 2 "pins.json asset names changed; update sign.sh"
ime_path="$(pin bundles.ime.path)"
settings_path="$(pin bundles.settings.path)"
installer_path="$(pin bundles.installer.path)"

# 1. Identity.
identity_check() {
  "$HERE/keychain.sh" create
  DEVID_P12_BASE64="$p12_b64" DEVID_P12_PASSWORD="$p12_pw" "$HERE/keychain.sh" import
  unset p12_b64 p12_pw
  local facts="$RUNNER_TEMP/release-keychain/identity.txt" days pinned min
  [ -f "$facts" ] || die 1 "no identity facts; the keychain was not prepared"
  SHA1="$(sed -n 's/^sha1=//p' "$facts" | tr 'a-f' 'A-F')"
  TEAM="$(sed -n 's/^team=//p' "$facts")"
  days="$(sed -n 's/^days=//p' "$facts")"
  pinned="$(pin developer_id_cert_sha1)"
  [[ $SHA1 =~ ^[0-9A-F]{40}$ ]] || die 1 "no identity SHA-1"
  [ "$SHA1" = "$pinned" ] || die 1 "the identity's SHA-1 $SHA1 is not pins.json's $pinned; a new certificate needs a reviewed pins.json PR"
  [ "$TEAM" = "$(pin team_id)" ] || die 1 "the certificate's team ${TEAM:-none} is not $(pin team_id)"
  min="$(pin cert_min_days_left)"
  [[ $days =~ ^-?[0-9]+$ ]] && [ "$days" -ge "$min" ] || die 1 "the certificate has $days days left (minimum $min); renew it"
  echo "signing identity $SHA1 (team $TEAM)"
}

runtime_flag_ok() {  # FILE: saved codesign -dvvv output
  python3 -E -s -c 'import re, sys
with open(sys.argv[1], encoding="utf-8", errors="replace") as f:
    found = [m for m in (re.search(r"\bflags=0x([0-9a-fA-F]+)\(([^)]*)\)", x) for x in f.read().splitlines()) if m]
ok = len(found) == 1 and "runtime" in [x.strip() for x in found[0].group(2).split(",")] \
    and int(found[0].group(1), 16) & 0x10000
sys.exit(0 if ok else 1)' "$1"
}

ent_check() {  # FILE ENT(-|path in this repository)
  if [ "$2" = "-" ]; then
    "${REL[@]}" entitlements-check --actual "$1" --expected -
  else
    "${REL[@]}" entitlements-check --actual "$1" --expected "$SELF/$2"
  fi
}

sign_code() {  # PATH ENTITLEMENTS(-) DER(der|-)
  local path=$1 ent=$2 der=$3
  [ -e "$path" ] && [ ! -L "$path" ] || die 1 "missing code object: $path"
  if [ "$ent" = "-" ]; then
    codesign --force --options runtime --timestamp --sign "$SHA1" "$path"
  elif [ "$der" = der ]; then
    codesign --force --options runtime --timestamp --entitlements "$SELF/$ent" --generate-entitlement-der --sign "$SHA1" "$path"
  else
    codesign --force --options runtime --timestamp --entitlements "$SELF/$ent" --sign "$SHA1" "$path"
  fi
  echo "signed $path"
}

# Delta 5.3: after signing, every code object verifies strictly, has the runtime flag and its entitlements.
check_code() {  # N PATH ENT
  local n=$1 path=$2 ent=$3
  if ! codesign --verify --strict --all-architectures "$path"; then die 1 "codesign --verify failed for $path"; fi
  codesign -dvvv "$path" > "$work/dvvv-$n.txt" 2>&1
  runtime_flag_ok "$work/dvvv-$n.txt" || die 1 "hardened runtime flag missing on $path"
  codesign -d --entitlements - --xml "$path" > "$work/entitlements-$n.plist" 2> "$work/entitlements-$n.err"
  ent_check "$work/entitlements-$n.plist" "$ent"
}

step_payload_zip() {
  local resources="$parts/$installer_path/Contents/Resources"
  mkdir "$stage"
  ditto "$parts/$ime_path" "$stage/${ime_path##*/}"
  ditto "$parts/$settings_path" "$stage/${settings_path##*/}"
  [ -d "$resources" ] && [ ! -L "$resources" ] || die 1 "the installer has no Contents/Resources folder"
  [ ! -e "$resources/Payload.zip" ] || die 1 "the installer already holds a Payload.zip"
  ditto -c -k --norsrc --noextattr --noacl --zlibCompressionLevel 0 "$stage" "$resources/Payload.zip"
  echo "made Payload.zip"
}

step_dmg() {
  local volume
  volume="$(pin dmg.volume_name)"
  "$HERE/make-dmg.sh" --installer "$parts/$installer_path" --stage "$parts/dmg-stage" \
    --out "$release/$names_dmg" --volume "${volume//\{version\}/$version}" --identity "$SHA1"
}

cdhash() {  # PATH NAME; sets CD
  codesign -dvvv "$1" > "$work/cdhash-$2.txt" 2>&1
  CD="$(sed -n 's/^CDHash=//p' "$work/cdhash-$2.txt")"
  [[ $CD =~ ^[0-9a-f]{40}$ ]] || die 1 "no single CDHash for $1"
}

identity_check
# 2. The signing order of pins.json (captured first, so a failing rel.py stops the script).
sign_list="$("${REL[@]}" sign-list --parts "$parts")"
[ -n "$sign_list" ] || die 2 "empty signing order"
while IFS=$'\t' read -r kind path ent der; do
  case "$kind" in
    code) sign_code "$path" "$ent" "$der" ;;
    step)
      case "$path" in
        payload-zip) step_payload_zip ;;
        dmg) step_dmg ;;
        *) die 2 "unknown step $path" ;;
      esac ;;
    *) die 2 "malformed sign-list line" ;;
  esac
done <<< "$sign_list"
[ -f "$release/$names_dmg" ] || die 1 "the dmg was not made"

# 3. Every signature, then the architectures of every Mach-O (delta 5.3). Checked once everything is signed, so
# a bundle's main executable shows its bundle's signature and entitlements (sign-list --check).
check_list="$("${REL[@]}" sign-list --parts "$parts" --check)"
n=0
while IFS=$'\t' read -r kind path ent _; do
  [ "$kind" = code ] || continue
  n=$((n + 1))
  check_code "$n" "$path" "$ent"
done <<< "$check_list"
required="$(pin macho.required_archs | LC_ALL=C sort | tr '\n' ' ')"
machos="$("${REL[@]}" sign-list --parts "$parts" --macho)"
n=0
while IFS= read -r path; do
  n=$((n + 1))
  lipo -archs "$path" > "$work/archs-$n.txt"
  got="$(tr ' ' '\n' < "$work/archs-$n.txt" | sed '/^$/d' | LC_ALL=C sort | tr '\n' ' ')"
  [ "$got" = "$required" ] || die 1 "$path: lipo -archs is not exactly $required"
done <<< "$machos"
echo "signatures, runtime flags, entitlements and architectures checked"

# 4. Notarize and staple; notarize.sh prints `notary_id=<id>` last.
NOTARY_KEY_P8_BASE64="$p8_b64" "$HERE/notarize.sh" --dmg "$release/$names_dmg" | tee "$work/notarize.out"
unset p8_b64
notary_id="$(sed -n 's/^notary_id=//p' "$work/notarize.out" | tail -n 1)"
[[ $notary_id =~ ^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$ ]] || die 1 "notarize.sh printed no notary ID"

# 5. The update zip.
ditto -c -k --norsrc --noextattr --noacl "$stage" "$release/$names_zip"

# 6. CDHashes.
cdhash "$parts/$ime_path" ime
ime_cd=$CD
cdhash "$parts/$settings_path" settings
settings_cd=$CD
cdhash "$parts/$installer_path" installer
installer_cd=$CD

# 7. sign-info.json (writes the dmg/zip/sign-info/cdhash/notary outputs).
"${REL[@]}" sign-info --dir "$parts" --out "$release/sign-info.json" --version "$version" --build "$build" \
  --commit "$r" --core "$c" --run-id "$run_id" --run-attempt "$attempt" --team-id "$TEAM" \
  --cert-sha1 "$SHA1" --notary-id "$notary_id" --dmg "$release/$names_dmg" --zip "$release/$names_zip" \
  --ime-cdhash "$ime_cd" --settings-cdhash "$settings_cd" --installer-cdhash "$installer_cd"

# 8. signed.tar: exactly the three files.
found="$(cd "$release" && find . -mindepth 1 -maxdepth 1 | sed 's|^\./||' | LC_ALL=C sort | tr '\n' ' ')"
[ "$found" = "$names_zip $names_dmg sign-info.json " ] || die 1 "unexpected files in $release"
tar --no-xattrs --no-acls -cf "$ROOT/signed.tar" -C "$release" "$names_dmg" "$names_zip" sign-info.json
signed_tar_sha256="$(sha256 "$ROOT/signed.tar")"
signed_at="$(date -u +%s)"
"${REL[@]}" set-output signed_tar_sha256 "$signed_tar_sha256"
"${REL[@]}" set-output signed_at "$signed_at"
echo "signed: $names_dmg, $names_zip, sign-info.json"
