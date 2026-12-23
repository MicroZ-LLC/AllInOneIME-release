#!/usr/bin/env bash
# A temporary keychain for one job: create, import an identity, delete (idempotent; it also removes the notary
# key folder that notarize.sh's trap removes, for when that trap could not run: SPEC 3.5 item 6).
# Env: RUNNER_TEMP; import: DEVID_P12_BASE64 and DEVID_P12_PASSWORD.
# The keychain password is the only masked value; it lives in a 0600 file in a 0700 folder.
set -euo pipefail
umask 077
export LC_ALL=C

usage() { echo "usage: keychain.sh create | import | delete"; }
die() { echo "::error::$2"; exit "$1"; }
case "${1:-}" in -h|--help) usage; exit 0 ;; esac
[ "$#" -eq 1 ] || { usage >&2; exit 2; }
[[ ${RUNNER_TEMP:-} == /* ]] || die 2 "RUNNER_TEMP is not an absolute path"

ROOT="$RUNNER_TEMP/release-keychain"
KC="$ROOT/release.keychain-db"

# rm only below ROOT or RUNNER_TEMP (rule 4.7); rm -P overwrites files first where it exists (macOS).
rm_checked() {
  local p
  for p in "$@"; do
    case "$p" in *"/../"*|*"/..") die 2 "refusing to remove a path with '..'" ;; esac
    case "$p" in "$ROOT"/*|"$ROOT"|"$RUNNER_TEMP"/*) ;; *) die 2 "refusing to remove a path outside ROOT and RUNNER_TEMP" ;; esac
    rm -P -rf "$p" 2> /dev/null || rm -rf "$p"
  done
}

cmd_create() {
  [ ! -e "$ROOT" ] || die 1 "a release keychain folder already exists; run keychain.sh delete first"
  mkdir "$ROOT"
  openssl rand -hex 24 > "$ROOT/pw"
  local pw list line others=()
  pw="$(cat "$ROOT/pw")"
  [[ $pw =~ ^[0-9a-f]{48}$ ]] || die 1 "no keychain password was made"
  echo "::add-mask::$pw"
  security create-keychain -p "$pw" "$KC"
  security set-keychain-settings -lut 3600 "$KC"
  security unlock-keychain -p "$pw" "$KC"
  security list-keychains -d user > "$ROOT/search-list.txt"
  list="$(sed -e 's/^[[:space:]]*"//' -e 's/"[[:space:]]*$//' "$ROOT/search-list.txt")"
  while IFS= read -r line; do
    if [ -n "$line" ]; then others+=("$line"); fi
  done <<< "$list"
  security list-keychains -d user -s "$KC" ${others[@]+"${others[@]}"}
  echo "release keychain created"
}

cmd_import() {
  [ -f "$KC" ] && [ -f "$ROOT/pw" ] || die 1 "no release keychain; run keychain.sh create first"
  local pw p12pw file sha1s line count sha1 name fp subject enddate team days
  pw="$(cat "$ROOT/pw")"
  p12pw="${DEVID_P12_PASSWORD:-}"
  [ -n "$p12pw" ] || die 2 "the identity's password (DEVID_P12_PASSWORD) is empty"
  file="$ROOT/import.p12"
  if ! python3 -E -s -c 'import base64, binascii, os, sys
try:
    data = base64.b64decode(os.environ.get("DEVID_P12_BASE64", "").strip(), validate=True)
except (binascii.Error, ValueError):
    data = b""
if not data:
    sys.exit(2)
sys.stdout.buffer.write(data)' > "$file"; then
    rm_checked "$file"
    die 2 "DEVID_P12_BASE64 is empty or not base64"
  fi
  unset DEVID_P12_BASE64 DEVID_P12_PASSWORD  # decoded: the tools below never see them
  if ! security import "$file" -k "$KC" -P "$p12pw" -T /usr/bin/codesign > /dev/null; then
    rm_checked "$file"
    die 1 "security import failed"
  fi
  rm_checked "$file"
  security set-key-partition-list -S apple-tool:,apple:,codesign: -s -k "$pw" "$KC" > /dev/null

  # Public facts of the identity.
  security find-identity -v -p codesigning "$KC" > "$ROOT/identities.txt"
  sha1s="$(sed -n -E 's/^[[:space:]]*[0-9]+\) ([0-9A-F]{40}) ".*$/\1/p' "$ROOT/identities.txt" | sort -u)"
  count=0
  while IFS= read -r line; do
    if [ -n "$line" ]; then count=$((count + 1)); fi
  done <<< "$sha1s"
  [ "$count" = 1 ] || die 1 "expected exactly one code-signing identity in the keychain, found $count"
  sha1=$sha1s
  name="$(sed -n -E "s/^[[:space:]]*[0-9]+\) $sha1 \"(.*)\".*$/\1/p" "$ROOT/identities.txt" | head -n 1)"
  [ -n "$name" ] || die 1 "the identity has no name"
  security find-certificate -c "$name" -p "$KC" > "$ROOT/cert.pem"
  openssl x509 -in "$ROOT/cert.pem" -noout -fingerprint -sha1 > "$ROOT/fingerprint.txt"
  fp="$(sed -e 's/^.*=//' -e 's/://g' "$ROOT/fingerprint.txt" | tr 'a-f' 'A-F')"
  [ "$fp" = "$sha1" ] || die 1 "the certificate found by name is not the identity's certificate"
  openssl x509 -in "$ROOT/cert.pem" -noout -subject > "$ROOT/subject.txt"
  openssl x509 -in "$ROOT/cert.pem" -noout -enddate > "$ROOT/enddate.txt"
  subject="$(sed 's/^subject= *//' "$ROOT/subject.txt")"
  enddate="$(sed 's/^notAfter=//' "$ROOT/enddate.txt")"
  team="$(printf '%s\n' "$subject" | sed -n -E 's/.*OU ?= ?([A-Z0-9]{10}).*/\1/p')"
  days="$(python3 -E -s -c 'import datetime, sys
end = datetime.datetime.strptime(" ".join(sys.argv[1].split()), "%b %d %H:%M:%S %Y GMT")
now = datetime.datetime.now(datetime.timezone.utc).replace(tzinfo=None)
print((end - now).days)' "$enddate")"
  {
    echo "sha1=$sha1"
    echo "team=$team"
    echo "days=$days"
    echo "subject=$subject"
  } > "$ROOT/identity.txt"
  echo "identity: SHA-1 $sha1; subject $subject; team ${team:-none}; $days days left"
}

# Removes the keychain from the search list, deletes it and the folder, and the notary key folder. Every part is
# tried; any failure is reported with exit 1 after the folders are gone.
cmd_delete() {
  local failed=0 found=0 list line keep=()
  if [ ! -d "$ROOT" ]; then mkdir "$ROOT"; fi
  if command -v security > /dev/null 2>&1; then
    if ! security list-keychains -d user > "$ROOT/search-list.txt"; then
      failed=1
    else
      list="$(sed -e 's/^[[:space:]]*"//' -e 's/"[[:space:]]*$//' "$ROOT/search-list.txt")"
      while IFS= read -r line; do
        case "$line" in
          '') ;;
          */release-keychain/release.keychain-db) found=1 ;;
          *) keep+=("$line") ;;
        esac
      done <<< "$list"
      if [ "$found" = 1 ]; then
        if ! security list-keychains -d user -s ${keep[@]+"${keep[@]}"}; then failed=1; fi
      fi
    fi
    if [ -e "$KC" ]; then
      if ! security delete-keychain "$KC"; then failed=1; fi
    fi
  fi
  rm_checked "$ROOT"
  if [ -e "$RUNNER_TEMP/notary" ] || [ -L "$RUNNER_TEMP/notary" ]; then rm_checked "$RUNNER_TEMP/notary"; fi
  [ "$failed" = 0 ] || die 1 "the release keychain was not removed cleanly"
  echo "release keychain deleted"
}

case "$1" in
  create) cmd_create ;;
  import) cmd_import ;;
  delete) cmd_delete ;;
  *) usage >&2; exit 2 ;;
esac
