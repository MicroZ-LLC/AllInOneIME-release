#!/usr/bin/env bash
# J5: the only step that sees the manifest key. Signs DIR/update-v2.json with Ed25519 (pure, RFC 8032)
# and writes DIR/update-v2.json.sig (standard base64 of the 64-byte signature, then one newline).
# Env: UPDATE_MANIFEST_KEY (raw 32-byte private key, standard base64).
# The key reaches OpenSSL only through a pipe; it is never written to a file or printed. Its public half must be
# pins.json's manifest_public_key (else exit 1), and the signature must verify with that key.
# Commands: only base64, openssl, tail, printf, rm, cat, wc and `python3 ... rel.py ed25519-verify` (a test parses
# this file); no network command.
set -euo pipefail
umask 077
export LC_ALL=C

usage() { echo "usage: sign-manifest.sh DIR"; }
die() { echo "::error::$2"; exit "$1"; }
case "${1:-}" in -h|--help) usage; exit 0 ;; esac
[ "$#" -eq 1 ] || { usage >&2; exit 2; }
[ -n "${UPDATE_MANIFEST_KEY:-}" ] || die 2 "UPDATE_MANIFEST_KEY is missing or empty"
[ -d "$1" ] && [ ! -L "$1" ] || die 2 "$1 is not a folder"
ROOT="$(cd "$1" && pwd -P)"
case "${BASH_SOURCE[0]}" in */*) HERE="${BASH_SOURCE[0]%/*}" ;; *) HERE=. ;; esac
HERE="$(cd "$HERE" && pwd -P)"
[ -f "$ROOT/update-v2.json" ] && [ ! -L "$ROOT/update-v2.json" ] || die 2 "update-v2.json is missing"
[ ! -e "$ROOT/update-v2.json.sig" ] && [ ! -e "$ROOT/sig.bin" ] || die 1 "a signature file already exists"

# rm only below ROOT (rule 4.7).
rm_checked() {
  local p
  for p in "$@"; do
    case "$p" in *"/../"*|*"/..") die 2 "refusing to remove a path with '..'" ;; esac
    case "$p" in "$ROOT"/*) ;; *) die 2 "refusing to remove a path outside ROOT and RUNNER_TEMP" ;; esac
    rm -f "$p"
  done
}

# The PKCS#8 DER of the key (30 2e 02 01 00 30 05 06 03 2b 65 70 04 22 04 20, then the 32 key bytes), on stdout.
key_der() {
  printf '\060\056\002\001\000\060\005\006\003\053\145\160\004\042\004\040'
  printf '%s' "$UPDATE_MANIFEST_KEY" | base64 -d
}

cleanup() { rm_checked "$ROOT/sig.bin"; }
trap cleanup EXIT INT TERM

# pins.json is checked strictly by every rel.py command; here only its one manifest_public_key line is read.
pins="$(cat "$HERE/../pins.json")"
re='"manifest_public_key": *"([A-Za-z0-9+/]{43}=)"'
[[ $pins =~ $re ]] || die 2 "pins.json has no manifest_public_key"
pinned=${BASH_REMATCH[1]}

if ! n="$(printf '%s' "$UPDATE_MANIFEST_KEY" | base64 -d | wc -c)"; then die 2 "the key is not base64"; fi
[ "$((n))" -eq 32 ] || die 2 "the key is not 32 bytes"
pub="$(key_der | openssl pkey -inform DER -pubout -outform DER | tail -c 32 | base64 -w0)"
[ "$pub" = "$pinned" ] || die 1 "the key does not match the app's public key"
key_der | openssl pkeyutl -sign -inkey /dev/stdin -keyform DER -rawin -in "$ROOT/update-v2.json" -out "$ROOT/sig.bin"
unset UPDATE_MANIFEST_KEY
sig="$(base64 -w0 "$ROOT/sig.bin")"
rm_checked "$ROOT/sig.bin"
printf '%s\n' "$sig" > "$ROOT/update-v2.json.sig"
size="$(wc -c < "$ROOT/update-v2.json.sig")"
if [ "$((size))" -ne 89 ]; then
  rm_checked "$ROOT/update-v2.json.sig"
  die 1 "the signature file is not 88 characters and a newline"
fi
if ! python3 -E -s "$HERE/rel.py" ed25519-verify --pub "$pinned" --data "$ROOT/update-v2.json" \
  --sig "$ROOT/update-v2.json.sig" > /dev/null; then
  rm_checked "$ROOT/update-v2.json.sig"
  die 1 "the signature does not verify with the pinned public key"
fi
echo "signed update-v2.json; the signature verifies with the pinned public key"
