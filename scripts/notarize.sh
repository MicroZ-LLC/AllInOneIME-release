#!/usr/bin/env bash
# J3: notarize and staple the dmg. The last line on stdout is `notary_id=<id>`.
# Env: NOTARY_KEY_P8_BASE64 RUNNER_TEMP; the key ID and issuer ID come from pins.json. The key file lives in
# $RUNNER_TEMP/notary, which a trap removes.
set -euo pipefail
umask 077
export LC_ALL=C

usage() { echo "usage: notarize.sh --dmg FILE"; }
die() { echo "::error::$2"; exit "$1"; }
case "${1:-}" in -h|--help) usage; exit 0 ;; esac
[ "$#" -eq 2 ] && [ "$1" = --dmg ] || { usage >&2; exit 2; }
dmg=$2
[ -f "$dmg" ] && [ ! -L "$dmg" ] || die 2 "no such dmg"
[[ ${RUNNER_TEMP:-} == /* ]] || die 2 "RUNNER_TEMP is not an absolute path"
HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd -P)"
ROOT="$RUNNER_TEMP/notary"
if ! key_id="$(python3 -E -s "$HERE/rel.py" pins-get notary.key_id)"; then printf '%s\n' "$key_id"; exit 2; fi
if ! issuer="$(python3 -E -s "$HERE/rel.py" pins-get notary.issuer_id)"; then printf '%s\n' "$issuer"; exit 2; fi
[[ $key_id =~ ^[A-Z0-9]{10}$ ]] || die 2 "pins.json notary.key_id is malformed"
[[ $issuer =~ ^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$ ]] || die 2 "pins.json notary.issuer_id is not a UUID"

# rm only below ROOT or RUNNER_TEMP (rule 4.7); rm -P overwrites files first where it exists (macOS).
rm_checked() {
  local p
  for p in "$@"; do
    case "$p" in *"/../"*|*"/..") die 2 "refusing to remove a path with '..'" ;; esac
    case "$p" in "$ROOT"/*|"$ROOT"|"$RUNNER_TEMP"/*) ;; *) die 2 "refusing to remove a path outside ROOT and RUNNER_TEMP" ;; esac
    rm -P -rf "$p" 2> /dev/null || rm -rf "$p"
  done
}
cleanup() { rm_checked "$ROOT"; }

[ ! -e "$ROOT" ] || die 1 "$ROOT already exists"
mkdir "$ROOT"
trap cleanup EXIT INT TERM
key="$ROOT/AuthKey.p8"
if ! python3 -E -s -c 'import base64, binascii, os, sys
try:
    data = base64.b64decode(os.environ.get("NOTARY_KEY_P8_BASE64", "").strip(), validate=True)
except (binascii.Error, ValueError):
    data = b""
if not data:
    sys.exit(2)
sys.stdout.buffer.write(data)' > "$key"; then
  die 2 "NOTARY_KEY_P8_BASE64 is empty or not base64"
fi
unset NOTARY_KEY_P8_BASE64  # decoded into the key file: the tools below never see it

# The exit status and the output of `notarytool submit` are captured separately (rule 4.8).
set +e
xcrun notarytool submit "$dmg" --key "$key" --key-id "$key_id" --issuer "$issuer" --wait --timeout 50m --output-format json > "$ROOT/submit.json" 2> "$ROOT/submit.err"
rc=$?
set -e
parsed="$(python3 -E -s -c 'import json, re, sys
try:
    with open(sys.argv[1], "rb") as f:
        d = json.loads(f.read().decode("utf-8"))
except (OSError, ValueError):
    d = None
nid = d.get("id") if isinstance(d, dict) else None
status = d.get("status") if isinstance(d, dict) else None
nid = nid if isinstance(nid, str) and re.fullmatch(r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}", nid) else "-"
status = status if isinstance(status, str) and re.fullmatch(r"[A-Za-z]{1,20}( [A-Za-z]{1,20})?", status) else "-"
print(nid + " " + status)' "$ROOT/submit.json")"
notary_id="${parsed%% *}"
status="${parsed#* }"
if [ "$rc" -ne 0 ]; then
  if [ "$notary_id" != "-" ]; then
    echo "notarytool submit failed; submission ID $notary_id (see: xcrun notarytool log $notary_id)"
  fi
  if [ "$notary_id" != "-" ] && [ "$status" != "-" ] && [ "$status" != Accepted ]; then
    die 1 "notarization $notary_id ended $status (notarytool exit $rc)"
  fi
  die 10 "notarytool submit failed (exit $rc); a retry may help"
fi
[ "$notary_id" != "-" ] || die 10 "notarytool gave no submission ID"
echo "notarization $notary_id: $status"
if [ "$status" != Accepted ]; then
  die 1 "notarization $notary_id ended $status; see: xcrun notarytool log $notary_id --key AuthKey.p8 --key-id $key_id --issuer $issuer"
fi
if ! xcrun stapler staple "$dmg"; then die 1 "stapling the ticket failed"; fi
if ! xcrun stapler validate "$dmg"; then die 1 "the stapled ticket does not validate"; fi
if ! spctl --assess --type open --context context:primary-signature -v "$dmg"; then die 1 "spctl rejected the stapled dmg"; fi
echo "notary_id=$notary_id"
