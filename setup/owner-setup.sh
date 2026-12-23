#!/usr/bin/env bash
# owner-setup.sh: the owner's one-time GitHub settings and secrets for the release pipeline (delta section 10).
# Run from a fresh clone of AllInOneIME-release, as the owner, with an admin `gh` login. JSON work in setuplib.py
# and audit.py.
#   apply (default)  print every request, ask "apply? [y/N]" on the terminal, send them, then run the audit
#   secrets          store what the given key files hold (values on stdin only), then delete these files: --p12 its
#                    two secrets, --notary-p8 one, --app-pem one and the manifest key. Any of the three may be left out
#   audit            read-only check of every setting (audit.py)
# Exit codes: 0 done (or nothing done), 1 a request or a check failed (run again), 2 bad usage,
# 3 refused (commit, working tree, gh login).
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd -P)"
HERE="$ROOT/setup"
REL='MicroZ-LLC/AllInOneIME-release'
KEYCHAIN_SERVICE='allinoneime-releases-signing'
KEYCHAIN_ACCOUNT='weijianz-opc'
USAGE='usage: owner-setup.sh --expect-commit SHA --owner LOGIN --assistant LOGIN --release-app-id N
                      [--phase {apply,secrets,audit}] [--dry-run]
                      (--phase secrets also, one or more: --p12 FILE --notary-p8 FILE --app-pem FILE)'

bad_usage() {
  printf 'owner-setup.sh: %s\n%s\n' "$1" "$USAGE" >&2
  exit 2
}

die() {
  local code="$1"
  shift
  printf 'owner-setup.sh: %s\n' "$*" >&2
  exit "$code"
}

expect='' owner='' assistant='' app_id='' phase='apply' dry=0 p12='' p8='' pem='' seen=' '
while (($# > 0)); do
  case "$1" in
    -h|--help)
      printf '%s\n' "$USAGE"
      exit 0 ;;
    --dry-run|--expect-commit|--owner|--assistant|--release-app-id|--phase|--p12|--notary-p8|--app-pem)
      case "$seen" in
        *" $1 "*) bad_usage "$1 is given twice" ;;
      esac
      seen="$seen$1 "
      if [[ $1 == --dry-run ]]; then
        dry=1
        shift
        continue
      fi
      (($# >= 2)) || bad_usage "$1 needs a value"
      case "$1" in
        --expect-commit) expect="$2" ;;
        --owner) owner="$2" ;;
        --assistant) assistant="$2" ;;
        --release-app-id) app_id="$2" ;;
        --phase) phase="$2" ;;
        --p12) p12="$2" ;;
        --notary-p8) p8="$2" ;;
        --app-pem) pem="$2" ;;
      esac
      shift 2 ;;
    *) bad_usage "unknown argument" ;;
  esac
done

check=(validate --expect-commit "$expect" --owner "$owner" --assistant "$assistant" --release-app-id "$app_id"
  --phase "$phase")
case "$seen" in *" --p12 "*) check+=(--p12 "$p12") ;; esac
case "$seen" in *" --notary-p8 "*) check+=(--notary-p8 "$p8") ;; esac
case "$seen" in *" --app-pem "*) check+=(--app-pem "$pem") ;; esac
if ! python3 -E -s "$HERE/setuplib.py" "${check[@]}"; then
  printf '%s\n' "$USAGE" >&2
  exit 2
fi

if ! head="$(git -C "$ROOT" rev-parse HEAD)"; then
  die 3 "not in a git clone"
fi
if [[ $head != "$expect" ]]; then
  die 3 "HEAD is not --expect-commit; check out the commit you read on github.com"
fi
if ! status="$(git -C "$ROOT" status --porcelain)"; then
  die 3 "git status failed"
fi
if [[ -n $status ]]; then
  die 3 "the working tree is not clean"
fi
echo "commit and working tree OK"

owner_id=''
if ((dry == 1)); then
  echo "dry run: no gh call; nothing changes"
else
  if ! login="$(gh api --jq .login user)"; then
    die 3 "gh api user failed (log in with gh auth login first)"
  fi
  if [[ $login != "$owner" ]]; then
    die 3 "gh is logged in as another account, not --owner"
  fi
  if ! owner_id="$(gh api --jq .id "users/$owner")"; then
    die 3 "gh api users/<owner> failed"
  fi
  if [[ ! $owner_id =~ ^[1-9][0-9]{0,19}$ ]]; then
    die 3 "the owner's ID is not a number"
  fi
fi
ids=(--assistant "$assistant" --release-app-id "$app_id")

# run_audit {final|pending}: pending is the audit that ends `apply`, before `--phase secrets` has run.
run_audit() {
  if ((dry == 1)); then
    exec python3 -E -s "$HERE/audit.py" --owner "$owner" "${ids[@]}" --dry-run
  fi
  if [[ $1 == pending ]]; then
    exec python3 -E -s "$HERE/audit.py" --owner "$owner" "${ids[@]}" --owner-id "$owner_id" --secrets-pending
  fi
  exec python3 -E -s "$HERE/audit.py" --owner "$owner" "${ids[@]}" --owner-id "$owner_id"
}

phase_apply() {
  if ((dry == 1)); then
    python3 -E -s "$HERE/setuplib.py" show "${ids[@]}"
    exit 0
  fi
  python3 -E -s "$HERE/setuplib.py" show "${ids[@]}" --owner-id "$owner_id"
  answer=''  # no terminal (or end of input) counts as "not y": nothing is sent
  if ! read -r -p 'apply? [y/N] ' answer < /dev/tty; then
    answer=''
  fi
  if [[ $answer != y ]]; then
    echo "nothing done"
    exit 0
  fi
  python3 -E -s "$HERE/setuplib.py" apply "${ids[@]}" --owner-id "$owner_id"
  echo "-- audit"
  run_audit pending
}

# rm_secret_files: delete exactly the key files the arguments named (checked by setuplib.py validate: regular files,
# not links), after their secrets are set. Rule 4.7 wants rm targets under ROOT or RUNNER_TEMP; these are the owner's
# downloads, which delta 10 says to delete, so the check is "exactly these files".
rm_secret_files() {
  local f
  for f in "$@"; do
    if [[ -L $f || ! -f $f ]]; then
      die 1 "refusing to remove $f: not a regular file any more"
    fi
  done
  if ! rm -P -- "$@"; then
    die 1 "the secrets are set, but the key files could not be deleted: delete them by hand"
  fi
}

set_failed() {
  die 1 "gh secret set $1 failed; no file was deleted; run --phase secrets again"
}

# read_manifest_key: from the login keychain, else typed. Sets keychain and manifest_key.
read_manifest_key() {
  keychain=1
  if ! security find-generic-password -s "$KEYCHAIN_SERVICE" -a "$KEYCHAIN_ACCOUNT" > /dev/null 2>&1; then
    keychain=0
  fi
  manifest_key=''
  if ((keychain == 1)); then
    length="$(security find-generic-password -s "$KEYCHAIN_SERVICE" -a "$KEYCHAIN_ACCOUNT" -w | wc -c)"
    length="${length//[[:space:]]/}"
    if [[ ! $length =~ ^[0-9]+$ ]] || ((length < 2)); then
      die 1 "the manifest key in the login keychain is empty"
    fi
  else
    echo "the manifest key is not in the login keychain ($KEYCHAIN_SERVICE)"
    if ! read -r -s -p 'Manifest signing key (base64): ' manifest_key < /dev/tty; then
      die 1 "cannot read the manifest key from the terminal"
    fi
    printf '\n' >&2
    if [[ -z $manifest_key ]]; then
      die 1 "the manifest key is empty"
    fi
  fi
}

set_p12() {
  if ! base64 < "$p12" | gh secret set DEVID_P12_BASE64 --env 1-sign-rc -R "$REL" > /dev/null; then
    set_failed DEVID_P12_BASE64
  fi
  echo "set DEVID_P12_BASE64 in 1-sign-rc"
  if ! printf '%s' "$pw" | gh secret set DEVID_P12_PASSWORD --env 1-sign-rc -R "$REL" > /dev/null; then
    set_failed DEVID_P12_PASSWORD
  fi
  unset pw
  echo "set DEVID_P12_PASSWORD in 1-sign-rc"
}

set_notary_key() {
  if ! base64 < "$p8" | gh secret set NOTARY_KEY_P8_BASE64 --env 1-sign-rc -R "$REL" > /dev/null; then
    set_failed NOTARY_KEY_P8_BASE64
  fi
  echo "set NOTARY_KEY_P8_BASE64 in 1-sign-rc"
}

set_ship_keys() {
  if ! gh secret set RELEASE_APP_PRIVATE_KEY --env 2-ship-to-all-users -R "$REL" < "$pem" > /dev/null; then
    set_failed RELEASE_APP_PRIVATE_KEY
  fi
  echo "set RELEASE_APP_PRIVATE_KEY in 2-ship-to-all-users"
  if ((keychain == 1)); then
    if ! security find-generic-password -s "$KEYCHAIN_SERVICE" -a "$KEYCHAIN_ACCOUNT" -w \
        | gh secret set UPDATE_MANIFEST_KEY --env 2-ship-to-all-users -R "$REL" > /dev/null; then
      set_failed UPDATE_MANIFEST_KEY
    fi
  else
    if ! printf '%s' "$manifest_key" | gh secret set UPDATE_MANIFEST_KEY --env 2-ship-to-all-users -R "$REL" \
        > /dev/null; then
      set_failed UPDATE_MANIFEST_KEY
    fi
  fi
  unset manifest_key
  echo "set UPDATE_MANIFEST_KEY in 2-ship-to-all-users"
}

show_secrets() {
  if [[ -n $p12 ]]; then
    echo "would set DEVID_P12_BASE64 in 1-sign-rc"
    echo "would set DEVID_P12_PASSWORD in 1-sign-rc"
  fi
  if [[ -n $p8 ]]; then
    echo "would set NOTARY_KEY_P8_BASE64 in 1-sign-rc"
  fi
  if [[ -n $pem ]]; then
    echo "would set RELEASE_APP_PRIVATE_KEY in 2-ship-to-all-users"
    echo "would set UPDATE_MANIFEST_KEY in 2-ship-to-all-users"
  fi
  echo "would delete the key files"
}

phase_secrets() {
  if ((dry == 1)); then
    show_secrets
    exit 0
  fi
  files=()
  if [[ -n $p12 ]]; then
    files+=("$p12")
    pw=''
    if ! IFS= read -r -s -p 'Password of the .p12 file: ' pw < /dev/tty; then
      die 1 "cannot read the p12 password from the terminal"
    fi
    printf '\n' >&2
    if [[ -z $pw ]]; then
      die 1 "the p12 password is empty"
    fi
    if ! printf '%s' "$pw" | python3 -E -s "$HERE/setuplib.py" check-p12 --p12 "$p12"; then
      exit 1
    fi
    echo "the password opens the .p12 file, and it holds the pinned certificate and its key"
  fi
  if [[ -n $p8 ]]; then
    files+=("$p8")
  fi
  if [[ -n $pem ]]; then
    files+=("$pem")
    read_manifest_key
  fi
  if [[ -n $p12 ]]; then
    set_p12
  fi
  if [[ -n $p8 ]]; then
    set_notary_key
  fi
  if [[ -n $pem ]]; then
    set_ship_keys
  fi
  rm_secret_files "${files[@]}"
  echo "deleted the key files"
}

case "$phase" in
  apply) phase_apply ;;
  secrets) phase_secrets ;;
  audit) run_audit final ;;
esac
