#!/usr/bin/env bash
# Anonymous, shallow fetch of exactly one commit: `app` (pins repos.app) into ./app, or `self` (this repository,
# $GITHUB_REPOSITORY, which must be pins repos.release) into ./self. The URL is built here (rule 4.4).
set -euo pipefail
export LC_ALL=C

usage() { echo "usage: fetch-source.sh {app|self} SHA   (SHA 40 lower-case hex)"; }
die() { echo "::error::$2"; exit "$1"; }
case "${1:-}" in -h|--help) usage; exit 0 ;; esac
[ "$#" -eq 2 ] || { usage >&2; exit 2; }

HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd -P)"
ROOT="$(pwd -P)"
kind=$1 sha=$2
[[ $sha =~ ^[0-9a-f]{40}$ ]] || die 2 "SHA must be 40 lower-case hex characters"
case $kind in
  app) repo="$(python3 -E -s "$HERE/rel.py" pins-get repos.app)" ;;
  self)
    repo="$(python3 -E -s "$HERE/rel.py" pins-get repos.release)"
    [ "${GITHUB_REPOSITORY:-}" = "$repo" ] || die 2 "GITHUB_REPOSITORY is not $repo" ;;
  *) usage >&2; exit 2 ;;
esac
[[ $repo =~ ^MicroZ-LLC/[A-Za-z0-9._-]+$ ]] || die 2 "pins.json names a repository outside MicroZ-LLC"
dir="$ROOT/$kind"
url="https://github.com/$repo.git"
[ ! -e "$dir" ] || die 1 "./$kind already exists"

git init -q "$dir"
git -C "$dir" -c credential.helper= fetch -q --depth 1 --no-tags "$url" "$sha"
git -C "$dir" checkout -q --detach FETCH_HEAD
head=$(git -C "$dir" rev-parse HEAD)
[ "$head" = "$sha" ] || die 1 "fetched HEAD $head is not the requested commit"
echo "fetched $repo at $sha"
