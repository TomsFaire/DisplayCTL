#!/bin/bash
# Prints X.Y.Z for a release tag vX.Y.Z (TomsFaire/DisplayCTL) or dispctl_vX.Y.Z (Faire/it-eng-python); exits 1 otherwise.
# Usage: version-from-tag.sh [--require-prefix PREFIX] TAG
#   --require-prefix dispctl_   only accept PREFIXvX.Y.Z (in it-eng-python, bare vX.Y.Z tags belong to other projects)
set -euo pipefail
prefix=""
if [ "${1-}" = "--require-prefix" ]; then prefix=${2-}; shift 2; fi
tag=${1-}
fail() { echo "not a release tag: '$tag'${prefix:+ (needs ${prefix}vX.Y.Z)}" >&2; exit 1; }
if [ -n "$prefix" ]; then
  case "$tag" in "$prefix"*) ;; *) fail ;; esac
fi
v=${tag#dispctl_}
case "$v" in v*) v=${v#v} ;; *) fail ;; esac
[[ $v =~ ^[0-9]+\.[0-9]+\.[0-9]+$ ]] || fail
echo "$v"
