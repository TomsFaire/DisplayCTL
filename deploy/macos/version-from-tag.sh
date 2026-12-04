#!/bin/bash
# Prints X.Y.Z for a release tag vX.Y.Z (TomsFaire/DisplayCTL) or dispctl_vX.Y.Z (Faire/it-eng-python); exits 1 otherwise.
set -euo pipefail
tag=${1-}
v=${tag#dispctl_}
case "$v" in v*) v=${v#v} ;; *) echo "not a release tag: '$tag'" >&2; exit 1 ;; esac
[[ $v =~ ^[0-9]+\.[0-9]+\.[0-9]+$ ]] || { echo "not a release tag: '$tag'" >&2; exit 1; }
echo "$v"
