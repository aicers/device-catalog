#!/usr/bin/env bash
# Downloads the pack of a release.
#
#   fetch-pack.sh VERSION DIR
#
# Needs `gh` with GH_TOKEN, and the repository in GH_REPO.
set -euo pipefail

version="$1"
dir="$2"

gh release download "v${version}" --dir "${dir}" --clobber \
  --pattern "device-catalog-${version}.tar.zst"
