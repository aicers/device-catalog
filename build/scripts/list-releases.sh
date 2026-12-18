#!/usr/bin/env bash
# Prints the tag of every published release, one to a line.
#
# Needs `gh` with GH_TOKEN, and the repository in GH_REPO.
set -euo pipefail

gh api --paginate "repos/${GH_REPO}/releases?per_page=100" \
  --jq '.[] | select(.draft | not) | .tag_name'
