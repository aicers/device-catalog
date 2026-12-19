#!/usr/bin/env bash
# Prints the open source update pull request as `<number> <branch>
# <head commit>`, or nothing when none is open.
#
# It is the one into `main` that github-actions opened from a branch of
# this repository named `source-updates/...`. The update job builds the
# sources on that commit, and the job that proposes them checks that this
# still prints the same line before it changes anything.
#
# Needs `gh` with GH_TOKEN, and the repository in GH_REPO.
set -euo pipefail

prefix='source-updates/'

ours="select((.isCrossRepository | not)"
ours+=" and .author.login == \"app/github-actions\""
ours+=" and (.headRefName | startswith(\"${prefix}\")))"
line='"\(.number) \(.headRefName) \(.headRefOid)"'
open="$(gh pr list --repo "${GH_REPO}" --state open --base main --limit 100 \
  --json number,headRefName,headRefOid,isCrossRepository,author \
  --jq "[.[] | ${ours}] | first // empty | ${line}")"

if [ -n "${open}" ]; then
  read -r number branch commit rest <<<"${open}"
  if ! [[ "${number}" =~ ^[0-9]+$ && "${branch}" == "${prefix}"* &&
    "${commit}" =~ ^[0-9a-f]{40}$ && -z "${rest}" ]]; then
    echo "cannot read the open update pull request: ${open}" >&2
    exit 1
  fi
  echo "${number} ${branch} ${commit}"
fi
