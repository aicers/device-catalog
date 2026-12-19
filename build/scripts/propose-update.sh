#!/usr/bin/env bash
# Proposes a source update as a pull request: opens one, or updates the
# one that is open.
#
#   propose-update.sh DIR
#
# DIR holds what the update job left: `paths`, the files
# `device-catalog update` wrote, one to a line; `files/`, those files at
# the same paths; and `body.md`, the pull request body.
#
# BUILT_ON is what `find-update-pr.sh` printed when the update job ran:
# the open update pull request whose branch the files were built on, or
# nothing when the job built them on `main`. If the script prints anything
# else now, because the pull request was opened, closed or pushed to in
# between, the files and the body may not be those of the branch, and this
# fails without changing anything; the next run builds them again.
#
# BASE is the commit of `main` the update job built on. When no pull
# request is open, the files were written into that commit, so the new
# branch, NEW_BRANCH, is made from it, even if `main` has moved since:
# the pull request then holds what was built and checked, and its body
# describes it. A new pull request is opened from that branch.
#
# When a pull request is open, the files are committed on top of its
# branch, which keeps every commit people added to it, and its body is
# replaced. Nothing is ever force-pushed, so a push to the branch after the
# check fails too.
#
# Needs `gh` with GH_TOKEN, the repository in GH_REPO, the new branch's
# name in NEW_BRANCH, the commit in BASE, and a checkout that holds BASE
# and whose `origin` the token may push to.
set -euo pipefail

dir="$1"
title='chore(sources): update the pinned public sources'

if ! [[ "${BASE}" =~ ^[0-9a-f]{40}$ ]]; then
  echo "BASE is \"${BASE}\", not a full commit hash" >&2
  exit 1
fi

open="$("$(dirname "$0")/find-update-pr.sh")"
if [ "${open}" != "${BUILT_ON}" ]; then
  echo "the open update pull request is now \"${open}\", not \"${BUILT_ON}\" as it was when the sources were built; run the update again" >&2
  exit 1
fi

if [ -n "${open}" ]; then
  read -r number branch commit <<<"${open}"
  git fetch --quiet --no-tags origin \
    "+refs/heads/${branch}:refs/remotes/origin/${branch}"
  git checkout --quiet -B "${branch}" "refs/remotes/origin/${branch}"
  if [ "$(git rev-parse HEAD)" != "${commit}" ]; then
    echo "${branch} is no longer at ${commit}; run the update again" >&2
    exit 1
  fi
else
  number=""
  branch="${NEW_BRANCH}"
  git checkout --quiet -b "${branch}" "${BASE}^{commit}"
fi

while IFS= read -r path; do
  case "${path}" in
    sources/*) ;;
    *)
      echo "not a file under sources/: ${path}" >&2
      exit 1
      ;;
  esac
  case "/${path}/" in
    */../*)
      echo "not a file under sources/: ${path}" >&2
      exit 1
      ;;
  esac
  mkdir -p "$(dirname "${path}")"
  cp "${dir}/files/${path}" "${path}"
done <"${dir}/paths"

git add -- sources
if git diff --cached --quiet; then
  echo "${branch} already has these sources."
else
  git -c user.name='github-actions[bot]' \
    -c user.email='41898282+github-actions[bot]@users.noreply.github.com' \
    commit --quiet --file - <<'MESSAGE'
Update the pinned public sources

Moves the sources whose files the build reads have changed to their
latest versions. The pull request body summarizes what that changes in
the pack.
MESSAGE
  git push --quiet origin "HEAD:refs/heads/${branch}"
fi

if [ -n "${number}" ]; then
  gh pr edit "${number}" --repo "${GH_REPO}" --body-file "${dir}/body.md"
else
  gh pr create --repo "${GH_REPO}" --base main --head "${branch}" \
    --title "${title}" --body-file "${dir}/body.md"
fi
